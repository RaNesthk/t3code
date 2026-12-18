//! Real PTY terminal manager (`portable-pty` + `sysinfo`) matching
//! `packages/contracts/src/terminal.ts` and `apps/server/src/terminal/{Manager,OutputProtocol}.ts`.

use std::collections::{HashMap, VecDeque};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use portable_pty::{native_pty_system, ChildKiller, CommandBuilder, MasterPty, PtySize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};
use tokio::sync::{broadcast, mpsc, Mutex};
use uuid::Uuid;

use crate::config::ServerConfig;
use crate::db::now_iso;
use crate::projects::expand_home_path;
use crate::ws::{RpcDispatchError, StreamSender};

const DEFAULT_COLS: u16 = 80;
const DEFAULT_ROWS: u16 = 24;
const HISTORY_LINE_LIMIT: usize = 5_000;
const HISTORY_BYTE_LIMIT: usize = 8 * 1024 * 1024;
const DELTA_BUFFER_BYTE_LIMIT: usize = 512 * 1024;
const COALESCE_WINDOW_MS: u64 = 10;
const MAX_BATCH_BYTES: usize = 64 * 1024;
const TERMINAL_SEQUENCE_GROUND: u32 = 0;

pub struct TerminalManager {
    config: Arc<ServerConfig>,
    manager_id: String,
    sessions: Arc<Mutex<HashMap<(String, String), Arc<TerminalSession>>>>,
    closed_keys: Arc<Mutex<std::collections::HashSet<(String, String)>>>,
    metadata_tx: broadcast::Sender<Value>,
}

struct TerminalSession {
    thread_id: String,
    terminal_id: String,
    state: Mutex<SessionInner>,
    events_tx: broadcast::Sender<Value>,
}

struct SessionInner {
    cwd: String,
    worktree_path: Option<String>,
    status: &'static str,
    pid: Option<u32>,
    exit_code: Option<i32>,
    exit_signal: Option<i32>,
    has_running_subprocess: bool,
    child_command_label: Option<String>,
    error: Option<String>,
    cols: u16,
    rows: u16,
    sequence: u64,
    session_generation: String,
    updated_at: String,
    history_lines: VecDeque<String>,
    history_bytes: usize,
    deltas: VecDeque<(u64, String)>,
    delta_bytes: usize,
    runtime_env: HashMap<String, String>,
    viewers: HashMap<String, (u16, u16)>,
    master: Option<Box<dyn MasterPty + Send>>,
    writer: Option<Box<dyn Write + Send>>,
    killer: Option<Box<dyn ChildKiller + Send + Sync>>,
    lifecycle_gen: u64,
}

impl SessionInner {
    fn base_label(terminal_id: &str) -> String {
        if let Some(num) = parse_terminal_number(terminal_id) {
            format!("Terminal {num}")
        } else {
            terminal_id.to_string()
        }
    }

    fn label(&self, terminal_id: &str) -> String {
        let base = Self::base_label(terminal_id);
        if let Some(cmd) = self.child_command_label.as_deref().filter(|s| !s.is_empty()) {
            let trimmed = if cmd.len() > 48 { &cmd[..48] } else { cmd };
            format!("{base} ({trimmed})")
        } else {
            base
        }
    }

    fn full_history(&self) -> String {
        let mut out = String::with_capacity(self.history_bytes);
        for line in &self.history_lines {
            out.push_str(line);
        }
        out
    }

    fn push_output(&mut self, data: &str) -> u64 {
        self.sequence += 1;
        let seq = self.sequence;
        self.updated_at = now_iso();

        // Append into line ring buffer
        for piece in data.split_inclusive('\n') {
            let append_to_last = self
                .history_lines
                .back()
                .is_some_and(|last| !last.ends_with('\n'));
            if append_to_last {
                if let Some(last) = self.history_lines.back_mut() {
                    last.push_str(piece);
                }
            } else {
                self.history_lines.push_back(piece.to_string());
            }
            self.history_bytes += piece.len();
        }
        while self.history_lines.len() > HISTORY_LINE_LIMIT || self.history_bytes > HISTORY_BYTE_LIMIT
        {
            if let Some(removed) = self.history_lines.pop_front() {
                self.history_bytes = self.history_bytes.saturating_sub(removed.len());
            } else {
                break;
            }
        }

        // Append into incremental delta buffer
        self.deltas.push_back((seq, data.to_string()));
        self.delta_bytes += data.len();
        while self.delta_bytes > DELTA_BUFFER_BYTE_LIMIT && self.deltas.len() > 1 {
            if let Some((_, d)) = self.deltas.pop_front() {
                self.delta_bytes = self.delta_bytes.saturating_sub(d.len());
            }
        }

        seq
    }

    fn incremental_since(&self, after_sequence: u64, generation: &str) -> Option<String> {
        if generation != self.session_generation {
            return None;
        }
        if after_sequence == self.sequence {
            return Some(String::new());
        }
        if after_sequence > self.sequence {
            return None;
        }
        let first_seq = self.deltas.front().map(|(s, _)| *s)?;
        // We can serve incrementally only if we still have every sequence strictly > after_sequence.
        if after_sequence + 1 < first_seq {
            return None;
        }
        let mut out = String::new();
        for (seq, chunk) in &self.deltas {
            if *seq > after_sequence {
                out.push_str(chunk);
            }
        }
        Some(out)
    }

    fn clear_history(&mut self) -> u64 {
        self.history_lines.clear();
        self.history_bytes = 0;
        self.deltas.clear();
        self.delta_bytes = 0;
        self.sequence += 1;
        self.session_generation = Uuid::new_v4().to_string();
        self.updated_at = now_iso();
        self.sequence
    }

    fn to_snapshot(&self, thread_id: &str, terminal_id: &str, attach: Option<&AttachOptions>) -> Value {
        let mut history = self.full_history();
        let mut incremental = false;
        let mut history_seq_state = None;

        if let Some(opts) = attach {
            if let (Some(after_seq), Some(gen)) = (opts.after_sequence, opts.session_generation.as_deref()) {
                if let Some(delta) = self.incremental_since(after_seq, gen) {
                    history = delta;
                    incremental = true;
                }
            }
            if let Some(max_bytes) = opts.max_history_bytes {
                let (trimmed, seq_state) = retain_terminal_snapshot_history(
                    &history,
                    max_bytes,
                    opts.supports_snapshot_sequence_state,
                );
                history = trimmed;
                history_seq_state = seq_state;
            }
        }

        let mut obj = json!({
            "threadId": thread_id,
            "terminalId": terminal_id,
            "cwd": self.cwd,
            "worktreePath": self.worktree_path,
            "status": self.status,
            "pid": self.pid,
            "supportsConditionalWrites": true,
            "history": history,
            "exitCode": self.exit_code,
            "exitSignal": self.exit_signal,
            "label": self.label(terminal_id),
            "updatedAt": self.updated_at,
            "sequence": self.sequence,
            "sessionGeneration": self.session_generation,
            "cols": self.cols,
            "rows": self.rows,
        });
        if incremental {
            obj["incremental"] = json!(true);
        }
        if let Some(st) = history_seq_state {
            obj["historySequenceState"] = json!(st);
        }
        if let Some(err) = &self.error {
            if !err.is_empty() {
                obj["error"] = json!(err);
            }
        }
        obj
    }

    fn to_summary(&self, thread_id: &str, terminal_id: &str) -> Value {
        json!({
            "threadId": thread_id,
            "terminalId": terminal_id,
            "cwd": self.cwd,
            "worktreePath": self.worktree_path,
            "status": self.status,
            "pid": self.pid,
            "exitCode": self.exit_code,
            "exitSignal": self.exit_signal,
            "hasRunningSubprocess": self.has_running_subprocess,
            "label": self.label(terminal_id),
            "updatedAt": self.updated_at,
        })
    }
}

struct AttachOptions {
    supports_snapshot_sequence_state: bool,
    max_history_bytes: Option<usize>,
    after_sequence: Option<u64>,
    session_generation: Option<String>,
}

impl TerminalManager {
    pub fn new(config: Arc<ServerConfig>) -> Arc<Self> {
        let (metadata_tx, _) = broadcast::channel(256);
        let mgr = Arc::new(Self {
            config,
            manager_id: Uuid::new_v4().to_string(),
            sessions: Arc::new(Mutex::new(HashMap::new())),
            closed_keys: Arc::new(Mutex::new(std::collections::HashSet::new())),
            metadata_tx,
        });
        Self::spawn_subprocess_poller(Arc::downgrade(&mgr));
        mgr
    }

    fn spawn_subprocess_poller(weak: std::sync::Weak<Self>) {
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_millis(1500));
            let mut sys = System::new();
            loop {
                interval.tick().await;
                let Some(mgr) = weak.upgrade() else {
                    break;
                };
                let running_pids: Vec<(Arc<TerminalSession>, u32)> = {
                    let guard = mgr.sessions.lock().await;
                    let mut out = Vec::new();
                    for sess in guard.values() {
                        let inner = sess.state.lock().await;
                        if inner.status == "running" {
                            if let Some(pid) = inner.pid {
                                out.push((sess.clone(), pid));
                            }
                        }
                    }
                    out
                };
                if running_pids.is_empty() {
                    continue;
                }
                sys.refresh_processes_specifics(
                    ProcessesToUpdate::All,
                    true,
                    ProcessRefreshKind::nothing(),
                );
                for (sess, pid_u32) in running_pids {
                    let shell_pid = Pid::from_u32(pid_u32);
                    let child_cmd = sys
                        .processes()
                        .values()
                        .find(|p| p.parent() == Some(shell_pid))
                        .map(|p| p.name().to_string_lossy().to_string());
                    let has_sub = child_cmd.is_some();

                    let mut inner = sess.state.lock().await;
                    if inner.has_running_subprocess != has_sub || inner.child_command_label != child_cmd
                    {
                        inner.has_running_subprocess = has_sub;
                        inner.child_command_label = child_cmd;
                        inner.sequence += 1;
                        let seq = inner.sequence;
                        inner.updated_at = now_iso();
                        let label = inner.label(&sess.terminal_id);
                        let cols = inner.cols;
                        let rows = inner.rows;
                        let summary = inner.to_summary(&sess.thread_id, &sess.terminal_id);
                        drop(inner);

                        let _ = sess.events_tx.send(json!({
                            "type": "activity",
                            "threadId": sess.thread_id,
                            "terminalId": sess.terminal_id,
                            "sequence": seq,
                            "hasRunningSubprocess": has_sub,
                            "label": label,
                            "cols": cols,
                            "rows": rows,
                        }));
                        let _ = mgr.metadata_tx.send(json!({
                            "type": "upsert",
                            "terminal": summary,
                        }));
                    }
                }
            }
        });
    }

    pub async fn open(&self, input: &Value) -> Result<Value, RpcDispatchError> {
        let thread_id = extract_non_empty(input, "threadId")?;
        let terminal_id = extract_non_empty(input, "terminalId")?;
        let raw_cwd = extract_non_empty(input, "cwd")?;
        let cwd = validate_cwd(&raw_cwd)?;
        let worktree_path = input
            .get("worktreePath")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let cols = extract_cols(input).unwrap_or(DEFAULT_COLS);
        let rows = extract_rows(input).unwrap_or(DEFAULT_ROWS);
        let env_map = extract_env(input);

        let key = (thread_id.clone(), terminal_id.clone());
        self.closed_keys.lock().await.remove(&key);

        let session = self
            .get_or_create_session(&thread_id, &terminal_id, &cwd, worktree_path.clone(), cols, rows)
            .await;

        let already_running = {
            let inner = session.state.lock().await;
            inner.status == "running"
        };
        if !already_running {
            self.start_pty(
                &session,
                &cwd,
                worktree_path,
                cols,
                rows,
                env_map,
                false,
            )
            .await?;
        }

        let inner = session.state.lock().await;
        Ok(inner.to_snapshot(&thread_id, &terminal_id, None))
    }

    pub async fn write(&self, input: &Value) -> Result<(), RpcDispatchError> {
        let thread_id = extract_non_empty(input, "threadId")?;
        let terminal_id = extract_non_empty(input, "terminalId")?;
        let data = input
            .get("data")
            .and_then(Value::as_str)
            .unwrap_or("");
        let binary = input.get("binary").and_then(Value::as_bool).unwrap_or(false);
        let expected_pid = input.get("expectedPid").and_then(Value::as_u64);

        let session = self.require_session(&thread_id, &terminal_id).await?;
        let mut inner = session.state.lock().await;
        if let Some(exp) = expected_pid {
            if inner.pid.map(u64::from) != Some(exp) {
                return Err(RpcDispatchError::Fail(json!({
                    "_tag": "TerminalProcessChangedError",
                })));
            }
        }
        if inner.status != "running" {
            return Err(RpcDispatchError::Fail(json!({
                "_tag": "TerminalNotRunningError",
                "threadId": thread_id,
                "terminalId": terminal_id,
            })));
        }
        let pid_val = inner.pid.unwrap_or(0);
        let bytes: Vec<u8> = if binary {
            data.encode_utf16().map(|u| (u & 0xff) as u8).collect()
        } else {
            data.as_bytes().to_vec()
        };
        let Some(writer) = inner.writer.as_mut() else {
            return Err(RpcDispatchError::Fail(json!({
                "_tag": "TerminalNotRunningError",
                "threadId": thread_id,
                "terminalId": terminal_id,
            })));
        };
        if let Err(err) = writer.write_all(&bytes).and_then(|()| writer.flush()) {
            return Err(RpcDispatchError::Fail(json!({
                "_tag": "TerminalWriteError",
                "threadId": thread_id,
                "terminalId": terminal_id,
                "terminalPid": pid_val,
                "cause": err.to_string(),
            })));
        }
        Ok(())
    }

    pub async fn resize(&self, input: &Value) -> Result<(), RpcDispatchError> {
        let thread_id = extract_non_empty(input, "threadId")?;
        let terminal_id = extract_non_empty(input, "terminalId")?;
        let cols = extract_cols(input).unwrap_or(DEFAULT_COLS);
        let rows = extract_rows(input).unwrap_or(DEFAULT_ROWS);

        let key = (thread_id.clone(), terminal_id.clone());
        let session = {
            let guard = self.sessions.lock().await;
            guard.get(&key).cloned()
        };
        let Some(session) = session else {
            return Ok(());
        };
        self.resize_session(&session, None, cols, rows).await
    }

    pub async fn clear(&self, input: &Value) -> Result<(), RpcDispatchError> {
        let thread_id = extract_non_empty(input, "threadId")?;
        let terminal_id = extract_non_empty(input, "terminalId")?;
        let session = self.require_session(&thread_id, &terminal_id).await?;
        let seq = {
            let mut inner = session.state.lock().await;
            inner.clear_history()
        };
        let log_path = self.history_file_path(&thread_id, &terminal_id);
        if let Some(parent) = log_path.parent() {
            let _ = tokio::fs::create_dir_all(parent).await;
        }
        let _ = tokio::fs::write(&log_path, &[]).await;

        let _ = session.events_tx.send(json!({
            "type": "cleared",
            "threadId": thread_id,
            "terminalId": terminal_id,
            "sequence": seq,
        }));
        Ok(())
    }

    pub async fn close(&self, input: &Value) -> Result<(), RpcDispatchError> {
        let thread_id = extract_non_empty(input, "threadId")?;
        let terminal_id = input
            .get("terminalId")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let delete_history = input
            .get("deleteHistory")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        if let Some(tid) = terminal_id {
            self.close_session(&thread_id, &tid, delete_history).await;
        } else {
            let matching_ids: Vec<String> = {
                let guard = self.sessions.lock().await;
                guard
                    .keys()
                    .filter(|(th, _)| th == &thread_id)
                    .map(|(_, term)| term.clone())
                    .collect()
            };
            for tid in matching_ids {
                self.close_session(&thread_id, &tid, delete_history).await;
            }
            if delete_history {
                let dir = self.thread_history_dir(&thread_id);
                let _ = tokio::fs::remove_dir_all(dir).await;
            }
        }
        Ok(())
    }

    pub async fn attach(
        self: Arc<Self>,
        input: &Value,
        sender: Arc<StreamSender>,
    ) -> Result<(), RpcDispatchError> {
        let thread_id = extract_non_empty(input, "threadId")?;
        let terminal_id = extract_non_empty(input, "terminalId")?;
        let resume = input.get("resume").and_then(Value::as_bool).unwrap_or(false);
        let restart_if_not_running = input
            .get("restartIfNotRunning")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let raw_cwd = input
            .get("cwd")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let worktree_path = input
            .get("worktreePath")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let cols_req = extract_cols(input);
        let rows_req = extract_rows(input);
        let env_map = extract_env(input);

        let key = (thread_id.clone(), terminal_id.clone());
        let existing = {
            let guard = self.sessions.lock().await;
            guard.get(&key).cloned()
        };

        let session = match existing {
            None => {
                if resume && self.closed_keys.lock().await.contains(&key) {
                    return Ok(());
                }
                let Some(raw_c) = raw_cwd else {
                    return Err(session_lookup_error(&thread_id, &terminal_id));
                };
                let cwd = validate_cwd(&raw_c)?;
                let cols = cols_req.unwrap_or(DEFAULT_COLS);
                let rows = rows_req.unwrap_or(DEFAULT_ROWS);
                let s = self
                    .get_or_create_session(
                        &thread_id,
                        &terminal_id,
                        &cwd,
                        worktree_path.clone(),
                        cols,
                        rows,
                    )
                    .await;
                self.start_pty(&s, &cwd, worktree_path, cols, rows, env_map, false)
                    .await?;
                s
            }
            Some(s) => {
                let (needs_restart, cur_cwd) = {
                    let inner = s.state.lock().await;
                    (inner.status != "running", inner.cwd.clone())
                };
                if !resume && needs_restart && restart_if_not_running {
                    let cwd = match raw_cwd {
                        Some(rc) => validate_cwd(&rc)?,
                        None => validate_cwd(&cur_cwd)?,
                    };
                    let cols = cols_req.unwrap_or(DEFAULT_COLS);
                    let rows = rows_req.unwrap_or(DEFAULT_ROWS);
                    self.start_pty(&s, &cwd, worktree_path, cols, rows, env_map, true)
                        .await?;
                }
                s
            }
        };

        let viewer_id = Uuid::new_v4().to_string();
        if let (Some(c), Some(r)) = (cols_req, rows_req) {
            let _ = self.resize_session(&session, Some(&viewer_id), c, r).await;
        }

        let attach_opts = AttachOptions {
            supports_snapshot_sequence_state: input
                .get("supportsSnapshotSequenceState")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            max_history_bytes: input
                .get("maxHistoryBytes")
                .and_then(Value::as_u64)
                .map(|n| n as usize),
            after_sequence: input.get("afterSequence").and_then(Value::as_u64),
            session_generation: input
                .get("sessionGeneration")
                .and_then(Value::as_str)
                .map(str::to_string),
        };

        let mut rx = session.events_tx.subscribe();
        let initial = {
            let inner = session.state.lock().await;
            inner.to_snapshot(&thread_id, &terminal_id, Some(&attach_opts))
        };
        if sender
            .send_chunk(json!({ "type": "snapshot", "snapshot": initial }))
            .await
            .is_err()
        {
            session.state.lock().await.viewers.remove(&viewer_id);
            return Ok(());
        }

        self.stream_events_loop(&session, &mut rx, &sender, &attach_opts)
            .await;

        session.state.lock().await.viewers.remove(&viewer_id);
        Ok(())
    }

    pub async fn observe(
        self: Arc<Self>,
        input: &Value,
        sender: Arc<StreamSender>,
    ) -> Result<(), RpcDispatchError> {
        let thread_id = extract_non_empty(input, "threadId")?;
        let terminal_id = extract_non_empty(input, "terminalId")?;
        let session = self.require_session(&thread_id, &terminal_id).await?;

        let attach_opts = AttachOptions {
            supports_snapshot_sequence_state: input
                .get("supportsSnapshotSequenceState")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            max_history_bytes: input
                .get("maxHistoryBytes")
                .and_then(Value::as_u64)
                .map(|n| n as usize),
            after_sequence: input.get("afterSequence").and_then(Value::as_u64),
            session_generation: input
                .get("sessionGeneration")
                .and_then(Value::as_str)
                .map(str::to_string),
        };

        let mut rx = session.events_tx.subscribe();
        let initial = {
            let inner = session.state.lock().await;
            inner.to_snapshot(&thread_id, &terminal_id, Some(&attach_opts))
        };
        if sender
            .send_chunk(json!({ "type": "snapshot", "snapshot": initial }))
            .await
            .is_err()
        {
            return Ok(());
        }

        self.stream_events_loop(&session, &mut rx, &sender, &attach_opts)
            .await;
        Ok(())
    }

    pub async fn subscribe_metadata(self: Arc<Self>, sender: Arc<StreamSender>) {
        let mut rx = self.metadata_tx.subscribe();
        let mut list: Vec<Value> = {
            let guard = self.sessions.lock().await;
            let mut v = Vec::new();
            for sess in guard.values() {
                let inner = sess.state.lock().await;
                v.push(inner.to_summary(&sess.thread_id, &sess.terminal_id));
            }
            v
        };
        list.sort_by(|a, b| {
            let ua = a["updatedAt"].as_str().unwrap_or("");
            let ub = b["updatedAt"].as_str().unwrap_or("");
            ub.cmp(ua)
                .then_with(|| a["threadId"].as_str().cmp(&b["threadId"].as_str()))
                .then_with(|| a["terminalId"].as_str().cmp(&b["terminalId"].as_str()))
        });

        if sender
            .send_chunk(json!({
                "type": "snapshot",
                "terminals": list,
                "managerId": self.manager_id,
            }))
            .await
            .is_err()
        {
            return;
        }

        loop {
            match rx.recv().await {
                Ok(ev) => {
                    if sender.send_chunk(ev).await.is_err() {
                        break;
                    }
                }
                Err(broadcast::error::RecvError::Lagged(_)) => {}
                Err(broadcast::error::RecvError::Closed) => break,
            }
        }
    }

    async fn stream_events_loop(
        &self,
        session: &Arc<TerminalSession>,
        rx: &mut broadcast::Receiver<Value>,
        sender: &Arc<StreamSender>,
        attach_opts: &AttachOptions,
    ) {
        loop {
            match rx.recv().await {
                Ok(ev) => {
                    let is_closed = ev.get("type").and_then(Value::as_str) == Some("closed");
                    if sender.send_chunk(ev).await.is_err() {
                        break;
                    }
                    if is_closed {
                        break;
                    }
                }
                Err(broadcast::error::RecvError::Lagged(_)) => {
                    // Resync on overflow
                    let snap = {
                        let inner = session.state.lock().await;
                        inner.to_snapshot(
                            &session.thread_id,
                            &session.terminal_id,
                            Some(&AttachOptions {
                                supports_snapshot_sequence_state: attach_opts
                                    .supports_snapshot_sequence_state,
                                max_history_bytes: attach_opts.max_history_bytes,
                                after_sequence: None,
                                session_generation: None,
                            }),
                        )
                    };
                    if sender
                        .send_chunk(json!({ "type": "snapshot", "snapshot": snap }))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                Err(broadcast::error::RecvError::Closed) => break,
            }
        }
    }

    async fn require_session(
        &self,
        thread_id: &str,
        terminal_id: &str,
    ) -> Result<Arc<TerminalSession>, RpcDispatchError> {
        let guard = self.sessions.lock().await;
        guard
            .get(&(thread_id.to_string(), terminal_id.to_string()))
            .cloned()
            .ok_or_else(|| session_lookup_error(thread_id, terminal_id))
    }

    async fn get_or_create_session(
        &self,
        thread_id: &str,
        terminal_id: &str,
        cwd: &str,
        worktree_path: Option<String>,
        cols: u16,
        rows: u16,
    ) -> Arc<TerminalSession> {
        let key = (thread_id.to_string(), terminal_id.to_string());
        let mut guard = self.sessions.lock().await;
        if let Some(existing) = guard.get(&key) {
            return existing.clone();
        }
        let log_path = self.history_file_path(thread_id, terminal_id);
        let initial_history = std::fs::read_to_string(&log_path).unwrap_or_default();
        let mut lines = VecDeque::new();
        let mut h_bytes = 0usize;
        if !initial_history.is_empty() {
            for piece in initial_history.split_inclusive('\n') {
                h_bytes += piece.len();
                lines.push_back(piece.to_string());
            }
            while lines.len() > HISTORY_LINE_LIMIT || h_bytes > HISTORY_BYTE_LIMIT {
                if let Some(rem) = lines.pop_front() {
                    h_bytes = h_bytes.saturating_sub(rem.len());
                } else {
                    break;
                }
            }
        }

        let (events_tx, _) = broadcast::channel(512);
        let sess = Arc::new(TerminalSession {
            thread_id: thread_id.to_string(),
            terminal_id: terminal_id.to_string(),
            events_tx,
            state: Mutex::new(SessionInner {
                cwd: cwd.to_string(),
                worktree_path,
                status: "starting",
                pid: None,
                exit_code: None,
                exit_signal: None,
                has_running_subprocess: false,
                child_command_label: None,
                error: None,
                cols,
                rows,
                sequence: 0,
                session_generation: Uuid::new_v4().to_string(),
                updated_at: now_iso(),
                history_lines: lines,
                history_bytes: h_bytes,
                deltas: VecDeque::new(),
                delta_bytes: 0,
                runtime_env: HashMap::new(),
                viewers: HashMap::new(),
                master: None,
                writer: None,
                killer: None,
                lifecycle_gen: 0,
            }),
        });
        guard.insert(key, sess.clone());
        sess
    }

    async fn start_pty(
        &self,
        session: &Arc<TerminalSession>,
        cwd: &str,
        worktree_path: Option<String>,
        cols: u16,
        rows: u16,
        env_map: HashMap<String, String>,
        is_restart: bool,
    ) -> Result<(), RpcDispatchError> {
        let pty_system = native_pty_system();
        let pair = pty_system
            .openpty(PtySize {
                rows,
                cols,
                pixel_width: 0,
                pixel_height: 0,
            })
            .map_err(|e| {
                RpcDispatchError::Fail(json!({
                    "_tag": "TerminalCwdStatError",
                    "cwd": cwd,
                    "cause": e.to_string(),
                }))
            })?;

        let shell = resolve_default_shell(env_map.get("T3CODE_TERMINAL_SHELL").map(String::as_str));
        let mut cmd = CommandBuilder::new(&shell);
        cmd.cwd(cwd);
        cmd.env("TERM", "xterm-256color");
        cmd.env("COLORTERM", "truecolor");
        for (k, v) in &env_map {
            cmd.env(k, v);
        }

        let mut child = pair.slave.spawn_command(cmd).map_err(|e| {
            RpcDispatchError::Fail(json!({
                "_tag": "TerminalCwdStatError",
                "cwd": cwd,
                "cause": e.to_string(),
            }))
        })?;
        drop(pair.slave);

        let pid = child.process_id();
        let killer = child.clone_killer();
        let writer = pair.master.take_writer().ok();
        let reader = pair.master.try_clone_reader().ok();

        let (gen, snap, summary) = {
            let mut inner = session.state.lock().await;
            inner.lifecycle_gen += 1;
            let gen = inner.lifecycle_gen;
            inner.cwd = cwd.to_string();
            inner.worktree_path = worktree_path;
            inner.status = "running";
            inner.pid = pid;
            inner.exit_code = None;
            inner.exit_signal = None;
            inner.error = None;
            inner.cols = cols;
            inner.rows = rows;
            inner.runtime_env = env_map;
            inner.master = Some(pair.master);
            inner.writer = writer;
            inner.killer = Some(killer);
            if is_restart {
                inner.session_generation = Uuid::new_v4().to_string();
            }
            inner.sequence += 1;
            inner.updated_at = now_iso();
            let snap = inner.to_snapshot(&session.thread_id, &session.terminal_id, None);
            let summary = inner.to_summary(&session.thread_id, &session.terminal_id);
            (gen, snap, summary)
        };

        let _ = self.metadata_tx.send(json!({
            "type": "upsert",
            "terminal": summary,
        }));
        let ev_kind = if is_restart { "restarted" } else { "started" };
        let _ = session.events_tx.send(json!({
            "type": ev_kind,
            "threadId": session.thread_id,
            "terminalId": session.terminal_id,
            "sequence": snap["sequence"],
            "snapshot": snap,
        }));

        if let Some(mut reader) = reader {
            let (raw_tx, mut raw_rx) = mpsc::unbounded_channel::<String>();
            let (eof_tx, eof_rx) = tokio::sync::oneshot::channel::<()>();

            std::thread::spawn(move || {
                let mut buf = [0u8; 8192];
                loop {
                    match reader.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            let text = String::from_utf8_lossy(&buf[..n]).to_string();
                            if raw_tx.send(text).is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                let _ = eof_tx.send(());
            });

            let sess_clone = session.clone();
            let log_path = self.history_file_path(&session.thread_id, &session.terminal_id);
            let metadata_tx = self.metadata_tx.clone();
            tokio::spawn(async move {
                let mut eof_rx = eof_rx;
                let mut eof_seen = false;
                while let Some(first) = raw_rx.recv().await {
                    let mut batch = first;
                    let deadline =
                        tokio::time::Instant::now() + Duration::from_millis(COALESCE_WINDOW_MS);
                    while batch.len() < MAX_BATCH_BYTES {
                        match tokio::time::timeout_at(deadline, raw_rx.recv()).await {
                            Ok(Some(more)) => batch.push_str(&more),
                            _ => break,
                        }
                    }

                    let (seq_opt, full_for_disk) = {
                        let mut inner = sess_clone.state.lock().await;
                        if inner.lifecycle_gen != gen {
                            (None, None)
                        } else {
                            let seq = inner.push_output(&batch);
                            let full = inner.full_history();
                            (Some(seq), Some(full))
                        }
                    };
                    if let Some(seq) = seq_opt {
                        let _ = sess_clone.events_tx.send(json!({
                            "type": "output",
                            "threadId": sess_clone.thread_id,
                            "terminalId": sess_clone.terminal_id,
                            "sequence": seq,
                            "data": batch,
                        }));
                    }
                    if let Some(text) = full_for_disk {
                        if let Some(p) = log_path.parent() {
                            let _ = tokio::fs::create_dir_all(p).await;
                        }
                        let _ = tokio::fs::write(&log_path, text).await;
                    }
                }

                // Wait briefly for child exit after EOF
                if !eof_seen {
                    let _ = eof_rx.try_recv();
                    eof_seen = true;
                }
                let _ = eof_seen;
                let exit_status = tokio::task::spawn_blocking(move || child.wait()).await;
                let (exit_code, exit_signal) = match exit_status {
                    Ok(Ok(status)) => (Some(status.exit_code() as i32), None),
                    _ => (None, None),
                };

                let mut inner = sess_clone.state.lock().await;
                if inner.lifecycle_gen == gen && inner.status == "running" {
                    inner.status = "exited";
                    inner.exit_code = exit_code;
                    inner.exit_signal = exit_signal;
                    inner.has_running_subprocess = false;
                    inner.child_command_label = None;
                    inner.master = None;
                    inner.writer = None;
                    inner.killer = None;
                    inner.sequence += 1;
                    let seq = inner.sequence;
                    inner.updated_at = now_iso();
                    let summary = inner.to_summary(&sess_clone.thread_id, &sess_clone.terminal_id);
                    drop(inner);

                    let _ = sess_clone.events_tx.send(json!({
                        "type": "exited",
                        "threadId": sess_clone.thread_id,
                        "terminalId": sess_clone.terminal_id,
                        "sequence": seq,
                        "exitCode": exit_code,
                        "exitSignal": exit_signal,
                    }));
                    let _ = metadata_tx.send(json!({
                        "type": "upsert",
                        "terminal": summary,
                    }));
                }
            });
        }

        Ok(())
    }

    async fn resize_session(
        &self,
        session: &Arc<TerminalSession>,
        viewer_id: Option<&str>,
        cols: u16,
        rows: u16,
    ) -> Result<(), RpcDispatchError> {
        let mut inner = session.state.lock().await;
        if let Some(vid) = viewer_id {
            inner.viewers.insert(vid.to_string(), (cols, rows));
        }
        let (target_cols, target_rows) = if !inner.viewers.is_empty() {
            // Match multi-viewer shared grid: minimum cols/rows across active viewers (or single viewer).
            let mut min_c = u16::MAX;
            let mut min_r = u16::MAX;
            for &(vc, vr) in inner.viewers.values() {
                min_c = min_c.min(vc);
                min_r = min_r.min(vr);
            }
            (min_c, min_r)
        } else {
            (cols, rows)
        };
        if inner.status != "running" || (inner.cols == target_cols && inner.rows == target_rows) {
            return Ok(());
        }
        let pid_val = inner.pid.unwrap_or(0);
        if let Some(master) = inner.master.as_ref() {
            if let Err(err) = master.resize(PtySize {
                rows: target_rows,
                cols: target_cols,
                pixel_width: 0,
                pixel_height: 0,
            }) {
                return Err(RpcDispatchError::Fail(json!({
                    "_tag": "TerminalResizeError",
                    "threadId": session.thread_id,
                    "terminalId": session.terminal_id,
                    "terminalPid": pid_val,
                    "cols": target_cols,
                    "rows": target_rows,
                    "cause": err.to_string(),
                })));
            }
        }
        inner.cols = target_cols;
        inner.rows = target_rows;
        inner.sequence += 1;
        let seq = inner.sequence;
        let label = inner.label(&session.terminal_id);
        let has_sub = inner.has_running_subprocess;
        drop(inner);

        let _ = session.events_tx.send(json!({
            "type": "activity",
            "threadId": session.thread_id,
            "terminalId": session.terminal_id,
            "sequence": seq,
            "hasRunningSubprocess": has_sub,
            "label": label,
            "cols": target_cols,
            "rows": target_rows,
        }));
        Ok(())
    }

    async fn close_session(&self, thread_id: &str, terminal_id: &str, delete_history: bool) {
        let key = (thread_id.to_string(), terminal_id.to_string());
        self.closed_keys.lock().await.insert(key.clone());
        let removed = self.sessions.lock().await.remove(&key);
        if let Some(sess) = removed {
            let (pid, mut killer, seq) = {
                let mut inner = sess.state.lock().await;
                inner.lifecycle_gen += 1;
                inner.status = "exited";
                inner.sequence += 1;
                inner.master = None;
                inner.writer = None;
                (inner.pid, inner.killer.take(), inner.sequence)
            };
            #[cfg(unix)]
            if let Some(p) = pid {
                let _ = std::process::Command::new("kill")
                    .args(["-HUP", &p.to_string()])
                    .output();
            }
            if let Some(mut k) = killer.take() {
                let _ = k.kill();
            }
            let _ = sess.events_tx.send(json!({
                "type": "closed",
                "threadId": thread_id,
                "terminalId": terminal_id,
                "sequence": seq,
            }));
        }
        let _ = self.metadata_tx.send(json!({
            "type": "remove",
            "threadId": thread_id,
            "terminalId": terminal_id,
        }));
        if delete_history {
            let path = self.history_file_path(thread_id, terminal_id);
            let _ = tokio::fs::remove_file(path).await;
        }
    }

    fn thread_history_dir(&self, thread_id: &str) -> PathBuf {
        self.config
            .terminal_logs_dir
            .join(sanitize_segment(thread_id))
    }

    fn history_file_path(&self, thread_id: &str, terminal_id: &str) -> PathBuf {
        let dir = self.thread_history_dir(thread_id);
        let name = format!("{}.log", sanitize_segment(terminal_id));
        dir.join(name)
    }
}

fn sanitize_segment(s: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(s.as_bytes());
    let dig = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in dig {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    let clean: String = s
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
        .take(64)
        .collect();
    format!("{clean}_{}", &hex[..16])
}

fn parse_terminal_number(terminal_id: &str) -> Option<String> {
    let lower = terminal_id.to_ascii_lowercase();
    let rest = lower
        .strip_prefix("terminal-")
        .or_else(|| lower.strip_prefix("term-"))?;
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        None
    } else {
        Some(digits)
    }
}

fn resolve_default_shell(explicit: Option<&str>) -> String {
    if let Some(s) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return s.to_string();
    }
    if cfg!(windows) {
        return std::env::var("COMSPEC").unwrap_or_else(|_| "cmd.exe".to_string());
    }
    if let Ok(env_shell) = std::env::var("SHELL") {
        let trimmed = env_shell.trim();
        if !trimmed.is_empty() && Path::new(trimmed).is_file() {
            return trimmed.to_string();
        }
    }
    for candidate in ["/bin/bash", "/usr/bin/bash", "/bin/zsh", "/bin/sh"] {
        if Path::new(candidate).is_file() {
            return candidate.to_string();
        }
    }
    "/bin/sh".to_string()
}

fn validate_cwd(raw_cwd: &str) -> Result<String, RpcDispatchError> {
    let expanded = expand_home_path(raw_cwd);
    let p = Path::new(&expanded);
    match std::fs::metadata(p) {
        Ok(meta) => {
            if !meta.is_dir() {
                return Err(RpcDispatchError::Fail(json!({
                    "_tag": "TerminalCwdNotDirectoryError",
                    "cwd": raw_cwd,
                })));
            }
            Ok(expanded)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            Err(RpcDispatchError::Fail(json!({
                "_tag": "TerminalCwdNotFoundError",
                "cwd": raw_cwd,
            })))
        }
        Err(err) => Err(RpcDispatchError::Fail(json!({
            "_tag": "TerminalCwdStatError",
            "cwd": raw_cwd,
            "cause": err.to_string(),
        }))),
    }
}

fn extract_non_empty(input: &Value, key: &str) -> Result<String, RpcDispatchError> {
    input
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .ok_or_else(|| RpcDispatchError::Fail(json!({
            "_tag": "TerminalSessionLookupError",
            "threadId": input.get("threadId").and_then(Value::as_str).unwrap_or(""),
            "terminalId": input.get("terminalId").and_then(Value::as_str).unwrap_or(""),
        })))
}

fn extract_cols(input: &Value) -> Option<u16> {
    input
        .get("cols")
        .and_then(Value::as_u64)
        .map(|n| n.clamp(1, 1000) as u16)
}

fn extract_rows(input: &Value) -> Option<u16> {
    input
        .get("rows")
        .and_then(Value::as_u64)
        .map(|n| n.clamp(1, 500) as u16)
}

fn extract_env(input: &Value) -> HashMap<String, String> {
    let mut out = HashMap::new();
    if let Some(obj) = input.get("env").and_then(Value::as_object) {
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                out.insert(k.clone(), s.to_string());
            }
        }
    }
    out
}

fn session_lookup_error(thread_id: &str, terminal_id: &str) -> RpcDispatchError {
    RpcDispatchError::Fail(json!({
        "_tag": "TerminalSessionLookupError",
        "threadId": thread_id,
        "terminalId": terminal_id,
    }))
}

fn retain_terminal_snapshot_history(
    history: &str,
    max_bytes: usize,
    supports_sequence_state: bool,
) -> (String, Option<u32>) {
    if max_bytes == 0 {
        return (String::new(), None);
    }
    let retained = if history.len() <= max_bytes {
        history.to_string()
    } else {
        let mut start = history.len() - max_bytes;
        while start < history.len() && !history.is_char_boundary(start) {
            start += 1;
        }
        history[start..].to_string()
    };

    if !supports_sequence_state || retained.contains('\x1b') {
        return (retained, None);
    }
    if let Some(last_esc) = history.rfind('\x1b') {
        let state = sequence_state_after(TERMINAL_SEQUENCE_GROUND, &history[last_esc..]);
        if state != TERMINAL_SEQUENCE_GROUND {
            return (retained, Some(state));
        }
    }
    (retained, None)
}

fn sequence_state_after(mut state: u32, slice: &str) -> u32 {
    for &b in slice.as_bytes() {
        if b == 0x1b {
            state = 1;
            continue;
        }
        if state == 0 || b == 0x18 || b == 0x1a {
            state = 0;
            continue;
        }
        match state {
            1 => {
                if b < 0x20 || b == 0x7f {
                } else if b < 0x30 {
                    state = 2;
                } else if b == b'[' {
                    state = 3;
                } else if b == b']' {
                    state = 6;
                } else if b == b'P' {
                    state = 4;
                } else if b == b'X' || b == b'^' || b == b'_' {
                    state = 5;
                } else {
                    state = 0;
                }
            }
            2 => {
                if b >= 0x30 && b != 0x7f {
                    state = 0;
                }
            }
            3 => {
                if b >= 0x40 && b != 0x7f {
                    state = 0;
                }
            }
            6 => {
                if b == 0x07 {
                    state = 0;
                }
            }
            _ => {}
        }
    }
    state
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDir(PathBuf);
    impl TempDir {
        fn new() -> Self {
            let p = std::env::temp_dir().join(format!("t3rs-term-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn real_pty_open_attach_write_resize_incremental_clear_close() {
        let dir = TempDir::new();
        let cfg = Arc::new(ServerConfig::for_test(dir.path()));
        let mgr = TerminalManager::new(cfg);

        // Subscribe metadata before opening
        let (mtx, mut mrx) = mpsc::channel(32);
        let msender = Arc::new(StreamSender::for_test(mtx));
        let mgr_m = mgr.clone();
        let meta_handle = tokio::spawn(async move {
            mgr_m.subscribe_metadata(msender).await;
        });

        let m_snap = tokio::time::timeout(Duration::from_secs(3), mrx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(m_snap["type"], "snapshot");
        assert!(m_snap["managerId"].is_string());

        // Invalid cwd error
        let cwd_err = mgr
            .open(&json!({
                "threadId": "th-1",
                "terminalId": "term-1",
                "cwd": dir.path().join("nope").to_string_lossy(),
            }))
            .await
            .unwrap_err();
        match cwd_err {
            RpcDispatchError::Fail(v) => assert_eq!(v["_tag"], "TerminalCwdNotFoundError"),
            other => panic!("unexpected: {other:?}"),
        }

        // Open real PTY with /bin/sh
        let snap = mgr
            .open(&json!({
                "threadId": "th-1",
                "terminalId": "term-1",
                "cwd": dir.path().to_string_lossy(),
                "cols": 80,
                "rows": 24,
                "env": { "T3CODE_TERMINAL_SHELL": "/bin/sh" },
            }))
            .await
            .unwrap();
        assert_eq!(snap["status"], "running");
        assert_eq!(snap["label"], "Terminal 1");
        assert!(snap["pid"].as_u64().unwrap() > 0);
        let gen1 = snap["sessionGeneration"].as_str().unwrap().to_string();

        // Metadata upsert received
        let m_up = tokio::time::timeout(Duration::from_secs(3), mrx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(m_up["type"], "upsert");
        assert_eq!(m_up["terminal"]["terminalId"], "term-1");

        // Attach stream
        let (atx, mut arx) = mpsc::channel(64);
        let asender = Arc::new(StreamSender::for_test(atx));
        let mgr_a = mgr.clone();
        let attach_handle = tokio::spawn(async move {
            let _ = mgr_a
                .attach(&json!({ "threadId": "th-1", "terminalId": "term-1" }), asender)
                .await;
        });

        let a_snap = tokio::time::timeout(Duration::from_secs(3), arx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(a_snap["type"], "snapshot");
        let after_seq = a_snap["snapshot"]["sequence"].as_u64().unwrap();

        // Write command to real PTY and observe echoed output
        mgr.write(&json!({
            "threadId": "th-1",
            "terminalId": "term-1",
            "data": "echo hello-pty-rs-test\n",
        }))
        .await
        .unwrap();

        let mut saw_output = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while tokio::time::Instant::now() < deadline {
            if let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(500), arx.recv()).await {
                if ev["type"] == "output" && ev["data"].as_str().unwrap_or("").contains("hello-pty-rs-test") {
                    saw_output = true;
                    break;
                }
            }
        }
        assert!(saw_output, "expected real PTY output containing hello-pty-rs-test");

        // Resize emits activity
        mgr.resize(&json!({
            "threadId": "th-1",
            "terminalId": "term-1",
            "cols": 100,
            "rows": 32,
        }))
        .await
        .unwrap();

        // Incremental attach from earlier sequence returns incremental: true
        let (itx, mut irx) = mpsc::channel(16);
        let isender = Arc::new(StreamSender::for_test(itx));
        let mgr_i = mgr.clone();
        let gen_clone = gen1.clone();
        let inc_handle = tokio::spawn(async move {
            let _ = mgr_i
                .attach(
                    &json!({
                        "threadId": "th-1",
                        "terminalId": "term-1",
                        "afterSequence": after_seq,
                        "sessionGeneration": gen_clone,
                    }),
                    isender,
                )
                .await;
        });
        let inc_snap = tokio::time::timeout(Duration::from_secs(3), irx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(inc_snap["type"], "snapshot");
        assert_eq!(inc_snap["snapshot"]["incremental"], true);
        assert!(inc_snap["snapshot"]["history"]
            .as_str()
            .unwrap()
            .contains("hello-pty-rs-test"));

        // Clear rotates sessionGeneration & emits cleared
        mgr.clear(&json!({ "threadId": "th-1", "terminalId": "term-1" }))
            .await
            .unwrap();
        let post_clear = mgr
            .open(&json!({
                "threadId": "th-1",
                "terminalId": "term-1",
                "cwd": dir.path().to_string_lossy(),
            }))
            .await
            .unwrap();
        assert_ne!(post_clear["sessionGeneration"], gen1);
        assert_eq!(post_clear["history"], "");

        // Close cleans up PTY & emits closed + metadata remove
        mgr.close(&json!({
            "threadId": "th-1",
            "terminalId": "term-1",
            "deleteHistory": true,
        }))
        .await
        .unwrap();

        meta_handle.abort();
        attach_handle.abort();
        inc_handle.abort();
    }
}
