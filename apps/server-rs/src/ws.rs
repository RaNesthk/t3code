//! Concurrent Effect-RPC WebSocket transport matching `apps/server/src/ws.ts`,
//! `apps/server/src/terminal/OutputProtocol.ts`, `packages/shared/src/socketFrameParts.ts`,
//! and Effect v4 `RpcMessage` / `RpcServer` wire frames.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::ws::{Message, WebSocketUpgrade};
use axum::extract::{RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio::sync::{mpsc, Mutex};
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::auth::{parse_query, AuthenticatedSession, CredentialError};
use crate::config::{MAX_SOCKET_ACK_WINDOW, ORCHESTRATION_PROTOCOL_VERSION};
#[cfg(test)]
use crate::db::Db;
use crate::http::{http_auth_invalid, AppState};
use crate::rpc_auth::authorize_rpc_call;

pub const SUBSCRIBE_SHELL_TAG: &str = "orchestration.subscribeShell";
pub const SUBSCRIBE_SERVER_CONFIG_TAG: &str = "subscribeServerConfig";
pub const SUBSCRIBE_LIFECYCLE_TAG: &str = "subscribeServerLifecycle";
pub const SUBSCRIBE_AUTH_ACCESS_TAG: &str = "subscribeAuthAccess";

const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(20);
pub const SOCKET_FRAME_PART_BYTES: usize = 48 * 1024;
const PART_PREFIX: &str = "\u{001e}";
const MAX_PENDING_CHUNKS: usize = 8;
const MAX_PENDING_BYTES: usize = 64 * 1024;
const EVENT_OVERHEAD: usize = 128;

#[derive(Debug, Clone)]
pub struct ClientCapabilities {
    pub settings_secret_references: bool,
    pub http_usage_limit_sources: bool,
}

impl ClientCapabilities {
    pub fn from_query_param(raw: Option<&str>) -> Self {
        let mut out = Self {
            settings_secret_references: false,
            http_usage_limit_sources: false,
        };
        if let Some(val) = raw {
            for item in val.split(',').map(str::trim) {
                match item {
                    "settingsSecretReferences" => out.settings_secret_references = true,
                    "httpUsageLimitSources" => out.http_usage_limit_sources = true,
                    _ => {}
                }
            }
        }
        out
    }
}

pub fn parse_socket_ack_window(raw: Option<&str>) -> usize {
    let Some(s) = raw else { return 1 };
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return 1;
    }
    let parsed = s.parse::<usize>().unwrap_or(1);
    parsed.clamp(1, MAX_SOCKET_ACK_WINDOW)
}

/// Splits an outgoing text frame at <= `part_bytes` UTF-8 boundaries, matching
/// `packages/shared/src/socketFrameParts.ts` (`\u001e` prefix on all parts except the final).
pub fn split_socket_frame(frame: &str, part_bytes: usize) -> Vec<String> {
    if frame.len() <= part_bytes {
        return vec![frame.to_string()];
    }
    let payload_budget = part_bytes.saturating_sub(PART_PREFIX.len()).max(4);
    let mut parts = Vec::new();
    let mut rest = frame;
    while rest.len() > part_bytes {
        let mut split_at = payload_budget.min(rest.len());
        while split_at > 0 && !rest.is_char_boundary(split_at) {
            split_at -= 1;
        }
        if split_at == 0 {
            split_at = rest
                .chars()
                .next()
                .map(char::len_utf8)
                .unwrap_or(rest.len());
        }
        let (head, tail) = rest.split_at(split_at);
        parts.push(format!("{PART_PREFIX}{head}"));
        rest = tail;
    }
    parts.push(rest.to_string());
    parts
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum RequestIdKey {
    Str(String),
    Num(i64),
}

impl RequestIdKey {
    fn from_value(v: &Value) -> Option<(Self, Value)> {
        if let Some(s) = v.as_str() {
            Some((Self::Str(s.to_string()), Value::String(s.to_string())))
        } else if let Some(n) = v.as_i64() {
            Some((Self::Num(n), Value::Number(n.into())))
        } else {
            None
        }
    }
}

pub enum Outbound {
    Text(String),
    Close,
}

fn is_byte_windowed(method: &str) -> bool {
    matches!(method, "terminal.attach" | "terminal.observe")
}

fn is_count_windowed(method: &str) -> bool {
    matches!(
        method,
        "subscribeServerConfig" | "orchestration.subscribeShell" | "orchestration.subscribeThread"
    )
}

fn terminal_event_byte_charge(event: &Value) -> usize {
    let mut size = EVENT_OVERHEAD;
    if let Some(s) = event.get("threadId").and_then(Value::as_str) {
        size += s.len();
    }
    if let Some(s) = event.get("terminalId").and_then(Value::as_str) {
        size += s.len();
    }
    match event.get("type").and_then(Value::as_str).unwrap_or("") {
        "output" => {
            size += event.get("data").and_then(Value::as_str).map_or(0, str::len);
        }
        "error" => {
            size += event.get("message").and_then(Value::as_str).map_or(0, str::len);
        }
        "activity" => {
            size += event.get("label").and_then(Value::as_str).map_or(0, str::len);
        }
        "cleared" => {
            size += event
                .get("pendingControlSequence")
                .and_then(Value::as_str)
                .map_or(0, str::len);
        }
        _ => {
            if let Some(snap) = event.get("snapshot") {
                for k in [
                    "threadId",
                    "terminalId",
                    "history",
                    "cwd",
                    "worktreePath",
                    "label",
                    "sessionGeneration",
                ] {
                    size += snap.get(k).and_then(Value::as_str).map_or(0, str::len);
                }
            }
        }
    }
    size + EVENT_OVERHEAD
}

struct WindowState {
    bytes: bool,
    sizes: VecDeque<usize>,
    ack_window: usize,
    unwindowed: bool,
}

impl WindowState {
    fn is_full(&self) -> bool {
        if self.unwindowed {
            return !self.sizes.is_empty();
        }
        self.sizes.len() >= MAX_PENDING_CHUNKS
            || self.sizes.iter().sum::<usize>() >= MAX_PENDING_BYTES
    }

    fn drain_on_ack(&mut self) {
        let drain_count = if self.unwindowed || self.bytes {
            1
        } else {
            self.ack_window
        };
        for _ in 0..drain_count {
            if self.sizes.pop_front().is_none() {
                break;
            }
        }
    }
}

pub struct StreamSender {
    request_id: Value,
    out_tx: mpsc::Sender<Outbound>,
    window: Mutex<WindowState>,
    ack_notify: Arc<tokio::sync::Notify>,
}

impl StreamSender {
    fn new(
        method: &str,
        request_id: Value,
        ack_window: usize,
        out_tx: mpsc::Sender<Outbound>,
        ack_notify: Arc<tokio::sync::Notify>,
    ) -> Self {
        let bytes = is_byte_windowed(method);
        let windowed = bytes || is_count_windowed(method) || ack_window > 1;
        Self {
            request_id,
            out_tx,
            window: Mutex::new(WindowState {
                bytes,
                sizes: VecDeque::new(),
                ack_window,
                unwindowed: !windowed,
            }),
            ack_notify,
        }
    }

    #[cfg(test)]
    pub fn for_test(val_tx: mpsc::Sender<Value>) -> Self {
        let (out_tx, mut out_rx) = mpsc::channel::<Outbound>(64);
        tokio::spawn(async move {
            while let Some(item) = out_rx.recv().await {
                if let Outbound::Text(txt) = item {
                    if let Ok(parsed) = serde_json::from_str::<Value>(&txt) {
                        if let Some(arr) = parsed.get("values").and_then(Value::as_array) {
                            for v in arr {
                                if val_tx.send(v.clone()).await.is_err() {
                                    return;
                                }
                            }
                        }
                    }
                }
            }
        });
        Self::new(
            "test",
            json!(1),
            4,
            out_tx,
            Arc::new(tokio::sync::Notify::new()),
        )
    }

    pub async fn send_chunk(&self, value: Value) -> Result<(), ()> {
        self.send_values(vec![value]).await
    }

    pub async fn send_values(&self, values: Vec<Value>) -> Result<(), ()> {
        if values.is_empty() {
            return Ok(());
        }
        loop {
            let full = {
                let win = self.window.lock().await;
                win.is_full()
            };
            if !full {
                break;
            }
            self.ack_notify.notified().await;
        }
        let charge = {
            let mut win = self.window.lock().await;
            let c = if win.bytes {
                values.iter().map(terminal_event_byte_charge).sum::<usize>() + EVENT_OVERHEAD
            } else {
                0
            };
            win.sizes.push_back(c);
            c
        };
        let _ = charge;
        let msg = json!({
            "_tag": "Chunk",
            "requestId": self.request_id,
            "values": values,
        })
        .to_string();
        self.out_tx.send(Outbound::Text(msg)).await.map_err(|_| ())
    }

    fn record_ack(&self) {
        if let Ok(mut win) = self.window.try_lock() {
            let was_full = win.is_full();
            win.drain_on_ack();
            if was_full && !win.is_full() {
                self.ack_notify.notify_waiters();
            }
        } else {
            // Fallback in case lock is held briefly across non-await shouldn't happen, wake anyway.
            self.ack_notify.notify_waiters();
        }
    }
}

#[cfg(test)]
pub fn shell_snapshot(db: &Db) -> Value {
    let projects: Vec<Value> = db
        .list_projects_basic()
        .into_iter()
        .map(|(id, title, workspace_root, created_at, updated_at)| {
            json!({
                "id": id,
                "title": title,
                "workspaceRoot": workspace_root,
                "defaultModelSelection": null,
                "scripts": [],
                "createdAt": created_at,
                "updatedAt": updated_at,
            })
        })
        .collect();
    json!({
        "schemaVersion": 2,
        "snapshotSequence": 0,
        "threads": [],
        "archivedThreads": [],
        "projects": projects,
    })
}

fn exit_success(request_id: &Value, value: Option<Value>) -> String {
    let exit = match value {
        Some(v) if !v.is_null() => json!({ "_tag": "Success", "value": v }),
        Some(Value::Null) => json!({ "_tag": "Success", "value": null }),
        None => json!({ "_tag": "Success" }),
        Some(v) => json!({ "_tag": "Success", "value": v }),
    };
    json!({
        "_tag": "Exit",
        "requestId": request_id,
        "exit": exit,
    })
    .to_string()
}

fn exit_fail(request_id: &Value, error: Value) -> String {
    json!({
        "_tag": "Exit",
        "requestId": request_id,
        "exit": {
            "_tag": "Failure",
            "cause": [{ "_tag": "Fail", "error": error }],
        },
    })
    .to_string()
}

fn exit_die(request_id: &Value, defect: &str) -> String {
    json!({
        "_tag": "Exit",
        "requestId": request_id,
        "exit": {
            "_tag": "Failure",
            "cause": [{ "_tag": "Die", "defect": defect }],
        },
    })
    .to_string()
}

fn exit_interrupt(request_id: &Value) -> String {
    json!({
        "_tag": "Exit",
        "requestId": request_id,
        "exit": {
            "_tag": "Failure",
            "cause": [{ "_tag": "Interrupt" }],
        },
    })
    .to_string()
}

struct ActiveTask {
    handle: JoinHandle<()>,
    stream: Option<Arc<StreamSender>>,
    request_id: Value,
}

pub async fn upgrade(
    State(state): State<Arc<AppState>>,
    query: RawQuery,
    headers: HeaderMap,
    socket: Result<WebSocketUpgrade, axum::extract::ws::rejection::WebSocketUpgradeRejection>,
) -> Response {
    let raw_query = query.0.as_deref().unwrap_or("");
    let params = parse_query(raw_query);

    if params.get("orchestrationProtocol").map(String::as_str) != Some("2") {
        return (
            StatusCode::UPGRADE_REQUIRED,
            axum::Json(json!({
                "code": "orchestration_protocol_incompatible",
                "message": "This client requires orchestration protocol v2.",
                "orchestrationProtocolVersion": ORCHESTRATION_PROTOCOL_VERSION,
            })),
        )
            .into_response();
    }

    let session = match state
        .auth
        .authenticate_websocket_upgrade(raw_query, &headers, "rpc")
    {
        Ok(s) => s,
        Err(CredentialError::Missing) => return http_auth_invalid("missing_credential", None),
        Err(CredentialError::Invalid { failure_reason }) => {
            return http_auth_invalid("invalid_credential", failure_reason)
        }
    };

    let ws_upgrade = match socket {
        Ok(ws) => ws,
        Err(rejection) => return rejection.into_response(),
    };

    let frame_parts = params.contains_key("frameParts");
    let ack_window = parse_socket_ack_window(params.get("ackWindow").map(String::as_str));
    let _capabilities =
        ClientCapabilities::from_query_param(params.get("clientCapabilities").map(String::as_str));

    ws_upgrade.on_upgrade(move |ws| {
        handle_socket(state, session, frame_parts, ack_window, ws)
    })
}

async fn handle_socket(
    state: Arc<AppState>,
    session: AuthenticatedSession,
    frame_parts: bool,
    ack_window: usize,
    ws: axum::extract::ws::WebSocket,
) {
    state.auth.mark_connected(&session.session_id);
    let mut revoked_rx = state.auth.revoked_tx.subscribe();
    let (mut ws_tx, mut ws_rx) = ws.split();
    let (out_tx, mut out_rx) = mpsc::channel::<Outbound>(256);

    let writer_task = tokio::spawn(async move {
        let mut heartbeat = tokio::time::interval(HEARTBEAT_INTERVAL);
        heartbeat.reset();
        loop {
            tokio::select! {
                maybe = out_rx.recv() => {
                    match maybe {
                        Some(Outbound::Text(text)) => {
                            let frames = if frame_parts {
                                split_socket_frame(&text, SOCKET_FRAME_PART_BYTES)
                            } else {
                                vec![text]
                            };
                            for part in frames {
                                if ws_tx.send(Message::Text(part.into())).await.is_err() {
                                    return;
                                }
                            }
                            heartbeat.reset();
                        }
                        Some(Outbound::Close) | None => {
                            let _ = ws_tx.close().await;
                            return;
                        }
                    }
                }
                _ = heartbeat.tick() => {
                    if ws_tx.send(Message::Text("{\"_tag\":\"Pong\"}".into())).await.is_err() {
                        return;
                    }
                }
            }
        }
    });

    let active: Arc<Mutex<HashMap<RequestIdKey, ActiveTask>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let finished_notify = Arc::new(tokio::sync::Notify::new());

    loop {
        tokio::select! {
            rev = revoked_rx.recv() => {
                if let Ok(sid) = rev {
                    if sid == session.session_id {
                        break;
                    }
                }
            }
            frame_res = ws_rx.next() => {
                let Some(frame_res) = frame_res else {
                    break;
                };
                let Ok(msg) = frame_res else {
                    break;
                };
                let text = match msg {
                    Message::Text(t) => t,
                    Message::Close(_) => break,
                    Message::Ping(_) | Message::Pong(_) | Message::Binary(_) => continue,
                };
                let parsed: Value = match serde_json::from_str(text.as_str()) {
                    Ok(v) => v,
                    Err(e) => {
                        let _ = out_tx.send(Outbound::Text(
                            json!({ "_tag": "Defect", "defect": format!("Invalid JSON: {e}") }).to_string(),
                        )).await;
                        continue;
                    }
                };
                let frames: Vec<Value> = match parsed {
                    Value::Array(arr) => arr,
                    other => vec![other],
                };
                let mut eof_received = false;
                for item in frames {
                    let tag = item.get("_tag").and_then(Value::as_str).unwrap_or("");
                    if state.config.debug {
                        eprintln!("[ws] frame {tag}");
                    }
                    match tag {
                        "Ping" => {
                            let _ = out_tx.send(Outbound::Text("{\"_tag\":\"Pong\"}".into())).await;
                        }
                        "Eof" => {
                            eof_received = true;
                        }
                        "Ack" => {
                            if let Some((key, _)) = item.get("requestId").and_then(RequestIdKey::from_value) {
                                let guard = active.lock().await;
                                if let Some(task) = guard.get(&key) {
                                    if let Some(stream) = &task.stream {
                                        stream.record_ack();
                                    }
                                }
                            }
                        }
                        "Interrupt" => {
                            if let Some((key, req_id)) = item.get("requestId").and_then(RequestIdKey::from_value) {
                                let removed = {
                                    let mut guard = active.lock().await;
                                    guard.remove(&key)
                                };
                                if let Some(task) = removed {
                                    task.handle.abort();
                                    finished_notify.notify_waiters();
                                    let _ = out_tx.send(Outbound::Text(exit_interrupt(&task.request_id))).await;
                                } else {
                                    let _ = out_tx.send(Outbound::Text(exit_interrupt(&req_id))).await;
                                }
                            }
                        }
                        "Request" => {
                            let Some((key, request_id)) = item.get("id").and_then(RequestIdKey::from_value) else {
                                let _ = out_tx.send(Outbound::Text(
                                    json!({ "_tag": "Defect", "defect": "Missing or invalid Request id" }).to_string(),
                                )).await;
                                continue;
                            };
                            let method = item.get("tag").and_then(Value::as_str).unwrap_or("").to_string();
                            let payload = item.get("payload").cloned().unwrap_or(Value::Null);
                            let discard = item.get("discard").and_then(Value::as_bool).unwrap_or(false);

                            if state.config.debug {
                                eprintln!("[ws] request {method}");
                            }

                            if let Err(auth_err) = authorize_rpc_call(&session, &method, &payload) {
                                let is_internal = auth_err.get("_tag").and_then(Value::as_str)
                                    == Some("EnvironmentInternalError");
                                let frame_str = if is_internal {
                                    exit_die(
                                        &request_id,
                                        auth_err
                                            .get("detail")
                                            .and_then(Value::as_str)
                                            .unwrap_or("unknown method"),
                                    )
                                } else {
                                    exit_fail(&request_id, auth_err)
                                };
                                let _ = out_tx.send(Outbound::Text(frame_str)).await;
                                continue;
                            }

                            if discard {
                                let _ = out_tx.send(Outbound::Text(exit_success(&request_id, None))).await;
                                let state_c = state.clone();
                                let sess_c = session.clone();
                                let m_c = method.clone();
                                let p_c = payload.clone();
                                tokio::spawn(async move {
                                    let _ = dispatch_unary(&state_c, &sess_c, &m_c, &p_c).await;
                                });
                                continue;
                            }

                            let is_stream = is_streaming_method(&method);
                            let ack_notify = Arc::new(tokio::sync::Notify::new());
                            let stream_sender = if is_stream {
                                Some(Arc::new(StreamSender::new(
                                    &method,
                                    request_id.clone(),
                                    ack_window,
                                    out_tx.clone(),
                                    ack_notify,
                                )))
                            } else {
                                None
                            };

                            let state_c = state.clone();
                            let sess_c = session.clone();
                            let out_c = out_tx.clone();
                            let active_c = active.clone();
                            let finished_c = finished_notify.clone();
                            let key_c = key.clone();
                            let req_id_c = request_id.clone();
                            let stream_c = stream_sender.clone();

                            let handle = tokio::spawn(async move {
                                if let Some(sender) = stream_c {
                                    match dispatch_stream(&state_c, &sess_c, &method, &payload, sender).await {
                                        Ok(()) => {
                                            let _ = out_c.send(Outbound::Text(exit_success(&req_id_c, None))).await;
                                        }
                                        Err(RpcDispatchError::Fail(err)) => {
                                            let _ = out_c.send(Outbound::Text(exit_fail(&req_id_c, err))).await;
                                        }
                                        Err(RpcDispatchError::Die(msg)) => {
                                            let _ = out_c.send(Outbound::Text(exit_die(&req_id_c, &msg))).await;
                                        }
                                    }
                                } else {
                                    match dispatch_unary(&state_c, &sess_c, &method, &payload).await {
                                        Ok(val) => {
                                            let _ = out_c.send(Outbound::Text(exit_success(&req_id_c, val))).await;
                                        }
                                        Err(RpcDispatchError::Fail(err)) => {
                                            let _ = out_c.send(Outbound::Text(exit_fail(&req_id_c, err))).await;
                                        }
                                        Err(RpcDispatchError::Die(msg)) => {
                                            let _ = out_c.send(Outbound::Text(exit_die(&req_id_c, &msg))).await;
                                        }
                                    }
                                }
                                active_c.lock().await.remove(&key_c);
                                finished_c.notify_waiters();
                            });

                            active.lock().await.insert(
                                key,
                                ActiveTask {
                                    handle,
                                    stream: stream_sender,
                                    request_id,
                                },
                            );
                        }
                        _ => {}
                    }
                }
                if eof_received {
                    // Drain non-infinite tasks briefly or wait for active non-stream tasks before closing.
                    while !active.lock().await.is_empty() {
                        tokio::select! {
                            _ = finished_notify.notified() => {}
                            _ = tokio::time::sleep(Duration::from_millis(50)) => {
                                if active.lock().await.values().all(|t| t.stream.is_some()) {
                                    break;
                                }
                            }
                        }
                    }
                    break;
                }
            }
        }
    }

    // Abort any running RPC tasks when socket closes.
    {
        let mut guard = active.lock().await;
        for (_, task) in guard.drain() {
            task.handle.abort();
        }
    }
    let _ = out_tx.send(Outbound::Close).await;
    let _ = writer_task.await;
    state.auth.mark_disconnected(&session.session_id);
}

#[derive(Debug)]
pub enum RpcDispatchError {
    Fail(Value),
    Die(String),
}

fn is_streaming_method(method: &str) -> bool {
    matches!(
        method,
        "orchestration.subscribeShell"
            | "orchestration.subscribeThread"
            | "orchestration.subscribeCommandOutput"
            | "orchestration.subscribePromptSuggestion"
            | "orchestration.searchThreadStream"
            | "subscribeServerConfig"
            | "subscribeServerLifecycle"
            | "subscribeAuthAccess"
            | "subscribeResourceTelemetry"
            | "subscribeVcsStatus"
            | "subscribeVcsBranch"
            | "subscribeWorktreeSetup"
            | "subscribeTerminalMetadata"
            | "subscribePreviewEvents"
            | "subscribeHtmlPreviewTheme"
            | "subscribeDiscoveredLocalServers"
            | "subscribeDeviceState"
            | "subscribeProjectClones"
            | "terminal.attach"
            | "terminal.observe"
            | "git.runStackedAction"
            | "server.getDatabaseStorage"
            | "server.getStorageCleanupReport"
            | "server.updateServerWithProgress"
            | "provider.auth.subscribe"
            | "provider.install.subscribe"
            | "provider.chatgpt.handoff.subscribe"
            | "workflows.subscribe"
            | "scheduledTasks.subscribe"
            | "homeWidgets.subscribe"
            | "cloud.installRelayClient"
            | "pullRequests.subscribeRefreshes"
            | "pullRequests.subscribeLinkedThreadRefreshes"
            | "peerLinks.subscribeThread"
    )
}

async fn dispatch_stream(
    state: &AppState,
    session: &AuthenticatedSession,
    method: &str,
    payload: &Value,
    sender: Arc<StreamSender>,
) -> Result<(), RpcDispatchError> {
    match method {
        SUBSCRIBE_SHELL_TAG => {
            state
                .orchestration
                .clone()
                .subscribe_shell(payload, sender)
                .await
        }
        SUBSCRIBE_SERVER_CONFIG_TAG
        | SUBSCRIBE_LIFECYCLE_TAG
        | "server.getDatabaseStorage"
        | "server.getStorageCleanupReport"
        | "subscribeResourceTelemetry"
        | "cloud.installRelayClient" => state.server_rpc.handle_stream(method, payload, sender).await,
        SUBSCRIBE_AUTH_ACCESS_TAG => {
            let mut rx = state.auth.access_tx.subscribe();
            let snap = state.auth.auth_access_snapshot(Some(&session.session_id));
            let initial = json!({
                "version": 1,
                "revision": 1,
                "type": "snapshot",
                "payload": snap,
            });
            if sender.send_chunk(initial).await.is_err() {
                return Ok(());
            }
            while let Ok(ev) = rx.recv().await {
                if sender.send_chunk(ev).await.is_err() {
                    break;
                }
            }
            Ok(())
        }
        "subscribeProjectClones" => {
            state.project_clones.clone().subscribe_stream(sender).await;
            Ok(())
        }
        "subscribeVcsStatus" => state.vcs.clone().subscribe_status(payload, sender).await,
        "subscribeVcsBranch" => state.vcs.clone().subscribe_branch(payload, sender).await,
        "git.runStackedAction" => {
            state
                .vcs
                .clone()
                .run_stacked_action_stream(payload.clone(), sender)
                .await;
            Ok(())
        }
        "subscribeWorktreeSetup" => {
            state
                .vcs
                .clone()
                .subscribe_worktree_setup(payload, sender)
                .await;
            Ok(())
        }
        "terminal.attach" => state.terminals.clone().attach(payload, sender).await,
        "terminal.observe" => state.terminals.clone().observe(payload, sender).await,
        "subscribeTerminalMetadata" => {
            state.terminals.clone().subscribe_metadata(sender).await;
            Ok(())
        }
        "orchestration.subscribeThread" => {
            state
                .orchestration
                .clone()
                .subscribe_thread(payload, sender)
                .await
        }
        "orchestration.subscribeCommandOutput" => {
            state
                .orchestration
                .clone()
                .subscribe_command_output(payload, sender)
                .await
        }
        "orchestration.subscribePromptSuggestion" => {
            state
                .orchestration
                .clone()
                .subscribe_prompt_suggestion(payload, sender)
                .await
        }
        "orchestration.searchThreadStream" => {
            state
                .orchestration
                .clone()
                .search_thread_stream(payload, sender)
                .await
        }
        "homeWidgets.subscribe" => state.home_widgets.clone().subscribe(sender).await,
        m if m.starts_with("subscribe") => Ok(()),
        other => Err(RpcDispatchError::Fail(json!({
            "_tag": "EnvironmentInternalError",
            "code": "internal_error",
            "reason": "internal_error",
            "detail": format!("server-rs: `{other}` is not implemented yet"),
            "traceId": Uuid::new_v4().to_string(),
        }))),
    }
}

async fn dispatch_unary(
    state: &AppState,
    session: &AuthenticatedSession,
    method: &str,
    payload: &Value,
) -> Result<Option<Value>, RpcDispatchError> {
    match method {
        "server.probe"
        | "server.reportClientActivity"
        | "server.getConfig"
        | "server.getSettings"
        | "server.updateSettings"
        | "server.upsertKeybinding"
        | "server.removeKeybinding"
        | "server.reclaimDatabaseSpace"
        | "server.runStorageCleanup"
        | "server.getHostResources"
        | "server.getUsageSummary"
        | "server.refreshUsageRates"
        | "server.getNpmRelease"
        | "server.checkOtlpEndpoint"
        | "server.getTraceDiagnostics"
        | "server.getProcessDiagnostics"
        | "server.signalProcess"
        | "server.getProcessResourceHistory"
        | "server.getResourceTelemetryHistory"
        | "server.retryResourceTelemetry"
        | "cloud.getRelayClientStatus" => {
            state
                .server_rpc
                .handle_unary(method, payload, &session.session_id)
                .await
        }
        "assets.createUrl" => state.assets.create_url(payload).map(Some),
        "assets.persistChatAttachments" => state.assets.persist_chat_attachments(payload).map(Some),
        "attachments.createUploadUrl" => state.assets.create_upload_url(payload).map(Some),
        "attachments.delete" => {
            state.assets.delete_attachment(payload);
            Ok(None)
        }
        "projects.mutate" => {
            let cid = payload
                .get("commandId")
                .and_then(Value::as_str)
                .unwrap_or("");
            state
                .projects
                .mutate_with_clone(&state.project_clones, payload)
                .await
                .map(Some)
                .map_err(|e| e.into_mutation_rpc_error(cid))
        }
        "projects.ensureScratch" => state.projects.ensure_scratch().await.map(Some),
        "projects.createNew" => state.projects.create_new(payload).await.map(Some),
        "projects.createFromThread" => state.projects.create_from_thread(payload).await.map(Some),
        "threads.moveWorkspace" => state.projects.move_workspace(payload).await.map(Some),
        "projects.listEntries" => state.workspace.list_entries(payload).await.map(Some),
        "projects.listIgnoredFiles" => state.workspace.list_ignored_files(payload).await.map(Some),
        "projects.searchEntries" => state.workspace.search_entries(payload).await.map(Some),
        "projects.searchContents" => state.workspace.search_contents(payload).await.map(Some),
        "projects.readFile" => state.workspace.read_file(payload).await.map(Some),
        "projects.writeFile" => state.workspace.write_file(payload).await.map(Some),
        "filesystem.browse" => state.workspace.browse(payload).await.map(Some),
        "filesystem.getMetadata" => state.workspace.get_metadata(payload).await.map(Some),
        "workspace.listFolders" => state.workspace.list_folders(payload).await.map(Some),
        "workspace.scanFolders" => state.workspace.scan_folders(payload).await.map(Some),
        "workspace.taskFolder" => state.workspace.task_folder(payload).await.map(Some),
        "workspace.addTaskFolderRepository" => {
            state.workspace.add_task_folder_repository(payload).await.map(Some)
        }
        "workspace.layoutCommands" => state.workspace.layout_commands(payload).await.map(Some),
        "workspace.approveLayoutCommands" => {
            state.workspace.approve_layout_commands(payload).await.map(Some)
        }
        "shell.openInEditor" => state.editors.open_in_editor(payload).map(|()| None),
        "projectClone.start" => state.project_clones.start(payload).await.map(Some),
        "projectClone.cancel" => {
            let pid = payload
                .get("projectId")
                .and_then(Value::as_str)
                .unwrap_or("");
            Ok(Some(state.project_clones.cancel(pid).await))
        }
        "projectClone.retry" => {
            let pid = payload
                .get("projectId")
                .and_then(Value::as_str)
                .unwrap_or("");
            state.project_clones.retry(pid).await.map(Some)
        }
        "vcs.refreshStatus" => state.vcs.refresh_status(payload).await.map(Some),
        "vcs.refreshBranch" => state.vcs.refresh_branch(payload).await.map(|()| None),
        "vcs.listRefs" => state.vcs.list_refs(payload).await.map(Some),
        "vcs.pull" => state.vcs.pull(payload).await.map(Some),
        "vcs.createWorktree" => state.vcs.create_worktree(payload).await.map(Some),
        "vcs.removeWorktree" => state.vcs.remove_worktree(payload).await.map(|()| None),
        "vcs.createRef" => state.vcs.create_ref(payload).await.map(Some),
        "vcs.switchRef" => state.vcs.switch_ref(payload).await.map(Some),
        "vcs.init" => state.vcs.init_repo(payload).await.map(|()| None),
        "worktreeSetup.cancel" => Ok(Some(state.vcs.cancel_worktree_setup(payload).await)),
        "review.getBranchCommits" => state.review.get_branch_commits(payload).await.map(Some),
        "review.getDiffPreview" => state.review.get_diff_preview(payload).await.map(Some),
        "review.getDiffFileContents" => state.review.get_diff_file_contents(payload).await.map(Some),
        "orchestration.getTurnDiff" => state.checkpoints.get_turn_diff(payload).await.map(Some),
        "orchestration.getFullThreadDiff" => {
            state.checkpoints.get_full_thread_diff(payload).await.map(Some)
        }
        "orchestration.dispatchCommand" => {
            state.orchestration.dispatch_command(payload).await.map(Some)
        }
        "orchestration.getArchivedShellSnapshot" => state
            .orchestration
            .get_archived_shell_snapshot(payload)
            .await
            .map(Some),
        "orchestration.getThreadFamily" => {
            state.orchestration.get_thread_family(payload).await.map(Some)
        }
        "orchestration.getThreadTitles" => {
            state.orchestration.get_thread_titles(payload).await.map(Some)
        }
        "orchestration.getThreadLinkMetadata" => state
            .orchestration
            .get_thread_link_metadata(payload)
            .await
            .map(Some),
        "orchestration.getWorktreeThreadIds" => state
            .orchestration
            .get_worktree_thread_ids(payload)
            .await
            .map(Some),
        "orchestration.getOlderSettledThreads" => state
            .orchestration
            .get_older_settled_threads(payload)
            .await
            .map(Some),
        "orchestration.getThreadProjection" => state
            .orchestration
            .get_thread_projection(payload)
            .await
            .map(Some),
        "orchestration.stopWorkflow" => state
            .orchestration
            .stop_workflow(payload)
            .await
            .map(|()| None),
        "orchestration.forceStopThread" => state
            .orchestration
            .force_stop_thread(payload)
            .await
            .map(Some),
        "orchestration.getWorkflowScript" => state
            .orchestration
            .get_workflow_script(payload)
            .await
            .map(Some),
        "orchestration.getNativeChildWork" => state
            .orchestration
            .get_native_child_work(payload)
            .await
            .map(Some),
        "orchestration.getTurnItem" => state.orchestration.get_turn_item(payload).await.map(Some),
        "orchestration.launchThread" => {
            state.orchestration.launch_thread(payload).await.map(Some)
        }
        "orchestration.searchThread" => {
            state.orchestration.search_thread(payload).await.map(Some)
        }
        "orchestration.searchThreads" => {
            state.orchestration.search_threads(payload).await.map(Some)
        }
        "homeWidgets.applyEdits" => state.home_widgets.apply_edits(payload).await.map(Some),
        "homeWidgets.delete" => state.home_widgets.delete(payload).await.map(Some),
        "terminal.open" => state.terminals.open(payload).await.map(Some),
        "terminal.write" => state.terminals.write(payload).await.map(|()| None),
        "terminal.resize" => state.terminals.resize(payload).await.map(|()| None),
        "terminal.clear" => state.terminals.clear(payload).await.map(|()| None),
        "terminal.close" => state.terminals.close(payload).await.map(|()| None),
        "server.refreshProviders" | "server.updateProvider" => Ok(Some(json!({ "providers": [] }))),
        other => {
            let _ = RpcDispatchError::Die;
            Err(RpcDispatchError::Fail(json!({
                "_tag": "EnvironmentInternalError",
                "code": "internal_error",
                "reason": "internal_error",
                "detail": format!("server-rs: `{other}` is not implemented yet"),
                "traceId": Uuid::new_v4().to_string(),
            })))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{RuntimeMode, ServerConfig};
    use crate::http::router;
    use tokio_tungstenite::connect_async;
    use tokio_tungstenite::tungstenite::Message as TMsg;

    async fn spawn_ws_server(name: &str) -> (String, Arc<AppState>, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "t3code-rs-ws-{name}-{}-{}",
            crate::db::now_ms(),
            Uuid::new_v4()
        ));
        let cfg = Arc::new(
            ServerConfig::from_base_dir(
                dir.clone(),
                dir.clone(),
                dir.join("client"),
                RuntimeMode::Desktop,
                "127.0.0.1".into(),
                0,
                true,
                Some("boot-ws".into()),
                None,
                None,
            )
            .expect("cfg"),
        );
        let db = Arc::new(Db::open_at(&cfg.db_path).expect("db"));
        db.upsert_project_test("p1", "Demo", "C:/demo");
        let state = AppState::new(db, cfg).expect("state");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let app = router(state.clone());
        tokio::spawn(async move {
            axum::serve(listener, app).await.expect("serve");
        });
        (format!("http://{addr}"), state, dir)
    }

    #[test]
    fn snapshot_carries_projects_and_empty_threads() {
        let dir = std::env::temp_dir().join(format!("t3code-rs-ws-snap-{}", Uuid::new_v4()));
        let db = Db::open(&dir).expect("db");
        db.upsert_project_test("p1", "Demo", "C:/demo");
        let snapshot = shell_snapshot(&db);
        let projects = snapshot["projects"].as_array().expect("array");
        assert_eq!(projects.len(), 1);
        assert_eq!(snapshot["threads"], json!([]));
        assert_eq!(snapshot["schemaVersion"], json!(2));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn split_socket_frame_splits_utf8_safely_with_rs_prefix() {
        let big = "😀".repeat(20_000); // 80 KB
        let parts = split_socket_frame(&big, SOCKET_FRAME_PART_BYTES);
        assert!(parts.len() >= 2);
        for part in &parts[..parts.len() - 1] {
            assert!(part.starts_with(PART_PREFIX));
            assert!(part.len() <= SOCKET_FRAME_PART_BYTES);
        }
        assert!(!parts.last().unwrap().starts_with(PART_PREFIX));
        let joined: String = parts
            .iter()
            .map(|p| p.strip_prefix(PART_PREFIX).unwrap_or(p.as_str()))
            .collect();
        assert_eq!(joined, big);
    }

    #[tokio::test]
    async fn ws_enforces_protocol_v2_auth_multiplexing_interrupt_and_scopes() {
        let (base_http, state, dir) = spawn_ws_server("proto").await;
        let ws_base = base_http.replace("http://", "ws://");

        // Missing orchestrationProtocol=2 -> 426
        let res_426 = reqwest::get(format!("{base_http}/ws")).await.unwrap();
        assert_eq!(res_426.status(), reqwest::StatusCode::UPGRADE_REQUIRED);

        // Missing auth -> 401
        let res_401 = reqwest::get(format!("{base_http}/ws?orchestrationProtocol=2"))
            .await
            .unwrap();
        assert_eq!(res_401.status(), reqwest::StatusCode::UNAUTHORIZED);

        // Mint limited-scope token (no orchestration:operate)
        let meta = crate::auth::ClientRequestMeta {
            label: None,
            ip_address: None,
            user_agent: None,
            device_type: "desktop".into(),
            os: None,
            browser: None,
        };
        let (sess, _tok) = state
            .auth
            .issue_session(
                "limited",
                vec!["orchestration:read".into(), "access:read".into()],
                "bearer-access-token",
                &meta,
            )
            .unwrap();
        let (ticket, _) = state.auth.mint_websocket_ticket(&sess, Some("rpc")).unwrap();

        let (mut socket, _) = connect_async(format!(
            "{ws_base}/ws?orchestrationProtocol=2&wsTicket={ticket}&frameParts=1&ackWindow=4"
        ))
        .await
        .expect("connect");

        // Send batch: Ping + stream subscribeShell + unary server.probe + unauthorized projects.mutate
        let batch = json!([
            { "_tag": "Ping" },
            { "_tag": "Request", "id": 1, "tag": "orchestration.subscribeShell", "payload": { "requestCompletionMarker": true }, "headers": [] },
            { "_tag": "Request", "id": 2, "tag": "server.probe", "payload": {}, "headers": [] },
            { "_tag": "Request", "id": 3, "tag": "projects.mutate", "payload": {}, "headers": [] },
            { "_tag": "Request", "id": 4, "tag": "server.reportClientActivity", "payload": {}, "headers": [] }
        ]);
        socket.send(TMsg::Text(batch.to_string().into())).await.unwrap();

        let mut got_pong = false;
        let mut shell_chunks = 0;
        let mut got_probe = false;
        let mut got_auth_err = false;
        let mut got_void = false;
        for _ in 0..10 {
            if got_pong && shell_chunks >= 2 && got_probe && got_auth_err && got_void {
                break;
            }
            let msg = socket.next().await.unwrap().unwrap();
            let TMsg::Text(txt) = msg else { continue };
            let v: Value = serde_json::from_str(&txt).unwrap();
            match v["_tag"].as_str().unwrap() {
                "Pong" => got_pong = true,
                "Chunk" if v["requestId"] == json!(1) => {
                    shell_chunks += v["values"].as_array().unwrap().len();
                }
                "Exit" if v["requestId"] == json!(2) => {
                    assert_eq!(v["exit"]["_tag"], json!("Success"));
                    assert!(v["exit"]["value"]["serverTime"].is_string());
                    got_probe = true;
                }
                "Exit" if v["requestId"] == json!(3) => {
                    assert_eq!(v["exit"]["_tag"], json!("Failure"));
                    let err = &v["exit"]["cause"][0]["error"];
                    assert_eq!(err["_tag"], json!("EnvironmentAuthorizationError"));
                    assert_eq!(err["requiredPermission"], json!("orchestration:operate"));
                    got_auth_err = true;
                }
                "Exit" if v["requestId"] == json!(4) => {
                    assert_eq!(v["exit"]["_tag"], json!("Success"));
                    assert!(v["exit"].get("value").is_none());
                    got_void = true;
                }
                _ => {}
            }
        }
        assert!(got_pong && shell_chunks == 2 && got_probe && got_auth_err && got_void);

        // Interrupt stream 1 -> Expect Exit Failure Interrupt
        socket
            .send(TMsg::Text(
                json!({ "_tag": "Interrupt", "requestId": 1 }).to_string().into(),
            ))
            .await
            .unwrap();
        let mut got_interrupt = false;
        for _ in 0..5 {
            let msg = socket.next().await.unwrap().unwrap();
            let TMsg::Text(txt) = msg else { continue };
            let v: Value = serde_json::from_str(&txt).unwrap();
            if v["_tag"] == json!("Exit") && v["requestId"] == json!(1) {
                assert_eq!(v["exit"]["cause"][0]["_tag"], json!("Interrupt"));
                got_interrupt = true;
                break;
            }
        }
        assert!(got_interrupt);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
