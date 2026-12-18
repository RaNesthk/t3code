//! Orchestration v2 event-sourced command executor, SQLite projections,
//! FTS5 thread search, history cursor paging, and live shell/thread streams matching
//! `packages/contracts/src/{orchestrationV2,threadSearch}.ts` and
//! `apps/server/src/orchestration-v2/{Orchestrator,ProjectionStore,ShellStream,ThreadStream,ThreadSearch,threadHistoryPaging}.ts`.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use tokio::sync::broadcast;
use uuid::Uuid;

use crate::config::ServerConfig;
use crate::db::{now_iso, Db};
use crate::projects::{is_within_root, normalize_path_buf, ProjectManager};
use crate::ws::{RpcDispatchError, StreamSender};

const THREAD_HISTORY_DEFAULT_LIMIT: usize = 75;
const THREAD_HISTORY_MAX_BYTES: usize = 1_048_576;
const WORKFLOW_SCRIPT_MAX_BYTES: usize = 256 * 1024;
const SHELL_REPLAY_MAX_GAP: i64 = 1_000;

pub struct OrchestrationManager {
    db: Arc<Db>,
    config: Arc<ServerConfig>,
    projects: Arc<ProjectManager>,
    shell_tx: broadcast::Sender<Value>,
    thread_tx: broadcast::Sender<(String, Value)>,
    command_output_tx: broadcast::Sender<(String, Value)>,
    prompt_suggestion_tx: broadcast::Sender<(String, Value)>,
}

impl OrchestrationManager {
    pub fn new(
        db: Arc<Db>,
        config: Arc<ServerConfig>,
        projects: Arc<ProjectManager>,
    ) -> Arc<Self> {
        let (shell_tx, _) = broadcast::channel(512);
        let (thread_tx, _) = broadcast::channel(512);
        let (command_output_tx, _) = broadcast::channel(256);
        let (prompt_suggestion_tx, _) = broadcast::channel(256);

        let mgr = Arc::new(Self {
            db,
            config,
            projects,
            shell_tx,
            thread_tx,
            command_output_tx,
            prompt_suggestion_tx,
        });
        Self::spawn_project_bridge(Arc::downgrade(&mgr));
        mgr
    }

    fn spawn_project_bridge(weak: std::sync::Weak<Self>) {
        tokio::spawn(async move {
            let Some(mgr_init) = weak.upgrade() else {
                return;
            };
            let mut rx = mgr_init.projects.subscribe_events();
            drop(mgr_init);

            loop {
                let ev = match rx.recv().await {
                    Ok(v) => v,
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                };
                let Some(mgr) = weak.upgrade() else {
                    break;
                };
                let ev_type = ev.get("type").and_then(Value::as_str).unwrap_or("");
                let seq = ev.get("sequence").and_then(Value::as_i64).unwrap_or(0);
                let agg_id = ev
                    .get("aggregateId")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();

                match ev_type {
                    "project.created" | "project.updated" => {
                        if let Ok(shells) = mgr.projects.list_shells().await {
                            if let Some(proj) = shells
                                .into_iter()
                                .find(|p| p.get("id").and_then(Value::as_str) == Some(&agg_id))
                            {
                                let _ = mgr.shell_tx.send(json!({
                                    "kind": "project.updated",
                                    "sequence": seq,
                                    "project": proj,
                                }));
                            }
                        }
                    }
                    "project.deleted" => {
                        let _ = mgr.shell_tx.send(json!({
                            "kind": "project.removed",
                            "sequence": seq,
                            "projectId": agg_id,
                        }));
                    }
                    "thread.deleted" => {
                        let _ = mgr.shell_tx.send(json!({
                            "kind": "thread.removed",
                            "sequence": seq,
                            "location": "active",
                            "threadId": agg_id,
                        }));
                        let _ = mgr.thread_tx.send((
                            agg_id.clone(),
                            json!({
                                "kind": "event",
                                "sequence": seq,
                                "event": {
                                    "id": ev["eventId"],
                                    "threadId": agg_id,
                                    "occurredAt": ev["occurredAt"],
                                    "type": "thread.deleted",
                                    "payload": ev["payload"],
                                }
                            }),
                        ));
                    }
                    _ => {}
                }
            }
        });
    }

    pub fn latest_sequence(&self) -> Result<i64, String> {
        self.db.with_conn(|conn| {
            conn.query_row(
                "SELECT COALESCE(MAX(sequence), 0) FROM orchestration_events WHERE application_event_version = 2",
                [],
                |r| r.get(0),
            )
        })
    }

    pub fn is_resumable_from(&self, after_sequence: i64) -> bool {
        let head = self.latest_sequence().unwrap_or(0);
        if after_sequence == head {
            return true;
        }
        after_sequence >= 0 && after_sequence <= head && (head - after_sequence) <= SHELL_REPLAY_MAX_GAP
    }

    pub async fn dispatch_command(&self, input: &Value) -> Result<Value, RpcDispatchError> {
        let command_id = input
            .get("commandId")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let command_type = input
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();

        if command_id.trim().is_empty() || command_type.trim().is_empty() {
            return Err(dispatch_error(
                &command_id,
                &command_type,
                "Invalid orchestration command",
                Some("Missing commandId or type"),
            ));
        }

        let input_clone = input.clone();
        let cid_clone = command_id.clone();
        let ctype_clone = command_type.clone();

        let tx_out = self
            .db
            .with_tx(|tx| execute_command_tx(tx, &input_clone))
            .map_err(|e| dispatch_error(&cid_clone, &ctype_clone, "Command execution failed", Some(&e)))?;

        match tx_out {
            TxCommandResult::Err(err) => Err(dispatch_error(&command_id, &command_type, &err.msg, err.detail.as_deref())),
            TxCommandResult::Ok {
                sequence,
                thread_id,
                location,
                removed,
                shell_row,
                emitted_events,
            } => {
                for ev in emitted_events {
                    let ev_seq = ev.get("sequence").and_then(Value::as_i64).unwrap_or(sequence);
                    let item = json!({
                        "kind": "event",
                        "sequence": ev_seq,
                        "event": {
                            "id": ev["eventId"],
                            "threadId": ev["threadId"],
                            "occurredAt": ev["occurredAt"],
                            "type": ev["type"],
                            "payload": ev["payload"],
                        }
                    });
                    let _ = self.thread_tx.send((thread_id.clone(), item));
                }

                if removed {
                    let _ = self.shell_tx.send(json!({
                        "kind": "thread.removed",
                        "sequence": sequence,
                        "location": location,
                        "threadId": thread_id,
                    }));
                } else if let Some(shell) = shell_row {
                    let _ = self.shell_tx.send(json!({
                        "kind": "thread.updated",
                        "sequence": sequence,
                        "location": location,
                        "thread": shell,
                    }));
                }

                Ok(json!({ "sequence": sequence }))
            }
        }
    }

    pub async fn get_shell_snapshot(
        &self,
        omit_idle_subagents: bool,
        omit_older_settled: bool,
    ) -> Result<Value, RpcDispatchError> {
        let _ = omit_older_settled;
        let project_shells = self
            .projects
            .list_shells()
            .await
            .map_err(|e| shell_error("Failed to read projects", Some(&e)))?;

        let (seq, active_threads, archived_threads) = self
            .db
            .with_conn(|conn| {
                let seq: i64 = conn.query_row(
                    "SELECT COALESCE(MAX(sequence), 0) FROM orchestration_events WHERE application_event_version = 2",
                    [],
                    |r| r.get(0),
                )?;
                let mut active = Vec::new();
                let mut archived = Vec::new();
                let rows = load_thread_shells_sync(conn, None)?;
                for row in rows {
                    let is_archived = row.get("archivedAt").is_some_and(|v| !v.is_null());
                    if omit_idle_subagents && is_idle_subagent_shell(&row) {
                        continue;
                    }
                    if is_archived {
                        archived.push(row);
                    } else {
                        active.push(row);
                    }
                }
                Ok((seq, active, archived))
            })
            .map_err(|e| shell_error("Failed to load shell snapshot", Some(&e)))?;

        let identities_digest = compute_project_identities_digest(&project_shells);

        Ok(json!({
            "schemaVersion": 2,
            "snapshotSequence": seq,
            "projects": project_shells,
            "threads": active_threads,
            "archivedThreads": archived_threads,
            "projectIdentities": identities_digest,
        }))
    }

    pub async fn get_archived_shell_snapshot(&self, _input: &Value) -> Result<Value, RpcDispatchError> {
        let project_shells = self
            .projects
            .list_shells()
            .await
            .map_err(|e| shell_error("Failed to read projects", Some(&e)))?;

        let (seq, archived) = self
            .db
            .with_conn(|conn| {
                let seq: i64 = conn.query_row(
                    "SELECT COALESCE(MAX(sequence), 0) FROM orchestration_events WHERE application_event_version = 2",
                    [],
                    |r| r.get(0),
                )?;
                let rows = load_thread_shells_sync(conn, Some("archived_at IS NOT NULL AND deleted_at IS NULL"))?;
                Ok((seq, rows))
            })
            .map_err(|e| shell_error("Failed to load archived threads", Some(&e)))?;

        Ok(json!({
            "schemaVersion": 2,
            "snapshotSequence": seq,
            "projects": project_shells,
            "threads": archived,
        }))
    }

    pub async fn get_thread_family(&self, input: &Value) -> Result<Value, RpcDispatchError> {
        let thread_id = input
            .get("threadId")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| shell_error("threadId is required", None))?
            .to_string();

        self.db
            .with_conn(|conn| {
                let seq: i64 = conn.query_row(
                    "SELECT COALESCE(MAX(sequence), 0) FROM orchestration_events WHERE application_event_version = 2",
                    [],
                    |r| r.get(0),
                )?;
                let root_id: Option<String> = conn
                    .query_row(
                        "SELECT COALESCE(json_extract(payload_json, '$.lineage.rootThreadId'), thread_id) \
                         FROM orchestration_v2_projection_threads WHERE thread_id = ?1 LIMIT 1",
                        [&thread_id],
                        |r| r.get(0),
                    )
                    .ok();
                let threads = if let Some(root) = root_id {
                    let all = load_thread_shells_sync(conn, Some("deleted_at IS NULL"))?;
                    all.into_iter()
                        .filter(|t| {
                            t.get("lineage")
                                .and_then(|l| l.get("rootThreadId"))
                                .and_then(Value::as_str)
                                == Some(root.as_str())
                        })
                        .collect()
                } else {
                    Vec::new()
                };
                Ok(json!({
                    "snapshotSequence": seq,
                    "threads": threads,
                }))
            })
            .map_err(|e| shell_error("Failed to load thread family", Some(&e)))
    }

    pub async fn get_thread_titles(&self, input: &Value) -> Result<Value, RpcDispatchError> {
        let ids: Vec<String> = input
            .get("threadIds")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();

        self.db
            .with_conn(|conn| {
                let mut out = Map::new();
                let mut stmt = conn.prepare(
                    "SELECT thread_id, title FROM orchestration_v2_projection_threads WHERE deleted_at IS NULL",
                )?;
                let set: HashSet<&str> = ids.iter().map(String::as_str).collect();
                let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
                for row in rows.flatten() {
                    if set.is_empty() || set.contains(row.0.as_str()) {
                        out.insert(row.0, Value::String(row.1));
                    }
                }
                Ok(Value::Object(out))
            })
            .map_err(|e| shell_error("Failed to load thread titles", Some(&e)))
    }

    pub async fn get_thread_link_metadata(&self, input: &Value) -> Result<Value, RpcDispatchError> {
        let ids: Vec<String> = input
            .get("threadIds")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();

        self.db
            .with_conn(|conn| {
                let mut out = Map::new();
                let mut stmt = conn.prepare(
                    "SELECT thread_id, title, project_id FROM orchestration_v2_projection_threads WHERE deleted_at IS NULL",
                )?;
                let set: HashSet<&str> = ids.iter().map(String::as_str).collect();
                let rows = stmt.query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, Option<String>>(2)?,
                    ))
                })?;
                for (tid, title, pid) in rows.flatten() {
                    if set.is_empty() || set.contains(tid.as_str()) {
                        out.insert(
                            tid,
                            json!({
                                "title": title,
                                "projectId": pid,
                            }),
                        );
                    }
                }
                Ok(Value::Object(out))
            })
            .map_err(|e| shell_error("Failed to load thread link metadata", Some(&e)))
    }

    pub async fn get_worktree_thread_ids(&self, input: &Value) -> Result<Value, RpcDispatchError> {
        let target_raw = input
            .get("worktreePath")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| shell_error("worktreePath is required", None))?;
        let target = normalize_path_buf(Path::new(target_raw));

        self.db
            .with_conn(|conn| {
                let mut stmt = conn.prepare(
                    "SELECT thread_id, json_extract(payload_json, '$.worktreePath') \
                     FROM orchestration_v2_projection_threads WHERE deleted_at IS NULL",
                )?;
                let rows = stmt.query_map([], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))
                })?;
                let mut matched = Vec::new();
                for (tid, wt) in rows.flatten() {
                    if let Some(w) = wt.filter(|s| !s.trim().is_empty()) {
                        let wp = normalize_path_buf(Path::new(&w));
                        if is_within_root(&wp, &target) {
                            matched.push(tid);
                        }
                    }
                }
                Ok(json!({ "threadIds": matched }))
            })
            .map_err(|e| shell_error("Failed to load worktree thread IDs", Some(&e)))
    }

    pub async fn get_older_settled_threads(&self, input: &Value) -> Result<Value, RpcDispatchError> {
        let before = input.get("before").and_then(Value::as_object);
        let settled_before = before
            .and_then(|b| b.get("settledAt"))
            .and_then(Value::as_str)
            .unwrap_or("9999-12-31T23:59:59.999Z")
            .to_string();
        let before_tid = before
            .and_then(|b| b.get("threadId"))
            .and_then(Value::as_str)
            .map(str::to_string);
        let limit = input.get("limit").and_then(Value::as_u64).unwrap_or(50) as usize;
        let project_filter: Option<HashSet<String>> = input
            .get("projectIds")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            });

        self.db
            .with_conn(|conn| {
                let seq: i64 = conn.query_row(
                    "SELECT COALESCE(MAX(sequence), 0) FROM orchestration_events WHERE application_event_version = 2",
                    [],
                    |r| r.get(0),
                )?;
                let mut rows = load_thread_shells_sync(conn, Some("deleted_at IS NULL AND archived_at IS NULL"))?;
                rows.retain(|row| {
                    let Some(sat) = row.get("settledAt").and_then(Value::as_str) else {
                        return false;
                    };
                    if let Some(ref pset) = project_filter {
                        if !row
                            .get("projectId")
                            .and_then(Value::as_str)
                            .is_some_and(|p| pset.contains(p))
                        {
                            return false;
                        }
                    }
                    let tid = row.get("id").and_then(Value::as_str).unwrap_or("");
                    match sat.cmp(settled_before.as_str()) {
                        std::cmp::Ordering::Less => true,
                        std::cmp::Ordering::Equal => {
                            before_tid.as_deref().is_some_and(|bt| tid > bt)
                        }
                        std::cmp::Ordering::Greater => false,
                    }
                });
                rows.sort_by(|a, b| {
                    let sa = a["settledAt"].as_str().unwrap_or("");
                    let sb = b["settledAt"].as_str().unwrap_or("");
                    sb.cmp(sa)
                        .then_with(|| a["id"].as_str().unwrap_or("").cmp(b["id"].as_str().unwrap_or("")))
                });

                if limit == 0 {
                    let mut counts_map: HashMap<String, usize> = HashMap::new();
                    for r in &rows {
                        if let Some(pid) = r.get("projectId").and_then(Value::as_str) {
                            *counts_map.entry(pid.to_string()).or_insert(0) += 1;
                        }
                    }
                    let counts: Vec<Value> = counts_map
                        .into_iter()
                        .map(|(project_id, count)| json!({ "projectId": project_id, "count": count }))
                        .collect();
                    Ok(json!({
                        "snapshotSequence": seq,
                        "threads": [],
                        "counts": counts,
                    }))
                } else {
                    rows.truncate(limit);
                    Ok(json!({
                        "snapshotSequence": seq,
                        "threads": rows,
                        "counts": [],
                    }))
                }
            })
            .map_err(|e| shell_error("Failed to load older settled threads", Some(&e)))
    }

    pub async fn get_thread_projection(&self, input: &Value) -> Result<Value, RpcDispatchError> {
        let thread_id = input
            .get("threadId")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| thread_proj_error("", "threadId is required"))?;
        let (_, proj) = self.load_thread_snapshot(thread_id)?;
        Ok(proj)
    }

    pub fn load_thread_detail_snapshot(&self, thread_id: &str) -> Result<Value, RpcDispatchError> {
        let (seq, proj) = self.load_thread_snapshot(thread_id)?;
        Ok(json!({
            "snapshotSequence": seq,
            "projection": proj,
        }))
    }

    pub fn load_thread_transcript(&self, thread_id: &str) -> Result<Value, RpcDispatchError> {
        let (_, proj) = self.load_thread_snapshot(thread_id)?;
        Ok(json!({
            "threadId": thread_id,
            "title": proj["thread"]["title"],
            "updatedAt": proj["updatedAt"],
            "items": proj["visibleTurnItems"],
        }))
    }

    pub fn load_thread_bounded_snapshot(&self, thread_id: &str) -> Result<Value, RpcDispatchError> {
        let (seq, mut proj) = self.load_thread_snapshot(thread_id)?;
        let visible = proj["visibleTurnItems"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        let total = visible.len();
        let (windowed, history_cursor, has_more) = if total > THREAD_HISTORY_DEFAULT_LIMIT {
            let cut = total - THREAD_HISTORY_DEFAULT_LIMIT;
            let first_kept = &visible[cut];
            let cursor = encode_history_cursor(
                seq,
                first_kept["sourceThreadId"].as_str().unwrap_or(thread_id),
                first_kept["sourceItemId"].as_str().unwrap_or(""),
                first_kept["position"].as_i64().unwrap_or(0),
            );
            (visible[cut..].to_vec(), Some(cursor), true)
        } else {
            (visible, None, false)
        };
        proj["visibleTurnItems"] = Value::Array(windowed);

        let latest_local_turn_ordinal = proj["runs"]
            .as_array()
            .and_then(|arr| arr.iter().filter_map(|r| r.get("ordinal").and_then(Value::as_u64)).max());

        Ok(json!({
            "snapshotSequence": seq,
            "projection": proj,
            "historyCursor": history_cursor,
            "hasMoreHistory": has_more,
            "latestLocalTurnOrdinal": latest_local_turn_ordinal,
        }))
    }

    pub fn load_thread_history_page(
        &self,
        thread_id: &str,
        raw_cursor: &str,
        through_entry_id: Option<&str>,
    ) -> Result<Value, HttpOrRpcError> {
        let cursor = decode_history_cursor(raw_cursor).ok_or(HttpOrRpcError::InvalidCursor)?;
        let (seq, proj) = self
            .load_thread_snapshot(thread_id)
            .map_err(HttpOrRpcError::from_rpc)?;

        let all_visible = proj["visibleTurnItems"]
            .as_array()
            .cloned()
            .unwrap_or_default();

        // Filter items strictly before cursor position `p` (or stop at matching sourceItemId/position)
        let before_items: Vec<Value> = all_visible
            .into_iter()
            .filter(|row| {
                row.get("position").and_then(Value::as_i64).unwrap_or(0) < cursor.p
            })
            .collect();

        let page_start = if let Some(target_id) = through_entry_id {
            before_items
                .iter()
                .position(|r| r.get("sourceItemId").and_then(Value::as_str) == Some(target_id))
                .unwrap_or_else(|| before_items.len().saturating_sub(THREAD_HISTORY_DEFAULT_LIMIT))
        } else {
            let mut acc_bytes = 0usize;
            let mut start = before_items.len();
            for (i, item) in before_items.iter().enumerate().rev() {
                let len = serde_json::to_string(item).map(|s| s.len()).unwrap_or(64);
                if (before_items.len() - i) > THREAD_HISTORY_DEFAULT_LIMIT
                    || acc_bytes + len > THREAD_HISTORY_MAX_BYTES
                {
                    break;
                }
                acc_bytes += len;
                start = i;
            }
            start
        };

        let page_items = before_items[page_start..].to_vec();
        let has_more = page_start > 0;
        let next_cursor = if has_more {
            let first = &page_items[0];
            Some(encode_history_cursor(
                cursor.seq,
                first["sourceThreadId"].as_str().unwrap_or(thread_id),
                first["sourceItemId"].as_str().unwrap_or(""),
                first["position"].as_i64().unwrap_or(0),
            ))
        } else {
            None
        };

        let mut msg_ids: HashSet<String> = HashSet::new();
        for it in &page_items {
            if let Some(mid) = it
                .get("item")
                .and_then(|x| x.get("messageId"))
                .and_then(Value::as_str)
            {
                msg_ids.insert(mid.to_string());
            }
        }
        let messages: Vec<Value> = proj["messages"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter(|m| m.get("id").and_then(Value::as_str).is_some_and(|id| msg_ids.contains(id)))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();

        Ok(json!({
            "snapshotSequence": seq,
            "items": page_items,
            "nextCursor": next_cursor,
            "hasMoreHistory": has_more,
            "messages": messages,
            "subagents": [],
        }))
    }

    pub fn load_thread_snapshot(&self, thread_id: &str) -> Result<(i64, Value), RpcDispatchError> {
        let out = self
            .db
            .with_conn(|conn| {
                let seq: i64 = conn.query_row(
                    "SELECT COALESCE(MAX(sequence), 0) FROM orchestration_events WHERE application_event_version = 2",
                    [],
                    |r| r.get(0),
                )?;

                let thread_row: Option<(String, Option<String>)> = conn
                    .query_row(
                        "SELECT payload_json, deleted_at FROM orchestration_v2_projection_threads WHERE thread_id = ?1 LIMIT 1",
                        [thread_id],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .ok();
                let Some((thread_json, deleted_at)) = thread_row else {
                    return Ok(None);
                };
                if deleted_at.is_some() {
                    return Ok(None);
                }
                let thread_val: Value = serde_json::from_str(&thread_json).unwrap_or(Value::Null);

                let runs = query_payloads(
                    conn,
                    "SELECT payload_json FROM orchestration_v2_projection_runs WHERE thread_id = ?1 ORDER BY ordinal ASC",
                    [thread_id],
                )?;
                let attempts = query_payloads(
                    conn,
                    "SELECT payload_json FROM orchestration_v2_projection_run_attempts WHERE thread_id = ?1 ORDER BY attempt_ordinal ASC",
                    [thread_id],
                )?;
                let nodes = query_payloads(
                    conn,
                    "SELECT payload_json FROM orchestration_v2_projection_nodes WHERE thread_id = ?1 ORDER BY started_at ASC, node_id ASC",
                    [thread_id],
                )?;
                let subagents = query_payloads(
                    conn,
                    "SELECT payload_json FROM orchestration_v2_projection_subagents WHERE thread_id = ?1 ORDER BY updated_at ASC",
                    [thread_id],
                )?;
                let provider_sessions = query_payloads(
                    conn,
                    "SELECT payload_json FROM orchestration_v2_projection_provider_sessions WHERE thread_id = ?1",
                    [thread_id],
                )?;
                let provider_threads = query_payloads(
                    conn,
                    "SELECT payload_json FROM orchestration_v2_projection_provider_threads WHERE thread_id = ?1",
                    [thread_id],
                )?;
                let provider_turns = query_payloads(
                    conn,
                    "SELECT payload_json FROM orchestration_v2_projection_provider_turns WHERE thread_id = ?1 ORDER BY ordinal ASC",
                    [thread_id],
                )?;
                let runtime_requests = query_payloads(
                    conn,
                    "SELECT payload_json FROM orchestration_v2_projection_runtime_requests WHERE thread_id = ?1 ORDER BY created_at ASC",
                    [thread_id],
                )?;
                let messages = query_payloads(
                    conn,
                    "SELECT payload_json FROM orchestration_v2_projection_messages WHERE thread_id = ?1 ORDER BY created_at ASC, message_id ASC",
                    [thread_id],
                )?;
                let plans = query_payloads(
                    conn,
                    "SELECT payload_json FROM orchestration_v2_projection_plans WHERE thread_id = ?1",
                    [thread_id],
                )?;
                let turn_items = query_payloads(
                    conn,
                    "SELECT ti.payload_json \
                     FROM orchestration_v2_projection_turn_items ti \
                     LEFT JOIN orchestration_v2_turn_item_positions pos \
                       ON pos.thread_id = ti.thread_id AND pos.turn_item_id = ti.turn_item_id \
                     WHERE ti.thread_id = ?1 \
                     ORDER BY COALESCE(pos.ordinal, ti.ordinal) ASC, ti.turn_item_id ASC",
                    [thread_id],
                )?;
                let checkpoint_scopes = query_payloads(
                    conn,
                    "SELECT payload_json FROM orchestration_v2_projection_checkpoint_scopes WHERE thread_id = ?1 ORDER BY ordinal_within_parent ASC, scope_id ASC",
                    [thread_id],
                )?;
                let checkpoints = query_payloads(
                    conn,
                    "SELECT payload_json FROM orchestration_v2_projection_checkpoints WHERE thread_id = ?1 ORDER BY scope_id ASC, ordinal_within_scope ASC",
                    [thread_id],
                )?;
                let context_handoffs = query_payloads(
                    conn,
                    "SELECT payload_json FROM orchestration_v2_projection_context_handoffs WHERE thread_id = ?1",
                    [thread_id],
                )?;
                let context_transfers = query_payloads(
                    conn,
                    "SELECT payload_json FROM orchestration_v2_projection_context_transfers WHERE source_thread_id = ?1 OR target_thread_id = ?1",
                    [thread_id],
                )?;

                let visible_turn_items: Vec<Value> = turn_items
                    .iter()
                    .enumerate()
                    .map(|(idx, item)| {
                        let source_item_id = item.get("id").and_then(Value::as_str).unwrap_or("");
                        json!({
                            "position": idx,
                            "visibility": "local",
                            "sourceThreadId": thread_id,
                            "sourceItemId": source_item_id,
                            "item": item,
                        })
                    })
                    .collect();

                let updated_at = thread_val
                    .get("updatedAt")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();

                let projection = json!({
                    "thread": thread_val,
                    "runs": runs,
                    "attempts": attempts,
                    "nodes": nodes,
                    "subagents": subagents,
                    "providerSessions": provider_sessions,
                    "providerThreads": provider_threads,
                    "providerTurns": provider_turns,
                    "runtimeRequests": runtime_requests,
                    "messages": messages,
                    "plans": plans,
                    "turnItems": turn_items,
                    "checkpointScopes": checkpoint_scopes,
                    "checkpoints": checkpoints,
                    "contextHandoffs": context_handoffs,
                    "contextTransfers": context_transfers,
                    "visibleTurnItems": visible_turn_items,
                    "updatedAt": updated_at,
                });

                Ok(Some((seq, projection)))
            })
            .map_err(|e| thread_proj_error(thread_id, &e))?;

        out.ok_or_else(|| {
            RpcDispatchError::Fail(json!({
                "_tag": "OrchestrationV2GetThreadProjectionError",
                "threadId": thread_id,
                "message": "Thread not found",
                "cause": {
                    "_tag": "ProjectionStoreThreadNotFoundError",
                    "threadId": thread_id,
                },
            }))
        })
    }

    pub async fn get_turn_item(&self, input: &Value) -> Result<Value, RpcDispatchError> {
        let thread_id = input
            .get("threadId")
            .and_then(Value::as_str)
            .unwrap_or("");
        let item_id = input
            .get("itemId")
            .and_then(Value::as_str)
            .unwrap_or("");

        self.db
            .with_conn(|conn| {
                let item: Option<Value> = conn
                    .query_row(
                        "SELECT payload_json FROM orchestration_v2_projection_turn_items WHERE thread_id = ?1 AND turn_item_id = ?2 LIMIT 1",
                        [thread_id, item_id],
                        |r| r.get::<_, String>(0),
                    )
                    .ok()
                    .and_then(|s| serde_json::from_str(&s).ok());
                Ok(json!({ "item": item }))
            })
            .map_err(|e| thread_proj_error(thread_id, &e))
    }

    pub async fn get_native_child_work(&self, _input: &Value) -> Result<Value, RpcDispatchError> {
        Ok(json!({ "children": [] }))
    }

    pub async fn get_workflow_script(&self, input: &Value) -> Result<Value, RpcDispatchError> {
        let script_path = input
            .get("scriptPath")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        let candidate = Path::new(script_path);
        if !candidate.is_absolute() {
            return Err(workflow_script_error("invalid-path", script_path));
        }
        let Ok(root) = std::fs::canonicalize(&self.config.workflows_dir) else {
            return Err(workflow_script_error("root-unavailable", script_path));
        };
        let Ok(real) = std::fs::canonicalize(candidate) else {
            return Err(workflow_script_error("not-found", script_path));
        };
        if !is_within_root(&real, &root) {
            return Err(workflow_script_error("outside-root", script_path));
        }
        if real.extension().and_then(|e| e.to_str()) != Some("js") {
            return Err(workflow_script_error("not-js", script_path));
        }
        let Ok(meta) = std::fs::metadata(&real) else {
            return Err(workflow_script_error("not-found", script_path));
        };
        if !meta.is_file() {
            return Err(workflow_script_error("not-regular-file", script_path));
        }
        let bytes = std::fs::read(&real).map_err(|_| workflow_script_error("read-failed", script_path))?;
        let truncated = bytes.len() > WORKFLOW_SCRIPT_MAX_BYTES;
        let slice = if truncated {
            &bytes[..WORKFLOW_SCRIPT_MAX_BYTES]
        } else {
            &bytes[..]
        };
        let contents = String::from_utf8_lossy(slice).to_string();
        Ok(json!({
            "scriptPath": script_path,
            "contents": contents,
            "truncated": truncated,
        }))
    }

    pub async fn launch_thread(&self, input: &Value) -> Result<Value, RpcDispatchError> {
        let command_id = input
            .get("commandId")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let project_id = input
            .get("projectId")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let thread_id = input
            .get("threadId")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| Uuid::new_v4().to_string());

        let workspace_path = match input.get("workspaceStrategy") {
            Some(ws) if ws.get("type").and_then(Value::as_str) == Some("worktree") => {
                ws.get("worktreePath").and_then(Value::as_str).map(str::to_string)
            }
            Some(ws) if ws.get("type").and_then(Value::as_str) == Some("existing_worktree") => {
                ws.get("worktreePath").and_then(Value::as_str).map(str::to_string)
            }
            _ => None,
        };
        let branch = input
            .get("workspaceStrategy")
            .and_then(|ws| ws.get("branch").or_else(|| ws.get("baseRef")))
            .and_then(Value::as_str)
            .map(str::to_string);

        let mut create_cmd = json!({
            "type": "thread.create",
            "commandId": command_id,
            "threadId": thread_id,
            "projectId": project_id,
            "title": input.get("title").and_then(Value::as_str).unwrap_or("New thread"),
            "modelSelection": input.get("modelSelection").cloned().unwrap_or_else(|| json!({})),
            "runtimeMode": input.get("runtimeMode").and_then(Value::as_str).unwrap_or("full-access"),
            "interactionMode": input.get("interactionMode").and_then(Value::as_str).unwrap_or("default"),
            "branch": branch,
            "worktreePath": workspace_path,
        });
        if let Some(cs) = input.get("creationSource") {
            create_cmd["creationSource"] = cs.clone();
        }
        if let Some(grp) = input.get("group") {
            create_cmd["group"] = grp.clone();
        }
        if let Some(im) = input.get("initialMessage") {
            create_cmd["initialMessage"] = json!({
                "messageId": im.get("messageId").and_then(Value::as_str).map(str::to_string).unwrap_or_else(|| Uuid::new_v4().to_string()),
                "text": im.get("text").and_then(Value::as_str).unwrap_or(""),
                "attachments": im.get("attachments").cloned().unwrap_or_else(|| json!([])),
                "context": im.get("context").cloned().unwrap_or(Value::Null),
            });
        }

        let res = self.dispatch_command(&create_cmd).await.map_err(|e| {
            let msg = match e {
                RpcDispatchError::Fail(v) => v["message"].as_str().unwrap_or("Launch failed").to_string(),
                RpcDispatchError::Die(s) => s,
            };
            RpcDispatchError::Fail(json!({
                "_tag": "OrchestrationV2ThreadLaunchError",
                "commandId": command_id,
                "projectId": project_id,
                "message": msg,
            }))
        })?;
        let (_, projection) = self.load_thread_snapshot(&thread_id)?;

        Ok(json!({
            "threadId": thread_id,
            "projection": projection,
            "resumed": false,
            "sequence": res["sequence"],
        }))
    }

    pub async fn stop_workflow(&self, input: &Value) -> Result<(), RpcDispatchError> {
        Err(RpcDispatchError::Fail(json!({
            "_tag": "OrchestrationV2StopWorkflowError",
            "threadId": input.get("threadId").and_then(Value::as_str).unwrap_or(""),
            "subagentId": input.get("subagentId").and_then(Value::as_str).unwrap_or(""),
            "reason": "not-running",
        })))
    }

    pub async fn force_stop_thread(&self, input: &Value) -> Result<Value, RpcDispatchError> {
        let thread_id = input
            .get("threadId")
            .and_then(Value::as_str)
            .unwrap_or("");
        let stop_cmd = json!({
            "type": "thread.stop",
            "commandId": Uuid::new_v4().to_string(),
            "threadId": thread_id,
            "reason": "Stopped by user",
        });
        let _ = self.dispatch_command(&stop_cmd).await;
        Ok(json!({
            "outcome": "released",
            "sharedWithThreadIds": [],
        }))
    }

    pub async fn search_thread(&self, input: &Value) -> Result<Value, RpcDispatchError> {
        let thread_id = input
            .get("threadId")
            .and_then(Value::as_str)
            .unwrap_or("");
        let query = input
            .get("query")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_lowercase();
        let active_index = input
            .get("activeIndex")
            .and_then(Value::as_u64)
            .unwrap_or(0) as usize;

        let (seq, proj) = self
            .load_thread_snapshot(thread_id)
            .map_err(|_| RpcDispatchError::Fail(json!({ "_tag": "OrchestrationV2SearchThreadError", "cause": "Thread not found" })))?;

        let mut matches: Vec<(String, Option<String>, usize)> = Vec::new();
        let mut navigation: Vec<Value> = Vec::new();
        if !query.is_empty() {
            if let Some(items) = proj["visibleTurnItems"].as_array() {
                for row in items {
                    let entry_id = row["sourceItemId"].as_str().unwrap_or("");
                    let item = &row["item"];
                    let run_id = item.get("runId").and_then(Value::as_str).map(str::to_string);
                    let text = item
                        .get("text")
                        .or_else(|| item.get("title"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let lower = text.to_lowercase();
                    let count = lower.matches(&query).count();
                    if count > 0 {
                        let start_idx = matches.len();
                        for occ in 0..count {
                            matches.push((entry_id.to_string(), run_id.clone(), occ));
                        }
                        if navigation.len() < 17 {
                            navigation.push(json!({
                                "entryId": entry_id,
                                "runId": run_id,
                                "startIndex": start_idx,
                                "count": count,
                            }));
                        }
                    }
                }
            }
        }

        let total = matches.len();
        let clamped_idx = if total == 0 {
            0
        } else {
            active_index.min(total - 1)
        };
        let active_match = matches.get(clamped_idx).map(|(eid, rid, occ)| {
            json!({
                "entryId": eid,
                "runId": rid,
                "occurrence": occ,
            })
        });

        Ok(json!({
            "complete": true,
            "snapshotSequence": seq,
            "totalMatches": total,
            "activeIndex": clamped_idx,
            "match": active_match,
            "navigation": navigation,
        }))
    }

    pub async fn search_thread_stream(
        self: Arc<Self>,
        input: &Value,
        sender: Arc<StreamSender>,
    ) -> Result<(), RpcDispatchError> {
        let res = self.search_thread(input).await?;
        let _ = sender.send_chunk(res).await;
        Ok(())
    }

    pub async fn search_threads(&self, input: &Value) -> Result<Value, RpcDispatchError> {
        let raw_query = input
            .get("query")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        if raw_query.chars().count() < 2 {
            return Ok(json!({ "matches": [], "snapshotSequence": self.latest_sequence().unwrap_or(0) }));
        }
        let limit = input
            .get("limit")
            .and_then(Value::as_u64)
            .map(|n| n.clamp(1, 50) as usize)
            .unwrap_or(20);
        let titles_only = input
            .get("titlesOnly")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let project_filter: Option<HashSet<String>> = input
            .get("projectIds")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect());

        let fts_query = sanitize_fts5_query(raw_query);
        let lower_q = raw_query.to_lowercase();

        self.db
            .with_conn(|conn| {
                let seq: i64 = conn.query_row(
                    "SELECT COALESCE(MAX(sequence), 0) FROM orchestration_events WHERE application_event_version = 2",
                    [],
                    |r| r.get(0),
                )?;

                let mut matches: Vec<Value> = Vec::new();
                if !titles_only && !fts_query.is_empty() {
                    let sql = "SELECT m.thread_id, t.project_id, m.role, m.message_id, \
                               COALESCE(m.search_text, json_extract(m.payload_json, '$.text')) AS body, \
                               m.created_at \
                               FROM orchestration_v2_message_search s \
                               JOIN orchestration_v2_projection_messages m ON m.rowid = s.rowid \
                               JOIN orchestration_v2_projection_threads t ON t.thread_id = m.thread_id \
                               WHERE orchestration_v2_message_search MATCH ?1 \
                               AND t.deleted_at IS NULL AND t.archived_at IS NULL \
                               ORDER BY m.created_at DESC \
                               LIMIT ?2";
                    if let Ok(mut stmt) = conn.prepare(sql) {
                        if let Ok(rows) = stmt.query_map(rusqlite::params![&fts_query, (limit * 2) as i64], |r| {
                            Ok((
                                r.get::<_, String>(0)?,
                                r.get::<_, String>(1)?,
                                r.get::<_, String>(2)?,
                                r.get::<_, String>(3)?,
                                r.get::<_, Option<String>>(4)?,
                                r.get::<_, String>(5)?,
                            ))
                        }) {
                            let mut seen_threads = HashSet::new();
                            for (tid, pid, role, mid, body_opt, created_at) in rows.flatten() {
                                if let Some(ref pset) = project_filter {
                                    if !pset.contains(&pid) {
                                        continue;
                                    }
                                }
                                if !seen_threads.insert(tid.clone()) {
                                    continue;
                                }
                                let body = body_opt.unwrap_or_default();
                                let snippet = make_search_snippet(&body, &lower_q);
                                let src = if role == "user" { "user" } else { "assistant" };
                                matches.push(json!({
                                    "threadId": tid,
                                    "projectId": pid,
                                    "source": src,
                                    "snippet": snippet,
                                    "messageCreatedAt": created_at,
                                    "quality": 1.0,
                                    "hits": 1,
                                    "messageId": mid,
                                }));
                                if matches.len() >= limit {
                                    break;
                                }
                            }
                        }
                    }
                }

                Ok(json!({
                    "matches": matches,
                    "snapshotSequence": seq,
                }))
            })
            .map_err(|e| {
                RpcDispatchError::Fail(json!({
                    "_tag": "OrchestrationSearchThreadsError",
                    "message": format!("Thread search failed: {e}"),
                }))
            })
    }

    pub async fn subscribe_shell(
        self: Arc<Self>,
        input: &Value,
        sender: Arc<StreamSender>,
    ) -> Result<(), RpcDispatchError> {
        // Subscribe before reading snapshot so no concurrent mutation is missed.
        let mut rx = self.shell_tx.subscribe();
        let after_seq = input.get("afterSequence").and_then(Value::as_i64);
        let http_fallback = input
            .get("httpSnapshotFallback")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let omit_idle_subagents = input
            .get("omitIdleSubagents")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let omit_older_settled = input
            .get("omitOlderSettled")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let request_completion = input
            .get("requestCompletionMarker")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let head = self.latest_sequence().unwrap_or(0);
        let mut need_snapshot = after_seq.is_none();

        if let Some(after) = after_seq {
            if after == head {
                if request_completion
                    && sender
                        .send_chunk(json!({ "kind": "synchronized", "throughSequence": head }))
                        .await
                        .is_err()
                {
                    return Ok(());
                }
            } else if after >= 0 && after < head && (head - after) <= SHELL_REPLAY_MAX_GAP {
                let changed: Vec<(String, String, i64, String)> = self
                    .db
                    .with_conn(|conn| {
                        let mut stmt = conn.prepare(
                            "SELECT e1.aggregate_kind, e1.stream_id, e1.sequence, e1.event_type \
                             FROM orchestration_events e1 \
                             JOIN ( \
                               SELECT aggregate_kind, stream_id, MAX(sequence) AS max_seq \
                               FROM orchestration_events \
                               WHERE application_event_version = 2 AND sequence > ?1 AND sequence <= ?2 \
                               GROUP BY aggregate_kind, stream_id \
                             ) m ON e1.sequence = m.max_seq \
                             ORDER BY e1.sequence ASC",
                        )?;
                        let rows = stmt
                            .query_map(rusqlite::params![after, head], |r| {
                                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                            })?
                            .collect::<Result<Vec<_>, _>>()?;
                        Ok(rows)
                    })
                    .unwrap_or_default();

                let project_shells = self.projects.list_shells().await.unwrap_or_default();
                for (kind, stream_id, seq, ev_type) in changed {
                    let frame = match kind.as_str() {
                        "project" => {
                            if ev_type == "project.deleted" {
                                Some(json!({
                                    "kind": "project.removed",
                                    "sequence": seq,
                                    "projectId": stream_id,
                                }))
                            } else {
                                project_shells
                                    .iter()
                                    .find(|p| p.get("id").and_then(Value::as_str) == Some(&stream_id))
                                    .map(|proj| {
                                        json!({
                                            "kind": "project.updated",
                                            "sequence": seq,
                                            "project": proj,
                                        })
                                    })
                            }
                        }
                        "thread" => {
                            if ev_type == "thread.deleted" {
                                Some(json!({
                                    "kind": "thread.removed",
                                    "sequence": seq,
                                    "location": "active",
                                    "threadId": stream_id,
                                }))
                            } else {
                                self.db
                                    .with_conn(|conn| load_single_thread_shell_sync(conn, &stream_id))
                                    .ok()
                                    .flatten()
                                    .filter(|row| !omit_idle_subagents || !is_idle_subagent_shell(row))
                                    .map(|row| {
                                        let loc = if row.get("archivedAt").is_some_and(|v| !v.is_null()) {
                                            "archive"
                                        } else {
                                            "active"
                                        };
                                        json!({
                                            "kind": "thread.updated",
                                            "sequence": seq,
                                            "location": loc,
                                            "thread": row,
                                        })
                                    })
                            }
                        }
                        _ => None,
                    };
                    if let Some(f) = frame {
                        if sender.send_chunk(f).await.is_err() {
                            return Ok(());
                        }
                    }
                }
                if request_completion
                    && sender
                        .send_chunk(json!({ "kind": "synchronized", "throughSequence": head }))
                        .await
                        .is_err()
                {
                    return Ok(());
                }
            } else if http_fallback {
                let _ = sender.send_chunk(json!({ "kind": "snapshot-required" })).await;
                return Ok(());
            } else {
                need_snapshot = true;
            }
        }

        if need_snapshot {
            let snap = self
                .get_shell_snapshot(omit_idle_subagents, omit_older_settled)
                .await?;
            let snap_seq = snap["snapshotSequence"].as_i64().unwrap_or(head);
            if sender
                .send_chunk(json!({
                    "kind": "snapshot",
                    "snapshot": {
                        "schemaVersion": snap["schemaVersion"],
                        "snapshotSequence": snap["snapshotSequence"],
                        "projects": snap["projects"],
                        "threads": snap["threads"],
                        "archivedThreads": snap["archivedThreads"],
                    },
                }))
                .await
                .is_err()
            {
                return Ok(());
            }
            if request_completion
                && sender
                    .send_chunk(json!({ "kind": "synchronized", "throughSequence": snap_seq }))
                    .await
                    .is_err()
            {
                return Ok(());
            }
        }

        loop {
            match rx.recv().await {
                Ok(ev) => {
                    if sender.send_chunk(ev).await.is_err() {
                        break;
                    }
                }
                Err(broadcast::error::RecvError::Lagged(_)) => {
                    let snap = self
                        .get_shell_snapshot(omit_idle_subagents, omit_older_settled)
                        .await?;
                    if sender
                        .send_chunk(json!({
                            "kind": "snapshot",
                            "snapshot": {
                                "schemaVersion": snap["schemaVersion"],
                                "snapshotSequence": snap["snapshotSequence"],
                                "projects": snap["projects"],
                                "threads": snap["threads"],
                                "archivedThreads": snap["archivedThreads"],
                            },
                        }))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                Err(broadcast::error::RecvError::Closed) => break,
            }
        }
        Ok(())
    }

    pub async fn subscribe_thread(
        self: Arc<Self>,
        input: &Value,
        sender: Arc<StreamSender>,
    ) -> Result<(), RpcDispatchError> {
        let thread_id = input
            .get("threadId")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| thread_proj_error("", "threadId is required"))?
            .to_string();
        let after_seq = input.get("afterSequence").and_then(Value::as_i64);
        let accept_bounded = input
            .get("acceptBoundedSnapshot")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let request_completion = input
            .get("requestCompletionMarker")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let mut rx = self.thread_tx.subscribe();
        let (seq, _) = self.load_thread_snapshot(&thread_id)?;

        if after_seq != Some(seq) {
            let mut snap_msg = if accept_bounded {
                self.load_thread_bounded_snapshot(&thread_id)?
            } else {
                self.load_thread_detail_snapshot(&thread_id)?
            };
            if let Some(m) = snap_msg.as_object_mut() {
                m.insert("kind".into(), json!("snapshot"));
            }
            if sender.send_chunk(snap_msg).await.is_err() {
                return Ok(());
            }
        }
        if request_completion {
            if sender
                .send_chunk(json!({ "kind": "synchronized" }))
                .await
                .is_err()
            {
                return Ok(());
            }
        }

        loop {
            match rx.recv().await {
                Ok((tid, ev)) if tid == thread_id => {
                    if sender.send_chunk(ev).await.is_err() {
                        break;
                    }
                }
                Ok(_) => {}
                Err(broadcast::error::RecvError::Lagged(_)) => {
                    let mut snap = if accept_bounded {
                        self.load_thread_bounded_snapshot(&thread_id)?
                    } else {
                        self.load_thread_detail_snapshot(&thread_id)?
                    };
                    if let Some(m) = snap.as_object_mut() {
                        m.insert("kind".into(), json!("snapshot"));
                    }
                    if sender.send_chunk(snap).await.is_err() {
                        break;
                    }
                }
                Err(broadcast::error::RecvError::Closed) => break,
            }
        }
        Ok(())
    }

    pub async fn subscribe_command_output(
        self: Arc<Self>,
        input: &Value,
        sender: Arc<StreamSender>,
    ) -> Result<(), RpcDispatchError> {
        let item_id = input
            .get("itemId")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let mut rx = self.command_output_tx.subscribe();
        loop {
            match rx.recv().await {
                Ok((id, frame)) if id == item_id => {
                    if sender.send_chunk(frame).await.is_err() {
                        break;
                    }
                }
                Ok(_) => {}
                Err(broadcast::error::RecvError::Lagged(_)) => {}
                Err(broadcast::error::RecvError::Closed) => break,
            }
        }
        Ok(())
    }

    pub async fn subscribe_prompt_suggestion(
        self: Arc<Self>,
        input: &Value,
        sender: Arc<StreamSender>,
    ) -> Result<(), RpcDispatchError> {
        let thread_id = input
            .get("threadId")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let mut rx = self.prompt_suggestion_tx.subscribe();
        if sender.send_chunk(Value::Null).await.is_err() {
            return Ok(());
        }
        loop {
            match rx.recv().await {
                Ok((tid, val)) if tid == thread_id => {
                    if sender.send_chunk(val).await.is_err() {
                        break;
                    }
                }
                Ok(_) => {}
                Err(broadcast::error::RecvError::Lagged(_)) => {}
                Err(broadcast::error::RecvError::Closed) => break,
            }
        }
        Ok(())
    }
}

pub enum HttpOrRpcError {
    InvalidCursor,
    Rpc(RpcDispatchError),
}

impl HttpOrRpcError {
    fn from_rpc(r: RpcDispatchError) -> Self {
        Self::Rpc(r)
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct CursorPayload {
    v: i64,
    seq: i64,
    st: String,
    si: String,
    p: i64,
}

fn encode_history_cursor(seq: i64, source_thread_id: &str, source_item_id: &str, pos: i64) -> String {
    let payload = CursorPayload {
        v: 1,
        seq,
        st: source_thread_id.to_string(),
        si: source_item_id.to_string(),
        p: pos,
    };
    let json = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".into());
    URL_SAFE_NO_PAD.encode(json.as_bytes())
}

fn decode_history_cursor(raw: &str) -> Option<CursorPayload> {
    if raw.is_empty() || raw.len() > 4096 {
        return None;
    }
    let decoded = URL_SAFE_NO_PAD.decode(raw.as_bytes()).ok()?;
    let payload: CursorPayload = serde_json::from_slice(&decoded).ok()?;
    if payload.v != 1 || payload.st.is_empty() || payload.p < 0 || payload.seq < 0 {
        return None;
    }
    Some(payload)
}

struct CmdErr {
    msg: String,
    detail: Option<String>,
}

enum TxCommandResult {
    Err(CmdErr),
    Ok {
        sequence: i64,
        thread_id: String,
        location: &'static str,
        removed: bool,
        shell_row: Option<Value>,
        emitted_events: Vec<Value>,
    },
}

fn err_res(msg: &str) -> TxCommandResult {
    TxCommandResult::Err(CmdErr {
        msg: msg.to_string(),
        detail: None,
    })
}

fn execute_command_tx(
    tx: &rusqlite::Transaction<'_>,
    input: &Value,
) -> Result<TxCommandResult, rusqlite::Error> {
    let command_id = input.get("commandId").and_then(Value::as_str).unwrap_or("");
    let command_type = input.get("type").and_then(Value::as_str).unwrap_or("");

    // Idempotency check in unified orchestration_command_receipts
    if let Ok((existing_seq, status, err_str)) = tx.query_row(
        "SELECT result_sequence, status, error FROM orchestration_command_receipts WHERE command_id = ?1 LIMIT 1",
        [command_id],
        |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, Option<String>>(2)?)),
    ) {
        if status == "accepted" {
            return Ok(TxCommandResult::Ok {
                sequence: existing_seq,
                thread_id: input
                    .get("threadId")
                    .or_else(|| input.get("sourceThreadId"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                location: "active",
                removed: false,
                shell_row: None,
                emitted_events: vec![],
            });
        } else {
            return Ok(TxCommandResult::Err(CmdErr {
                msg: err_str.unwrap_or_else(|| "Command rejected".into()),
                detail: None,
            }));
        }
    }

    let now = now_iso();
    let thread_id = input
        .get("threadId")
        .or_else(|| input.get("targetThreadId"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();

    if command_type == "thread.create" {
        let project_id = input.get("projectId").and_then(Value::as_str).unwrap_or("");
        let proj_exists: bool = tx
            .query_row(
                "SELECT 1 FROM projection_projects WHERE project_id = ?1 AND deleted_at IS NULL LIMIT 1",
                [project_id],
                |_| Ok(true),
            )
            .unwrap_or(false);
        if !proj_exists {
            return Ok(err_res("Project not found"));
        }
        let already_exists: bool = tx
            .query_row(
                "SELECT 1 FROM orchestration_v2_projection_threads WHERE thread_id = ?1 LIMIT 1",
                [&thread_id],
                |_| Ok(true),
            )
            .unwrap_or(false);
        if already_exists {
            return Ok(err_res("Thread already exists"));
        }

        let title = input.get("title").and_then(Value::as_str).unwrap_or("New thread");
        let model_selection = input
            .get("modelSelection")
            .cloned()
            .unwrap_or_else(|| json!({ "provider": "codex", "model": "gpt-5.4" }));
        let provider_str = model_selection
            .get("provider")
            .and_then(Value::as_str)
            .unwrap_or("codex")
            .to_string();
        let provider_instance_id = model_selection
            .get("instanceId")
            .and_then(Value::as_str)
            .unwrap_or(&provider_str)
            .to_string();
        let runtime_mode = input
            .get("runtimeMode")
            .and_then(Value::as_str)
            .unwrap_or("full-access");
        let interaction_mode = input
            .get("interactionMode")
            .and_then(Value::as_str)
            .unwrap_or("default");
        let branch = input.get("branch").cloned().unwrap_or(Value::Null);
        let worktree_path = input.get("worktreePath").cloned().unwrap_or(Value::Null);
        let created_by = input
            .get("createdBy")
            .and_then(Value::as_str)
            .unwrap_or("user");
        let creation_source = input
            .get("creationSource")
            .and_then(Value::as_str)
            .unwrap_or("web");

        let mut thread_obj = json!({
            "createdBy": created_by,
            "creationSource": creation_source,
            "id": thread_id,
            "projectId": project_id,
            "title": title,
            "providerInstanceId": provider_instance_id,
            "modelSelection": model_selection,
            "runtimeMode": runtime_mode,
            "interactionMode": interaction_mode,
            "branch": branch,
            "worktreePath": worktree_path,
            "activeProviderThreadId": Value::Null,
            "lineage": {
                "parentThreadId": Value::Null,
                "relationshipToParent": Value::Null,
                "rootThreadId": thread_id,
            },
            "forkedFrom": Value::Null,
            "createdAt": now,
            "updatedAt": now,
            "archivedAt": Value::Null,
            "settledOverride": Value::Null,
            "settledAt": Value::Null,
            "lastVisitedAt": Value::Null,
            "deletedAt": Value::Null,
        });
        if let Some(grp) = input.get("group") {
            if !grp.is_null() {
                thread_obj["group"] = grp.clone();
            }
        }
        if let Some(ov) = input.get("toolOverrides") {
            thread_obj["toolOverrides"] = ov.clone();
        }
        if input.get("titleRenamed").and_then(Value::as_bool) == Some(true) {
            thread_obj["titleRenamed"] = json!(true);
        }

        upsert_thread_projection_tx(tx, &thread_obj)?;
        let (mut last_seq, first_ev) = append_thread_event_tx(
            tx,
            &thread_id,
            "thread.created",
            &now,
            command_id,
            &thread_obj,
        )?;
        let mut emitted = vec![first_ev];

        if let Some(im) = input.get("initialMessage").and_then(Value::as_object) {
            let msg_id = im
                .get("messageId")
                .and_then(Value::as_str)
                .map(str::to_string)
                .unwrap_or_else(|| Uuid::new_v4().to_string());
            let text = im.get("text").and_then(Value::as_str).unwrap_or("");
            let attachments = im
                .get("attachments")
                .cloned()
                .unwrap_or_else(|| json!([]));
            let (s, evs) = record_user_message_and_run_tx(
                tx,
                &thread_obj,
                &msg_id,
                text,
                attachments,
                &now,
                command_id,
                im.get("context").cloned(),
            )?;
            last_seq = s;
            emitted.extend(evs);
        }

        insert_receipt_tx(tx, command_id, "thread", &thread_id, command_type, &now, last_seq)?;
        let shell_row = load_single_thread_shell_sync(tx, &thread_id)?;

        return Ok(TxCommandResult::Ok {
            sequence: last_seq,
            thread_id,
            location: "active",
            removed: false,
            shell_row,
            emitted_events: emitted,
        });
    }

    // All other commands require an existing thread
    let existing_json: Option<String> = tx
        .query_row(
            "SELECT payload_json FROM orchestration_v2_projection_threads WHERE thread_id = ?1 LIMIT 1",
            [&thread_id],
            |r| r.get(0),
        )
        .ok();
    let Some(existing_str) = existing_json else {
        return Ok(err_res("Thread not found"));
    };
    let mut thread_obj: Value = serde_json::from_str(&existing_str).unwrap_or(Value::Null);
    if thread_obj["deletedAt"].is_string() {
        return Ok(err_res("Thread has been deleted"));
    }
    let was_archived = thread_obj["archivedAt"].is_string();

    let mut emitted = Vec::new();
    let mut removed = false;
    let last_seq;

    match command_type {
        "thread.archive" => {
            thread_obj["archivedAt"] = json!(now);
            thread_obj["updatedAt"] = json!(now);
            upsert_thread_projection_tx(tx, &thread_obj)?;
            let (s, ev) = append_thread_event_tx(tx, &thread_id, "thread.archived", &now, command_id, &thread_obj)?;
            last_seq = s;
            emitted.push(ev);
        }
        "thread.unarchive" => {
            thread_obj["archivedAt"] = Value::Null;
            thread_obj["updatedAt"] = json!(now);
            upsert_thread_projection_tx(tx, &thread_obj)?;
            let (s, ev) = append_thread_event_tx(tx, &thread_id, "thread.unarchived", &now, command_id, &thread_obj)?;
            last_seq = s;
            emitted.push(ev);
        }
        "thread.delete" => {
            let only_if_unused = input
                .get("onlyIfUnused")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if only_if_unused {
                let run_cnt: i64 = tx.query_row(
                    "SELECT COUNT(*) FROM orchestration_v2_projection_runs WHERE thread_id = ?1",
                    [&thread_id],
                    |r| r.get(0),
                )?;
                let msg_cnt: i64 = tx.query_row(
                    "SELECT COUNT(*) FROM orchestration_v2_projection_messages WHERE thread_id = ?1",
                    [&thread_id],
                    |r| r.get(0),
                )?;
                if run_cnt > 0 || msg_cnt > 0 {
                    let head: i64 = tx.query_row(
                        "SELECT COALESCE(MAX(sequence), 0) FROM orchestration_events WHERE application_event_version = 2",
                        [],
                        |r| r.get(0),
                    )?;
                    insert_receipt_tx(tx, command_id, "thread", &thread_id, command_type, &now, head)?;
                    return Ok(TxCommandResult::Ok {
                        sequence: head,
                        thread_id,
                        location: if was_archived { "archive" } else { "active" },
                        removed: false,
                        shell_row: None,
                        emitted_events: vec![],
                    });
                }
            }
            thread_obj["deletedAt"] = json!(now);
            thread_obj["updatedAt"] = json!(now);
            upsert_thread_projection_tx(tx, &thread_obj)?;
            let (s, ev) = append_thread_event_tx(tx, &thread_id, "thread.deleted", &now, command_id, &thread_obj)?;
            last_seq = s;
            emitted.push(ev);
            removed = true;
        }
        "thread.settle" | "thread.auto-settle" => {
            let sat = input
                .get("settledAt")
                .and_then(Value::as_str)
                .unwrap_or(&now)
                .to_string();
            thread_obj["settledOverride"] = json!("settled");
            thread_obj["settledAt"] = json!(sat);
            thread_obj["updatedAt"] = json!(now);
            upsert_thread_projection_tx(tx, &thread_obj)?;
            let (s, ev) = append_thread_event_tx(tx, &thread_id, "thread.settled", &now, command_id, &thread_obj)?;
            last_seq = s;
            emitted.push(ev);
        }
        "thread.unsettle" => {
            thread_obj["settledOverride"] = json!("active");
            thread_obj["settledAt"] = Value::Null;
            let restore = input
                .get("restoreUnsettledAt")
                .and_then(Value::as_str)
                .unwrap_or(&now);
            thread_obj["unsettledAt"] = json!(restore);
            thread_obj["updatedAt"] = json!(now);
            upsert_thread_projection_tx(tx, &thread_obj)?;
            let (s, ev) = append_thread_event_tx(tx, &thread_id, "thread.unsettled", &now, command_id, &thread_obj)?;
            last_seq = s;
            emitted.push(ev);
        }
        "thread.snooze" => {
            let until = input.get("snoozedUntil").cloned().unwrap_or(Value::Null);
            thread_obj["snoozedUntil"] = until;
            thread_obj["snoozedAt"] = json!(now);
            thread_obj["updatedAt"] = json!(now);
            upsert_thread_projection_tx(tx, &thread_obj)?;
            let (s, ev) = append_thread_event_tx(tx, &thread_id, "thread.snoozed", &now, command_id, &thread_obj)?;
            last_seq = s;
            emitted.push(ev);
        }
        "thread.unsnooze" => {
            thread_obj["snoozedUntil"] = Value::Null;
            thread_obj["snoozedAt"] = Value::Null;
            thread_obj["updatedAt"] = json!(now);
            upsert_thread_projection_tx(tx, &thread_obj)?;
            let (s, ev) = append_thread_event_tx(tx, &thread_id, "thread.unsnoozed", &now, command_id, &thread_obj)?;
            last_seq = s;
            emitted.push(ev);
        }
        "thread.auto-settle.set" => {
            let enabled = input.get("enabled").and_then(Value::as_bool).unwrap_or(true);
            thread_obj["autoSettleDisabledAt"] = if enabled { Value::Null } else { json!(now) };
            thread_obj["updatedAt"] = json!(now);
            upsert_thread_projection_tx(tx, &thread_obj)?;
            let (s, ev) = append_thread_event_tx(tx, &thread_id, "thread.auto-settle-set", &now, command_id, &thread_obj)?;
            last_seq = s;
            emitted.push(ev);
        }
        "thread.pin" => {
            thread_obj["pinnedAt"] = json!(now);
            if let Some(ok) = input.get("orderKey") {
                thread_obj["pinOrderKey"] = ok.clone();
            }
            thread_obj["updatedAt"] = json!(now);
            upsert_thread_projection_tx(tx, &thread_obj)?;
            let (s, ev) = append_thread_event_tx(tx, &thread_id, "thread.pinned", &now, command_id, &thread_obj)?;
            last_seq = s;
            emitted.push(ev);
        }
        "thread.unpin" => {
            thread_obj["pinnedAt"] = Value::Null;
            thread_obj["pinOrderKey"] = Value::Null;
            thread_obj["updatedAt"] = json!(now);
            upsert_thread_projection_tx(tx, &thread_obj)?;
            let (s, ev) = append_thread_event_tx(tx, &thread_id, "thread.unpinned", &now, command_id, &thread_obj)?;
            last_seq = s;
            emitted.push(ev);
        }
        "thread.pin.reorder" => {
            thread_obj["pinOrderKey"] = input.get("orderKey").cloned().unwrap_or(Value::Null);
            thread_obj["updatedAt"] = json!(now);
            upsert_thread_projection_tx(tx, &thread_obj)?;
            let (s, ev) = append_thread_event_tx(tx, &thread_id, "thread.pin-reordered", &now, command_id, &thread_obj)?;
            last_seq = s;
            emitted.push(ev);
        }
        "thread.active.reorder" => {
            thread_obj["activeOrderKey"] = input.get("orderKey").cloned().unwrap_or(Value::Null);
            thread_obj["activeOrderAt"] = json!(now);
            thread_obj["updatedAt"] = json!(now);
            upsert_thread_projection_tx(tx, &thread_obj)?;
            let (s, ev) = append_thread_event_tx(tx, &thread_id, "thread.active-reordered", &now, command_id, &thread_obj)?;
            last_seq = s;
            emitted.push(ev);
        }
        "thread.tag.set" => {
            let tag = input.get("tag").cloned().unwrap_or(Value::Null);
            let tagged = input.get("tagged").and_then(Value::as_bool).unwrap_or(true);
            let mut tags = thread_obj
                .get("tags")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            if tagged {
                if !tags.contains(&tag) {
                    tags.push(tag);
                }
            } else {
                tags.retain(|t| t != &tag);
            }
            thread_obj["tags"] = Value::Array(tags);
            thread_obj["updatedAt"] = json!(now);
            upsert_thread_projection_tx(tx, &thread_obj)?;
            let (s, ev) = append_thread_event_tx(tx, &thread_id, "thread.tags-updated", &now, command_id, &thread_obj)?;
            last_seq = s;
            emitted.push(ev);
        }
        "thread.group.set" => {
            thread_obj["group"] = input.get("group").cloned().unwrap_or(Value::Null);
            thread_obj["updatedAt"] = json!(now);
            upsert_thread_projection_tx(tx, &thread_obj)?;
            let (s, ev) = append_thread_event_tx(tx, &thread_id, "thread.metadata-updated", &now, command_id, &thread_obj)?;
            last_seq = s;
            emitted.push(ev);
        }
        "thread.tool-overrides.set" => {
            thread_obj["toolOverrides"] = input.get("toolOverrides").cloned().unwrap_or_else(|| json!({}));
            thread_obj["updatedAt"] = json!(now);
            upsert_thread_projection_tx(tx, &thread_obj)?;
            let (s, ev) = append_thread_event_tx(tx, &thread_id, "thread.tool-overrides-updated", &now, command_id, &thread_obj)?;
            last_seq = s;
            emitted.push(ev);
        }
        "thread.visit" => {
            let visited_at = input
                .get("visitedAt")
                .and_then(Value::as_str)
                .unwrap_or(&now)
                .to_string();
            thread_obj["lastVisitedAt"] = json!(visited_at);
            upsert_thread_projection_tx(tx, &thread_obj)?;
            let visit_payload = json!({
                "lastVisitedAt": visited_at,
            });
            let (s, ev) = append_thread_event_tx(tx, &thread_id, "thread.visit-recorded", &now, command_id, &visit_payload)?;
            last_seq = s;
            emitted.push(ev);
        }
        "thread.mark-unread" => {
            thread_obj["lastVisitedAt"] = Value::Null;
            thread_obj["updatedAt"] = json!(now);
            upsert_thread_projection_tx(tx, &thread_obj)?;
            let (s, ev) = append_thread_event_tx(tx, &thread_id, "thread.marked-unread", &now, command_id, &thread_obj)?;
            last_seq = s;
            emitted.push(ev);
        }
        "thread.metadata.update" => {
            if let Some(t) = input.get("title").and_then(Value::as_str) {
                thread_obj["title"] = json!(t);
                thread_obj["titleRenamed"] = json!(true);
            }
            if let Some(b) = input.get("branch") {
                thread_obj["branch"] = b.clone();
            }
            if let Some(wt) = input.get("worktreePath") {
                thread_obj["worktreePath"] = wt.clone();
            }
            if let Some(pr) = input.get("linkedPullRequest") {
                thread_obj["linkedPullRequest"] = pr.clone();
            }
            thread_obj["updatedAt"] = json!(now);
            upsert_thread_projection_tx(tx, &thread_obj)?;
            let (s, ev) = append_thread_event_tx(tx, &thread_id, "thread.metadata-updated", &now, command_id, &thread_obj)?;
            last_seq = s;
            emitted.push(ev);
        }
        "thread.runtime-mode.set" => {
            if let Some(rm) = input.get("runtimeMode").and_then(Value::as_str) {
                thread_obj["runtimeMode"] = json!(rm);
            }
            thread_obj["updatedAt"] = json!(now);
            upsert_thread_projection_tx(tx, &thread_obj)?;
            let (s, ev) = append_thread_event_tx(tx, &thread_id, "thread.runtime-mode-updated", &now, command_id, &thread_obj)?;
            last_seq = s;
            emitted.push(ev);
        }
        "thread.interaction-mode.set" => {
            if let Some(im) = input.get("interactionMode").and_then(Value::as_str) {
                thread_obj["interactionMode"] = json!(im);
            }
            thread_obj["updatedAt"] = json!(now);
            upsert_thread_projection_tx(tx, &thread_obj)?;
            let (s, ev) = append_thread_event_tx(tx, &thread_id, "thread.interaction-mode-updated", &now, command_id, &thread_obj)?;
            last_seq = s;
            emitted.push(ev);
        }
        "thread.model-selection.set" => {
            if let Some(ms) = input.get("modelSelection") {
                thread_obj["modelSelection"] = ms.clone();
                if let Some(inst) = ms.get("instanceId").and_then(Value::as_str) {
                    thread_obj["providerInstanceId"] = json!(inst);
                }
            }
            thread_obj["updatedAt"] = json!(now);
            upsert_thread_projection_tx(tx, &thread_obj)?;
            let (s, ev) = append_thread_event_tx(tx, &thread_id, "thread.model-selection-updated", &now, command_id, &thread_obj)?;
            last_seq = s;
            emitted.push(ev);
        }
        "thread.pull-request.link" | "thread.pull-request.unlink" | "thread.pull-request-link.sync"
        | "thread.pull-request.watch" | "thread.pull-request.sync" => {
            thread_obj["updatedAt"] = json!(now);
            upsert_thread_projection_tx(tx, &thread_obj)?;
            let (s, ev) = append_thread_event_tx(tx, &thread_id, "thread.pull-request-synced", &now, command_id, &thread_obj)?;
            last_seq = s;
            emitted.push(ev);
        }
        "thread.issue.link" | "thread.issue.unlink" => {
            thread_obj["updatedAt"] = json!(now);
            upsert_thread_projection_tx(tx, &thread_obj)?;
            let (s, ev) = append_thread_event_tx(tx, &thread_id, "thread.issue-synced", &now, command_id, &thread_obj)?;
            last_seq = s;
            emitted.push(ev);
        }
        "message.dispatch" => {
            let msg_id = input
                .get("messageId")
                .and_then(Value::as_str)
                .map(str::to_string)
                .unwrap_or_else(|| Uuid::new_v4().to_string());
            let text = input.get("text").and_then(Value::as_str).unwrap_or("");
            let attachments = input
                .get("attachments")
                .cloned()
                .unwrap_or_else(|| json!([]));
            thread_obj["updatedAt"] = json!(now);
            upsert_thread_projection_tx(tx, &thread_obj)?;
            let (s, evs) = record_user_message_and_run_tx(
                tx,
                &thread_obj,
                &msg_id,
                text,
                attachments,
                &now,
                command_id,
                input.get("context").cloned(),
            )?;
            last_seq = s;
            emitted.extend(evs);
        }
        "thread.stop" | "run.interrupt" => {
            let rid_filter = input.get("runId").and_then(Value::as_str);
            let mut active_runs = Vec::new();
            let mut stmt = tx.prepare(
                "SELECT run_id, payload_json FROM orchestration_v2_projection_runs \
                 WHERE thread_id = ?1 AND status IN ('preparing', 'queued', 'starting', 'running', 'waiting')",
            )?;
            let rows = stmt.query_map([&thread_id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
            for (rid, pjson) in rows.flatten() {
                if rid_filter.is_none() || rid_filter == Some(rid.as_str()) {
                    active_runs.push((rid, pjson));
                }
            }
            drop(stmt);

            let mut s_acc = tx.query_row(
                "SELECT COALESCE(MAX(sequence), 0) FROM orchestration_events WHERE application_event_version = 2",
                [],
                |r| r.get::<_, i64>(0),
            )?;
            for (rid, pjson) in active_runs {
                let mut rval: Value = serde_json::from_str(&pjson).unwrap_or(Value::Null);
                rval["status"] = json!("interrupted");
                rval["completedAt"] = json!(now);
                let rstr = serde_json::to_string(&rval).unwrap_or_else(|_| "{}".into());
                tx.execute(
                    "UPDATE orchestration_v2_projection_runs SET status = 'interrupted', completed_at = ?1, payload_json = ?2 WHERE run_id = ?3",
                    rusqlite::params![&now, &rstr, &rid],
                )?;
                let (s, ev) = append_thread_event_tx(tx, &thread_id, "run.updated", &now, command_id, &rval)?;
                s_acc = s;
                emitted.push(ev);
            }
            if emitted.is_empty() {
                thread_obj["updatedAt"] = json!(now);
                upsert_thread_projection_tx(tx, &thread_obj)?;
                let (s, ev) = append_thread_event_tx(tx, &thread_id, "thread.metadata-updated", &now, command_id, &thread_obj)?;
                s_acc = s;
                emitted.push(ev);
            }
            last_seq = s_acc;
        }
        "queued-run.cancel" => {
            if let Some(rid) = input.get("runId").and_then(Value::as_str) {
                if let Ok(pjson) = tx.query_row(
                    "SELECT payload_json FROM orchestration_v2_projection_runs WHERE run_id = ?1",
                    [rid],
                    |r| r.get::<_, String>(0),
                ) {
                    let mut rval: Value = serde_json::from_str(&pjson).unwrap_or(Value::Null);
                    rval["status"] = json!("cancelled");
                    rval["completedAt"] = json!(now);
                    let rstr = serde_json::to_string(&rval).unwrap_or_else(|_| "{}".into());
                    tx.execute(
                        "UPDATE orchestration_v2_projection_runs SET status = 'cancelled', completed_at = ?1, payload_json = ?2 WHERE run_id = ?3",
                        rusqlite::params![&now, &rstr, rid],
                    )?;
                    let (s, ev) = append_thread_event_tx(tx, &thread_id, "run.updated", &now, command_id, &rval)?;
                    last_seq = s;
                    emitted.push(ev);
                } else {
                    last_seq = current_seq_tx(tx)?;
                }
            } else {
                last_seq = current_seq_tx(tx)?;
            }
        }
        _ => {
            // Other orchestration commands update timestamp and record an event so stream listeners stay consistent.
            thread_obj["updatedAt"] = json!(now);
            upsert_thread_projection_tx(tx, &thread_obj)?;
            let (s, ev) = append_thread_event_tx(
                tx,
                &thread_id,
                "thread.metadata-updated",
                &now,
                command_id,
                &thread_obj,
            )?;
            last_seq = s;
            emitted.push(ev);
        }
    }

    insert_receipt_tx(tx, command_id, "thread", &thread_id, command_type, &now, last_seq)?;
    let shell_row = if removed {
        None
    } else {
        load_single_thread_shell_sync(tx, &thread_id)?
    };
    let loc = if thread_obj["archivedAt"].is_string() {
        "archive"
    } else {
        "active"
    };

    Ok(TxCommandResult::Ok {
        sequence: last_seq,
        thread_id,
        location: loc,
        removed,
        shell_row,
        emitted_events: emitted,
    })
}

fn current_seq_tx(tx: &rusqlite::Connection) -> Result<i64, rusqlite::Error> {
    tx.query_row(
        "SELECT COALESCE(MAX(sequence), 0) FROM orchestration_events WHERE application_event_version = 2",
        [],
        |r| r.get(0),
    )
}

fn upsert_thread_projection_tx(
    tx: &rusqlite::Transaction<'_>,
    thread_obj: &Value,
) -> Result<(), rusqlite::Error> {
    let tid = thread_obj["id"].as_str().unwrap_or("");
    let pid = thread_obj["projectId"].as_str().unwrap_or("");
    let title = thread_obj["title"].as_str().unwrap_or("");
    let default_provider = thread_obj["modelSelection"]["provider"]
        .as_str()
        .unwrap_or("codex");
    let runtime_mode = thread_obj["runtimeMode"].as_str().unwrap_or("full-access");
    let interaction_mode = thread_obj["interactionMode"].as_str().unwrap_or("default");
    let active_pt = thread_obj["activeProviderThreadId"].as_str();
    let created_at = thread_obj["createdAt"].as_str().unwrap_or("");
    let updated_at = thread_obj["updatedAt"].as_str().unwrap_or("");
    let archived_at = thread_obj["archivedAt"].as_str();
    let deleted_at = thread_obj["deletedAt"].as_str();
    let provider_instance_id = thread_obj["providerInstanceId"].as_str();
    let payload_str = serde_json::to_string(thread_obj).unwrap_or_else(|_| "{}".into());

    tx.execute(
        "INSERT INTO orchestration_v2_projection_threads (
            thread_id, project_id, title, default_provider, runtime_mode, interaction_mode,
            active_provider_thread_id, created_at, updated_at, archived_at, deleted_at, payload_json, provider_instance_id
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
        ON CONFLICT(thread_id) DO UPDATE SET
            project_id = excluded.project_id,
            title = excluded.title,
            default_provider = excluded.default_provider,
            runtime_mode = excluded.runtime_mode,
            interaction_mode = excluded.interaction_mode,
            active_provider_thread_id = excluded.active_provider_thread_id,
            updated_at = excluded.updated_at,
            archived_at = excluded.archived_at,
            deleted_at = excluded.deleted_at,
            payload_json = excluded.payload_json,
            provider_instance_id = excluded.provider_instance_id",
        rusqlite::params![
            tid,
            pid,
            title,
            default_provider,
            runtime_mode,
            interaction_mode,
            active_pt,
            created_at,
            updated_at,
            archived_at,
            deleted_at,
            payload_str,
            provider_instance_id,
        ],
    )?;
    Ok(())
}

fn record_user_message_and_run_tx(
    tx: &rusqlite::Transaction<'_>,
    thread_obj: &Value,
    msg_id: &str,
    text: &str,
    attachments: Value,
    now: &str,
    command_id: &str,
    context_opt: Option<Value>,
) -> Result<(i64, Vec<Value>), rusqlite::Error> {
    let tid = thread_obj["id"].as_str().unwrap_or("");
    let next_ord: i64 = tx.query_row(
        "SELECT COALESCE(MAX(ordinal), 0) + 1 FROM orchestration_v2_projection_runs WHERE thread_id = ?1",
        [tid],
        |r| r.get(0),
    )?;
    let run_id = Uuid::new_v4().to_string();
    let provider_instance_id = thread_obj["providerInstanceId"]
        .as_str()
        .unwrap_or("codex");
    let model_selection = thread_obj["modelSelection"].clone();
    let provider = model_selection
        .get("provider")
        .and_then(Value::as_str)
        .unwrap_or("codex");

    let run_obj = json!({
        "id": run_id,
        "threadId": tid,
        "ordinal": next_ord,
        "providerInstanceId": provider_instance_id,
        "modelSelection": model_selection,
        "providerThreadId": Value::Null,
        "userMessageId": msg_id,
        "rootNodeId": Value::Null,
        "activeAttemptId": Value::Null,
        "status": "queued",
        "requestedAt": now,
        "startedAt": Value::Null,
        "completedAt": Value::Null,
        "checkpointId": Value::Null,
        "contextHandoffId": Value::Null,
    });
    let run_json = serde_json::to_string(&run_obj).unwrap_or_else(|_| "{}".into());
    tx.execute(
        "INSERT INTO orchestration_v2_projection_runs (
            run_id, thread_id, ordinal, provider, provider_thread_id, status, requested_at, completed_at, payload_json, provider_instance_id
        ) VALUES (?1, ?2, ?3, ?4, NULL, 'queued', ?5, NULL, ?6, ?7)",
        rusqlite::params![run_id, tid, next_ord, provider, now, run_json, provider_instance_id],
    )?;

    let mut msg_obj = json!({
        "createdBy": "user",
        "creationSource": thread_obj["creationSource"],
        "id": msg_id,
        "threadId": tid,
        "runId": run_id,
        "nodeId": Value::Null,
        "role": "user",
        "text": text,
        "attachments": attachments,
        "streaming": false,
        "createdAt": now,
        "updatedAt": now,
    });
    if let Some(ctx) = context_opt {
        if !ctx.is_null() {
            msg_obj["context"] = ctx;
        }
    }
    let msg_json = serde_json::to_string(&msg_obj).unwrap_or_else(|_| "{}".into());
    tx.execute(
        "INSERT INTO orchestration_v2_projection_messages (
            message_id, thread_id, run_id, node_id, role, streaming, created_at, updated_at, payload_json, search_text
        ) VALUES (?1, ?2, ?3, NULL, 'user', 0, ?4, ?4, ?5, ?6)",
        rusqlite::params![msg_id, tid, run_id, now, msg_json, text],
    )?;

    let item_ord: i64 = tx.query_row(
        "SELECT COALESCE(MAX(ordinal), -1) + 1 FROM orchestration_v2_projection_turn_items WHERE thread_id = ?1",
        [tid],
        |r| r.get(0),
    )?;
    let pos_ord: i64 = tx.query_row(
        "SELECT COALESCE(MAX(ordinal), -1) + 1 FROM orchestration_v2_turn_item_positions WHERE thread_id = ?1",
        [tid],
        |r| r.get(0),
    )?;
    let turn_item_id = format!("item:{msg_id}");
    let item_obj = json!({
        "id": turn_item_id,
        "threadId": tid,
        "runId": run_id,
        "nodeId": Value::Null,
        "providerThreadId": Value::Null,
        "providerTurnId": Value::Null,
        "nativeItemRef": Value::Null,
        "parentItemId": Value::Null,
        "ordinal": item_ord,
        "status": "completed",
        "title": Value::Null,
        "startedAt": now,
        "completedAt": now,
        "updatedAt": now,
        "createdBy": "user",
        "creationSource": thread_obj["creationSource"],
        "type": "user_message",
        "messageId": msg_id,
        "inputIntent": "prompt",
        "text": text,
        "attachments": msg_obj["attachments"],
    });
    let item_json = serde_json::to_string(&item_obj).unwrap_or_else(|_| "{}".into());
    tx.execute(
        "INSERT INTO orchestration_v2_projection_turn_items (
            turn_item_id, thread_id, run_id, node_id, provider_thread_id, provider_turn_id,
            parent_item_id, ordinal, type, status, updated_at, payload_json
        ) VALUES (?1, ?2, ?3, NULL, NULL, NULL, NULL, ?4, 'user_message', 'completed', ?5, ?6)",
        rusqlite::params![turn_item_id, tid, run_id, item_ord, now, item_json],
    )?;
    tx.execute(
        "INSERT INTO orchestration_v2_turn_item_positions (thread_id, turn_item_id, ordinal) VALUES (?1, ?2, ?3)",
        rusqlite::params![tid, turn_item_id, pos_ord],
    )?;

    let (s1, ev1) = append_thread_event_tx(tx, tid, "run.created", now, command_id, &run_obj)?;
    let (s2, ev2) = append_thread_event_tx(tx, tid, "message.updated", now, command_id, &msg_obj)?;
    let (_, ev3) = append_thread_event_tx(tx, tid, "turn-item.updated", now, command_id, &item_obj)?;
    let s3 = ev3["sequence"].as_i64().unwrap_or(s2.max(s1));
    Ok((s3, vec![ev1, ev2, ev3]))
}

fn append_thread_event_tx(
    tx: &rusqlite::Transaction<'_>,
    thread_id: &str,
    event_type: &str,
    occurred_at: &str,
    command_id: &str,
    payload: &Value,
) -> Result<(i64, Value), rusqlite::Error> {
    let event_id = Uuid::new_v4().to_string();
    let payload_str = serde_json::to_string(payload).unwrap_or_else(|_| "{}".into());
    let sequence: i64 = tx.query_row(
        "INSERT INTO orchestration_events (
            event_id, aggregate_kind, stream_id, stream_version, event_type,
            occurred_at, command_id, causation_event_id, correlation_id,
            actor_kind, payload_json, metadata_json, application_event_version
        ) VALUES (
            ?1, 'thread', ?2,
            COALESCE((SELECT MAX(stream_version) + 1 FROM orchestration_events WHERE aggregate_kind = 'thread' AND stream_id = ?2), 0),
            ?3, ?4, ?5, NULL, ?5, 'server', ?6, '{}', 2
        ) RETURNING sequence",
        rusqlite::params![event_id, thread_id, event_type, occurred_at, command_id, payload_str],
        |r| r.get(0),
    )?;
    let ev = json!({
        "sequence": sequence,
        "eventId": event_id,
        "threadId": thread_id,
        "type": event_type,
        "occurredAt": occurred_at,
        "commandId": command_id,
        "payload": payload,
    });
    Ok((sequence, ev))
}

fn insert_receipt_tx(
    tx: &rusqlite::Transaction<'_>,
    command_id: &str,
    aggregate_kind: &str,
    aggregate_id: &str,
    command_type: &str,
    accepted_at: &str,
    result_sequence: i64,
) -> Result<(), rusqlite::Error> {
    tx.execute(
        "INSERT INTO orchestration_command_receipts (
            command_id, aggregate_kind, aggregate_id, accepted_at, result_sequence, status, error, command_type
        ) VALUES (?1, ?2, ?3, ?4, ?5, 'accepted', NULL, ?6)",
        rusqlite::params![
            command_id,
            aggregate_kind,
            aggregate_id,
            accepted_at,
            result_sequence,
            command_type,
        ],
    )?;
    Ok(())
}

fn load_single_thread_shell_sync(
    conn: &rusqlite::Connection,
    thread_id: &str,
) -> Result<Option<Value>, rusqlite::Error> {
    let raw: Option<String> = conn
        .query_row(
            "SELECT payload_json FROM orchestration_v2_projection_threads WHERE thread_id = ?1 LIMIT 1",
            [thread_id],
            |r| r.get(0),
        )
        .ok();
    let Some(pjson) = raw else {
        return Ok(None);
    };
    let mut rows = hydrate_thread_shells_sync(conn, vec![(thread_id.to_string(), pjson)])?;
    Ok(rows.pop())
}

fn load_thread_shells_sync(
    conn: &rusqlite::Connection,
    where_clause: Option<&str>,
) -> Result<Vec<Value>, rusqlite::Error> {
    let cond = where_clause.unwrap_or("deleted_at IS NULL");
    let sql = format!(
        "SELECT thread_id, payload_json FROM orchestration_v2_projection_threads \
         WHERE {cond} ORDER BY updated_at DESC, thread_id ASC"
    );
    let mut stmt = conn.prepare(&sql)?;
    let raw_rows: Vec<(String, String)> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<Vec<_>, _>>()?;
    hydrate_thread_shells_sync(conn, raw_rows)
}

fn hydrate_thread_shells_sync(
    conn: &rusqlite::Connection,
    raw_rows: Vec<(String, String)>,
) -> Result<Vec<Value>, rusqlite::Error> {

    let mut shells = Vec::with_capacity(raw_rows.len());
    for (tid, pjson) in raw_rows {
        let state: Value = serde_json::from_str(&pjson).unwrap_or(Value::Null);
        let item_count: i64 = conn
            .query_row(
                "SELECT COALESCE(item_count, 0) FROM orchestration_v2_projection_thread_item_counts WHERE thread_id = ?1",
                [&tid],
                |r| r.get(0),
            )
            .unwrap_or(0);

        let latest_run: Option<(String, String, String, Option<String>)> = conn
            .query_row(
                "SELECT run_id, status, requested_at, completed_at FROM orchestration_v2_projection_runs \
                 WHERE thread_id = ?1 ORDER BY ordinal DESC LIMIT 1",
                [&tid],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .ok();

        let latest_user_msg_at: Option<String> = conn
            .query_row(
                "SELECT updated_at FROM orchestration_v2_projection_messages \
                 WHERE thread_id = ?1 AND role = 'user' ORDER BY updated_at DESC LIMIT 1",
                [&tid],
                |r| r.get(0),
            )
            .ok();

        let latest_msg: Option<(String, String, String, String)> = conn
            .query_row(
                "SELECT message_id, role, COALESCE(search_text, json_extract(payload_json, '$.text')), updated_at \
                 FROM orchestration_v2_projection_messages \
                 WHERE thread_id = ?1 AND streaming = 0 ORDER BY updated_at DESC, message_id DESC LIMIT 1",
                [&tid],
                |r| Ok((r.get(0)?, r.get(1)?, r.get::<_, Option<String>>(2)?.unwrap_or_default(), r.get(3)?)),
            )
            .ok();

        let pending_req: Option<(String, String, String)> = conn
            .query_row(
                "SELECT runtime_request_id, kind, created_at FROM orchestration_v2_projection_runtime_requests \
                 WHERE thread_id = ?1 AND status = 'pending' ORDER BY created_at DESC LIMIT 1",
                [&tid],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .ok();

        shells.push(build_shell_from_state(
            &tid,
            &state,
            item_count,
            latest_run.as_ref(),
            latest_user_msg_at.as_deref(),
            latest_msg.as_ref(),
            pending_req.as_ref(),
        ));
    }
    Ok(shells)
}

fn build_shell_from_state(
    tid: &str,
    s: &Value,
    item_count: i64,
    latest_run: Option<&(String, String, String, Option<String>)>,
    latest_user_msg_at: Option<&str>,
    latest_msg: Option<&(String, String, String, String)>,
    pending_req: Option<&(String, String, String)>,
) -> Value {
    let run_status = latest_run
        .map(|(_, st, _, _)| st.as_str())
        .unwrap_or("idle");
    let is_active = matches!(run_status, "preparing" | "queued" | "starting" | "running" | "waiting");
    let active_run_id = if is_active {
        latest_run.map(|(id, _, _, _)| json!(id)).unwrap_or(Value::Null)
    } else {
        Value::Null
    };
    let activity_status = if matches!(run_status, "preparing" | "starting" | "running" | "waiting") {
        json!(run_status)
    } else {
        Value::Null
    };

    let mut shell = json!({
        "createdBy": s.get("createdBy").cloned().unwrap_or_else(|| json!("user")),
        "creationSource": s.get("creationSource").cloned().unwrap_or_else(|| json!("web")),
        "id": tid,
        "projectId": s.get("projectId").cloned().unwrap_or_else(|| json!("")),
        "title": s.get("title").cloned().unwrap_or_else(|| json!("Thread")),
        "providerInstanceId": s.get("providerInstanceId").cloned().unwrap_or_else(|| json!("codex")),
        "modelSelection": s.get("modelSelection").cloned().unwrap_or_else(|| json!({ "provider": "codex", "model": "gpt-5.4" })),
        "runtimeMode": s.get("runtimeMode").cloned().unwrap_or_else(|| json!("full-access")),
        "interactionMode": s.get("interactionMode").cloned().unwrap_or_else(|| json!("default")),
        "branch": s.get("branch").cloned().unwrap_or(Value::Null),
        "worktreePath": s.get("worktreePath").cloned().unwrap_or(Value::Null),
        "pullRequests": s.get("pullRequests").cloned().unwrap_or_else(|| json!([])),
        "lineage": s.get("lineage").cloned().unwrap_or_else(|| json!({
            "parentThreadId": Value::Null,
            "relationshipToParent": Value::Null,
            "rootThreadId": tid,
        })),
        "forkedFrom": s.get("forkedFrom").cloned().unwrap_or(Value::Null),
        "activeProviderThreadId": s.get("activeProviderThreadId").cloned().unwrap_or(Value::Null),
        "latestRunId": latest_run.map(|(id, _, _, _)| json!(id)).unwrap_or(Value::Null),
        "latestRunRequestedAt": latest_run.map(|(_, _, req, _)| json!(req)).unwrap_or(Value::Null),
        "latestRunStartedAt": Value::Null,
        "latestRunCompletedAt": latest_run.and_then(|(_, _, _, c)| c.as_ref()).map(|c| json!(c)).unwrap_or(Value::Null),
        "latestRunStopRequested": false,
        "latestRunBackgroundWake": false,
        "latestRunQuiet": false,
        "activeRunId": active_run_id,
        "blockedOnThreadWait": false,
        "activityRunStatus": activity_status,
        "activityRunStartedAt": Value::Null,
        "status": run_status,
        "lastError": Value::Null,
        "lastErrorClass": Value::Null,
        "lastErrorCode": Value::Null,
        "usageLimitResetAt": Value::Null,
    });
    if let (Some(obj), Value::Object(rest)) = (
        shell.as_object_mut(),
        json!({
            "pendingRuntimeRequest": pending_req.map(|(id, kind, cat)| json!({
                "id": id,
                "kind": kind,
                "createdAt": cat,
            })).unwrap_or(Value::Null),
            "pendingGuestMessageCount": 0,
            "latestVisibleMessage": latest_msg.map(|(id, role, text, uat)| json!({
                "id": id,
                "role": role,
                "text": text,
                "updatedAt": uat,
            })).unwrap_or(Value::Null),
            "latestUserMessageAt": latest_user_msg_at.map(|t| json!(t)).unwrap_or(Value::Null),
            "hasActionableProposedPlan": false,
            "pendingBackgroundTasks": [],
            "providerInstanceHistory": [],
            "goal": Value::Null,
            "itemCount": item_count,
            "visibleItemCount": item_count,
            "createdAt": s.get("createdAt").cloned().unwrap_or_else(|| json!("")),
            "updatedAt": s.get("updatedAt").cloned().unwrap_or_else(|| json!("")),
            "archivedAt": s.get("archivedAt").cloned().unwrap_or(Value::Null),
            "settledOverride": s.get("settledOverride").cloned().unwrap_or(Value::Null),
            "settledAt": s.get("settledAt").cloned().unwrap_or(Value::Null),
            "unsettledAt": s.get("unsettledAt").cloned().unwrap_or(Value::Null),
            "snoozedUntil": s.get("snoozedUntil").cloned().unwrap_or(Value::Null),
            "snoozedAt": s.get("snoozedAt").cloned().unwrap_or(Value::Null),
            "pinnedAt": s.get("pinnedAt").cloned().unwrap_or(Value::Null),
            "autoSettleDisabledAt": s.get("autoSettleDisabledAt").cloned().unwrap_or(Value::Null),
            "pinOrderKey": s.get("pinOrderKey").cloned().unwrap_or(Value::Null),
            "lastVisitedAt": s.get("lastVisitedAt").cloned().unwrap_or(Value::Null),
            "opens": s.get("opens").cloned().unwrap_or(Value::Null),
            "titleRegeneration": s.get("titleRegeneration").cloned().unwrap_or(Value::Null),
            "lastTitleRegeneration": s.get("lastTitleRegeneration").cloned().unwrap_or(Value::Null),
            "deletedAt": s.get("deletedAt").cloned().unwrap_or(Value::Null),
        }),
    ) {
        obj.extend(rest);
    }

    for opt_key in [
        "linkedPullRequest",
        "branchPullRequest",
        "issues",
        "activeOrderKey",
        "activeOrderAt",
        "group",
        "tags",
        "toolOverrides",
    ] {
        if let Some(v) = s.get(opt_key) {
            if !v.is_null() {
                shell[opt_key] = v.clone();
            }
        }
    }
    shell
}

fn is_idle_subagent_shell(shell: &Value) -> bool {
    let rel = shell
        .get("lineage")
        .and_then(|l| l.get("relationshipToParent"))
        .and_then(Value::as_str);
    let status = shell.get("status").and_then(Value::as_str).unwrap_or("idle");
    rel == Some("subagent")
        && !matches!(status, "preparing" | "queued" | "starting" | "running" | "waiting")
}

fn query_payloads<P: rusqlite::Params>(
    conn: &rusqlite::Connection,
    sql: &str,
    params: P,
) -> Result<Vec<Value>, rusqlite::Error> {
    let mut stmt = conn.prepare(sql)?;
    let rows = stmt.query_map(params, |r| r.get::<_, String>(0))?;
    let mut out = Vec::new();
    for raw in rows.flatten() {
        if let Ok(v) = serde_json::from_str::<Value>(&raw) {
            out.push(v);
        }
    }
    Ok(out)
}

fn compute_project_identities_digest(projects: &[Value]) -> String {
    let mut hasher = Sha256::new();
    for p in projects {
        let id = p.get("id").and_then(Value::as_str).unwrap_or("");
        let repo = p.get("repositoryIdentity").unwrap_or(&Value::Null);
        let entry = json!([id, repo]).to_string();
        hasher.update(entry.as_bytes());
    }
    URL_SAFE_NO_PAD.encode(hasher.finalize())
}

fn sanitize_fts5_query(raw: &str) -> String {
    let terms: Vec<String> = raw
        .split_whitespace()
        .filter(|t| !t.is_empty())
        .map(|t| {
            let escaped = t.replace('"', "\"\"");
            format!("\"{escaped}\"")
        })
        .collect();
    terms.join(" ")
}

fn make_search_snippet(body: &str, lower_query: &str) -> String {
    let lower_body = body.to_lowercase();
    let idx = lower_body.find(lower_query).unwrap_or(0);
    let start_byte = idx.saturating_sub(40);
    let mut s = start_byte;
    while s > 0 && !body.is_char_boundary(s) {
        s -= 1;
    }
    let slice = &body[s..];
    let out: String = slice.chars().take(200).collect();
    out.trim().to_string()
}

fn dispatch_error(
    command_id: &str,
    command_type: &str,
    message: &str,
    detail: Option<&str>,
) -> RpcDispatchError {
    let mut obj = json!({
        "_tag": "OrchestrationV2DispatchCommandError",
        "commandId": command_id,
        "commandType": command_type,
        "message": message,
    });
    if let Some(d) = detail {
        obj["detail"] = json!(d);
    }
    RpcDispatchError::Fail(obj)
}

fn shell_error(message: &str, cause: Option<&str>) -> RpcDispatchError {
    let mut obj = json!({
        "_tag": "OrchestrationV2GetShellSnapshotError",
        "message": message,
    });
    if let Some(c) = cause {
        obj["cause"] = json!(c);
    }
    RpcDispatchError::Fail(obj)
}

fn thread_proj_error(thread_id: &str, message: &str) -> RpcDispatchError {
    RpcDispatchError::Fail(json!({
        "_tag": "OrchestrationV2GetThreadProjectionError",
        "threadId": thread_id,
        "message": message,
    }))
}

fn workflow_script_error(reason: &str, path: &str) -> RpcDispatchError {
    RpcDispatchError::Fail(json!({
        "_tag": "OrchestrationGetWorkflowScriptError",
        "reason": reason,
        "path": path,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assets::AssetManager;
    use crate::auth::AuthManager;
    use crate::settings::SettingsManager;
    use std::path::PathBuf;
    use std::time::Duration;
    use tokio::sync::mpsc;

    struct TempDir(PathBuf);
    impl TempDir {
        fn new() -> Self {
            let p = std::env::temp_dir().join(format!("t3rs-orch-{}", uuid::Uuid::new_v4()));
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
    async fn orchestration_commands_receipts_fts5_search_and_live_shell_and_project_bridge() {
        let dir = TempDir::new();
        let workspace = dir.path().join("repo");
        std::fs::create_dir_all(&workspace).unwrap();
        let cfg = Arc::new(ServerConfig::for_test(dir.path()));
        let db = Arc::new(Db::open_at(&cfg.db_path).unwrap());
        let auth = Arc::new(AuthManager::new(db.clone(), cfg.clone()).unwrap());
        let assets = AssetManager::new(db.clone(), cfg.clone(), auth);
        let settings = SettingsManager::load(cfg.settings_path.clone()).unwrap();
        let projects = ProjectManager::new(db.clone(), cfg.clone(), assets, settings);
        let orch = OrchestrationManager::new(db.clone(), cfg.clone(), projects.clone());

        // Subscribe shell before mutations
        let (stx, mut srx) = mpsc::channel(64);
        let ssender = Arc::new(StreamSender::for_test(stx));
        let orch_s = orch.clone();
        let shell_handle = tokio::spawn(async move {
            let _ = orch_s.subscribe_shell(&json!({}), ssender).await;
        });

        let init_snap = tokio::time::timeout(Duration::from_secs(3), srx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(init_snap["kind"], "snapshot");
        assert_eq!(init_snap["snapshot"]["schemaVersion"], 2);

        // 1. Create a project -> ProjectManager event bridges onto subscribeShell
        projects
            .mutate(&json!({
                "type": "project.create",
                "commandId": "cmd-p1",
                "projectId": "proj-1",
                "title": "Alpha",
                "workspaceRoot": workspace.to_string_lossy(),
            }))
            .await
            .unwrap();

        let proj_ev = tokio::time::timeout(Duration::from_secs(3), srx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(proj_ev["kind"], "project.updated");
        assert_eq!(proj_ev["project"]["id"], "proj-1");

        // 2. Create thread + verify receipt idempotency + unified orchestration_events v2
        let create_res = orch
            .dispatch_command(&json!({
                "type": "thread.create",
                "commandId": "cmd-t1",
                "threadId": "th-1",
                "projectId": "proj-1",
                "title": "Build Rust Server",
                "modelSelection": { "provider": "codex", "model": "gpt-5.4" },
                "runtimeMode": "full-access",
                "interactionMode": "default",
                "branch": "main",
                "worktreePath": workspace.to_string_lossy(),
            }))
            .await
            .unwrap();
        let seq1 = create_res["sequence"].as_i64().unwrap();
        assert!(seq1 > 0);

        // Replay same commandId -> idempotent return of same sequence
        let replay_res = orch
            .dispatch_command(&json!({
                "type": "thread.create",
                "commandId": "cmd-t1",
                "threadId": "th-1",
                "projectId": "proj-1",
                "title": "Different Ignored",
                "modelSelection": { "provider": "codex", "model": "gpt-5.4" },
                "runtimeMode": "full-access",
                "interactionMode": "default",
                "branch": Value::Null,
                "worktreePath": Value::Null,
            }))
            .await
            .unwrap();
        assert_eq!(replay_res["sequence"], seq1);

        // Verify shell stream emitted thread.updated
        let th_ev = tokio::time::timeout(Duration::from_secs(3), srx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(th_ev["kind"], "thread.updated");
        assert_eq!(th_ev["thread"]["id"], "th-1");

        // 3. Subscribe thread & dispatch message -> FTS5 search & thread search
        let (ttx, mut trx) = mpsc::channel(32);
        let tsender = Arc::new(StreamSender::for_test(ttx));
        let orch_t = orch.clone();
        let thread_handle = tokio::spawn(async move {
            let _ = orch_t
                .subscribe_thread(&json!({ "threadId": "th-1" }), tsender)
                .await;
        });

        let ts_snap = tokio::time::timeout(Duration::from_secs(3), trx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ts_snap["kind"], "snapshot");

        orch.dispatch_command(&json!({
            "type": "message.dispatch",
            "commandId": "cmd-m1",
            "threadId": "th-1",
            "messageId": "msg-1",
            "text": "Quantum flux capacitor migration verified",
            "attachments": [],
            "dispatchMode": { "type": "start_immediately" },
        }))
        .await
        .unwrap();

        let live_msg = tokio::time::timeout(Duration::from_secs(3), trx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(live_msg["kind"], "event");

        // Check SQLite triggers + unified tables
        db.with_conn(|conn| {
            let v2_cnt: i64 = conn.query_row(
                "SELECT COUNT(*) FROM orchestration_events WHERE application_event_version = 2 AND stream_id = 'th-1'",
                [],
                |r| r.get(0),
            )?;
            assert!(v2_cnt >= 4);
            let receipt_cnt: i64 = conn.query_row(
                "SELECT COUNT(*) FROM orchestration_command_receipts WHERE command_id IN ('cmd-t1', 'cmd-m1')",
                [],
                |r| r.get(0),
            )?;
            assert_eq!(receipt_cnt, 2);
            let item_cnt: i64 = conn.query_row(
                "SELECT item_count FROM orchestration_v2_projection_thread_item_counts WHERE thread_id = 'th-1'",
                [],
                |r| r.get(0),
            )?;
            assert_eq!(item_cnt, 1);
            Ok(())
        })
        .unwrap();

        // FTS5 searchThreads & searchThread
        let search_all = orch
            .search_threads(&json!({ "query": "capacitor" }))
            .await
            .unwrap();
        assert_eq!(search_all["matches"].as_array().unwrap().len(), 1);
        assert_eq!(search_all["matches"][0]["threadId"], "th-1");

        let search_in = orch
            .search_thread(&json!({ "threadId": "th-1", "query": "flux" }))
            .await
            .unwrap();
        assert_eq!(search_in["totalMatches"], 1);

        shell_handle.abort();
        thread_handle.abort();
    }
}
