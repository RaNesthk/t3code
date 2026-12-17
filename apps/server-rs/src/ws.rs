//! The websocket rpc surface: effect-rpc wire frames (Request/Chunk/Exit/Ping)
//! over the contracts' orchestration methods, with the shell snapshot as the
//! first stream item so a fresh client confirms its workspace.

use std::sync::Arc;

use axum::extract::ws::{Message, WebSocketUpgrade};
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use serde_json::{json, Value};

use crate::auth;
use crate::db::Db;
use crate::http::AppState;

pub const SUBSCRIBE_SHELL_TAG: &str = "orchestration.subscribeShell";

pub fn shell_snapshot(db: &Db) -> Value {
  let projects: Vec<Value> = db
    .list_projects()
    .iter()
    .map(|row| {
      json!({
        "id": row.id,
        "title": row.title,
        "workspaceRoot": row.workspace_root,
        "defaultModelSelection": null,
        "scripts": [],
      })
    })
    .collect();
  json!({
    "schemaVersion": 1,
    "snapshotSequence": 0,
    "threads": [],
    "archivedThreads": [],
    "projects": projects,
  })
}

/// First stream items of a subscribeShell response, then the closing exit.
pub fn subscribe_shell_frames(snapshot: &Value) -> Vec<Value> {
  vec![
    json!({ "kind": "snapshot", "snapshot": snapshot }),
    json!({ "kind": "cursor", "sequence": 0 }),
    json!({ "kind": "synchronized", "throughSequence": 0 }),
  ]
}

fn frame(text: &Value) -> Message {
  Message::Text(text.to_string().into())
}

pub async fn upgrade(
  State(state): State<Arc<AppState>>,
  query: axum::extract::RawQuery,
  headers: axum::http::HeaderMap,
  socket: WebSocketUpgrade,
) -> Response {
  let ticket = query
    .0
    .as_deref()
    .unwrap_or("")
    .split('&')
    .filter_map(|pair| pair.split_once('='))
    .find(|(key, _)| *key == "ticket")
    .map(|(_, value)| value.to_string());
  let session = ticket
    .and_then(|ticket| state.db.consume_ticket(&ticket))
    .and_then(|token| state.db.session(&token));
  let session = session.or_else(|| {
    let bearer = auth::bearer_from_authorization(
      headers.get(axum::http::header::AUTHORIZATION).and_then(|v| v.to_str().ok()),
    );
    bearer.and_then(|token| state.db.session(&token))
  });
  if session.is_none() {
    return (axum::http::StatusCode::UNAUTHORIZED, "unauthorized").into_response();
  }
  let db = state.db.clone();
  socket.on_upgrade(move |mut socket| async move {
    let snapshot = shell_snapshot(&db);
    while let Some(frame_result) = socket.recv().await {
      let Ok(Message::Text(text)) = frame_result else {
        continue;
      };
      let Ok(parsed) = serde_json::from_str::<Value>(text.as_str()) else {
        continue;
      };
      let tag = parsed.get("_tag").and_then(Value::as_str).unwrap_or("");
      eprintln!("[ws] frame {tag}");
      match tag {
        "Ping" => {
          if socket.send(frame(&json!({ "_tag": "Ping" }))).await.is_err() {
            break;
          }
        }
        "Request" => {
          let request_id = parsed.get("id").cloned().unwrap_or(Value::Null);
          let tag = parsed.get("tag").and_then(Value::as_str).unwrap_or("");
          eprintln!("[ws] request {tag}");
          let mut payloads: Vec<Value> = Vec::new();
          if tag == SUBSCRIBE_SHELL_TAG {
            payloads = subscribe_shell_frames(&snapshot);
          }
          for item in payloads {
            let chunk = json!({
              "_tag": "Chunk",
              "requestId": request_id,
              "values": [item],
            });
            if socket.send(frame(&chunk)).await.is_err() {
              break;
            }
          }
          let exit = json!({
            "_tag": "Exit",
            "requestId": request_id,
            "exit": { "_tag": "Success", "value": null },
          });
          if socket.send(frame(&exit)).await.is_err() {
            break;
          }
        }
        _ => {}
      }
    }
  })
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn snapshot_carries_projects_and_empty_threads() {
    let dir = std::env::temp_dir().join(format!("t3code-server-rs-ws-{}", crate::db::now_ms()));
    let db = Db::open(&dir).expect("db");
    db.upsert_project("p1", "Demo", "C:/demo");
    let snapshot = shell_snapshot(&db);
    let projects = snapshot["projects"].as_array().expect("array");
    assert_eq!(projects.len(), 1);
    assert_eq!(snapshot["threads"], json!([]));
    assert_eq!(snapshot["schemaVersion"], json!(1));
  }

  #[test]
  fn stream_items_match_the_contract_kinds() {
    let frames = subscribe_shell_frames(&json!({ "schemaVersion": 1 }));
    let kinds: Vec<&str> = frames
      .iter()
      .map(|f| f["kind"].as_str().expect("kind"))
      .collect();
    assert_eq!(kinds, vec!["snapshot", "cursor", "synchronized"]);
  }
}