//! The websocket rpc surface: effect-rpc wire frames (Request/Chunk/Exit/Ping/
//! Pong/Interrupt) over the contracts' orchestration methods. Stream
//! subscriptions (subscribeShell, subscribeServerConfig) stay open until the
//! client interrupts them or the socket closes; the heartbeat is a Pong, the
//! frame the real server's RPC clients count as liveness.

use std::sync::Arc;
use std::time::Duration;

use axum::extract::ws::{Message, WebSocketUpgrade};
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use serde_json::{json, Value};

use crate::auth;
use crate::db::Db;
use crate::http::AppState;

pub const SUBSCRIBE_SHELL_TAG: &str = "orchestration.subscribeShell";
pub const SUBSCRIBE_SERVER_CONFIG_TAG: &str = "subscribeServerConfig";
pub const SUBSCRIBE_LIFECYCLE_TAG: &str = "subscribeServerLifecycle";

/// The real server writes this after idle intervals; clients ignore unsolicited
/// pongs but count any decoded frame as liveness.
const HEARTBEAT_FRAME: &str = "{\"_tag\":\"Pong\"}";
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(20);

const SETTINGS_DEFAULTS: &str = include_str!("configDefaults.json");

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
              "createdAt": auth::iso(crate::db::now_ms()),
              "updatedAt": auth::iso(crate::db::now_ms()),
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

/// First stream items of a subscribeShell response; the stream stays open.
pub fn subscribe_shell_frames(snapshot: &Value) -> Vec<Value> {
    vec![
        json!({ "kind": "snapshot", "snapshot": snapshot }),
        json!({ "kind": "cursor", "sequence": 0 }),
        json!({ "kind": "synchronized", "throughSequence": 0 }),
    ]
}

/// One decodable `ServerConfigStreamEvent` snapshot: defaults for settings,
/// the lean descriptor for the environment, empty catalogs.
pub fn workspace_cwd() -> String {
    std::env::var("T3CODE_HOME").unwrap_or_else(|_| ".".into())
}

pub fn server_config_snapshot(environment: &Value) -> Value {
    let settings: Value = serde_json::from_str(SETTINGS_DEFAULTS).expect("settings defaults");
    let cwd = workspace_cwd();
    json!({
      "version": 1,
      "type": "snapshot",
      "config": {
        "environment": environment,
        "auth": {
          "policy": "desktop-managed-local",
          "bootstrapMethods": ["desktop-bootstrap", "one-time-token"],
          "sessionMethods": ["browser-session-cookie", "bearer-access-token"],
          "sessionCookieName": "t3_session",
        },
        "cwd": cwd,
        "keybindingsConfigPath": "keybindings.json",
        "keybindings": [],
        "issues": [],
        "providers": [],
        "availableEditors": [],
        "observability": {
          "logsDirectoryPath": "logs",
          "localTracingEnabled": false,
          "otlpTracesEnabled": false,
          "otlpMetricsEnabled": false,
        },
        "settings": settings,
      },
    })
}

fn chunk(request_id: &Value, value: Value) -> Message {
    frame(&json!({
      "_tag": "Chunk",
      "requestId": request_id,
      "values": [value],
    }))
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
        .find(|(key, _)| *key == "wsTicket" || *key == "ticket")
        .map(|(_, value)| auth::percent_decode(value));
    let session = ticket
        .and_then(|ticket| state.db.consume_ticket(&ticket))
        .and_then(|token| state.db.session(&token));
    let session = session.or_else(|| {
        let bearer = auth::bearer_from_authorization(
            headers
                .get(axum::http::header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok()),
        );
        bearer.and_then(|token| state.db.session(&token))
    });
    let session = session
        .or_else(|| crate::http::cookie_token(&headers).and_then(|token| state.db.session(&token)));
    if session.is_none() {
        return (axum::http::StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    }
    let db = state.db.clone();
    let environment = crate::http::environment_descriptor();
    socket.on_upgrade(move |mut socket| async move {
        let snapshot = shell_snapshot(&db);
        let config = server_config_snapshot(&environment);
        let mut heartbeat = tokio::time::interval(HEARTBEAT_INTERVAL);
        heartbeat.tick().await;
        loop {
            tokio::select! {
                frame_result = socket.recv() => {
                    let Some(frame_result) = frame_result else {
                        break;
                    };
                    let Ok(Message::Text(text)) = frame_result else {
                        continue;
                    };
                    let Ok(parsed) = serde_json::from_str::<Value>(text.as_str()) else {
                        continue;
                    };
                    let tag = parsed.get("_tag").and_then(Value::as_str).unwrap_or("");
                    if crate::http::debug_enabled() {
                        eprintln!("[ws] frame {tag}");
                    }
                    match tag {
                        "Ping" => {
                            if socket.send(frame(&json!({ "_tag": "Pong" }))).await.is_err() {
                                break;
                            }
                        }
                        "Request" => {
                            let request_id = parsed.get("id").cloned().unwrap_or(Value::Null);
                            let method = parsed.get("tag").and_then(Value::as_str).unwrap_or("");
                            if crate::http::debug_enabled() {
                                eprintln!("[ws] request {method}");
                            }
                            match method {
                                SUBSCRIBE_SHELL_TAG => {
                                    for item in subscribe_shell_frames(&snapshot) {
                                        if socket.send(chunk(&request_id, item)).await.is_err() {
                                            return;
                                        }
                                    }
                                }
                                SUBSCRIBE_SERVER_CONFIG_TAG => {
                                    if socket.send(chunk(&request_id, config.clone())).await.is_err() {
                                        return;
                                    }
                                }
                                SUBSCRIBE_LIFECYCLE_TAG => {
                                    let cwd = workspace_cwd();
                                    let welcome = json!({
                                      "version": 1,
                                      "sequence": 0,
                                      "type": "welcome",
                                      "payload": {
                                        "environment": environment,
                                        "cwd": cwd,
                                        "projectName": "t3-lean",
                                        "bootstrapStatus": "complete",
                                      },
                                    });
                                    if socket.send(chunk(&request_id, welcome)).await.is_err() {
                                        return;
                                    }
                                }
                                _ => {
                                    // Exit values decode against each method's success schema,
                                    // so unknown methods get a decodable failure instead of a
                                    // null that reads as a schema defect; subscribe* streams end
                                    // quietly so their consumers see an empty list.
                                    let exit = match method {
                                        "server.probe" => json!({ "_tag": "Success", "value": json!({}) }),
                                        "server.getConfig" => {
                                            json!({ "_tag": "Success", "value": config["config"].clone() })
                                        }
                                        "server.refreshProviders" | "server.updateProvider" => {
                                            json!({ "_tag": "Success", "value": json!({ "providers": [] }) })
                                        }
                                        m if m.starts_with("subscribe") => {
                                            json!({ "_tag": "Success", "value": Value::Null })
                                        }
                                        m => json!({
                                            "_tag": "Failure",
                                            "cause": [
                                                {
                                                    "_tag": "Fail",
                                                    "error": {
                                                        "_tag": "EnvironmentInternalError",
                                                        "code": "internal_error",
                                                        "reason": "internal_error",
                                                        "detail": format!(
                                                            "lean service: `{m}` is not implemented yet"
                                                        ),
                                                        "traceId": "lean",
                                                    },
                                                },
                                            ],
                                        }),
                                    };
                                    if socket
                                        .send(frame(&json!({
                                            "_tag": "Exit",
                                            "requestId": request_id,
                                            "exit": exit,
                                        })))
                                        .await
                                        .is_err()
                                    {
                                        return;
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
                _ = heartbeat.tick() => {
                    if socket.send(frame(&json!({ "_tag": "Pong" }))).await.is_err() {
                        break;
                    }
                }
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

    #[test]
    fn config_snapshot_matches_the_stream_event_shape() {
        let event = server_config_snapshot(&json!({ "environmentId": "local" }));
        assert_eq!(event["version"], json!(1));
        assert_eq!(event["type"], json!("snapshot"));
        let config = event["config"].as_object().expect("config");
        for key in [
            "environment",
            "auth",
            "cwd",
            "keybindingsConfigPath",
            "keybindings",
            "issues",
            "providers",
            "availableEditors",
            "observability",
            "settings",
        ] {
            assert!(config.contains_key(key), "missing {key}");
        }
        let settings = config["settings"].as_object().expect("settings");
        assert!(
            settings.len() > 50,
            "settings defaults too small: {}",
            settings.len()
        );
    }
}
