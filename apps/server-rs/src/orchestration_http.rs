//! HTTP endpoints for Orchestration v2 matching
//! `packages/contracts/src/environmentHttp.ts` and
//! `apps/server/src/orchestration-v2/http.ts`.

use std::collections::HashMap;
use std::sync::Arc;

use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::http::{
    http_internal_error, http_request_invalid, json_response, require_http_scope, AppState,
};
use crate::orchestration::HttpOrRpcError;
use crate::ws::RpcDispatchError;

fn require_orchestration_http(state: &AppState, headers: &HeaderMap) -> Result<(), Response> {
    require_http_scope(state, headers, "orchestration:read")?;
    if headers
        .get("x-t3-orchestration-protocol")
        .and_then(|v| v.to_str().ok())
        != Some("2")
    {
        return Err(http_request_invalid("invalid_command"));
    }
    Ok(())
}

fn http_not_found(reason: &str) -> Response {
    (
        StatusCode::NOT_FOUND,
        axum::Json(json!({
            "_tag": "EnvironmentResourceNotFoundError",
            "code": "not_found",
            "reason": reason,
            "traceId": Uuid::new_v4().to_string(),
        })),
    )
        .into_response()
}

fn map_rpc_to_http_error(err: RpcDispatchError, fallback_reason: &str) -> Response {
    match err {
        RpcDispatchError::Fail(v) => {
            if v.get("_tag").and_then(Value::as_str) == Some("OrchestrationV2GetThreadProjectionError")
                || v.pointer("/cause/_tag").and_then(Value::as_str)
                    == Some("ProjectionStoreThreadNotFoundError")
            {
                return http_not_found("thread_not_found");
            }
            let detail = v
                .get("message")
                .or_else(|| v.get("detail"))
                .and_then(Value::as_str);
            http_internal_error(fallback_reason, detail)
        }
        RpcDispatchError::Die(msg) => http_internal_error(fallback_reason, Some(&msg)),
    }
}

pub async fn get_shell_http(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if let Err(resp) = require_orchestration_http(&state, &headers) {
        return resp;
    }
    if let Some(raw_resume) = query.get("resumeFrom") {
        if let Ok(seq) = raw_resume.trim().parse::<i64>() {
            if state.orchestration.is_resumable_from(seq) {
                return json_response(json!({ "resumable": true }));
            }
        }
    }
    let omit_idle = query.get("omitIdleSubagents").map(String::as_str) == Some("1");
    let omit_older = query.get("omitOlderSettled").map(String::as_str) == Some("1");
    match state
        .orchestration
        .get_shell_snapshot(omit_idle, omit_older)
        .await
    {
        Ok(snap) => json_response(snap),
        Err(e) => map_rpc_to_http_error(e, "orchestration_snapshot_failed"),
    }
}

pub async fn get_thread_snapshot_http(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(thread_id): AxumPath<String>,
) -> Response {
    if let Err(resp) = require_orchestration_http(&state, &headers) {
        return resp;
    }
    match state.orchestration.load_thread_detail_snapshot(&thread_id) {
        Ok(snap) => json_response(snap),
        Err(e) => map_rpc_to_http_error(e, "orchestration_thread_snapshot_failed"),
    }
}

pub async fn get_thread_transcript_http(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(thread_id): AxumPath<String>,
) -> Response {
    if let Err(resp) = require_orchestration_http(&state, &headers) {
        return resp;
    }
    match state.orchestration.load_thread_transcript(&thread_id) {
        Ok(transcript) => json_response(transcript),
        Err(e) => map_rpc_to_http_error(e, "orchestration_thread_snapshot_failed"),
    }
}

pub async fn get_thread_bounded_http(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(thread_id): AxumPath<String>,
) -> Response {
    if let Err(resp) = require_orchestration_http(&state, &headers) {
        return resp;
    }
    let payload = match state.orchestration.load_thread_bounded_snapshot(&thread_id) {
        Ok(v) => v,
        Err(e) => return map_rpc_to_http_error(e, "orchestration_thread_bounded_snapshot_failed"),
    };
    let json_text = payload.to_string();
    let etag = compute_weak_bounded_etag(json_text.as_bytes());
    if matches_if_none_match(
        headers.get(header::IF_NONE_MATCH).and_then(|v| v.to_str().ok()),
        &etag,
    ) {
        let mut resp = StatusCode::NOT_MODIFIED.into_response();
        let h = resp.headers_mut();
        if let Ok(ev) = HeaderValue::from_str(&etag) {
            h.insert(header::ETAG, ev);
        }
        h.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("private, no-cache"),
        );
        h.insert(header::VARY, HeaderValue::from_static("Accept-Encoding"));
        return resp;
    }

    let mut resp = (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json; charset=utf-8")],
        json_text,
    )
        .into_response();
    let h = resp.headers_mut();
    if let Ok(ev) = HeaderValue::from_str(&etag) {
        h.insert(header::ETAG, ev);
    }
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-cache"),
    );
    resp
}

pub async fn get_thread_history_http(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(thread_id): AxumPath<String>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if let Err(resp) = require_orchestration_http(&state, &headers) {
        return resp;
    }
    let Some(cursor) = query.get("cursor").map(String::as_str) else {
        return http_request_invalid("invalid_history_cursor");
    };
    let through_entry_id = query.get("throughEntryId").map(String::as_str);
    match state
        .orchestration
        .load_thread_history_page(&thread_id, cursor, through_entry_id)
    {
        Ok(page) => json_response(page),
        Err(HttpOrRpcError::InvalidCursor) => http_request_invalid("invalid_history_cursor"),
        Err(HttpOrRpcError::Rpc(e)) => {
            map_rpc_to_http_error(e, "orchestration_thread_history_failed")
        }
    }
}

fn compute_weak_bounded_etag(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let dig = hasher.finalize();
    let mut hex = String::with_capacity(32);
    for b in &dig[..16] {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    format!("W/\"tbs-{hex}\"")
}

fn matches_if_none_match(header_val: Option<&str>, etag: &str) -> bool {
    let Some(raw) = header_val else {
        return false;
    };
    let target_core = etag.strip_prefix("W/").unwrap_or(etag);
    raw.split(',').map(str::trim).any(|token| {
        if token == "*" {
            return true;
        }
        let token_core = token.strip_prefix("W/").unwrap_or(token);
        token == etag || token_core == target_core
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ServerConfig;
    use crate::db::Db;
    use crate::http::router;
    use axum::body::Body;
    use axum::http::Request;
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use std::path::PathBuf;
    use tower::ServiceExt;

    struct TempDir(PathBuf);
    impl TempDir {
        fn new() -> Self {
            let p = std::env::temp_dir().join(format!("t3rs-oh-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }
        fn path(&self) -> &std::path::Path {
            &self.0
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    async fn read_body_json(resp: Response) -> Value {
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[tokio::test]
    async fn orchestration_http_endpoints_etag_history_and_404() {
        let dir = TempDir::new();
        let workspace = dir.path().join("repo");
        std::fs::create_dir_all(&workspace).unwrap();
        let cfg = Arc::new(ServerConfig::for_test(dir.path()));
        let db = Arc::new(Db::open_at(&cfg.db_path).unwrap());
        let state = AppState::new(db, cfg).unwrap();

        state
            .projects
            .mutate(&json!({
                "type": "project.create",
                "commandId": "oh-p1",
                "projectId": "p-oh",
                "title": "HTTP Proj",
                "workspaceRoot": workspace.to_string_lossy(),
            }))
            .await
            .unwrap();
        state
            .orchestration
            .dispatch_command(&json!({
                "type": "thread.create",
                "commandId": "oh-t1",
                "threadId": "th-oh",
                "projectId": "p-oh",
                "title": "HTTP Thread",
                "modelSelection": { "provider": "codex", "model": "gpt-5.4" },
                "runtimeMode": "full-access",
                "interactionMode": "default",
                "branch": Value::Null,
                "worktreePath": Value::Null,
            }))
            .await
            .unwrap();
        let msg_res = state
            .orchestration
            .dispatch_command(&json!({
                "type": "message.dispatch",
                "commandId": "oh-m1",
                "threadId": "th-oh",
                "messageId": "m-oh",
                "text": "Hello HTTP",
                "attachments": [],
                "dispatchMode": { "type": "start_immediately" },
            }))
            .await
            .unwrap();
        let head_seq = msg_res["sequence"].as_i64().unwrap();

        let (_, token) = state
            .auth
            .issue_session(
                "test-client",
                crate::auth::ALL_GRANT_SCOPES
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect(),
                "bearer-session-token",
                &crate::auth::ClientRequestMeta {
                    label: Some("test".into()),
                    ip_address: None,
                    user_agent: None,
                    device_type: "desktop".into(),
                    os: None,
                    browser: None,
                },
            )
            .unwrap();
        let auth_hdr = format!("Bearer {token}");

        let app = router(state.clone());

        // 1. Missing protocol header -> 400
        let bad_hdr = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/orchestration/shell")
                    .header("authorization", &auth_hdr)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_hdr.status(), StatusCode::BAD_REQUEST);

        // 2. Shell snapshot & resumeFrom
        let shell_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/orchestration/shell")
                    .header("authorization", &auth_hdr)
                    .header("x-t3-orchestration-protocol", "2")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(shell_resp.status(), StatusCode::OK);
        let shell_json = read_body_json(shell_resp).await;
        assert_eq!(shell_json["schemaVersion"], 2);
        assert_eq!(shell_json["threads"][0]["id"], "th-oh");

        let resumable_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/orchestration/shell?resumeFrom={head_seq}"))
                    .header("authorization", &auth_hdr)
                    .header("x-t3-orchestration-protocol", "2")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resumable_resp.status(), StatusCode::OK);
        assert_eq!(read_body_json(resumable_resp).await, json!({ "resumable": true }));

        // 3. Thread detail + transcript
        let detail = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/orchestration/threads/th-oh")
                    .header("authorization", &auth_hdr)
                    .header("x-t3-orchestration-protocol", "2")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(detail.status(), StatusCode::OK);
        let d_json = read_body_json(detail).await;
        assert_eq!(d_json["projection"]["messages"][0]["text"], "Hello HTTP");

        let transcript = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/orchestration/threads/th-oh/transcript")
                    .header("authorization", &auth_hdr)
                    .header("x-t3-orchestration-protocol", "2")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(transcript.status(), StatusCode::OK);
        let tr_json = read_body_json(transcript).await;
        assert_eq!(tr_json["items"].as_array().unwrap().len(), 1);

        // 4. Bounded snapshot ETag + 304
        let bounded = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/orchestration/threads/th-oh/bounded")
                    .header("authorization", &auth_hdr)
                    .header("x-t3-orchestration-protocol", "2")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bounded.status(), StatusCode::OK);
        let etag = bounded
            .headers()
            .get(header::ETAG)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(etag.starts_with("W/\"tbs-"));

        let cached = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/orchestration/threads/th-oh/bounded")
                    .header("authorization", &auth_hdr)
                    .header("x-t3-orchestration-protocol", "2")
                    .header(header::IF_NONE_MATCH, &etag)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(cached.status(), StatusCode::NOT_MODIFIED);

        // 5. History invalid cursor (400) & valid cursor (200)
        let bad_cur = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/orchestration/threads/th-oh/history?cursor=not-valid-base64")
                    .header("authorization", &auth_hdr)
                    .header("x-t3-orchestration-protocol", "2")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_cur.status(), StatusCode::BAD_REQUEST);
        assert_eq!(read_body_json(bad_cur).await["reason"], "invalid_history_cursor");

        let valid_cur = URL_SAFE_NO_PAD.encode(
            json!({ "v": 1, "seq": head_seq, "st": "th-oh", "si": "item:m-oh", "p": 1 }).to_string().as_bytes(),
        );
        let hist = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/orchestration/threads/th-oh/history?cursor={valid_cur}"))
                    .header("authorization", &auth_hdr)
                    .header("x-t3-orchestration-protocol", "2")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(hist.status(), StatusCode::OK);
        let hist_json = read_body_json(hist).await;
        assert_eq!(hist_json["items"].as_array().unwrap().len(), 1);

        // 6. Missing thread -> 404 EnvironmentResourceNotFoundError
        let missing = app
            .oneshot(
                Request::builder()
                    .uri("/api/orchestration/threads/does-not-exist")
                    .header("authorization", &auth_hdr)
                    .header("x-t3-orchestration-protocol", "2")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);
        let m_json = read_body_json(missing).await;
        assert_eq!(m_json["_tag"], "EnvironmentResourceNotFoundError");
        assert_eq!(m_json["reason"], "thread_not_found");
    }
}
