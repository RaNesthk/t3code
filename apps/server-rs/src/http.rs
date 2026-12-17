//! The HTTP surface: environment descriptor, auth exchange, session state,
//! projects snapshot, and the bundled web client. Wire shapes mirror
//! packages/contracts by hand; the tests below pin them.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use serde_json::{json, Value};

use crate::auth;
use crate::db::{now_ms, Db};
use crate::ws;

pub struct AppState {
    pub db: Arc<Db>,
    pub client_dir: PathBuf,
    pub bootstrap_token: Mutex<Option<String>>,
}

async fn log_requests(
    State(_state): State<Arc<AppState>>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let line = format!("{} {}", request.method(), request.uri().path());
    let response = next.run(request).await;
    let debug = debug_enabled();
    if debug {
        eprintln!("[http] {line} -> {}", response.status());
    }
    response
}

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/.well-known/t3/environment", get(descriptor))
        .route("/api/auth/session", get(session))
        .route("/oauth/token", post(token_exchange))
        .route("/api/auth/browser-session", post(browser_session))
        .route("/api/projects", get(projects))
        .route("/api/orchestration/shell", get(shell))
        .route("/api/auth/websocket-ticket", post(websocket_ticket))
        .route("/api/auth/websocket-ticket/{use}", post(websocket_ticket))
        .route("/ws", axum::routing::get(ws::upgrade))
        .route("/api/observability/v1/traces", post(observability_traces))
        .fallback(get(fallback))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            log_requests,
        ))
        .with_state(state)
}

pub fn environment_descriptor() -> Value {
    json!({
      "environmentId": "local",
      "label": "T3 Code (Lean)",
      "platform": { "os": "windows", "arch": "x64" },
      "serverVersion": env!("CARGO_PKG_VERSION"),
      "orchestrationProtocolVersion": 2,
      "capabilities": { "repositoryIdentity": false },
    })
}

pub fn debug_enabled() -> bool {
    std::env::var("T3CODE_LEAN_DEBUG").is_ok()
}

async fn observability_traces() -> Response {
    (axum::http::StatusCode::NO_CONTENT).into_response()
}

async fn descriptor(State(_state): State<Arc<AppState>>) -> Response {
    json_response(environment_descriptor())
}

pub fn cookie_token(headers: &HeaderMap) -> Option<String> {
    for value in headers.get_all(header::COOKIE).iter() {
        let Ok(text) = value.to_str() else { continue };
        for part in text.split(';') {
            let (name, token) = part.trim().split_once('=')?;
            if name == "t3_session" && !token.is_empty() {
                return Some(token.to_string());
            }
        }
    }
    None
}

async fn session(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let bearer = auth::bearer_from_authorization(
        headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok()),
    );
    let session = bearer
        .and_then(|token| state.db.session(&token))
        .or_else(|| cookie_token(&headers).and_then(|token| state.db.session(&token)));
    json_response(auth::session_state(session.as_ref()))
}

async fn token_exchange(State(state): State<Arc<AppState>>, body: String) -> Response {
    let form = auth::parse_form(&body);
    let subject = form.get("subject_token").cloned().unwrap_or_default();
    let grant = form.get("grant_type").cloned().unwrap_or_default();
    if grant != "urn:ietf:params:oauth:grant-type:token-exchange" || subject.is_empty() {
        return error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "grant_type or subject_token missing",
        );
    }
    let expected = state
        .bootstrap_token
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    if expected.as_deref() != Some(subject.as_str()) {
        eprintln!("[server-rs] exchange mismatch: expected {:?}", expected);
        return error(
            StatusCode::UNAUTHORIZED,
            "invalid_credential",
            "unknown bootstrap token",
        );
    }
    json_response(auth::access_token_result(&auth::issue_session(&state.db)))
}

async fn browser_session(State(state): State<Arc<AppState>>, body: String) -> Response {
    let parsed: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
    let credential = parsed
        .get("credential")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let expected = state
        .bootstrap_token
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    if credential.is_empty() || expected.as_deref() != Some(credential.as_str()) {
        return error(
            StatusCode::UNAUTHORIZED,
            "invalid_credential",
            "unknown bootstrap credential",
        );
    }
    let session = auth::issue_session(&state.db);
    let cookie = format!(
        "t3_session={}; Path=/; HttpOnly; SameSite=Lax",
        session.token
    );
    (
        [(header::SET_COOKIE, cookie.as_str())],
        axum::Json(auth::browser_session_result(&session)),
    )
        .into_response()
}

async fn projects(State(state): State<Arc<AppState>>) -> Response {
    let rows = state.db.list_projects();
    let projects: Vec<Value> = rows
        .iter()
        .map(|row| {
            json!({
              "id": row.id,
              "title": row.title,
              "workspaceRoot": row.workspace_root,
              "defaultModelSelection": null,
              "scripts": [],
              "createdAt": auth::iso(row.created_at),
              "updatedAt": auth::iso(row.updated_at),
              "deletedAt": null,
            })
        })
        .collect();
    json_response(json!({ "projects": projects, "updatedAt": auth::iso(now_ms()) }))
}

async fn websocket_ticket(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    scope: Option<axum::extract::Path<String>>,
) -> Response {
    let _ = scope;
    let bearer = auth::bearer_from_authorization(
        headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok()),
    );
    let session = bearer.and_then(|token| state.db.session(&token));
    let Some(session) = session else {
        return error(
            StatusCode::UNAUTHORIZED,
            "invalid_credential",
            "unknown bearer",
        );
    };
    let ticket = auth::new_token();
    state
        .db
        .issue_ticket(&session.token, &ticket, session.expires_at);
    json_response(json!({
      "ticket": ticket,
      "expiresAt": auth::iso(session.expires_at),
    }))
}

async fn shell(State(state): State<Arc<AppState>>) -> Response {
    json_response(ws::shell_snapshot(&state.db))
}

fn json_response(value: Value) -> Response {
    (
        [(header::CONTENT_TYPE, "application/json; charset=utf-8")],
        value.to_string(),
    )
        .into_response()
}

fn error(status: StatusCode, reason: &str, message: &str) -> Response {
    (
        status,
        axum::Json(json!({ "reason": reason, "message": message })),
    )
        .into_response()
}

/// Bundled web client: exact asset hits, SPA fallback for client routes.
async fn fallback(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    let candidate = state.client_dir.join(path);
    if !path.is_empty() && candidate.is_file() {
        return file_response(&candidate);
    }
    file_response(&state.client_dir.join("index.html"))
}

fn file_response(path: &Path) -> Response {
    match std::fs::read(path) {
        Ok(bytes) => {
            let mime = mime_for(path);
            (
                [
                    (header::CONTENT_TYPE, mime),
                    (header::CACHE_CONTROL, "no-store"),
                ],
                bytes,
            )
                .into_response()
        }
        Err(_) => (StatusCode::NOT_FOUND, "not found").into_response(),
    }
}

fn mime_for(path: &Path) -> &'static str {
    match path.extension().and_then(|e| e.to_str()).unwrap_or("") {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" => "application/json; charset=utf-8",
        "map" => "application/json; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "woff" => "font/woff",
        _ => "application/octet-stream",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::extract::Request;
    use tower::ServiceExt;

    fn test_app() -> Router {
        let dir = std::env::temp_dir().join(format!("t3code-server-rs-http-{}", now_ms()));
        std::fs::create_dir_all(dir.join("assets")).expect("dir");
        std::fs::write(dir.join("index.html"), b"<html>shell</html>").expect("write");
        std::fs::write(dir.join("assets/app.js"), b"console.log(1)").expect("write");
        let db = Arc::new(Db::open(&dir).expect("db"));
        let mut state = Arc::new(AppState {
            db,
            client_dir: dir,
            bootstrap_token: Mutex::new(Some("boot".into())),
        });
        state.db.upsert_project("p1", "Demo", "C:/demo");
        router(state)
    }

    async fn get(app: &Router, uri: &str) -> Response {
        app.clone()
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response")
    }

    async fn post(app: &Router, uri: &str, body: &str) -> Response {
        app.clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(uri)
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(body.to_string()))
                    .expect("request"),
            )
            .await
            .expect("response")
    }

    async fn body(response: Response) -> String {
        let parts = response.into_body();
        String::from_utf8_lossy(&axum::body::to_bytes(parts, 1 << 20).await.expect("bytes"))
            .into_owned()
    }

    #[tokio::test]
    async fn descriptor_and_static_fallback() {
        let app = test_app();
        let descriptor = get(&app, "/.well-known/t3/environment").await;
        assert_eq!(descriptor.status(), StatusCode::OK);
        assert!(body(descriptor).await.contains("T3 Code (Lean)"));
        let spa = get(&app, "/pair").await;
        assert_eq!(spa.status(), StatusCode::OK);
        assert!(body(spa).await.contains("shell"));
        let asset = get(&app, "/assets/app.js").await;
        assert!(body(asset).await.contains("console.log"));
    }

    #[tokio::test]
    async fn exchange_issues_and_guards() {
        let app = test_app();
        let bad = post(&app, "/oauth/token", "grant_type=x&subject_token=boot").await;
        assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
        let unknown = post(&app, "/oauth/token", "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange&subject_token=nope").await;
        assert_eq!(unknown.status(), StatusCode::UNAUTHORIZED);
        let good = post(
      &app,
      "/oauth/token",
      "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange&subject_token=boot&subject_token_type=urn%3At3%3Aparams%3Aoauth%3Atoken-type%3Aenvironment-bootstrap&requested_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Aaccess_token",
    )
    .await;
        assert_eq!(good.status(), StatusCode::OK);
        let value: Value = serde_json::from_str(&body(good).await).expect("json");
        assert_eq!(value["token_type"], json!("Bearer"));
        assert!(value["access_token"].as_str().unwrap().len() == 32);
    }

    #[tokio::test]
    async fn projects_snapshot_shape() {
        let app = test_app();
        let value: Value =
            serde_json::from_str(&body(get(&app, "/api/projects").await).await).expect("json");
        let projects = value["projects"].as_array().expect("array");
        assert_eq!(projects.len(), 1);
        assert_eq!(projects[0]["workspaceRoot"], json!("C:/demo"));
        assert!(value["updatedAt"].as_str().unwrap().ends_with('Z'));
    }
}
