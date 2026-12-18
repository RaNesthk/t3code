//! HTTP surface matching `packages/contracts/src/environmentHttp.ts` and
//! `apps/server/src/http.ts`.

use std::path::Path;
use std::sync::Arc;

use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use serde::Deserialize;
use serde_json::{json, Value};
use tower_http::compression::CompressionLayer;
use tower_http::cors::{Any, CorsLayer};
use tower_http::decompression::RequestDecompressionLayer;
use uuid::Uuid;

use crate::auth::{
    auth_scope_response, client_meta_from_headers, format_http_expires, is_https_request,
    legacy_parent_scope, parse_form, AuthManager, AuthenticatedSession, CredentialError,
    ExchangeError, AUTH_ACCESS_TOKEN_TYPE, AUTH_TOKEN_EXCHANGE_GRANT_TYPE, SESSION_TTL_MS,
};
use crate::assets::{self, AssetManager};
use crate::config::ServerConfig;
use crate::db::{now_iso, Db};
use crate::keybindings::KeybindingsManager;
use crate::server_rpc::ServerRpcState;
use crate::settings::SettingsManager;
use crate::storage::StorageManager;
use crate::ws;

pub struct AppState {
    pub config: Arc<ServerConfig>,
    pub auth: Arc<AuthManager>,
    pub assets: Arc<AssetManager>,
    pub settings: Arc<SettingsManager>,
    pub editors: Arc<crate::editor::EditorManager>,
    pub projects: Arc<crate::projects::ProjectManager>,
    pub workspace: Arc<crate::workspace::WorkspaceManager>,
    pub project_clones: Arc<crate::project_clone::ProjectCloneManager>,
    pub vcs: Arc<crate::vcs::VcsManager>,
    pub review: Arc<crate::review::ReviewManager>,
    pub checkpoints: Arc<crate::checkpoints::CheckpointManager>,
    pub terminals: Arc<crate::terminal::TerminalManager>,
    pub orchestration: Arc<crate::orchestration::OrchestrationManager>,
    pub home_widgets: Arc<crate::home_widgets::HomeWidgetManager>,
    pub server_rpc: Arc<ServerRpcState>,
}

impl AppState {
    pub fn new(db: Arc<Db>, config: Arc<ServerConfig>) -> Result<Arc<Self>, String> {
        let auth = Arc::new(AuthManager::new(db.clone(), config.clone())?);
        let assets = AssetManager::new(db.clone(), config.clone(), auth.clone());
        let settings = SettingsManager::load(config.settings_path.clone())?;
        let keybindings = KeybindingsManager::load(config.keybindings_config_path.clone());
        let storage = StorageManager::new(db.clone(), config.clone(), settings.clone());
        let editors = Arc::new(crate::editor::EditorManager::new());
        let projects = crate::projects::ProjectManager::new(
            db.clone(),
            config.clone(),
            assets.clone(),
            settings.clone(),
        );
        let workspace = crate::workspace::WorkspaceManager::new(db.clone(), assets.clone());
        let project_clones = crate::project_clone::ProjectCloneManager::new();
        project_clones.bind_projects(&projects);
        let vcs = crate::vcs::VcsManager::new(config.clone());
        let review = crate::review::ReviewManager::new(db.clone(), config.clone());
        let checkpoints = crate::checkpoints::CheckpointManager::new(db.clone());
        let terminals = crate::terminal::TerminalManager::new(config.clone());
        let orchestration = crate::orchestration::OrchestrationManager::new(
            db.clone(),
            config.clone(),
            projects.clone(),
        );
        let home_widgets = crate::home_widgets::HomeWidgetManager::new(db.clone());
        let server_rpc = ServerRpcState::new(
            config.clone(),
            auth.clone(),
            settings.clone(),
            keybindings.clone(),
            storage.clone(),
            editors.clone(),
        );
        Ok(Arc::new(Self {
            config,
            auth,
            assets,
            settings,
            editors,
            projects,
            workspace,
            project_clones,
            vcs,
            review,
            checkpoints,
            terminals,
            orchestration,
            home_widgets,
            server_rpc,
        }))
    }
}

pub fn router(state: Arc<AppState>) -> Router {
    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods([Method::GET, Method::HEAD, Method::POST, Method::OPTIONS])
        .allow_headers([
            header::AUTHORIZATION,
            header::CONTENT_TYPE,
            header::CONTENT_ENCODING,
            header::IF_NONE_MATCH,
            header::IF_MODIFIED_SINCE,
            header::IF_RANGE,
            header::RANGE,
            header::HeaderName::from_static("b3"),
            header::HeaderName::from_static("traceparent"),
            header::HeaderName::from_static("dpop"),
            header::HeaderName::from_static("x-t3-orchestration-protocol"),
        ])
        .expose_headers([header::ETAG, header::CONTENT_RANGE, header::ACCEPT_RANGES])
        .max_age(std::time::Duration::from_secs(600));

    Router::new()
        .route("/.well-known/t3/environment", get(descriptor))
        .route("/.well-known/t3/desktop-readiness", get(desktop_readiness))
        .route("/api/auth/session", get(session))
        .route("/api/auth/browser-session", post(browser_session))
        .route("/oauth/token", post(token_exchange))
        .route("/api/auth/websocket-ticket", post(websocket_ticket_bare))
        .route(
            "/api/auth/websocket-ticket/{use}",
            post(websocket_ticket_for),
        )
        .route("/api/auth/pairing-token", post(pairing_token))
        .route("/api/auth/pairing-links/revoke", post(revoke_pairing_link))
        .route("/api/auth/clients/revoke", post(revoke_client))
        .route("/api/auth/clients/revoke-others", post(revoke_other_clients))
        .route(
            "/api/auth/connect-devices/approve",
            post(approve_connect_device),
        )
        .route(
            "/api/auth/connect-devices/revoke",
            post(revoke_connect_device),
        )
        .route("/api/assets/{*rest}", get(assets::get_asset_route))
        .route(
            "/api/attachments/upload/{token}",
            post(assets::post_attachment_upload),
        )
        .route("/api/projects", get(crate::projects::get_projects_http))
        .route(
            "/api/projects/mutate",
            post(crate::projects::post_projects_mutate_http),
        )
        .route(
            "/api/orchestration/shell",
            get(crate::orchestration_http::get_shell_http),
        )
        .route(
            "/api/orchestration/threads/{threadId}",
            get(crate::orchestration_http::get_thread_snapshot_http),
        )
        .route(
            "/api/orchestration/threads/{threadId}/transcript",
            get(crate::orchestration_http::get_thread_transcript_http),
        )
        .route(
            "/api/orchestration/threads/{threadId}/bounded",
            get(crate::orchestration_http::get_thread_bounded_http),
        )
        .route(
            "/api/orchestration/threads/{threadId}/history",
            get(crate::orchestration_http::get_thread_history_http),
        )
        .route("/api/observability/v1/traces", post(observability_traces))
        .route("/api/connect/link-state", get(connect_link_state))
        .route("/api/connect/reachability", post(connect_reachability))
        .route("/api/connect/unlink", post(connect_unlink))
        .route("/api/connect/preferences", post(connect_preferences))
        .route(
            "/api/connect/live-activity-preference",
            post(connect_live_activity_preference),
        )
        .route("/ws", get(ws::upgrade))
        .fallback(get(fallback))
        .layer(CompressionLayer::new())
        .layer(RequestDecompressionLayer::new())
        .layer(cors)
        .with_state(state)
}

pub fn json_response(value: Value) -> Response {
    (
        [(header::CONTENT_TYPE, "application/json; charset=utf-8")],
        value.to_string(),
    )
        .into_response()
}

pub fn no_store_json_response(status: StatusCode, value: Value, extra_cookies: &[String]) -> Response {
    let mut response = (
        status,
        [
            (header::CONTENT_TYPE, "application/json; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
            (header::PRAGMA, "no-cache"),
        ],
        value.to_string(),
    )
        .into_response();
    for cookie in extra_cookies {
        if let Ok(hv) = HeaderValue::from_str(cookie) {
            response.headers_mut().append(header::SET_COOKIE, hv);
        }
    }
    response
}

fn trace_id() -> String {
    Uuid::new_v4().to_string()
}

pub fn http_request_invalid(reason: &str) -> Response {
    (
        StatusCode::BAD_REQUEST,
        axum::Json(json!({
            "_tag": "EnvironmentRequestInvalidError",
            "code": "invalid_request",
            "reason": reason,
            "traceId": trace_id(),
        })),
    )
        .into_response()
}

pub fn http_auth_invalid(reason: &str, credential_failure_reason: Option<&str>) -> Response {
    let mut body = json!({
        "_tag": "EnvironmentAuthInvalidError",
        "code": "auth_invalid",
        "reason": reason,
        "traceId": trace_id(),
    });
    if let Some(cfr) = credential_failure_reason {
        body["credentialFailureReason"] = json!(cfr);
    }
    (StatusCode::UNAUTHORIZED, axum::Json(body)).into_response()
}

pub fn http_scope_required(required_permission: &str) -> Response {
    (
        StatusCode::FORBIDDEN,
        axum::Json(json!({
            "_tag": "EnvironmentScopeRequiredError",
            "code": "insufficient_scope",
            "requiredScope": legacy_parent_scope(required_permission),
            "requiredPermission": required_permission,
            "traceId": trace_id(),
        })),
    )
        .into_response()
}

pub fn http_operation_forbidden(reason: &str) -> Response {
    (
        StatusCode::FORBIDDEN,
        axum::Json(json!({
            "_tag": "EnvironmentOperationForbiddenError",
            "code": "operation_forbidden",
            "reason": reason,
            "traceId": trace_id(),
        })),
    )
        .into_response()
}

pub fn http_connect_approval_pending() -> Response {
    (
        StatusCode::FORBIDDEN,
        axum::Json(json!({
            "_tag": "EnvironmentConnectApprovalPendingError",
            "code": "connect_approval_pending",
            "traceId": trace_id(),
        })),
    )
        .into_response()
}

pub fn http_internal_error(reason: &str, detail: Option<&str>) -> Response {
    let mut body = json!({
        "_tag": "EnvironmentInternalError",
        "code": "internal_error",
        "reason": reason,
        "traceId": trace_id(),
    });
    if let Some(d) = detail {
        body["detail"] = json!(d);
    }
    (StatusCode::INTERNAL_SERVER_ERROR, axum::Json(body)).into_response()
}

pub fn require_http_auth(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<AuthenticatedSession, Response> {
    state.auth.authenticate_http_request(headers).map_err(|err| match err {
        CredentialError::Missing => http_auth_invalid("missing_credential", None),
        CredentialError::Invalid { failure_reason } => {
            http_auth_invalid("invalid_credential", failure_reason)
        }
    })
}

pub fn require_http_scope(
    state: &AppState,
    headers: &HeaderMap,
    scope: &str,
) -> Result<AuthenticatedSession, Response> {
    let session = require_http_auth(state, headers)?;
    if !session.has_scope(scope) {
        return Err(http_scope_required(scope));
    }
    Ok(session)
}

fn build_session_cookie(
    name: &str,
    value: &str,
    expires_iso: &str,
    secure: bool,
) -> String {
    let mut cookie = format!("{name}={value}; HttpOnly; Path=/; SameSite=Lax");
    if let Some(http_exp) = format_http_expires(expires_iso) {
        cookie.push_str(&format!("; Expires={http_exp}"));
    }
    if secure {
        cookie.push_str("; Secure");
    }
    cookie
}

async fn descriptor(State(state): State<Arc<AppState>>) -> Response {
    let name_override = state.settings.environment_name_override();
    json_response(state.config.environment_descriptor(name_override.as_deref()))
}

#[derive(Deserialize)]
struct ReadinessQuery {
    challenge: Option<String>,
}

async fn desktop_readiness(
    State(state): State<Arc<AppState>>,
    Query(query): Query<ReadinessQuery>,
) -> Response {
    let Some(challenge) = query.challenge.filter(|c| !c.is_empty() && c.len() <= 128) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some(proof) = state.auth.desktop_readiness_proof(&challenge) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    ([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], proof).into_response()
}

async fn session(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    match state.auth.authenticate_http_request(&headers) {
        Ok(s) => {
            let body = state.auth.session_state_json(Some(&s));
            if let Some(legacy_token) = s.upgraded_legacy_cookie_token.as_deref() {
                let secure = is_https_request(&headers);
                let primary = build_session_cookie(
                    &state.auth.session_cookie_name(),
                    legacy_token,
                    &s.expires_at_iso,
                    secure,
                );
                let expire_legacy =
                    "t3_session=; HttpOnly; Path=/; SameSite=Lax; Expires=Thu, 01 Jan 1970 00:00:00 GMT".to_string();
                let mut res = json_response(body);
                for c in [primary, expire_legacy] {
                    if let Ok(hv) = HeaderValue::from_str(&c) {
                        res.headers_mut().append(header::SET_COOKIE, hv);
                    }
                }
                res
            } else {
                json_response(body)
            }
        }
        Err(_) => json_response(state.auth.session_state_json(None)),
    }
}

async fn browser_session(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let Ok(parsed) = serde_json::from_str::<Value>(&body) else {
        return http_auth_invalid("missing_credential", None);
    };
    let Some(credential) = parsed
        .get("credential")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return http_auth_invalid("missing_credential", None);
    };

    let meta = client_meta_from_headers(&headers, None, None, None);
    let secure = is_https_request(&headers);

    if let Some(dev_token) = state.config.dev_auth_token.as_deref() {
        if crate::auth::constant_time_eq(credential.as_bytes(), dev_token.as_bytes()) {
            let dev_session = state.auth.dev_auth_session();
            let dev_cookie_name = state.auth.dev_cookie_name().unwrap_or_default();
            let dev_cookie = build_session_cookie(
                &dev_cookie_name,
                dev_token,
                &dev_session.expires_at_iso,
                secure,
            );
            let clear_primary = format!(
                "{}=; HttpOnly; Path=/; SameSite=Lax; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
                state.auth.session_cookie_name()
            );
            let (legacy, perms) = auth_scope_response(&dev_session.scopes);
            return no_store_json_response(
                StatusCode::OK,
                json!({
                    "authenticated": true,
                    "scopes": legacy,
                    "permissions": perms,
                    "sessionMethod": dev_session.method,
                    "expiresAt": dev_session.expires_at_iso,
                }),
                &[dev_cookie, clear_primary],
            );
        }
    }

    match state.auth.exchange_credential(
        credential,
        crate::auth::AUTH_ENVIRONMENT_BOOTSTRAP_TOKEN_TYPE,
        None,
        "browser-session-cookie",
        &meta,
    ) {
        Ok((session, token)) => {
            let cookie = build_session_cookie(
                &state.auth.session_cookie_name(),
                &token,
                &session.expires_at_iso,
                secure,
            );
            let (legacy, perms) = auth_scope_response(&session.scopes);
            no_store_json_response(
                StatusCode::OK,
                json!({
                    "authenticated": true,
                    "scopes": legacy,
                    "permissions": perms,
                    "sessionMethod": session.method,
                    "expiresAt": session.expires_at_iso,
                }),
                &[cookie],
            )
        }
        Err(ExchangeError::ConnectApprovalPending) => http_connect_approval_pending(),
        Err(ExchangeError::InvalidCredential(cfr)) => {
            http_auth_invalid("invalid_credential", cfr)
        }
        Err(ExchangeError::InvalidRequest(reason)) => http_request_invalid(reason),
        Err(ExchangeError::Internal(detail)) => {
            http_internal_error("browser_session_issuance_failed", Some(&detail))
        }
    }
}

async fn token_exchange(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let form = parse_form(&body);
    let grant_type = form.get("grant_type").map(String::as_str).unwrap_or("");
    let subject_token = form
        .get("subject_token")
        .map(|s| s.trim())
        .unwrap_or("");
    let subject_token_type = form
        .get("subject_token_type")
        .map(String::as_str)
        .unwrap_or(crate::auth::AUTH_ENVIRONMENT_BOOTSTRAP_TOKEN_TYPE);
    let requested_token_type = form
        .get("requested_token_type")
        .map(String::as_str)
        .unwrap_or(AUTH_ACCESS_TOKEN_TYPE);

    if grant_type != AUTH_TOKEN_EXCHANGE_GRANT_TYPE
        || subject_token.is_empty()
        || requested_token_type != AUTH_ACCESS_TOKEN_TYPE
    {
        return http_request_invalid("invalid_scope");
    }

    let requested_scopes: Option<Vec<String>> = form.get("scope").map(|raw| {
        raw.split_whitespace()
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect()
    });
    let meta = client_meta_from_headers(
        &headers,
        form.get("client_label").cloned(),
        form.get("client_device_type").cloned(),
        form.get("client_os").cloned(),
    );

    match state.auth.exchange_credential(
        subject_token,
        subject_token_type,
        requested_scopes.as_deref(),
        "bearer-access-token",
        &meta,
    ) {
        Ok((session, token)) => no_store_json_response(
            StatusCode::OK,
            json!({
                "access_token": token,
                "issued_token_type": AUTH_ACCESS_TOKEN_TYPE,
                "token_type": "Bearer",
                "expires_in": SESSION_TTL_MS / 1000,
                "scope": session.scopes.join(" "),
            }),
            &[],
        ),
        Err(ExchangeError::InvalidRequest(reason)) => http_request_invalid(reason),
        Err(ExchangeError::InvalidCredential(cfr)) => {
            http_auth_invalid("invalid_credential", cfr)
        }
        Err(ExchangeError::ConnectApprovalPending) => http_connect_approval_pending(),
        Err(ExchangeError::Internal(detail)) => {
            http_internal_error("access_token_issuance_failed", Some(&detail))
        }
    }
}

async fn websocket_ticket_bare(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    issue_ws_ticket_response(&state, &headers, None)
}

async fn websocket_ticket_for(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(ticket_use): AxumPath<String>,
) -> Response {
    if ticket_use != "rpc" && ticket_use != "media" {
        return http_request_invalid("invalid_command");
    }
    issue_ws_ticket_response(&state, &headers, Some(&ticket_use))
}

fn issue_ws_ticket_response(
    state: &AppState,
    headers: &HeaderMap,
    ticket_use: Option<&str>,
) -> Response {
    let session = match require_http_auth(state, headers) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    match state.auth.mint_websocket_ticket(&session, ticket_use) {
        Ok((ticket, expires_at)) => no_store_json_response(
            StatusCode::OK,
            json!({
                "ticket": ticket,
                "expiresAt": expires_at,
            }),
            &[],
        ),
        Err(detail) => http_internal_error("websocket_ticket_issuance_failed", Some(&detail)),
    }
}

async fn pairing_token(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let session = match require_http_scope(&state, &headers, "access:write") {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let parsed: Value = serde_json::from_str(&body).unwrap_or_else(|_| json!({}));
    let label = parsed
        .get("label")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let scopes = parsed.get("scopes").and_then(Value::as_array).map(|arr| {
        arr.iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect::<Vec<_>>()
    });
    let access = parsed
        .get("access")
        .and_then(Value::as_str)
        .map(str::to_string);
    let purpose = parsed
        .get("purpose")
        .and_then(Value::as_str)
        .map(str::to_string);

    match state
        .auth
        .create_pairing_credential(&session, label, scopes, access, purpose)
    {
        Ok(res) => no_store_json_response(StatusCode::OK, res, &[]),
        Err(ExchangeError::InvalidRequest(reason)) => http_request_invalid(reason),
        Err(ExchangeError::Internal(detail)) => {
            http_internal_error("pairing_credential_issuance_failed", Some(&detail))
        }
        Err(_) => http_internal_error("pairing_credential_issuance_failed", None),
    }
}

async fn revoke_pairing_link(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: String,
) -> Response {
    if let Err(resp) = require_http_scope(&state, &headers, "access:write") {
        return resp;
    }
    let parsed: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
    let Some(id) = parsed
        .get("id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return http_request_invalid("invalid_command");
    };
    match state.auth.revoke_pairing_link(id) {
        Ok(revoked) => json_response(json!({ "revoked": revoked })),
        Err(detail) => http_internal_error("pairing_link_revoke_failed", Some(&detail)),
    }
}

async fn revoke_client(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let caller = match require_http_scope(&state, &headers, "access:write") {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let parsed: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
    let Some(session_id) = parsed
        .get("sessionId")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return http_request_invalid("invalid_command");
    };
    if session_id == caller.session_id {
        return http_operation_forbidden("current_session_revoke_not_allowed");
    }
    match state.auth.revoke_client_session(session_id) {
        Ok(revoked) => json_response(json!({ "revoked": revoked })),
        Err(detail) => http_internal_error("client_session_revoke_failed", Some(&detail)),
    }
}

async fn revoke_other_clients(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    let caller = match require_http_scope(&state, &headers, "access:write") {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    match state.auth.revoke_other_client_sessions(&caller.session_id) {
        Ok(revoked_count) => json_response(json!({ "revokedCount": revoked_count })),
        Err(detail) => http_internal_error("client_session_revoke_failed", Some(&detail)),
    }
}

async fn approve_connect_device(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: String,
) -> Response {
    if let Err(resp) = require_http_scope(&state, &headers, "access:write") {
        return resp;
    }
    let parsed: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
    let Some(pairing_link_id) = parsed
        .get("pairingLinkId")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return http_request_invalid("invalid_command");
    };
    match state.auth.approve_connect_device(pairing_link_id) {
        Ok(approved) => json_response(json!({ "approved": approved })),
        Err(detail) => http_internal_error("connect_device_approve_failed", Some(&detail)),
    }
}

async fn revoke_connect_device(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: String,
) -> Response {
    if let Err(resp) = require_http_scope(&state, &headers, "access:write") {
        return resp;
    }
    let parsed: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
    let Some(tp) = parsed
        .get("proofKeyThumbprint")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return http_request_invalid("invalid_command");
    };
    match state.auth.revoke_connect_device(tp) {
        Ok(revoked) => json_response(json!({ "revoked": revoked })),
        Err(detail) => http_internal_error("connect_device_revoke_failed", Some(&detail)),
    }
}

async fn observability_traces(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = require_http_scope(&state, &headers, "orchestration:operate") {
        return resp;
    }
    StatusCode::NO_CONTENT.into_response()
}

async fn connect_link_state(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = require_http_scope(&state, &headers, "relay:read") {
        return resp;
    }
    json_response(json!({
        "linked": false,
        "linkRevoked": false,
        "cloudUserId": null,
        "relayUrl": null,
        "relayIssuer": null,
        "managedTunnelActive": false,
        "publishAgentActivity": false,
        "holdWebhooksWhileOffline": false,
        "linkableHere": false,
    }))
}

async fn connect_reachability(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = require_http_scope(&state, &headers, "relay:read") {
        return resp;
    }
    json_response(json!({
        "status": "unreachable",
        "checkedAt": now_iso(),
        "cause": "not_linked",
        "reason": "The server has not set up a T3 Connect tunnel.",
        "hint": null,
        "fix": "Run `t3 connect`, then restart T3 Code so it applies the link.",
    }))
}

async fn connect_unlink(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = require_http_scope(&state, &headers, "relay:write") {
        return resp;
    }
    json_response(json!({
        "ok": true,
        "endpointRuntimeStatus": { "status": "disabled" },
    }))
}

async fn connect_preferences(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: String,
) -> Response {
    if let Err(resp) = require_http_scope(&state, &headers, "relay:write") {
        return resp;
    }
    let parsed: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
    if parsed.get("holdWebhooksWhileOffline").is_some() {
        return (
            StatusCode::BAD_REQUEST,
            axum::Json(json!({
                "_tag": "EnvironmentHttpBadRequestError",
                "message": "This environment is not linked to T3 Connect.",
            })),
        )
            .into_response();
    }
    let publish = parsed
        .get("publishAgentActivity")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    json_response(json!({
        "linked": false,
        "linkRevoked": false,
        "cloudUserId": null,
        "relayUrl": null,
        "relayIssuer": null,
        "managedTunnelActive": false,
        "publishAgentActivity": publish,
        "holdWebhooksWhileOffline": false,
        "linkableHere": false,
    }))
}

async fn connect_live_activity_preference(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = require_http_scope(&state, &headers, "relay:write") {
        return resp;
    }
    json_response(json!({ "ok": false }))
}

/// Bundled web client: exact asset hits (path-traversal safe), SPA fallback for client routes.
async fn fallback(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    let raw_path = uri.path().trim_start_matches('/');
    let client_dir = &state.config.client_dir;
    if !raw_path.is_empty() {
        let mut safe = true;
        let candidate = client_dir.join(raw_path);
        for comp in Path::new(raw_path).components() {
            if matches!(
                comp,
                std::path::Component::ParentDir
                    | std::path::Component::RootDir
                    | std::path::Component::Prefix(_)
            ) {
                safe = false;
                break;
            }
        }
        if safe && candidate.is_file() {
            if let (Ok(canon_root), Ok(canon_cand)) =
                (client_dir.canonicalize(), candidate.canonicalize())
            {
                if canon_cand.starts_with(&canon_root) {
                    return file_response(&canon_cand);
                }
            }
        }
    }
    file_response(&client_dir.join("index.html"))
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
        "json" | "map" => "application/json; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "woff" => "font/woff",
        _ => "application/octet-stream",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RuntimeMode;
    use axum::body::Body;
    use axum::extract::Request;
    use tower::ServiceExt;

    fn test_app() -> (Router, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("t3code-rs-http-{}", Uuid::new_v4()));
        let client_dir = dir.join("client");
        std::fs::create_dir_all(client_dir.join("assets")).expect("dir");
        std::fs::write(client_dir.join("index.html"), b"<html>shell</html>").expect("write");
        std::fs::write(client_dir.join("assets/app.js"), b"console.log(1)").expect("write");
        let cfg = Arc::new(
            ServerConfig::from_base_dir(
                dir.clone(),
                dir.clone(),
                client_dir,
                RuntimeMode::Desktop,
                "127.0.0.1".into(),
                3773,
                true,
                Some("boot".into()),
                Some("ready-secret".into()),
                None,
            )
            .expect("cfg"),
        );
        let db = Arc::new(Db::open_at(&cfg.db_path).expect("db"));
        db.upsert_project_test("p1", "Demo", "C:/demo");
        let state = AppState::new(db, cfg).expect("state");
        (router(state), dir)
    }

    async fn get_req(app: &Router, uri: &str, bearer: Option<&str>) -> Response {
        let mut builder = Request::builder().uri(uri);
        if let Some(tok) = bearer {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {tok}"));
        }
        app.clone()
            .oneshot(builder.body(Body::empty()).expect("request"))
            .await
            .expect("response")
    }

    async fn post_req(
        app: &Router,
        uri: &str,
        content_type: &str,
        bearer: Option<&str>,
        body: &str,
    ) -> Response {
        let mut builder = Request::builder()
            .method("POST")
            .uri(uri)
            .header(header::CONTENT_TYPE, content_type);
        if let Some(tok) = bearer {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {tok}"));
        }
        app.clone()
            .oneshot(builder.body(Body::from(body.to_string())).expect("request"))
            .await
            .expect("response")
    }

    async fn body_str(response: Response) -> String {
        String::from_utf8_lossy(
            &axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .expect("bytes"),
        )
        .into_owned()
    }

    #[tokio::test]
    async fn descriptor_readiness_and_static_fallback() {
        let (app, dir) = test_app();
        let desc = get_req(&app, "/.well-known/t3/environment", None).await;
        assert_eq!(desc.status(), StatusCode::OK);
        let desc_json: Value = serde_json::from_str(&body_str(desc).await).unwrap();
        assert_eq!(desc_json["orchestrationProtocolVersion"], json!(2));
        assert_eq!(desc_json["databaseMigration"], json!(160));
        assert!(matches!(
            desc_json["platform"]["os"].as_str(),
            Some("linux" | "darwin" | "windows" | "unknown")
        ));

        let proof = get_req(&app, "/.well-known/t3/desktop-readiness?challenge=abc", None).await;
        assert_eq!(proof.status(), StatusCode::OK);
        let proof_hex = body_str(proof).await;
        assert_eq!(proof_hex.len(), 64);

        let spa = get_req(&app, "/pair", None).await;
        assert_eq!(spa.status(), StatusCode::OK);
        assert!(body_str(spa).await.contains("shell"));

        let asset = get_req(&app, "/assets/app.js", None).await;
        assert_eq!(asset.status(), StatusCode::OK);
        assert!(body_str(asset).await.contains("console.log"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn oauth_browser_session_tickets_and_revocation() {
        let (app, dir) = test_app();
        let bad = post_req(
            &app,
            "/oauth/token",
            "application/x-www-form-urlencoded",
            None,
            "grant_type=x&subject_token=boot",
        )
        .await;
        assert_eq!(bad.status(), StatusCode::BAD_REQUEST);

        let unknown = post_req(
            &app,
            "/oauth/token",
            "application/x-www-form-urlencoded",
            None,
            "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange&subject_token=nope",
        )
        .await;
        assert_eq!(unknown.status(), StatusCode::UNAUTHORIZED);

        let good = post_req(
            &app,
            "/oauth/token",
            "application/x-www-form-urlencoded",
            None,
            "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange&subject_token=boot&subject_token_type=urn%3At3%3Aparams%3Aoauth%3Atoken-type%3Aenvironment-bootstrap&requested_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Aaccess_token",
        )
        .await;
        assert_eq!(good.status(), StatusCode::OK);
        assert_eq!(good.headers()[header::CACHE_CONTROL], "no-store");
        let tok_json: Value = serde_json::from_str(&body_str(good).await).unwrap();
        let access_token = tok_json["access_token"].as_str().unwrap().to_string();
        assert_eq!(tok_json["token_type"], json!("Bearer"));

        // Projects require auth
        let unauth_proj = get_req(&app, "/api/projects", None).await;
        assert_eq!(unauth_proj.status(), StatusCode::UNAUTHORIZED);

        let auth_proj = get_req(&app, "/api/projects", Some(&access_token)).await;
        assert_eq!(auth_proj.status(), StatusCode::OK);
        let proj_json: Value = serde_json::from_str(&body_str(auth_proj).await).unwrap();
        assert_eq!(proj_json["projects"][0]["workspaceRoot"], json!("C:/demo"));

        // WS ticket minting
        let ticket_res = post_req(
            &app,
            "/api/auth/websocket-ticket/rpc",
            "application/json",
            Some(&access_token),
            "{}",
        )
        .await;
        assert_eq!(ticket_res.status(), StatusCode::OK);
        let ticket_json: Value = serde_json::from_str(&body_str(ticket_res).await).unwrap();
        assert!(ticket_json["ticket"].as_str().unwrap().contains('.'));

        // Self-revoke returns 403 current_session_revoke_not_allowed
        let sess_res = get_req(&app, "/api/auth/session", Some(&access_token)).await;
        let sess_json: Value = serde_json::from_str(&body_str(sess_res).await).unwrap();
        let sid = sess_json["sessionId"].as_str().unwrap();
        let self_rev = post_req(
            &app,
            "/api/auth/clients/revoke",
            "application/json",
            Some(&access_token),
            &json!({ "sessionId": sid }).to_string(),
        )
        .await;
        assert_eq!(self_rev.status(), StatusCode::FORBIDDEN);
        let self_rev_json: Value = serde_json::from_str(&body_str(self_rev).await).unwrap();
        assert_eq!(self_rev_json["reason"], json!("current_session_revoke_not_allowed"));

        // Browser session cookie flow
        let bs = post_req(
            &app,
            "/api/auth/browser-session",
            "application/json",
            None,
            r#"{"credential":"boot"}"#,
        )
        .await;
        assert_eq!(bs.status(), StatusCode::OK);
        assert!(bs.headers().get(header::SET_COOKIE).is_some());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
