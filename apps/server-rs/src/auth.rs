//! Authentication, HMAC payload signing, SQLite session/pairing/connect-device
//! persistence, scope authorization, and `subscribeAuthAccess` events.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use axum::http::{header, HeaderMap};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use rand::{Rng, RngCore};
use rusqlite::{params, OptionalExtension};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::sync::broadcast;
use uuid::Uuid;

use crate::config::{RuntimeMode, ServerConfig};
use crate::db::{iso_from_ms, ms_from_iso, now_iso, now_ms, Db};

type HmacSha256 = Hmac<Sha256>;

pub const SESSION_TTL_MS: i64 = 30 * 24 * 60 * 60 * 1000;
pub const WS_TICKET_TTL_MS: i64 = 5 * 60 * 1000;
pub const PAIRING_CODE_TTL_MS: i64 = 15 * 60 * 1000;

pub const PAIRING_CODE_ALPHABET: &[u8] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
pub const PAIRING_CODE_LENGTH: usize = 12;

pub const AUTH_TOKEN_EXCHANGE_GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
pub const AUTH_ACCESS_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:access_token";
pub const AUTH_ENVIRONMENT_BOOTSTRAP_TOKEN_TYPE: &str =
    "urn:t3:params:oauth:token-type:environment-bootstrap";

pub const ALL_GRANT_SCOPES: &[&str] = &[
    "orchestration:read",
    "orchestration:operate",
    "settings:write",
    "providers:manage",
    "environment:maintain",
    "preview:operate",
    "diagnostics:read",
    "terminal:read",
    "terminal:operate",
    "source-control:write",
    "filesystem:read",
    "filesystem:write",
    "access:read",
    "access:write",
    "relay:read",
    "relay:write",
    "relay:configure",
];

pub const STANDARD_CLIENT_SCOPES: &[&str] = &[
    "orchestration:read",
    "orchestration:operate",
    "settings:write",
    "providers:manage",
    "environment:maintain",
    "preview:operate",
    "diagnostics:read",
    "terminal:read",
    "terminal:operate",
    "source-control:write",
    "filesystem:read",
    "filesystem:write",
    "relay:read",
    "access:read",
    "access:write",
    "relay:write",
];

const LEGACY_SCOPES: &[&str] = &[
    "orchestration:read",
    "orchestration:operate",
    "terminal:operate",
    "review:write",
    "access:read",
    "access:write",
    "relay:read",
    "relay:write",
];

pub fn legacy_parent_scope(scope: &str) -> &str {
    match scope {
        "filesystem:read" | "diagnostics:read" => "orchestration:read",
        "settings:write"
        | "providers:manage"
        | "environment:maintain"
        | "preview:operate"
        | "source-control:write"
        | "filesystem:write" => "orchestration:operate",
        "terminal:read" => "terminal:operate",
        "relay:configure" => "relay:write",
        other => other,
    }
}

pub fn auth_scope_response(scopes: &[String]) -> (Vec<String>, Vec<String>) {
    let legacy: Vec<String> = scopes
        .iter()
        .filter(|s| LEGACY_SCOPES.contains(&s.as_str()))
        .cloned()
        .collect();
    (legacy, scopes.to_vec())
}

pub fn mcp_client_scopes(access: &str) -> Vec<String> {
    match access {
        "read-only" => vec!["orchestration:read".into()],
        "full-access" => vec![
            "orchestration:read".into(),
            "orchestration:operate".into(),
            "settings:write".into(),
            "source-control:write".into(),
        ],
        _ => vec![
            "orchestration:read".into(),
            "orchestration:operate".into(),
        ],
    }
}

pub fn mcp_approval_prefix(access: &str) -> Option<&'static str> {
    match access {
        "read-only" => Some("READ"),
        "approval-required" => Some("SUPERVISED"),
        "auto-accept-edits" => Some("EDITS"),
        "auto" => Some("AUTO"),
        "full-access" => Some("FULL"),
        _ => None,
    }
}

#[derive(Clone)]
pub struct PayloadSigner {
    key: [u8; 32],
}

impl PayloadSigner {
    pub fn load_or_create(path: &Path) -> Result<Self, String> {
        if let Ok(bytes) = std::fs::read(path) {
            if bytes.len() == 32 {
                let mut key = [0u8; 32];
                key.copy_from_slice(&bytes);
                return Ok(Self { key });
            }
        }
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let mut key = [0u8; 32];
        rand::rng().fill_bytes(&mut key);
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, key).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
        }
        if std::fs::rename(&tmp, path).is_err() {
            let _ = std::fs::remove_file(&tmp);
            if let Ok(existing) = std::fs::read(path) {
                if existing.len() == 32 {
                    let mut out = [0u8; 32];
                    out.copy_from_slice(&existing);
                    return Ok(Self { key: out });
                }
            }
            std::fs::write(path, key).map_err(|e| e.to_string())?;
        }
        Ok(Self { key })
    }

    pub fn sign_raw(&self, payload: &str) -> Result<String, String> {
        let mut mac = HmacSha256::new_from_slice(&self.key).map_err(|e| e.to_string())?;
        mac.update(payload.as_bytes());
        Ok(URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes()))
    }

    pub fn verify_raw(&self, payload: &str, sig: &str) -> bool {
        let Ok(sig_bytes) = URL_SAFE_NO_PAD.decode(sig) else {
            return false;
        };
        let Ok(mut mac) = HmacSha256::new_from_slice(&self.key) else {
            return false;
        };
        mac.update(payload.as_bytes());
        mac.verify_slice(&sig_bytes).is_ok()
    }

    pub fn sign<T: Serialize>(&self, claims: &T) -> Result<String, String> {
        let json = serde_json::to_vec(claims).map_err(|e| e.to_string())?;
        let payload = URL_SAFE_NO_PAD.encode(json);
        let sig = self.sign_raw(&payload)?;
        Ok(format!("{payload}.{sig}"))
    }

    pub fn verify<T: DeserializeOwned>(&self, token: &str) -> Option<T> {
        let (payload, sig) = token.split_once('.')?;
        if payload.is_empty() || sig.is_empty() {
            return None;
        }
        if !self.verify_raw(payload, sig) {
            return None;
        }
        let payload_bytes = URL_SAFE_NO_PAD.decode(payload).ok()?;
        serde_json::from_slice(&payload_bytes).ok()
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SessionClaims {
    pub v: u8,
    pub kind: String,
    pub sid: String,
    pub sub: String,
    pub scopes: Vec<String>,
    pub method: String,
    pub iat: i64,
    pub exp: i64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct WebSocketClaims {
    pub v: u8,
    pub kind: String,
    pub sid: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aud: Option<String>,
    pub iat: i64,
    pub exp: i64,
}

#[derive(Debug, Clone)]
pub struct AuthenticatedSession {
    pub session_id: String,
    pub subject: String,
    pub scopes: Vec<String>,
    pub method: String,
    pub expires_at_iso: String,
    pub upgraded_legacy_cookie_token: Option<String>,
}

impl AuthenticatedSession {
    pub fn has_scope(&self, scope: &str) -> bool {
        self.scopes.iter().any(|s| s == scope)
    }
}

#[derive(Debug, Clone)]
pub struct ClientRequestMeta {
    pub label: Option<String>,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
    pub device_type: String,
    pub os: Option<String>,
    pub browser: Option<String>,
}

#[derive(Debug, Clone)]
pub enum CredentialError {
    Missing,
    Invalid {
        failure_reason: Option<&'static str>,
    },
}

#[derive(Debug, Clone)]
pub enum ExchangeError {
    InvalidRequest(&'static str),
    InvalidCredential(Option<&'static str>),
    ConnectApprovalPending,
    Internal(String),
}

pub struct AuthManager {
    pub db: std::sync::Arc<Db>,
    pub config: std::sync::Arc<ServerConfig>,
    pub server_signer: PayloadSigner,
    pub asset_signer: PayloadSigner,
    pub access_tx: broadcast::Sender<Value>,
    pub revoked_tx: broadcast::Sender<String>,
    revision: AtomicU64,
    connected_counts: Mutex<HashMap<String, usize>>,
}

impl AuthManager {
    pub fn new(db: std::sync::Arc<Db>, config: std::sync::Arc<ServerConfig>) -> Result<Self, String> {
        let server_signer =
            PayloadSigner::load_or_create(&config.secrets_dir.join("server-signing-key.bin"))?;
        let asset_signer =
            PayloadSigner::load_or_create(&config.secrets_dir.join("asset-access-signing-key.bin"))?;
        let (access_tx, _) = broadcast::channel(128);
        let (revoked_tx, _) = broadcast::channel(64);
        Ok(Self {
            db,
            config,
            server_signer,
            asset_signer,
            access_tx,
            revoked_tx,
            revision: AtomicU64::new(1),
            connected_counts: Mutex::new(HashMap::new()),
        })
    }

    fn next_revision(&self) -> u64 {
        self.revision.fetch_add(1, Ordering::Relaxed) + 1
    }

    pub fn policy(&self) -> &'static str {
        match self.config.mode {
            RuntimeMode::Desktop => "desktop-managed-local",
            RuntimeMode::Web => {
                if self.config.is_loopback_host() {
                    "loopback-browser"
                } else {
                    "remote-reachable"
                }
            }
        }
    }

    pub fn session_cookie_name(&self) -> String {
        match self.config.mode {
            RuntimeMode::Desktop => format!("t3_session_{}", self.config.port),
            RuntimeMode::Web if !self.config.is_loopback_host() => {
                let hex = sha256_hex(self.config.environment_id.as_bytes());
                format!("t3_session_{}", &hex[..12])
            }
            RuntimeMode::Web => {
                let hex = sha256_hex(self.config.state_dir.to_string_lossy().as_bytes());
                format!("t3_session_{}_{}", self.config.port, &hex[..12])
            }
        }
    }

    pub fn dev_cookie_name(&self) -> Option<String> {
        self.config
            .dev_auth_token
            .as_deref()
            .map(|t| format!("t3_dev_session_{}", sha256_hex(t.as_bytes())))
    }

    pub fn auth_descriptor(&self) -> Value {
        let bootstrap_methods = match self.config.mode {
            RuntimeMode::Desktop => vec!["desktop-bootstrap", "one-time-token"],
            RuntimeMode::Web => vec!["one-time-token"],
        };
        json!({
            "policy": self.policy(),
            "bootstrapMethods": bootstrap_methods,
            "sessionMethods": ["browser-session-cookie", "bearer-access-token", "dpop-access-token"],
            "sessionCookieName": self.session_cookie_name(),
            "serverUpdateScope": "environment:maintain",
        })
    }

    pub fn session_state_json(&self, session: Option<&AuthenticatedSession>) -> Value {
        match session {
            Some(s) => {
                let (legacy, perms) = auth_scope_response(&s.scopes);
                json!({
                    "authenticated": true,
                    "auth": self.auth_descriptor(),
                    "scopes": legacy,
                    "permissions": perms,
                    "sessionMethod": s.method,
                    "sessionId": s.session_id,
                    "expiresAt": s.expires_at_iso,
                })
            }
            None => json!({
                "authenticated": false,
                "auth": self.auth_descriptor(),
            }),
        }
    }

    pub fn desktop_readiness_proof(&self, challenge: &str) -> Option<String> {
        let secret = self.config.desktop_readiness_secret.as_deref()?;
        let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).ok()?;
        mac.update(format!("t3-desktop-readiness:{challenge}").as_bytes());
        Some(hex_encode(&mac.finalize().into_bytes()))
    }

    pub fn mark_connected(&self, session_id: &str) {
        {
            let mut guard = self
                .connected_counts
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            *guard.entry(session_id.to_string()).or_insert(0) += 1;
        }
        let now = now_iso();
        let _ = self.db.with_conn(|conn| {
            conn.execute(
                "UPDATE auth_sessions SET last_connected_at = ?1 WHERE session_id = ?2",
                params![now, session_id],
            )?;
            Ok(())
        });
        if let Some(client) = self.load_client_session(session_id, None) {
            let _ = self.access_tx.send(json!({
                "version": 1,
                "revision": self.next_revision(),
                "type": "clientUpserted",
                "payload": client,
            }));
        }
    }

    pub fn mark_disconnected(&self, session_id: &str) {
        {
            let mut guard = self
                .connected_counts
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(count) = guard.get_mut(session_id) {
                if *count <= 1 {
                    guard.remove(session_id);
                } else {
                    *count -= 1;
                }
            }
        }
        if let Some(client) = self.load_client_session(session_id, None) {
            let _ = self.access_tx.send(json!({
                "version": 1,
                "revision": self.next_revision(),
                "type": "clientUpserted",
                "payload": client,
            }));
        }
    }

    fn is_connected(&self, session_id: &str) -> bool {
        self.connected_counts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(session_id)
            .copied()
            .unwrap_or(0)
            > 0
    }

    pub fn issue_session(
        &self,
        subject: &str,
        scopes: Vec<String>,
        method: &str,
        meta: &ClientRequestMeta,
    ) -> Result<(AuthenticatedSession, String), String> {
        let session_id = Uuid::new_v4().to_string();
        let now = now_ms();
        let expires = now + SESSION_TTL_MS;
        let issued_iso = iso_from_ms(now);
        let expires_iso = iso_from_ms(expires);
        let scopes_json = serde_json::to_string(&scopes).map_err(|e| e.to_string())?;

        self.db.with_conn(|conn| {
            conn.execute(
                "INSERT INTO auth_sessions (
                    session_id, subject, scopes, method,
                    client_label, client_ip_address, client_user_agent,
                    client_device_type, client_os, client_browser,
                    issued_at, expires_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                params![
                    session_id,
                    subject,
                    scopes_json,
                    method,
                    meta.label,
                    meta.ip_address,
                    meta.user_agent,
                    meta.device_type,
                    meta.os,
                    meta.browser,
                    issued_iso,
                    expires_iso,
                ],
            )?;
            Ok(())
        })?;

        let claims = SessionClaims {
            v: 2,
            kind: "session".into(),
            sid: session_id.clone(),
            sub: subject.to_string(),
            scopes: scopes.clone(),
            method: method.to_string(),
            iat: now,
            exp: expires,
        };
        let token = self.server_signer.sign(&claims)?;

        if let Some(client) = self.load_client_session(&session_id, None) {
            let _ = self.access_tx.send(json!({
                "version": 1,
                "revision": self.next_revision(),
                "type": "clientUpserted",
                "payload": client,
            }));
        }

        let session = AuthenticatedSession {
            session_id,
            subject: subject.to_string(),
            scopes,
            method: method.to_string(),
            expires_at_iso: expires_iso,
            upgraded_legacy_cookie_token: None,
        };
        Ok((session, token))
    }

    pub fn verify_session_token(&self, token: &str) -> Result<AuthenticatedSession, CredentialError> {
        let claims: SessionClaims = self
            .server_signer
            .verify(token)
            .ok_or(CredentialError::Invalid {
                failure_reason: None,
            })?;
        if claims.kind != "session" {
            return Err(CredentialError::Invalid {
                failure_reason: None,
            });
        }
        let now = now_ms();
        if claims.exp <= now {
            return Err(CredentialError::Invalid {
                failure_reason: Some("session_expired"),
            });
        }

        let row = self
            .db
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT subject, scopes, method, expires_at, revoked_at
                     FROM auth_sessions
                     WHERE session_id = ?1",
                    params![claims.sid],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, String>(3)?,
                            r.get::<_, Option<String>>(4)?,
                        ))
                    },
                )
                .optional()
            })
            .map_err(|_| CredentialError::Invalid {
                failure_reason: None,
            })?;

        let Some((subject, scopes_json, method, expires_at_iso, revoked_at)) = row else {
            return Err(CredentialError::Invalid {
                failure_reason: None,
            });
        };
        if revoked_at.is_some() {
            return Err(CredentialError::Invalid {
                failure_reason: Some("session_revoked"),
            });
        }
        if ms_from_iso(&expires_at_iso).unwrap_or(0) <= now {
            return Err(CredentialError::Invalid {
                failure_reason: Some("session_expired"),
            });
        }
        let scopes: Vec<String> = serde_json::from_str(&scopes_json).unwrap_or(claims.scopes);
        Ok(AuthenticatedSession {
            session_id: claims.sid,
            subject,
            scopes,
            method,
            expires_at_iso,
            upgraded_legacy_cookie_token: None,
        })
    }

    pub fn authenticate_http_request(
        &self,
        headers: &HeaderMap,
    ) -> Result<AuthenticatedSession, CredentialError> {
        let primary_cookie = self.session_cookie_name();
        let cookies = parse_cookies(headers);
        let auth_header = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok());

        // Precedence matching EnvironmentAuth.selectRequestCredential:
        // primary cookie -> Authorization Bearer/DPoP -> legacy t3_session cookie -> dev cookie
        if let Some(token) = cookies.get(&primary_cookie) {
            if !is_browser_origin_allowed(headers) {
                return Err(CredentialError::Invalid {
                    failure_reason: None,
                });
            }
            return self.verify_session_token(token);
        }

        if let Some(bearer) = bearer_from_authorization(auth_header) {
            return self.verify_session_token(&bearer);
        }

        if let Some(legacy_token) = cookies.get("t3_session") {
            if !is_browser_origin_allowed(headers) {
                return Err(CredentialError::Invalid {
                    failure_reason: None,
                });
            }
            let mut session = self.verify_session_token(legacy_token)?;
            session.upgraded_legacy_cookie_token = Some(legacy_token.clone());
            return Ok(session);
        }

        if auth_header.is_none() {
            if let (Some(dev_cookie), Some(dev_token)) =
                (self.dev_cookie_name(), self.config.dev_auth_token.as_deref())
            {
                if let Some(cookie_val) = cookies.get(&dev_cookie) {
                    if constant_time_eq(cookie_val.as_bytes(), dev_token.as_bytes())
                        && is_browser_origin_allowed(headers)
                    {
                        return Ok(self.dev_auth_session());
                    }
                }
            }
        }

        Err(CredentialError::Missing)
    }

    pub fn dev_auth_session(&self) -> AuthenticatedSession {
        let hex = sha256_hex(
            self.config
                .dev_auth_token
                .as_deref()
                .unwrap_or("")
                .as_bytes(),
        );
        AuthenticatedSession {
            session_id: format!("dev-auth-{}", &hex[..16]),
            subject: "dev-auth".into(),
            scopes: ALL_GRANT_SCOPES.iter().map(|s| (*s).to_string()).collect(),
            method: "browser-session-cookie".into(),
            expires_at_iso: "9999-12-31T23:59:59.999Z".into(),
            upgraded_legacy_cookie_token: None,
        }
    }

    pub fn mint_websocket_ticket(
        &self,
        session: &AuthenticatedSession,
        aud: Option<&str>,
    ) -> Result<(String, String), String> {
        let now = now_ms();
        let exp = now + WS_TICKET_TTL_MS;
        let claims = WebSocketClaims {
            v: 1,
            kind: "websocket".into(),
            sid: session.session_id.clone(),
            aud: aud.map(str::to_string),
            iat: now,
            exp,
        };
        let ticket = self.server_signer.sign(&claims)?;
        Ok((ticket, iso_from_ms(exp)))
    }

    pub fn authenticate_websocket_upgrade(
        &self,
        query: &str,
        headers: &HeaderMap,
        required_use: &str,
    ) -> Result<AuthenticatedSession, CredentialError> {
        let params = parse_query(query);
        if let Some(ticket) = params.get("wsTicket").or_else(|| params.get("ticket")) {
            let claims: WebSocketClaims =
                self.server_signer
                    .verify(ticket)
                    .ok_or(CredentialError::Invalid {
                        failure_reason: None,
                    })?;
            if claims.kind != "websocket" {
                return Err(CredentialError::Invalid {
                    failure_reason: None,
                });
            }
            if let Some(aud) = claims.aud.as_deref() {
                if aud != required_use {
                    return Err(CredentialError::Invalid {
                        failure_reason: None,
                    });
                }
            }
            if claims.exp <= now_ms() {
                return Err(CredentialError::Invalid {
                    failure_reason: Some("session_expired"),
                });
            }
            // Look up active session in SQLite
            if let Some(dev_token) = self.config.dev_auth_token.as_deref() {
                let expected = self.dev_auth_session();
                if claims.sid == expected.session_id && !dev_token.is_empty() {
                    return Ok(expected);
                }
            }
            return self.lookup_active_session_by_id(&claims.sid);
        }
        self.authenticate_http_request(headers)
    }

    fn lookup_active_session_by_id(
        &self,
        session_id: &str,
    ) -> Result<AuthenticatedSession, CredentialError> {
        let now = now_ms();
        let row = self
            .db
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT subject, scopes, method, expires_at, revoked_at
                     FROM auth_sessions
                     WHERE session_id = ?1",
                    params![session_id],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, String>(3)?,
                            r.get::<_, Option<String>>(4)?,
                        ))
                    },
                )
                .optional()
            })
            .map_err(|_| CredentialError::Invalid {
                failure_reason: None,
            })?;
        let Some((subject, scopes_json, method, expires_at_iso, revoked_at)) = row else {
            return Err(CredentialError::Invalid {
                failure_reason: None,
            });
        };
        if revoked_at.is_some() {
            return Err(CredentialError::Invalid {
                failure_reason: Some("session_revoked"),
            });
        }
        if ms_from_iso(&expires_at_iso).unwrap_or(0) <= now {
            return Err(CredentialError::Invalid {
                failure_reason: Some("session_expired"),
            });
        }
        let scopes: Vec<String> = serde_json::from_str(&scopes_json).unwrap_or_default();
        Ok(AuthenticatedSession {
            session_id: session_id.to_string(),
            subject,
            scopes,
            method,
            expires_at_iso,
            upgraded_legacy_cookie_token: None,
        })
    }

    pub fn exchange_credential(
        &self,
        credential: &str,
        subject_token_type: &str,
        requested_scopes: Option<&[String]>,
        session_method: &str,
        meta: &ClientRequestMeta,
    ) -> Result<(AuthenticatedSession, String), ExchangeError> {
        if subject_token_type == AUTH_ACCESS_TOKEN_TYPE {
            let existing = self
                .verify_session_token(credential)
                .map_err(|e| match e {
                    CredentialError::Invalid { failure_reason } => {
                        ExchangeError::InvalidCredential(failure_reason)
                    }
                    CredentialError::Missing => ExchangeError::InvalidCredential(None),
                })?;
            let scopes = filter_requested_scopes(&existing.scopes, requested_scopes)
                .map_err(ExchangeError::InvalidRequest)?;
            return self
                .issue_session(&existing.subject, scopes, session_method, meta)
                .map_err(ExchangeError::Internal);
        }

        if subject_token_type != AUTH_ENVIRONMENT_BOOTSTRAP_TOKEN_TYPE {
            return Err(ExchangeError::InvalidCredential(None));
        }

        // Check static desktop bootstrap token
        if let Some(expected) = self.config.desktop_bootstrap_token.as_deref() {
            if constant_time_eq(credential.as_bytes(), expected.as_bytes()) {
                let granted: Vec<String> =
                    ALL_GRANT_SCOPES.iter().map(|s| (*s).to_string()).collect();
                let scopes = filter_requested_scopes(&granted, requested_scopes)
                    .map_err(ExchangeError::InvalidRequest)?;
                return self
                    .issue_session("desktop-bootstrap", scopes, session_method, meta)
                    .map_err(ExchangeError::Internal);
            }
        }

        // Check reusable dev auth token
        if let Some(dev_token) = self.config.dev_auth_token.as_deref() {
            if constant_time_eq(credential.as_bytes(), dev_token.as_bytes()) {
                let granted: Vec<String> =
                    ALL_GRANT_SCOPES.iter().map(|s| (*s).to_string()).collect();
                let scopes = filter_requested_scopes(&granted, requested_scopes)
                    .map_err(ExchangeError::InvalidRequest)?;
                return self
                    .issue_session("dev-auth", scopes, session_method, meta)
                    .map_err(ExchangeError::Internal);
            }
        }

        // Check one-time pairing links in SQLite
        let now_iso_str = now_iso();
        let now = now_ms();
        let normalized_cred = credential.trim();
        enum ConsumeResult {
            NotFound,
            ApprovalPending,
            Consumed {
                id: String,
                subject: String,
                scopes: Vec<String>,
            },
        }
        let outcome = self
            .db
            .with_tx(|tx| {
                let row: Option<(String, String, String, String, Option<String>, Option<String>, i64, i64, Option<String>)> = tx
                    .query_row(
                        "SELECT id, subject, scopes, expires_at, consumed_at, revoked_at,
                                requires_connect_approval, connect_denied, proof_key_thumbprint
                         FROM auth_pairing_links
                         WHERE credential = ?1 OR credential = ?2",
                        params![normalized_cred, normalized_cred.to_ascii_uppercase()],
                        |r| {
                            Ok((
                                r.get(0)?,
                                r.get(1)?,
                                r.get(2)?,
                                r.get(3)?,
                                r.get(4)?,
                                r.get(5)?,
                                r.get(6)?,
                                r.get(7)?,
                                r.get(8)?,
                            ))
                        },
                    )
                    .optional()?;
                let Some((
                    id,
                    subject,
                    scopes_json,
                    expires_at,
                    consumed_at,
                    revoked_at,
                    requires_connect_approval,
                    connect_denied,
                    thumbprint,
                )) = row
                else {
                    return Ok(ConsumeResult::NotFound);
                };
                if consumed_at.is_some()
                    || revoked_at.is_some()
                    || connect_denied != 0
                    || ms_from_iso(&expires_at).unwrap_or(0) <= now
                {
                    return Ok(ConsumeResult::NotFound);
                }
                if requires_connect_approval != 0 {
                    let approved: bool = if let Some(tp) = thumbprint.as_deref() {
                        tx.query_row(
                            "SELECT EXISTS(SELECT 1 FROM auth_connect_devices WHERE proof_key_thumbprint = ?1)",
                            params![tp],
                            |r| r.get(0),
                        )?
                    } else {
                        false
                    };
                    if !approved {
                        return Ok(ConsumeResult::ApprovalPending);
                    }
                }
                let updated = tx.execute(
                    "UPDATE auth_pairing_links
                     SET consumed_at = ?1
                     WHERE id = ?2 AND consumed_at IS NULL AND revoked_at IS NULL",
                    params![now_iso_str, id],
                )?;
                if updated == 0 {
                    return Ok(ConsumeResult::NotFound);
                }
                let scopes: Vec<String> = serde_json::from_str(&scopes_json).unwrap_or_default();
                Ok(ConsumeResult::Consumed { id, subject, scopes })
            })
            .map_err(ExchangeError::Internal)?;

        match outcome {
            ConsumeResult::NotFound => Err(ExchangeError::InvalidCredential(None)),
            ConsumeResult::ApprovalPending => Err(ExchangeError::ConnectApprovalPending),
            ConsumeResult::Consumed {
                id,
                subject,
                scopes,
            } => {
                let _ = self.access_tx.send(json!({
                    "version": 1,
                    "revision": self.next_revision(),
                    "type": "pairingLinkRemoved",
                    "payload": { "id": id },
                }));
                let effective_scopes = filter_requested_scopes(&scopes, requested_scopes)
                    .map_err(ExchangeError::InvalidRequest)?;
                self.issue_session(&subject, effective_scopes, session_method, meta)
                    .map_err(ExchangeError::Internal)
            }
        }
    }

    pub fn create_pairing_credential(
        &self,
        caller: &AuthenticatedSession,
        label: Option<String>,
        requested_scopes: Option<Vec<String>>,
        access: Option<String>,
        purpose: Option<String>,
    ) -> Result<Value, ExchangeError> {
        let scopes: Vec<String> = if let Some(ref acc) = access {
            mcp_client_scopes(acc)
        } else if let Some(req) = requested_scopes {
            if req.is_empty() {
                return Err(ExchangeError::InvalidRequest("invalid_scope"));
            }
            for s in &req {
                if !ALL_GRANT_SCOPES.contains(&s.as_str()) {
                    return Err(ExchangeError::InvalidRequest("invalid_scope"));
                }
                if !caller.has_scope(s) {
                    return Err(ExchangeError::InvalidRequest("scope_not_granted"));
                }
            }
            req
        } else {
            STANDARD_CLIENT_SCOPES
                .iter()
                .filter(|s| caller.has_scope(s))
                .map(|s| (*s).to_string())
                .collect()
        };

        for s in &scopes {
            if !caller.has_scope(s) {
                return Err(ExchangeError::InvalidRequest("scope_not_granted"));
            }
        }

        let random_part = random_pairing_code();
        let credential = if let Some(ref acc) = access {
            if purpose.is_none() {
                if let Some(prefix) = mcp_approval_prefix(acc) {
                    format!("{prefix}-{random_part}")
                } else {
                    random_part
                }
            } else {
                random_part
            }
        } else {
            random_part
        };

        let id = Uuid::new_v4().to_string();
        let subject = if purpose.as_deref() == Some("peer-link") {
            "peer-link"
        } else {
            "one-time-token"
        };
        let now = now_ms();
        let created_at = iso_from_ms(now);
        let expires_at = iso_from_ms(now + PAIRING_CODE_TTL_MS);
        let scopes_json = serde_json::to_string(&scopes).map_err(|e| ExchangeError::Internal(e.to_string()))?;

        self.db
            .with_conn(|conn| {
                conn.execute(
                    "INSERT INTO auth_pairing_links
                     (id, credential, method, scopes, subject, label, created_at, expires_at)
                     VALUES (?1, ?2, 'one-time-token', ?3, ?4, ?5, ?6, ?7)",
                    params![id, credential, scopes_json, subject, label, created_at, expires_at],
                )?;
                Ok(())
            })
            .map_err(ExchangeError::Internal)?;

        let (legacy, perms) = auth_scope_response(&scopes);
        let mut link_obj = json!({
            "id": id,
            "scopes": legacy,
            "permissions": perms,
            "subject": subject,
            "createdAt": created_at,
            "expiresAt": expires_at,
        });
        if let Some(ref l) = label {
            link_obj["label"] = json!(l);
        }
        let _ = self.access_tx.send(json!({
            "version": 1,
            "revision": self.next_revision(),
            "type": "pairingLinkUpserted",
            "payload": link_obj,
        }));

        let mut res = json!({
            "id": id,
            "credential": credential,
            "expiresAt": expires_at,
        });
        if let Some(l) = label {
            res["label"] = json!(l);
        }
        if let Some(p) = purpose {
            res["purpose"] = json!(p);
        }
        if let Some(a) = access {
            res["access"] = json!(a);
        }
        Ok(res)
    }

    pub fn revoke_pairing_link(&self, id: &str) -> Result<bool, String> {
        let now = now_iso();
        let updated = self.db.with_conn(|conn| {
            conn.execute(
                "UPDATE auth_pairing_links
                 SET revoked_at = ?1
                 WHERE id = ?2 AND revoked_at IS NULL AND consumed_at IS NULL",
                params![now, id],
            )
        })?;
        if updated > 0 {
            let _ = self.access_tx.send(json!({
                "version": 1,
                "revision": self.next_revision(),
                "type": "pairingLinkRemoved",
                "payload": { "id": id },
            }));
        }
        Ok(updated > 0)
    }

    pub fn revoke_client_session(&self, session_id: &str) -> Result<bool, String> {
        let now = now_iso();
        let updated = self.db.with_conn(|conn| {
            conn.execute(
                "UPDATE auth_sessions
                 SET revoked_at = ?1
                 WHERE session_id = ?2 AND revoked_at IS NULL",
                params![now, session_id],
            )
        })?;
        if updated > 0 {
            let _ = self.revoked_tx.send(session_id.to_string());
            let _ = self.access_tx.send(json!({
                "version": 1,
                "revision": self.next_revision(),
                "type": "clientRemoved",
                "payload": { "sessionId": session_id },
            }));
        }
        Ok(updated > 0)
    }

    pub fn revoke_other_client_sessions(&self, keep_session_id: &str) -> Result<usize, String> {
        let now = now_iso();
        let revoked_ids = self.db.with_tx(|tx| {
            let mut stmt = tx.prepare(
                "SELECT session_id FROM auth_sessions
                 WHERE session_id <> ?1 AND revoked_at IS NULL AND expires_at > ?2",
            )?;
            let ids: Vec<String> = stmt
                .query_map(params![keep_session_id, now], |r| r.get(0))?
                .collect::<Result<Vec<_>, _>>()?;
            tx.execute(
                "UPDATE auth_sessions
                 SET revoked_at = ?1
                 WHERE session_id <> ?2 AND revoked_at IS NULL",
                params![now, keep_session_id],
            )?;
            Ok(ids)
        })?;
        let count = revoked_ids.len();
        for sid in revoked_ids {
            let _ = self.revoked_tx.send(sid.clone());
            let _ = self.access_tx.send(json!({
                "version": 1,
                "revision": self.next_revision(),
                "type": "clientRemoved",
                "payload": { "sessionId": sid },
            }));
        }
        Ok(count)
    }

    pub fn approve_connect_device(&self, pairing_link_id: &str) -> Result<bool, String> {
        let now = now_iso();
        let approved = self.db.with_tx(|tx| {
            let row: Option<(Option<String>, Option<String>)> = tx
                .query_row(
                    "SELECT proof_key_thumbprint, requested_client_json
                     FROM auth_pairing_links
                     WHERE id = ?1 AND revoked_at IS NULL AND consumed_at IS NULL",
                    params![pairing_link_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            let Some((Some(thumbprint), client_json)) = row else {
                return Ok(false);
            };
            tx.execute(
                "INSERT INTO auth_connect_devices (proof_key_thumbprint, client_json, approved_at)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(proof_key_thumbprint) DO UPDATE SET
                   client_json = COALESCE(excluded.client_json, auth_connect_devices.client_json),
                   approved_at = excluded.approved_at",
                params![thumbprint, client_json, now],
            )?;
            Ok(true)
        })?;
        if approved {
            let snapshot = self.auth_access_snapshot(None);
            let _ = self.access_tx.send(json!({
                "version": 1,
                "revision": self.next_revision(),
                "type": "snapshot",
                "payload": snapshot,
            }));
        }
        Ok(approved)
    }

    pub fn revoke_connect_device(&self, proof_key_thumbprint: &str) -> Result<bool, String> {
        let now = now_iso();
        let revoked_sessions = self.db.with_tx(|tx| {
            let deleted = tx.execute(
                "DELETE FROM auth_connect_devices WHERE proof_key_thumbprint = ?1",
                params![proof_key_thumbprint],
            )?;
            if deleted == 0 {
                return Ok(None);
            }
            let mut stmt = tx.prepare(
                "SELECT session_id FROM auth_sessions
                 WHERE proof_key_thumbprint = ?1 AND revoked_at IS NULL",
            )?;
            let ids: Vec<String> = stmt
                .query_map(params![proof_key_thumbprint], |r| r.get(0))?
                .collect::<Result<Vec<_>, _>>()?;
            tx.execute(
                "UPDATE auth_sessions SET revoked_at = ?1
                 WHERE proof_key_thumbprint = ?2 AND revoked_at IS NULL",
                params![now, proof_key_thumbprint],
            )?;
            Ok(Some(ids))
        })?;
        let Some(ids) = revoked_sessions else {
            return Ok(false);
        };
        for sid in ids {
            let _ = self.revoked_tx.send(sid);
        }
        let snapshot = self.auth_access_snapshot(None);
        let _ = self.access_tx.send(json!({
            "version": 1,
            "revision": self.next_revision(),
            "type": "snapshot",
            "payload": snapshot,
        }));
        Ok(true)
    }

    fn load_client_session(
        &self,
        session_id: &str,
        current_session_id: Option<&str>,
    ) -> Option<Value> {
        let now = now_iso();
        self.db
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT session_id, subject, scopes, method, client_label, client_ip_address,
                            client_user_agent, client_device_type, client_os, client_browser,
                            issued_at, expires_at, last_connected_at
                     FROM auth_sessions
                     WHERE session_id = ?1 AND revoked_at IS NULL AND expires_at > ?2",
                    params![session_id, now],
                    |r| self.row_to_client_session(r, current_session_id),
                )
                .optional()
            })
            .ok()
            .flatten()
    }

    fn row_to_client_session(
        &self,
        r: &rusqlite::Row<'_>,
        current_session_id: Option<&str>,
    ) -> rusqlite::Result<Value> {
        let session_id: String = r.get(0)?;
        let subject: String = r.get(1)?;
        let scopes_json: String = r.get(2)?;
        let method: String = r.get(3)?;
        let label: Option<String> = r.get(4)?;
        let ip: Option<String> = r.get(5)?;
        let ua: Option<String> = r.get(6)?;
        let device_type: String = r.get(7)?;
        let os: Option<String> = r.get(8)?;
        let browser: Option<String> = r.get(9)?;
        let issued_at: String = r.get(10)?;
        let expires_at: String = r.get(11)?;
        let last_connected_at: Option<String> = r.get(12)?;

        let scopes: Vec<String> = serde_json::from_str(&scopes_json).unwrap_or_default();
        let (legacy, perms) = auth_scope_response(&scopes);
        let mut client = json!({ "deviceType": device_type });
        if let Some(v) = label {
            client["label"] = json!(v);
        }
        if let Some(v) = ip {
            client["ipAddress"] = json!(v);
        }
        if let Some(v) = ua {
            client["userAgent"] = json!(v);
        }
        if let Some(v) = os {
            client["os"] = json!(v);
        }
        if let Some(v) = browser {
            client["browser"] = json!(v);
        }
        Ok(json!({
            "sessionId": session_id,
            "subject": subject,
            "scopes": legacy,
            "permissions": perms,
            "method": method,
            "client": client,
            "issuedAt": issued_at,
            "expiresAt": expires_at,
            "lastConnectedAt": last_connected_at,
            "connected": self.is_connected(&session_id),
            "current": current_session_id == Some(session_id.as_str()),
        }))
    }

    pub fn auth_access_snapshot(&self, current_session_id: Option<&str>) -> Value {
        let now = now_iso();
        let (links, sessions, devices) = self
            .db
            .with_conn(|conn| {
                let mut l_stmt = conn.prepare(
                    "SELECT id, scopes, subject, label, created_at, expires_at,
                            proof_key_thumbprint, requires_connect_approval, requested_client_json
                     FROM auth_pairing_links
                     WHERE revoked_at IS NULL AND consumed_at IS NULL AND expires_at > ?1
                     ORDER BY created_at DESC",
                )?;
                let links = l_stmt
                    .query_map(params![now], |r| {
                        let id: String = r.get(0)?;
                        let scopes_json: String = r.get(1)?;
                        let subject: String = r.get(2)?;
                        let label: Option<String> = r.get(3)?;
                        let created_at: String = r.get(4)?;
                        let expires_at: String = r.get(5)?;
                        let thumbprint: Option<String> = r.get(6)?;
                        let req_approval: i64 = r.get(7)?;
                        let req_client_json: Option<String> = r.get(8)?;
                        let scopes: Vec<String> =
                            serde_json::from_str(&scopes_json).unwrap_or_default();
                        let (legacy, perms) = auth_scope_response(&scopes);
                        let mut obj = json!({
                            "id": id,
                            "scopes": legacy,
                            "permissions": perms,
                            "subject": subject,
                            "createdAt": created_at,
                            "expiresAt": expires_at,
                        });
                        if let Some(l) = label {
                            obj["label"] = json!(l);
                        }
                        if req_approval != 0 {
                            if let Some(tp) = thumbprint {
                                let mut req_obj = json!({
                                    "verificationCode": connect_device_verification_code(&tp),
                                });
                                if let Some(cj) = req_client_json
                                    .as_deref()
                                    .and_then(|s| serde_json::from_str::<Value>(s).ok())
                                {
                                    req_obj["client"] = cj;
                                }
                                obj["connectDeviceRequest"] = req_obj;
                            }
                        }
                        Ok(obj)
                    })?
                    .collect::<Result<Vec<_>, _>>()?;

                let mut s_stmt = conn.prepare(
                    "SELECT session_id, subject, scopes, method, client_label, client_ip_address,
                            client_user_agent, client_device_type, client_os, client_browser,
                            issued_at, expires_at, last_connected_at
                     FROM auth_sessions
                     WHERE revoked_at IS NULL AND expires_at > ?1
                     ORDER BY issued_at DESC",
                )?;
                let sessions = s_stmt
                    .query_map(params![now], |r| {
                        self.row_to_client_session(r, current_session_id)
                    })?
                    .collect::<Result<Vec<_>, _>>()?;

                let mut d_stmt = conn.prepare(
                    "SELECT proof_key_thumbprint, client_json, approved_at
                     FROM auth_connect_devices
                     ORDER BY approved_at DESC",
                )?;
                let devices = d_stmt
                    .query_map([], |r| {
                        let tp: String = r.get(0)?;
                        let client_json: Option<String> = r.get(1)?;
                        let approved_at: String = r.get(2)?;
                        let mut obj = json!({
                            "proofKeyThumbprint": tp,
                            "verificationCode": connect_device_verification_code(&tp),
                            "approvedAt": approved_at,
                        });
                        if let Some(cj) = client_json
                            .as_deref()
                            .and_then(|s| serde_json::from_str::<Value>(s).ok())
                        {
                            obj["client"] = cj;
                        }
                        Ok(obj)
                    })?
                    .collect::<Result<Vec<_>, _>>()?;

                Ok((links, sessions, devices))
            })
            .unwrap_or_default();

        json!({
            "pairingLinks": links,
            "clientSessions": sessions,
            "connectDevices": devices,
        })
    }
}

pub fn connect_device_verification_code(thumbprint: &str) -> String {
    const B64: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut code = String::with_capacity(9);
    for ch in thumbprint.chars().take(8) {
        let idx = B64.find(ch).unwrap_or(0);
        let mapped = PAIRING_CODE_ALPHABET[idx % PAIRING_CODE_ALPHABET.len()] as char;
        code.push(mapped);
    }
    if code.len() > 4 {
        format!("{}-{}", &code[..4], &code[4..])
    } else {
        code
    }
}

fn random_pairing_code() -> String {
    let mut rng = rand::rng();
    (0..PAIRING_CODE_LENGTH)
        .map(|_| {
            let idx = rng.random_range(0..PAIRING_CODE_ALPHABET.len());
            PAIRING_CODE_ALPHABET[idx] as char
        })
        .collect()
}

fn filter_requested_scopes(
    granted: &[String],
    requested: Option<&[String]>,
) -> Result<Vec<String>, &'static str> {
    let Some(req) = requested else {
        return Ok(granted.to_vec());
    };
    if req.is_empty() {
        return Err("invalid_scope");
    }
    let granted_set: HashSet<&str> = granted.iter().map(String::as_str).collect();
    for s in req {
        if !ALL_GRANT_SCOPES.contains(&s.as_str()) {
            return Err("invalid_scope");
        }
        if !granted_set.contains(s.as_str()) {
            return Err("scope_not_granted");
        }
    }
    Ok(req.to_vec())
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex_encode(&hasher.finalize())
}

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn bearer_from_authorization(header: Option<&str>) -> Option<String> {
    let value = header?.trim();
    let (scheme, token) = value.split_once(' ')?;
    if (scheme.eq_ignore_ascii_case("bearer") || scheme.eq_ignore_ascii_case("dpop"))
        && !token.trim().is_empty()
    {
        return Some(token.trim().to_string());
    }
    None
}

pub fn parse_cookies(headers: &HeaderMap) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for value in headers.get_all(header::COOKIE).iter() {
        let Ok(text) = value.to_str() else { continue };
        for part in text.split(';') {
            if let Some((name, val)) = part.trim().split_once('=') {
                let k = name.trim();
                let v = val.trim();
                if !k.is_empty() && !v.is_empty() {
                    out.insert(k.to_string(), v.to_string());
                }
            }
        }
    }
    out
}

pub fn is_browser_origin_allowed(headers: &HeaderMap) -> bool {
    let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) else {
        return true;
    };
    if let Some(sfs) = headers
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
    {
        if sfs.eq_ignore_ascii_case("same-origin") {
            return true;
        }
    }
    if origin.starts_with("t3code://") || origin.starts_with("t3code-dev://") {
        return true;
    }
    let host = headers
        .get("x-forwarded-host")
        .or_else(|| headers.get(header::HOST))
        .and_then(|v| v.to_str().ok())
        .map(str::trim);
    let origin_host = origin
        .strip_prefix("https://")
        .or_else(|| origin.strip_prefix("http://"))
        .map(|s| s.split('/').next().unwrap_or(s));
    if let (Some(h), Some(oh)) = (host, origin_host) {
        if h.eq_ignore_ascii_case(oh) {
            return true;
        }
    }
    // In Vite dev mode, allow localhost / loopback cross-port origins too
    if let Some(oh) = origin_host {
        let oh_name = oh.split(':').next().unwrap_or(oh);
        if matches!(oh_name, "localhost" | "127.0.0.1" | "::1") {
            return true;
        }
    }
    false
}

pub fn format_http_expires(iso: &str) -> Option<String> {
    let dt = DateTime::parse_from_rfc3339(iso).ok()?.with_timezone(&Utc);
    Some(dt.format("%a, %d %b %Y %H:%M:%S GMT").to_string())
}

pub fn is_https_request(headers: &HeaderMap) -> bool {
    headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .map(|v| {
            v.split(',')
                .next()
                .map(str::trim)
                .unwrap_or("")
                .eq_ignore_ascii_case("https")
        })
        .unwrap_or(false)
}

pub fn client_meta_from_headers(
    headers: &HeaderMap,
    label: Option<String>,
    device_type: Option<String>,
    os: Option<String>,
) -> ClientRequestMeta {
    let user_agent = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let ip_address = headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let device = device_type
        .filter(|d| matches!(d.as_str(), "desktop" | "mobile" | "tablet" | "bot" | "unknown"))
        .unwrap_or_else(|| "unknown".into());
    ClientRequestMeta {
        label,
        ip_address,
        user_agent,
        device_type: device,
        os,
        browser: None,
    }
}

pub fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                    if let Ok(value) = u8::from_str_radix(hex, 16) {
                        out.push(value);
                        i += 3;
                        continue;
                    }
                }
                out.push(bytes[i]);
                i += 1;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            other => {
                out.push(other);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn parse_form(body: &str) -> HashMap<String, String> {
    body.split('&')
        .filter(|pair| !pair.is_empty())
        .filter_map(|pair| pair.split_once('='))
        .map(|(k, v)| (percent_decode(k), percent_decode(v)))
        .collect()
}

pub fn parse_query(query: &str) -> HashMap<String, String> {
    query
        .trim_start_matches('?')
        .split('&')
        .filter(|pair| !pair.is_empty())
        .filter_map(|pair| pair.split_once('='))
        .map(|(k, v)| (percent_decode(k), percent_decode(v)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_auth(name: &str) -> (AuthManager, std::path::PathBuf) {
        let home = std::env::temp_dir().join(format!(
            "t3code-rs-auth-{name}-{}-{}",
            now_ms(),
            Uuid::new_v4()
        ));
        let cfg = Arc::new(
            ServerConfig::from_base_dir(
                home.clone(),
                home.clone(),
                home.join("client"),
                RuntimeMode::Desktop,
                "127.0.0.1".into(),
                3773,
                true,
                Some("boot-secret".into()),
                Some("ready-secret".into()),
                None,
            )
            .expect("config"),
        );
        let db = Arc::new(Db::open_at(&cfg.db_path).expect("db"));
        let auth = AuthManager::new(db, cfg).expect("auth");
        (auth, home)
    }

    use std::sync::Arc;

    #[test]
    fn payload_signer_signs_and_rejects_tampering() {
        let home = std::env::temp_dir().join(format!("t3code-rs-sig-{}", Uuid::new_v4()));
        let signer = PayloadSigner::load_or_create(&home.join("k.bin")).expect("signer");
        let claims = SessionClaims {
            v: 2,
            kind: "session".into(),
            sid: "s1".into(),
            sub: "desktop-bootstrap".into(),
            scopes: vec!["orchestration:read".into()],
            method: "bearer-access-token".into(),
            iat: 1000,
            exp: 2000,
        };
        let token = signer.sign(&claims).expect("sign");
        let decoded: SessionClaims = signer.verify(&token).expect("verify");
        assert_eq!(decoded.sid, "s1");

        let mut tampered = token.clone();
        tampered.pop();
        tampered.push(if token.ends_with('a') { 'b' } else { 'a' });
        assert!(signer.verify::<SessionClaims>(&tampered).is_none());
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn pairing_codes_exchange_once_and_revoke() {
        let (auth, home) = test_auth("pairing");
        let meta = ClientRequestMeta {
            label: Some("Test".into()),
            ip_address: None,
            user_agent: None,
            device_type: "desktop".into(),
            os: None,
            browser: None,
        };
        let (admin, _) = auth
            .exchange_credential(
                "boot-secret",
                AUTH_ENVIRONMENT_BOOTSTRAP_TOKEN_TYPE,
                None,
                "bearer-access-token",
                &meta,
            )
            .expect("boot");
        assert!(admin.has_scope("access:write"));

        let created = auth
            .create_pairing_credential(&admin, Some("Phone".into()), None, None, None)
            .expect("create pairing");
        let code = created["credential"].as_str().unwrap().to_string();

        let (paired, paired_token) = auth
            .exchange_credential(
                &code,
                AUTH_ENVIRONMENT_BOOTSTRAP_TOKEN_TYPE,
                None,
                "bearer-access-token",
                &meta,
            )
            .expect("consume");
        assert!(auth.verify_session_token(&paired_token).is_ok());

        // Second use must fail (one-time)
        assert!(matches!(
            auth.exchange_credential(
                &code,
                AUTH_ENVIRONMENT_BOOTSTRAP_TOKEN_TYPE,
                None,
                "bearer-access-token",
                &meta
            ),
            Err(ExchangeError::InvalidCredential(_))
        ));

        assert!(auth.revoke_client_session(&paired.session_id).unwrap());
        assert!(matches!(
            auth.verify_session_token(&paired_token),
            Err(CredentialError::Invalid {
                failure_reason: Some("session_revoked")
            })
        ));
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn form_and_bearer_parsing() {
        let parsed = parse_form("a=x%20y&b=p%2Bq");
        assert_eq!(parsed["a"], "x y");
        assert_eq!(parsed["b"], "p+q");
        assert_eq!(
            bearer_from_authorization(Some("Bearer tok1")).as_deref(),
            Some("tok1")
        );
        assert_eq!(
            bearer_from_authorization(Some("DPoP tok2")).as_deref(),
            Some("tok2")
        );
        assert_eq!(bearer_from_authorization(Some("Basic tok")), None);
    }
}
