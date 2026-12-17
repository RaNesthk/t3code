//! The desktop auth surface: bootstrap-token exchange, bearer sessions, and the
//! response shapes clients/contracts expect (mirrored by hand, checked by tests).

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{json, Value};

use crate::db::{now_ms, Db, Session};

pub const ADMIN_SCOPES: &[&str] = &[
    "orchestration:read",
    "orchestration:operate",
    "settings:write",
    "providers:manage",
    "environment:maintain",
    "preview:operate",
    "diagnostics:read",
    "terminal:read",
    "terminal:operate",
];

pub const SESSION_TTL_MS: i64 = 24 * 60 * 60 * 1000;

static COUNTER: AtomicU64 = AtomicU64::new(0);

pub fn new_token() -> String {
    let nanos = now_ms().unsigned_abs();
    let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
    format!(
        "{:032x}",
        nanos ^ counter.wrapping_mul(0x9E37_79B9_7F4A_7C15)
    )
}

pub fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let hex = &input[i + 1..i + 3];
                if let Ok(value) = u8::from_str_radix(hex, 16) {
                    out.push(value);
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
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
        .map(|(key, value)| (percent_decode(key), percent_decode(value)))
        .collect()
}

pub fn bearer_from_authorization(header: Option<&str>) -> Option<String> {
    let value = header?.trim();
    let (scheme, token) = value.split_once(' ')?;
    if scheme.eq_ignore_ascii_case("bearer") && !token.trim().is_empty() {
        return Some(token.trim().to_string());
    }
    None
}

pub fn issue_session(db: &Db) -> Session {
    let session = Session {
        token: new_token(),
        scopes: ADMIN_SCOPES.iter().map(|s| (*s).to_string()).collect(),
        expires_at: now_ms() + SESSION_TTL_MS,
    };
    db.insert_session(&session);
    session
}

pub fn access_token_result(session: &Session) -> Value {
    json!({
      "access_token": session.token,
      "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
      "token_type": "Bearer",
      "expires_in": SESSION_TTL_MS / 1000,
      "scope": session.scopes.join(" "),
    })
}

pub fn auth_descriptor() -> Value {
    json!({
      "policy": "desktop-managed-local",
      "bootstrapMethods": ["desktop-bootstrap"],
      "sessionMethods": ["bearer-access-token"],
      "sessionCookieName": "t3_session",
    })
}

pub fn session_state(session: Option<&Session>) -> Value {
    match session {
        Some(session) => json!({
          "authenticated": true,
          "auth": auth_descriptor(),
          "scopes": session.scopes,
          "permissions": session.scopes,
          "sessionMethod": "bearer-access-token",
          "sessionId": session.token,
          "expiresAt": iso(session.expires_at),
        }),
        None => json!({
          "authenticated": false,
          "auth": auth_descriptor(),
          "scopes": [],
          "permissions": [],
        }),
    }
}

pub fn browser_session_result(session: &Session) -> Value {
    json!({
      "authenticated": true,
      "scopes": session.scopes,
      "permissions": session.scopes,
      "sessionMethod": "bearer-access-token",
      "expiresAt": iso(session.expires_at),
    })
}

pub fn iso(ms: i64) -> String {
    let secs = ms.div_euclid(1000);
    let millis = ms.rem_euclid(1000);
    let (y, mo, d, h, mi, s) = civil_from_unix(secs);
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}.{millis:03}Z")
}

fn civil_from_unix(secs: i64) -> (i64, i64, i64, i64, i64, i64) {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (y, mo, d) = civil_from_days(days);
    (y, mo, d, rem / 3600, (rem % 3600) / 60, rem % 60)
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let dz = z + 719_468;
    let era = if dz >= 0 { dz } else { dz - 146_096 } / 146_097;
    let doe = dz - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn form_decodes_percent_and_plus() {
        let parsed = parse_form("a=x%20y&b=p%2Bq&c=%28Lean%29");
        assert_eq!(parsed["a"], "x y");
        assert_eq!(parsed["b"], "p+q");
        assert_eq!(parsed["c"], "(Lean)");
    }

    #[test]
    fn bearer_header_requires_scheme() {
        assert_eq!(
            bearer_from_authorization(Some("Bearer abc")).as_deref(),
            Some("abc")
        );
        assert_eq!(bearer_from_authorization(Some("Basic abc")), None);
        assert_eq!(bearer_from_authorization(None), None);
    }

    #[test]
    fn tokens_are_distinct_hex() {
        let a = new_token();
        let b = new_token();
        assert_ne!(a, b);
        assert_eq!(a.len(), 32);
        assert!(a.bytes().all(|b| b.is_ascii_hexdigit()));
    }

    #[test]
    fn iso_dates_are_utc_zulu() {
        let iso = iso(1_766_000_000_123);
        assert!(iso.ends_with('Z'));
        assert_eq!(iso.len(), 24);
    }

    #[test]
    fn unauthenticated_state_has_empty_scopes() {
        let state = session_state(None);
        assert_eq!(state["authenticated"], json!(false));
        assert_eq!(state["scopes"], json!([]));
    }
}
