//! Append-only event log plus the projections clients read: sessions, projects.
//! SQLite keeps the wire history durable across restarts, like the Node server's
//! event-sourced state, without copying its schema.

use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection};

pub struct Db {
    conn: Mutex<Connection>,
}

pub struct Session {
    pub token: String,
    pub scopes: Vec<String>,
    pub expires_at: i64,
}

pub struct ProjectRow {
    pub id: String,
    pub title: String,
    pub workspace_root: String,
    pub created_at: i64,
    pub updated_at: i64,
}

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

impl Db {
    pub fn open(home: &Path) -> Result<Db, String> {
        std::fs::create_dir_all(home).map_err(|error| error.to_string())?;
        let conn =
            Connection::open(home.join("server-rs.sqlite")).map_err(|error| error.to_string())?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS sessions (
         token TEXT PRIMARY KEY, scopes TEXT NOT NULL, expires_at INTEGER NOT NULL
       );
       CREATE TABLE IF NOT EXISTS events (
         seq INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL,
         payload TEXT NOT NULL, at INTEGER NOT NULL
       );
       CREATE TABLE IF NOT EXISTS tickets (
         ticket TEXT PRIMARY KEY, session_token TEXT NOT NULL, expires_at INTEGER NOT NULL
       );
       CREATE TABLE IF NOT EXISTS projects (
         id TEXT PRIMARY KEY, title TEXT NOT NULL, workspace_root TEXT NOT NULL,
         created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
         deleted_at INTEGER
       );",
        )
        .map_err(|error| error.to_string())?;
        Ok(Db {
            conn: Mutex::new(conn),
        })
    }

    fn conn(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn insert_session(&self, session: &Session) {
        self.conn()
            .execute(
                "INSERT OR REPLACE INTO sessions (token, scopes, expires_at) VALUES (?1, ?2, ?3)",
                params![session.token, session.scopes.join(" "), session.expires_at],
            )
            .expect("session insert");
    }

    pub fn session(&self, token: &str) -> Option<Session> {
        self.conn()
            .query_row(
                "SELECT scopes, expires_at FROM sessions WHERE token = ?1 AND expires_at > ?2",
                params![token, now_ms()],
                |row| {
                    Ok(Session {
                        token: token.to_string(),
                        scopes: row
                            .get::<_, String>(0)?
                            .split(' ')
                            .filter(|s| !s.is_empty())
                            .map(str::to_string)
                            .collect(),
                        expires_at: row.get(1)?,
                    })
                },
            )
            .ok()
    }

    pub fn append_event(&self, kind: &str, payload: serde_json::Value) -> i64 {
        self.conn()
            .execute(
                "INSERT INTO events (kind, payload, at) VALUES (?1, ?2, ?3)",
                params![kind, payload.to_string(), now_ms()],
            )
            .expect("event append");
        self.conn()
            .query_row("SELECT last_insert_rowid()", [], |row| row.get(0))
            .expect("seq")
    }

    pub fn issue_ticket(&self, session_token: &str, ticket: &str, expires_at: i64) {
        self.conn().execute(
      "INSERT OR REPLACE INTO tickets (ticket, session_token, expires_at) VALUES (?1, ?2, ?3)",
      params![ticket, session_token, expires_at],
    ).expect("ticket insert");
    }

    pub fn consume_ticket(&self, ticket: &str) -> Option<String> {
        let row: Option<String> = self
            .conn()
            .query_row(
                "SELECT session_token FROM tickets WHERE ticket = ?1 AND expires_at > ?2",
                params![ticket, now_ms()],
                |row| row.get(0),
            )
            .ok();
        if row.is_some() {
            self.conn()
                .execute("DELETE FROM tickets WHERE ticket = ?1", params![ticket])
                .expect("ticket delete");
        }
        row
    }

    pub fn upsert_project(&self, id: &str, title: &str, workspace_root: &str) {
        let now = now_ms();
        self.conn()
            .execute(
                "INSERT INTO projects (id, title, workspace_root, created_at, updated_at)
       VALUES (?1, ?2, ?3, ?4, ?4)
       ON CONFLICT(id) DO UPDATE SET title = excluded.title, updated_at = excluded.updated_at",
                params![id, title, workspace_root, now],
            )
            .expect("project upsert");
    }

    pub fn list_projects(&self) -> Vec<ProjectRow> {
        self.conn().prepare(
      "SELECT id, title, workspace_root, created_at, updated_at FROM projects WHERE deleted_at IS NULL ORDER BY title",
    ).expect("statement").query_map([], |row| {
      Ok(ProjectRow {
        id: row.get(0)?,
        title: row.get(1)?,
        workspace_root: row.get(2)?,
        created_at: row.get(3)?,
        updated_at: row.get(4)?,
      })
    }).expect("query").map(|r| r.expect("row")).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_db() -> Db {
        let dir = std::env::temp_dir().join(format!("t3code-server-rs-test-{}", now_ms()));
        Db::open(&dir).expect("open")
    }

    #[test]
    fn sessions_round_trip_and_expire() {
        let db = temp_db();
        db.insert_session(&Session {
            token: "tok".into(),
            scopes: vec!["orchestration:read".into()],
            expires_at: now_ms() + 60_000,
        });
        let found = db.session("tok").expect("found");
        assert_eq!(found.scopes, vec!["orchestration:read".to_string()]);
        db.insert_session(&Session {
            token: "old".into(),
            scopes: vec![],
            expires_at: now_ms() - 1,
        });
        assert!(db.session("old").is_none());
    }

    #[test]
    fn events_append_in_order() {
        let db = temp_db();
        let first = db.append_event("projects.changed", serde_json::json!({ "n": 1 }));
        let second = db.append_event("projects.changed", serde_json::json!({ "n": 2 }));
        assert!(second > first);
    }

    #[test]
    fn projects_upsert_is_idempotent() {
        let db = temp_db();
        db.upsert_project("p1", "One", "C:/one");
        db.upsert_project("p1", "One renamed", "C:/one");
        let rows = db.list_projects();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].title, "One renamed");
    }
}
