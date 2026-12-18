//! SQLite persistence matching Node's `statev2.sqlite` schema (migrations 1..160).
//! Connections never cross `.await` points: callers execute synchronous closures
//! inside `with_conn` or `with_tx`.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use chrono::{DateTime, SecondsFormat, Utc};
use rusqlite::{params, Connection, Transaction};

use crate::migration_manifest::{BUILD_MIGRATION_HEAD, FIRST_V2_MIGRATION_ID, MIGRATION_MANIFEST};

const SCHEMA_V160_SQL: &str = include_str!("schema_v160.sql");

pub struct Db {
    conn: Mutex<Connection>,
}

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

pub fn iso_from_ms(ms: i64) -> String {
    DateTime::<Utc>::from_timestamp_millis(ms)
        .unwrap_or(DateTime::<Utc>::UNIX_EPOCH)
        .to_rfc3339_opts(SecondsFormat::Millis, true)
}

pub fn now_iso() -> String {
    iso_from_ms(now_ms())
}

pub fn ms_from_iso(iso: &str) -> Option<i64> {
    DateTime::parse_from_rfc3339(iso)
        .ok()
        .map(|dt| dt.timestamp_millis())
}

fn validate_migration_history(recorded: &[(i64, String)]) -> Result<i64, String> {
    let manifest_map: HashMap<i64, &str> = MIGRATION_MANIFEST.iter().copied().collect();
    if let Some((id, name)) = recorded
        .iter()
        .rev()
        .find(|(id, _)| *id >= FIRST_V2_MIGRATION_ID && !manifest_map.contains_key(id))
    {
        return Err(format!(
            "This T3 Code build does not support database migration {id}_{name}. Its latest migration is {BUILD_MIGRATION_HEAD}."
        ));
    }
    let latest = recorded.last().map(|(id, _)| *id).unwrap_or(0);
    let recorded_map: HashMap<i64, &str> = recorded.iter().map(|(id, n)| (*id, n.as_str())).collect();
    for (id, name) in MIGRATION_MANIFEST {
        if *id < FIRST_V2_MIGRATION_ID || *id > latest {
            continue;
        }
        let actual = recorded_map.get(id).copied();
        if actual != Some(*name) {
            return Err(format!(
                "Database migration history would skip {id}_{name} (recorded: {}).",
                actual.unwrap_or("nothing")
            ));
        }
    }
    Ok(latest)
}

impl Db {
    /// Open (or initialize) a `statev2.sqlite` database at `db_path`.
    pub fn open_at(db_path: &Path) -> Result<Self, String> {
        if let Some(parent) = db_path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let wal_path = Path::new(&format!("{}-wal", db_path.display())).to_path_buf();
        if !db_path.exists() {
            if let Ok(meta) = std::fs::metadata(&wal_path) {
                if meta.len() > 0 {
                    return Err(format!(
                        "Database {} is missing alongside a non-empty WAL file {}",
                        db_path.display(),
                        wal_path.display()
                    ));
                }
            }
        }

        let mut conn = Connection::open(db_path).map_err(|e| e.to_string())?;
        conn.execute_batch(
            "PRAGMA busy_timeout = 5000;
             PRAGMA foreign_keys = ON;",
        )
        .map_err(|e| e.to_string())?;

        let table_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_schema WHERE type = 'table'",
                [],
                |row| row.get(0),
            )
            .map_err(|e| e.to_string())?;

        if table_count == 0 {
            conn.execute_batch("PRAGMA auto_vacuum = INCREMENTAL;")
                .map_err(|e| e.to_string())?;
        }

        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA checkpoint_fullfsync = ON;
             PRAGMA journal_size_limit = 134217728;",
        )
        .map_err(|e| e.to_string())?;

        let has_migrations_table: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'effect_sql_migrations')",
                [],
                |row| row.get(0),
            )
            .map_err(|e| e.to_string())?;

        let recorded: Vec<(i64, String)> = if has_migrations_table {
            let mut stmt = conn
                .prepare("SELECT migration_id, name FROM effect_sql_migrations ORDER BY migration_id")
                .map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
                .map_err(|e| e.to_string())?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| e.to_string())?;
            rows
        } else {
            Vec::new()
        };

        if recorded.is_empty() {
            if table_count > 0 && !has_migrations_table {
                return Err(format!(
                    "Database {} already has tables without effect_sql_migrations",
                    db_path.display()
                ));
            }
            conn.execute_batch("PRAGMA temp_store = FILE;")
                .map_err(|e| e.to_string())?;
            let tx = conn.transaction().map_err(|e| e.to_string())?;
            tx.execute_batch(
                r#"CREATE TABLE IF NOT EXISTS "effect_sql_migrations" (
                    migration_id integer PRIMARY KEY NOT NULL,
                    created_at datetime NOT NULL DEFAULT current_timestamp,
                    name VARCHAR(255) NOT NULL
                );"#,
            )
            .map_err(|e| e.to_string())?;
            tx.execute_batch(SCHEMA_V160_SQL)
                .map_err(|e| format!("schema_v160 init failed: {e}"))?;
            {
                let mut stmt = tx
                    .prepare("INSERT INTO effect_sql_migrations (migration_id, name) VALUES (?1, ?2)")
                    .map_err(|e| e.to_string())?;
                for (id, name) in MIGRATION_MANIFEST {
                    stmt.execute(params![id, name])
                        .map_err(|e| e.to_string())?;
                }
            }
            let now = now_iso();
            tx.execute(
                "INSERT OR IGNORE INTO orchestration_v2_projection_metadata
                 (projection_name, schema_version, last_sequence, updated_at)
                 VALUES ('thread-projections', 2, 0, ?1)",
                params![now],
            )
            .map_err(|e| e.to_string())?;
            tx.commit().map_err(|e| e.to_string())?;
        } else {
            let latest = validate_migration_history(&recorded)?;
            if latest < BUILD_MIGRATION_HEAD {
                return Err(format!(
                    "Database {} is at migration {latest} (< {BUILD_MIGRATION_HEAD}). Run the Node server or `t3 migrate` once to upgrade it.",
                    db_path.display()
                ));
            }
        }

        conn.execute_batch("PRAGMA temp_store = MEMORY;")
            .map_err(|e| e.to_string())?;

        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// Convenience helper for tests taking `home` dir and opening `<home>/userdata/statev2.sqlite`.
    #[cfg(test)]
    pub fn open(home: &Path) -> Result<Self, String> {
        Self::open_at(&home.join("userdata").join("statev2.sqlite"))
    }

    pub fn with_conn<F, R>(&self, f: F) -> Result<R, String>
    where
        F: FnOnce(&Connection) -> Result<R, rusqlite::Error>,
    {
        let guard = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        f(&guard).map_err(|e| e.to_string())
    }

    pub fn with_tx<F, R>(&self, f: F) -> Result<R, String>
    where
        F: FnOnce(&Transaction<'_>) -> Result<R, rusqlite::Error>,
    {
        let mut guard = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = guard.transaction().map_err(|e| e.to_string())?;
        let out = f(&tx).map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(out)
    }

    pub fn with_tx_err<F, R, E>(&self, f: F) -> Result<R, E>
    where
        F: FnOnce(&Transaction<'_>) -> Result<R, E>,
        E: From<rusqlite::Error>,
    {
        let mut guard = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = guard.transaction()?;
        let out = f(&tx)?;
        tx.commit()?;
        Ok(out)
    }

    #[cfg(test)]
    pub fn list_projects_basic(&self) -> Vec<(String, String, String, String, String)> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT project_id, title, workspace_root, created_at, updated_at
                 FROM projection_projects
                 WHERE deleted_at IS NULL
                 ORDER BY created_at ASC, project_id ASC",
            )?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
        .unwrap_or_default()
    }

    #[cfg(test)]
    pub fn upsert_project_test(&self, id: &str, title: &str, workspace_root: &str) {
        let now = now_iso();
        let _ = self.with_conn(|conn| {
            conn.execute(
                "INSERT INTO projection_projects
                 (project_id, title, workspace_root, scripts_json, created_at, updated_at)
                 VALUES (?1, ?2, ?3, '[]', ?4, ?4)
                 ON CONFLICT(project_id) DO UPDATE SET title = excluded.title, updated_at = excluded.updated_at",
                params![id, title, workspace_root, now],
            )?;
            Ok(())
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_home(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "t3code-rs-db-{name}-{}-{}",
            now_ms(),
            uuid::Uuid::new_v4()
        ))
    }

    #[test]
    fn initializes_exact_v160_schema_and_migrations() {
        let home = temp_home("v160");
        let db = Db::open(&home).expect("open");
        db.with_conn(|conn| {
            let table_count: i64 = conn.query_row(
                "SELECT COUNT(*) FROM sqlite_master
                 WHERE type = 'table' AND sql IS NOT NULL
                   AND name NOT LIKE 'sqlite_%'
                   AND name <> 'effect_sql_migrations'
                   AND NOT (name LIKE 'orchestration_v2_message_search_%')",
                [],
                |r| r.get(0),
            )?;
            assert_eq!(table_count, 67);

            let index_count: i64 = conn.query_row(
                "SELECT COUNT(*) FROM sqlite_master
                 WHERE type = 'index' AND sql IS NOT NULL AND name NOT LIKE 'sqlite_%'",
                [],
                |r| r.get(0),
            )?;
            assert_eq!(index_count, 164);

            let trigger_count: i64 = conn.query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'trigger' AND sql IS NOT NULL",
                [],
                |r| r.get(0),
            )?;
            assert_eq!(trigger_count, 13);

            let mig_count: i64 =
                conn.query_row("SELECT COUNT(*) FROM effect_sql_migrations", [], |r| r.get(0))?;
            assert_eq!(mig_count, 160);

            let latest_mig: i64 =
                conn.query_row("SELECT MAX(migration_id) FROM effect_sql_migrations", [], |r| {
                    r.get(0)
                })?;
            assert_eq!(latest_mig, 160);

            let schema_ver: i64 = conn.query_row(
                "SELECT schema_version FROM orchestration_v2_projection_metadata WHERE projection_name = 'thread-projections'",
                [],
                |r| r.get(0),
            )?;
            assert_eq!(schema_ver, 2);

            Ok(())
        })
        .expect("query");
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn fts5_trigram_triggers_and_item_count_triggers_work() {
        let home = temp_home("triggers");
        let db = Db::open(&home).expect("open");
        db.with_conn(|conn| {
            let now = now_iso();
            conn.execute(
                "INSERT INTO orchestration_v2_projection_threads
                 (thread_id, project_id, title, default_provider, runtime_mode, interaction_mode, created_at, updated_at, payload_json)
                 VALUES ('t1', 'p1', 'Test', 'claudeAgent', 'full-access', 'default', ?1, ?1, '{}')",
                params![now],
            )?;
            conn.execute(
                "INSERT INTO orchestration_v2_projection_runs
                 (run_id, thread_id, ordinal, provider, status, requested_at, payload_json)
                 VALUES ('r1', 't1', 1, 'claudeAgent', 'running', ?1, '{}')",
                params![now],
            )?;
            conn.execute(
                "INSERT INTO orchestration_v2_projection_messages
                 (message_id, thread_id, run_id, role, streaming, created_at, updated_at, payload_json)
                 VALUES ('m1', 't1', 'r1', 'user', 0, ?1, ?1, '{\"text\":\"implement rust server authentication\"}')",
                params![now],
            )?;
            let fts_hits: i64 = conn.query_row(
                "SELECT COUNT(*) FROM orchestration_v2_message_search WHERE orchestration_v2_message_search MATCH '\"authentication\"'",
                [],
                |r| r.get(0),
            )?;
            assert_eq!(fts_hits, 1);

            conn.execute(
                "INSERT INTO orchestration_v2_projection_turn_items
                 (turn_item_id, thread_id, run_id, ordinal, type, status, updated_at, payload_json)
                 VALUES ('i1', 't1', 'r1', 1, 'user_message', 'completed', ?1, '{}')",
                params![now],
            )?;
            let thread_count: i64 = conn.query_row(
                "SELECT item_count FROM orchestration_v2_projection_thread_item_counts WHERE thread_id = 't1'",
                [],
                |r| r.get(0),
            )?;
            assert_eq!(thread_count, 1);
            Ok(())
        })
        .expect("triggers");
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn reopens_existing_v160_db_and_rejects_unknown_future_migration() {
        let home = temp_home("reopen");
        {
            let _ = Db::open(&home).expect("init");
        }
        {
            let db = Db::open(&home).expect("reopen");
            db.with_conn(|conn| {
                conn.execute(
                    "INSERT INTO effect_sql_migrations (migration_id, name) VALUES (999, 'Future')",
                    [],
                )?;
                Ok(())
            })
            .expect("insert");
        }
        let err = Db::open(&home).err().expect("should fail");
        assert!(err.contains("999_Future"));
        let _ = std::fs::remove_dir_all(&home);
    }
}
