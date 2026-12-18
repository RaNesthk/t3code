//! SQLite database storage reporting/reclamation (`DatabaseStorage`) and disk
//! cleanup (`StorageCleanup`) matching `apps/server/src/persistence/DatabaseStorage.ts`
//! and `apps/server/src/storageCleanup.ts`.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use serde_json::{json, Value};
use tokio::sync::{broadcast, Mutex};

use crate::config::ServerConfig;
use crate::db::{now_iso, now_ms, Db};
use crate::settings::SettingsManager;

const REPORT_ENTRY_LIMIT: usize = 200;
const RECLAIM_PAGES_PER_PASS: i64 = 1024;

pub struct StorageManager {
    db: Arc<Db>,
    config: Arc<ServerConfig>,
    settings: Arc<SettingsManager>,
    cleanup_lock: Mutex<()>,
    latest_cleanup: std::sync::RwLock<Option<Value>>,
    pub db_status_tx: broadcast::Sender<Option<Value>>,
    pub cleanup_report_tx: broadcast::Sender<Option<Value>>,
}

impl StorageManager {
    pub fn new(
        db: Arc<Db>,
        config: Arc<ServerConfig>,
        settings: Arc<SettingsManager>,
    ) -> Arc<Self> {
        let (db_status_tx, _) = broadcast::channel(32);
        let (cleanup_report_tx, _) = broadcast::channel(32);
        Arc::new(Self {
            db,
            config,
            settings,
            cleanup_lock: Mutex::new(()),
            latest_cleanup: std::sync::RwLock::new(None),
            db_status_tx,
            cleanup_report_tx,
        })
    }

    pub fn read_database_storage(&self) -> Result<Value, String> {
        let (page_size, auto_vacuum, page_count, freelist_count) = self.db.with_conn(|conn| {
            let page_size: i64 = conn.query_row("PRAGMA page_size", [], |r| r.get(0))?;
            let auto_vacuum: i64 = conn.query_row("PRAGMA auto_vacuum", [], |r| r.get(0))?;
            let page_count: i64 = conn.query_row("PRAGMA page_count", [], |r| r.get(0))?;
            let freelist_count: i64 = conn.query_row("PRAGMA freelist_count", [], |r| r.get(0))?;
            Ok((page_size, auto_vacuum, page_count, freelist_count))
        })?;

        let db_bytes = (page_size.max(0) as u64).saturating_mul(page_count.max(0) as u64);
        let reclaimable_bytes =
            (page_size.max(0) as u64).saturating_mul(freelist_count.max(0) as u64);
        let incremental_vacuum_enabled = auto_vacuum == 2;
        let compact_command = format_compact_command(&self.config.base_dir);
        let failure_path = reclaim_failure_path(&self.config.db_path);
        let reclaim_failure = std::fs::read_to_string(&failure_path)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let mut obj = serde_json::Map::new();
        obj.insert("databaseBytes".into(), json!(db_bytes));
        obj.insert("reclaimableBytes".into(), json!(reclaimable_bytes));
        obj.insert(
            "incrementalVacuumEnabled".into(),
            json!(incremental_vacuum_enabled),
        );
        obj.insert("compactCommand".into(), json!(compact_command));
        obj.insert("canReclaim".into(), json!(false));
        if let Some(failure) = reclaim_failure {
            obj.insert("reclaimFailure".into(), json!(failure));
        }
        Ok(Value::Object(obj))
    }

    pub fn reclaim_database_space(&self) -> Result<(), String> {
        let auto_vacuum: i64 = self
            .db
            .with_conn(|conn| conn.query_row("PRAGMA auto_vacuum", [], |r| r.get(0)))?;

        if auto_vacuum != 0 {
            let _ = self.db.with_conn(|conn| {
                conn.execute_batch(&format!(
                    "PRAGMA incremental_vacuum({RECLAIM_PAGES_PER_PASS});"
                ))
            });
            if let Ok(status) = self.read_database_storage() {
                let _ = self.db_status_tx.send(Some(status));
            }
            return Err("This database already shrinks on its own. Nothing to reclaim.".to_string());
        }

        let compact_command = format_compact_command(&self.config.base_dir);
        Err(format!(
            "Stop T3 Code on this machine, then run: {compact_command}"
        ))
    }

    pub fn latest_cleanup_report(&self) -> Option<Value> {
        self.latest_cleanup.read().expect("cleanup lock").clone()
    }

    pub async fn run_cleanup_now(&self) -> Value {
        let _guard = self.cleanup_lock.lock().await;
        let started_at = now_iso();
        let now_unix_ms = now_ms();
        let settings = self.settings.get_settings();
        let cleanup_cfg = settings.get("storageCleanup").cloned().unwrap_or_else(|| json!({}));
        let browser_days = cleanup_cfg.get("browserArtifactsAfterDays").and_then(Value::as_u64);
        let logs_days = cleanup_cfg.get("logsAfterDays").and_then(Value::as_u64);
        let worktree_days = cleanup_cfg.get("worktreeAfterDays").and_then(Value::as_u64);

        let mut entries: Vec<Value> = Vec::new();
        let mut removed_count: usize = 0;
        let mut kept_count: usize = 0;
        let mut failed_count: usize = 0;
        let mut bytes_freed: u64 = 0;

        if let Some(days) = browser_days {
            cleanup_age_directory(
                "browser-artifacts",
                &self.config.browser_artifacts_dir,
                days,
                now_unix_ms,
                None,
                &mut entries,
                &mut removed_count,
                &mut kept_count,
                &mut failed_count,
                &mut bytes_freed,
            );
        }

        if let Some(days) = logs_days {
            cleanup_age_directory(
                "logs",
                &self.config.logs_dir,
                days,
                now_unix_ms,
                Some(&self.config.server_trace_path),
                &mut entries,
                &mut removed_count,
                &mut kept_count,
                &mut failed_count,
                &mut bytes_freed,
            );
        }

        if let Some(days) = worktree_days {
            cleanup_orphan_worktrees(
                &self.config.worktrees_dir,
                &self.db,
                days,
                now_unix_ms,
                &mut entries,
                &mut removed_count,
                &mut kept_count,
                &mut failed_count,
                &mut bytes_freed,
            );
        }

        let total_entries = entries.len();
        entries.sort_by_key(entry_priority);
        if entries.len() > REPORT_ENTRY_LIMIT {
            entries.truncate(REPORT_ENTRY_LIMIT);
        }
        let omitted_count = total_entries.saturating_sub(REPORT_ENTRY_LIMIT);
        let finished_at = now_iso();

        let report = json!({
            "trigger": "manual",
            "startedAt": started_at,
            "finishedAt": finished_at,
            "entries": entries,
            "counts": {
                "removed": removed_count,
                "kept": kept_count,
                "failed": failed_count,
            },
            "omittedCount": omitted_count,
            "bytesFreed": bytes_freed,
        });

        {
            let mut w = self.latest_cleanup.write().expect("cleanup write lock");
            *w = Some(report.clone());
        }
        let _ = self.cleanup_report_tx.send(Some(report.clone()));
        report
    }
}

fn format_compact_command(base_dir: &Path) -> String {
    let base_str = base_dir.to_string_lossy();
    if base_str.chars().any(char::is_whitespace) {
        format!("t3 doctor --base-dir \"{base_str}\"")
    } else {
        format!("t3 doctor --base-dir {base_str}")
    }
}

fn reclaim_failure_path(db_path: &Path) -> PathBuf {
    let name = db_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("statev2.sqlite");
    db_path.with_file_name(format!("{name}.reclaim-failed"))
}

fn entry_priority(entry: &Value) -> u8 {
    match entry.get("outcome").and_then(Value::as_str) {
        Some("failed") => 0,
        Some("removed") => 1,
        _ => {
            if entry.get("kind").and_then(Value::as_str) == Some("worktree")
                && entry.get("threadId").is_some_and(Value::is_null)
            {
                2
            } else {
                3
            }
        }
    }
}

fn dir_size_and_files(path: &Path) -> (u64, u64) {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return (0, 0);
    };
    if meta.is_file() {
        return (meta.len(), 1);
    }
    if !meta.is_dir() {
        return (0, 0);
    }
    let mut bytes = 0u64;
    let mut files = 0u64;
    if let Ok(read_dir) = std::fs::read_dir(path) {
        for item in read_dir.flatten() {
            let (b, f) = dir_size_and_files(&item.path());
            bytes = bytes.saturating_add(b);
            files = files.saturating_add(f);
        }
    }
    (bytes, files)
}

#[allow(clippy::too_many_arguments)]
fn cleanup_age_directory(
    kind: &str,
    dir: &Path,
    retention_days: u64,
    now_unix_ms: i64,
    skip_path: Option<&Path>,
    entries: &mut Vec<Value>,
    removed_count: &mut usize,
    kept_count: &mut usize,
    failed_count: &mut usize,
    bytes_freed: &mut u64,
) {
    let Ok(read_dir) = std::fs::read_dir(dir) else {
        return;
    };
    let cutoff_ms = now_unix_ms.saturating_sub((retention_days as i64).saturating_mul(86_400_000));
    for item in read_dir.flatten() {
        let p = item.path();
        if let Some(skip) = skip_path {
            if p == skip {
                continue;
            }
        }
        let Ok(meta) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        let modified_ms = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
            .map(|d| d.as_millis() as i64)
            .unwrap_or(now_unix_ms);
        let (size_bytes, file_count) = dir_size_and_files(&p);
        if modified_ms >= cutoff_ms {
            *kept_count += 1;
            entries.push(json!({
                "kind": kind,
                "outcome": "kept",
                "reason": "Within retention period.",
                "path": p.to_string_lossy(),
                "projectPath": null,
                "threadId": null,
                "threadTitle": null,
                "bytes": size_bytes,
                "files": file_count,
            }));
            continue;
        }
        let remove_res = if meta.is_dir() {
            std::fs::remove_dir_all(&p)
        } else {
            std::fs::remove_file(&p)
        };
        match remove_res {
            Ok(()) => {
                *removed_count += 1;
                *bytes_freed = bytes_freed.saturating_add(size_bytes);
                entries.push(json!({
                    "kind": kind,
                    "outcome": "removed",
                    "reason": format!("Older than {retention_days} days."),
                    "path": p.to_string_lossy(),
                    "projectPath": null,
                    "threadId": null,
                    "threadTitle": null,
                    "bytes": size_bytes,
                    "files": file_count,
                }));
            }
            Err(e) => {
                *failed_count += 1;
                entries.push(json!({
                    "kind": kind,
                    "outcome": "failed",
                    "reason": format!("Could not remove: {e}"),
                    "path": p.to_string_lossy(),
                    "projectPath": null,
                    "threadId": null,
                    "threadTitle": null,
                    "bytes": size_bytes,
                    "files": file_count,
                }));
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn cleanup_orphan_worktrees(
    worktrees_dir: &Path,
    db: &Arc<Db>,
    retention_days: u64,
    now_unix_ms: i64,
    entries: &mut Vec<Value>,
    removed_count: &mut usize,
    kept_count: &mut usize,
    failed_count: &mut usize,
    bytes_freed: &mut u64,
) {
    let Ok(projects_dir) = std::fs::read_dir(worktrees_dir) else {
        return;
    };
    let active_worktrees: std::collections::HashSet<String> = db
        .with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT json_extract(payload_json, '$.worktreePath') FROM orchestration_v2_projection_threads
                 WHERE deleted_at IS NULL AND json_valid(payload_json) AND json_extract(payload_json, '$.worktreePath') IS NOT NULL",
            )?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
            Ok(rows.filter_map(Result::ok).collect())
        })
        .unwrap_or_default();

    let cutoff_ms =
        now_unix_ms.saturating_sub((retention_days as i64).saturating_mul(86_400_000));
    for proj_entry in projects_dir.flatten() {
        let proj_path = proj_entry.path();
        if !proj_path.is_dir() {
            continue;
        }
        let Ok(wt_entries) = std::fs::read_dir(&proj_path) else {
            continue;
        };
        for wt_entry in wt_entries.flatten() {
            let wt_path = wt_entry.path();
            if !wt_path.is_dir() {
                continue;
            }
            let wt_str = wt_path.to_string_lossy().to_string();
            if active_worktrees.contains(&wt_str) {
                continue;
            }
            let Ok(meta) = std::fs::symlink_metadata(&wt_path) else {
                continue;
            };
            let modified_ms = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
                .map(|d| d.as_millis() as i64)
                .unwrap_or(now_unix_ms);
            let (size_bytes, file_count) = dir_size_and_files(&wt_path);
            if modified_ms >= cutoff_ms {
                *kept_count += 1;
                entries.push(json!({
                    "kind": "worktree",
                    "outcome": "kept",
                    "reason": "Orphan worktree within retention period.",
                    "path": wt_str,
                    "projectPath": null,
                    "threadId": null,
                    "threadTitle": null,
                    "bytes": size_bytes,
                    "files": file_count,
                }));
                continue;
            }
            match std::fs::remove_dir_all(&wt_path) {
                Ok(()) => {
                    *removed_count += 1;
                    *bytes_freed = bytes_freed.saturating_add(size_bytes);
                    entries.push(json!({
                        "kind": "worktree",
                        "outcome": "removed",
                        "reason": format!("Orphan worktree older than {retention_days} days."),
                        "path": wt_str,
                        "projectPath": null,
                        "threadId": null,
                        "threadTitle": null,
                        "bytes": size_bytes,
                        "files": file_count,
                    }));
                }
                Err(e) => {
                    *failed_count += 1;
                    entries.push(json!({
                        "kind": "worktree",
                        "outcome": "failed",
                        "reason": format!("Could not remove orphan worktree: {e}"),
                        "path": wt_str,
                        "projectPath": null,
                        "threadId": null,
                        "threadTitle": null,
                        "bytes": size_bytes,
                        "files": file_count,
                    }));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn database_storage_and_cleanup_report_match_contract_shapes() {
        let dir = std::env::temp_dir().join(format!("t3code-rs-stor-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = Arc::new(ServerConfig::for_test(&dir));
        let db = Arc::new(Db::open_at(&cfg.db_path).expect("db"));
        let settings = SettingsManager::load(cfg.settings_path.clone()).expect("settings");
        let storage = StorageManager::new(db, cfg.clone(), settings.clone());

        let db_stat = storage.read_database_storage().expect("read storage");
        assert_eq!(db_stat["incrementalVacuumEnabled"], json!(true));
        assert!(db_stat["databaseBytes"].as_u64().unwrap() > 0);
        assert!(db_stat["compactCommand"].as_str().unwrap().contains("t3 doctor"));

        let err = storage.reclaim_database_space().unwrap_err();
        assert!(err.contains("already shrinks on its own"));

        // Configure browserArtifactsAfterDays=1 and create an old file in browser_artifacts_dir.
        settings
            .update_settings(
                &json!({ "storageCleanup": { "browserArtifactsAfterDays": 1 } }),
                None,
            )
            .await
            .unwrap();
        std::fs::create_dir_all(&cfg.browser_artifacts_dir).unwrap();
        let fresh = cfg.browser_artifacts_dir.join("fresh.txt");
        std::fs::write(&fresh, b"hello").unwrap();

        let report = storage.run_cleanup_now().await;
        assert_eq!(report["trigger"], json!("manual"));
        assert_eq!(report["counts"]["kept"], json!(1));
        assert_eq!(report["counts"]["removed"], json!(0));
        assert!(fresh.exists());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
