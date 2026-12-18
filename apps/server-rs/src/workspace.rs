//! Workspace file listing, entry/content search (`ignore` + `regex`),
//! contained file read/write, filesystem browse/metadata, tracked folders,
//! task folders, and worktree layout approvals.

use std::collections::HashSet;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;

use ignore::WalkBuilder;
use regex::RegexBuilder;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::assets::AssetManager;
use crate::db::{now_iso, Db};
use crate::projects::{
    discover_child_git_folders, expand_home_path, is_within_root, merge_discovered_folders,
    normalize_path_buf, read_project_row_sync,
};
use crate::ws::RpcDispatchError;

const PROJECT_READ_FILE_MAX_BYTES: usize = 1024 * 1024;
const PROJECT_SEARCH_ENTRIES_MAX_LIMIT: usize = 200;
const PROJECT_SEARCH_CONTENTS_MAX_LIMIT: usize = 500;
const WORKSPACE_LIST_MAX_ENTRIES: usize = 25_000;
const IGNORED_FILES_LIMIT: usize = 1_000;
const FILESYSTEM_METADATA_BATCH_LIMIT: usize = 64;
const CONTENT_SEARCH_MAX_FILE_BYTES: u64 = 10 * 1024 * 1024;
const CONTENT_SEARCH_MAX_MATCHES_PER_FILE: usize = 100;
const CONTENT_LINE_MAX_CHARS: usize = 512;

const IMAGE_EXTENSIONS: &[&str] = &[
    "avif", "gif", "icns", "ico", "jpeg", "jpg", "png", "svg", "webp",
];

pub struct WorkspaceManager {
    db: Arc<Db>,
    assets: Arc<AssetManager>,
}

impl WorkspaceManager {
    pub fn new(db: Arc<Db>, assets: Arc<AssetManager>) -> Arc<Self> {
        Arc::new(Self { db, assets })
    }

    // -----------------------------------------------------------------------
    // projects.listEntries
    // -----------------------------------------------------------------------
    pub async fn list_entries(&self, input: &Value) -> Result<Value, RpcDispatchError> {
        let cwd = input
            .get("cwd")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| list_entries_err("", "workspace_root_not_found", None, Some("cwd required")))?
            .to_string();
        let directory_path = input
            .get("directoryPath")
            .and_then(Value::as_str)
            .map(str::to_string);

        tokio::task::spawn_blocking(move || list_entries_sync(&cwd, directory_path.as_deref()))
            .await
            .map_err(|e| RpcDispatchError::Die(e.to_string()))?
    }

    // -----------------------------------------------------------------------
    // projects.listIgnoredFiles
    // -----------------------------------------------------------------------
    pub async fn list_ignored_files(&self, input: &Value) -> Result<Value, RpcDispatchError> {
        let cwd = input
            .get("cwd")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| list_entries_err("", "workspace_root_not_found", None, Some("cwd required")))?
            .to_string();
        let query = input
            .get("query")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_lowercase())
            .unwrap_or_default();

        tokio::task::spawn_blocking(move || list_ignored_files_sync(&cwd, &query))
            .await
            .map_err(|e| RpcDispatchError::Die(e.to_string()))?
    }

    // -----------------------------------------------------------------------
    // projects.searchEntries
    // -----------------------------------------------------------------------
    pub async fn search_entries(&self, input: &Value) -> Result<Value, RpcDispatchError> {
        let cwd = input
            .get("cwd")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                search_entries_err("", 0, 1, "workspace_root_not_found", None, Some("cwd required"))
            })?
            .to_string();
        let query = input
            .get("query")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("")
            .to_string();
        let limit = input
            .get("limit")
            .and_then(Value::as_u64)
            .map(|v| (v as usize).clamp(1, PROJECT_SEARCH_ENTRIES_MAX_LIMIT))
            .unwrap_or(50);
        let kind = input
            .get("kind")
            .and_then(Value::as_str)
            .map(str::to_string);
        let image_only = input
            .get("imageOnly")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        tokio::task::spawn_blocking(move || {
            search_entries_sync(&cwd, &query, limit, kind.as_deref(), image_only)
        })
        .await
        .map_err(|e| RpcDispatchError::Die(e.to_string()))?
    }

    // -----------------------------------------------------------------------
    // projects.searchContents
    // -----------------------------------------------------------------------
    pub async fn search_contents(&self, input: &Value) -> Result<Value, RpcDispatchError> {
        let cwd = input
            .get("cwd")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                search_contents_err("", 0, 1, "workspace_root_not_found", None, Some("cwd required"))
            })?
            .to_string();
        let query = input
            .get("query")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let limit = input
            .get("limit")
            .and_then(Value::as_u64)
            .map(|v| (v as usize).clamp(1, PROJECT_SEARCH_CONTENTS_MAX_LIMIT))
            .unwrap_or(100);
        let case_sensitive = input
            .get("caseSensitive")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let whole_word = input
            .get("wholeWord")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let use_regex = input
            .get("useRegex")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        tokio::task::spawn_blocking(move || {
            search_contents_sync(&cwd, &query, limit, case_sensitive, whole_word, use_regex)
        })
        .await
        .map_err(|e| RpcDispatchError::Die(e.to_string()))?
    }

    // -----------------------------------------------------------------------
    // projects.readFile
    // -----------------------------------------------------------------------
    pub async fn read_file(&self, input: &Value) -> Result<Value, RpcDispatchError> {
        let cwd = input
            .get("cwd")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| read_file_err("", "", "workspace_path_outside_root", None, None))?
            .to_string();
        let rel = input
            .get("relativePath")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| read_file_err(&cwd, "", "workspace_path_outside_root", None, None))?
            .to_string();
        let allow_missing = input
            .get("allowMissing")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let assets = self.assets.clone();

        tokio::task::spawn_blocking(move || read_file_sync(&assets, &cwd, &rel, allow_missing))
            .await
            .map_err(|e| RpcDispatchError::Die(e.to_string()))?
    }

    // -----------------------------------------------------------------------
    // projects.writeFile
    // -----------------------------------------------------------------------
    pub async fn write_file(&self, input: &Value) -> Result<Value, RpcDispatchError> {
        let cwd = input
            .get("cwd")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| write_file_err("", "", "workspace_path_outside_root", None, None))?
            .to_string();
        let rel = input
            .get("relativePath")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| write_file_err(&cwd, "", "workspace_path_outside_root", None, None))?
            .to_string();
        let contents = input
            .get("contents")
            .and_then(Value::as_str)
            .ok_or_else(|| write_file_err(&cwd, &rel, "operation_failed", None, None))?
            .to_string();
        let assets = self.assets.clone();

        tokio::task::spawn_blocking(move || write_file_sync(&assets, &cwd, &rel, &contents))
            .await
            .map_err(|e| RpcDispatchError::Die(e.to_string()))?
    }

    // -----------------------------------------------------------------------
    // filesystem.browse
    // -----------------------------------------------------------------------
    pub async fn browse(&self, input: &Value) -> Result<Value, RpcDispatchError> {
        let partial_path = input
            .get("partialPath")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("")
            .to_string();
        let cwd = input
            .get("cwd")
            .and_then(Value::as_str)
            .map(str::to_string);

        tokio::task::spawn_blocking(move || browse_sync(&partial_path, cwd.as_deref()))
            .await
            .map_err(|e| RpcDispatchError::Die(e.to_string()))?
    }

    // -----------------------------------------------------------------------
    // filesystem.getMetadata
    // -----------------------------------------------------------------------
    pub async fn get_metadata(&self, input: &Value) -> Result<Value, RpcDispatchError> {
        let paths: Vec<String> = input
            .get("paths")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .take(FILESYSTEM_METADATA_BATCH_LIMIT)
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let assets = self.assets.clone();

        tokio::task::spawn_blocking(move || get_metadata_sync(&assets, &paths))
            .await
            .map_err(|e| RpcDispatchError::Die(e.to_string()))
    }

    // -----------------------------------------------------------------------
    // workspace.listFolders
    // -----------------------------------------------------------------------
    pub async fn list_folders(&self, input: &Value) -> Result<Value, RpcDispatchError> {
        let project_id = input
            .get("projectId")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                RpcDispatchError::Fail(json!({
                    "_tag": "WorkspaceFoldersError",
                    "operation": "list",
                    "detail": "Project id is required.",
                }))
            })?;

        let row = self
            .db
            .with_conn(|conn| read_project_row_sync(conn, project_id, false))
            .map_err(|_| {
                RpcDispatchError::Fail(json!({
                    "_tag": "WorkspaceFoldersError",
                    "operation": "list",
                    "detail": "Failed to read project.",
                }))
            })?
            .ok_or_else(|| {
                RpcDispatchError::Fail(json!({
                    "_tag": "WorkspaceFoldersError",
                    "operation": "list",
                    "detail": format!("Project {project_id} was not found."),
                }))
            })?;

        tokio::task::spawn_blocking(move || {
            let root = Path::new(&row.workspace_root);
            let combined = merge_discovered_folders(root, row.tracked_folders);
            let folders: Vec<Value> = combined
                .into_iter()
                .map(|entry| {
                    let path_str = entry["path"].as_str().unwrap_or("");
                    let name = entry["name"].as_str().unwrap_or("");
                    let discovered = entry.get("discovered").and_then(Value::as_bool) == Some(true);
                    let folder_path = Path::new(path_str);
                    let (state, has_commits) = classify_workspace_folder(folder_path);
                    let mut obj = json!({
                        "name": name,
                        "path": path_str,
                        "state": state,
                    });
                    if discovered {
                        obj.as_object_mut().unwrap().insert("discovered".into(), json!(true));
                    }
                    if let Some(hc) = has_commits {
                        obj.as_object_mut().unwrap().insert("hasCommits".into(), json!(hc));
                    }
                    obj
                })
                .collect();
            json!({ "folders": folders })
        })
        .await
        .map_err(|e| RpcDispatchError::Die(e.to_string()))
    }

    // -----------------------------------------------------------------------
    // workspace.scanFolders
    // -----------------------------------------------------------------------
    pub async fn scan_folders(&self, input: &Value) -> Result<Value, RpcDispatchError> {
        let raw_root = input
            .get("workspaceRoot")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                RpcDispatchError::Fail(json!({
                    "_tag": "WorkspaceFoldersError",
                    "operation": "scan",
                    "detail": "workspaceRoot is required.",
                }))
            })?
            .to_string();

        tokio::task::spawn_blocking(move || scan_folders_sync(&raw_root))
            .await
            .map_err(|e| RpcDispatchError::Die(e.to_string()))?
    }

    // -----------------------------------------------------------------------
    // workspace.taskFolder
    // -----------------------------------------------------------------------
    pub async fn task_folder(&self, input: &Value) -> Result<Value, RpcDispatchError> {
        let worktree_path = input
            .get("worktreePath")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        if worktree_path.is_empty() || !Path::new(worktree_path).is_absolute() {
            return Ok(json!({ "taskFolder": Value::Null }));
        }
        let candidates = path_ancestors(worktree_path);
        let found = self
            .db
            .with_conn(|conn| find_task_folder_by_candidates_sync(conn, &candidates))
            .map_err(|e| {
                RpcDispatchError::Fail(json!({
                    "_tag": "TaskFolderError",
                    "operation": "read",
                    "detail": format!("Could not read task folders: {e}"),
                }))
            })?;
        Ok(json!({ "taskFolder": found.unwrap_or(Value::Null) }))
    }

    // -----------------------------------------------------------------------
    // workspace.addTaskFolderRepository
    // -----------------------------------------------------------------------
    pub async fn add_task_folder_repository(&self, input: &Value) -> Result<Value, RpcDispatchError> {
        let thread_id = input
            .get("threadId")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| task_err("add-repository", "threadId is required."))?;
        let repo_path_raw = input
            .get("repositoryPath")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| task_err("add-repository", "repositoryPath is required."))?;
        let repo_path = normalize_path_buf(Path::new(repo_path_raw));
        let repo_path_str = repo_path.to_string_lossy().to_string();

        let thread_row = self
            .db
            .with_conn(|conn| {
                let mut stmt = conn.prepare(
                    "SELECT project_id, payload_json FROM orchestration_v2_projection_threads WHERE thread_id = ?1 AND deleted_at IS NULL LIMIT 1",
                )?;
                let mut rows = stmt.query([thread_id])?;
                if let Some(r) = rows.next()? {
                    let pid: String = r.get(0)?;
                    let pj: String = r.get(1)?;
                    let v: Value = serde_json::from_str(&pj).unwrap_or(Value::Null);
                    Ok(Some((
                        pid,
                        v.get("worktreePath").and_then(Value::as_str).map(str::to_string),
                        v.get("branch").and_then(Value::as_str).map(str::to_string),
                    )))
                } else {
                    Ok(None)
                }
            })
            .map_err(|_| task_err("add-repository", "Could not read the thread"))?;

        let Some((_thread_pid, Some(wt_path), Some(recorded_branch))) = thread_row else {
            return Err(task_err("add-repository", "This thread does not work in a worktree."));
        };

        let candidates = path_ancestors(&wt_path);
        let Some(tf_val) = self
            .db
            .with_conn(|conn| find_task_folder_by_candidates_sync(conn, &candidates))
            .map_err(|_| task_err("add-repository", "Could not read task folders."))?
        else {
            return Err(task_err("add-repository", "No task folder found for thread."));
        };

        let tf_root = tf_val["root"].as_str().unwrap_or("").to_string();
        let tf_project_id = tf_val["projectId"].as_str().unwrap_or("").to_string();
        let tf_anchor = tf_val["anchor"].as_str().unwrap_or("").to_string();
        let tf_project_path = tf_val["projectPath"].as_str().unwrap_or("").to_string();
        let tf_is_wt = tf_val["projectIsWorktree"].as_bool().unwrap_or(false);
        let mut repos = tf_val["repositories"].as_array().cloned().unwrap_or_default();

        let project = self
            .db
            .with_conn(|conn| read_project_row_sync(conn, &tf_project_id, false))
            .map_err(|_| task_err("add-repository", "Could not read project"))?
            .ok_or_else(|| task_err("add-repository", "Project was not found."))?;

        let merged_tracked =
            merge_discovered_folders(Path::new(&project.workspace_root), project.tracked_folders);
        let Some(folder_entry) = merged_tracked.iter().find(|c| {
            c.get("path")
                .and_then(Value::as_str)
                .map(|p| normalize_path_buf(Path::new(p)) == repo_path)
                .unwrap_or(false)
        }) else {
            return Err(task_err(
                "add-repository",
                &format!("\"{repo_path_raw}\" is not a tracked folder of the project."),
            ));
        };
        let folder_name = folder_entry["name"].as_str().unwrap_or("repo").to_string();

        if !repo_path.join(".git").exists() {
            return Err(task_err(
                "add-repository",
                &format!("\"{repo_path_raw}\" is not a Git repository."),
            ));
        }
        if repos
            .iter()
            .any(|e| e.get("repositoryPath").and_then(Value::as_str) == Some(&repo_path_str))
        {
            return Err(task_err(
                "add-repository",
                &format!("{folder_name} already has a worktree in this thread."),
            ));
        }
        if !is_within_root(&repo_path, Path::new(&tf_anchor)) {
            return Err(task_err(
                "add-repository",
                &format!("{folder_name} lies outside the folders this thread's worktree was laid out for. Start a new worktree thread to include it."),
            ));
        }

        let rel_to_anchor = repo_path
            .strip_prefix(&tf_anchor)
            .map_err(|_| task_err("add-repository", "Path is outside anchor."))?;
        let worktree_dest = Path::new(&tf_root).join(rel_to_anchor);
        let checked_out_path = if tf_is_wt {
            tf_project_path.as_str()
        } else {
            repos
                .first()
                .and_then(|r| r.get("worktreePath").and_then(Value::as_str))
                .unwrap_or(&tf_project_path)
        };
        let branch = git_current_branch(Path::new(checked_out_path)).unwrap_or(recorded_branch);

        // Create worktree synchronously inside blocking task
        let repo_clone = repo_path.clone();
        let wt_dest_clone = worktree_dest.clone();
        let branch_clone = branch.clone();
        let fn_clone = folder_name.clone();
        tokio::task::spawn_blocking(move || create_git_worktree_sync(&repo_clone, &wt_dest_clone, &branch_clone, &fn_clone))
            .await
            .map_err(|e| RpcDispatchError::Die(e.to_string()))??;

        let wt_str = worktree_dest.to_string_lossy().to_string();
        repos.push(json!({
            "repositoryPath": repo_path_str,
            "worktreePath": wt_str,
            "name": folder_name,
        }));
        let repos_json = serde_json::to_string(&repos)
            .map_err(|e| task_err("add-repository", &e.to_string()))?;

        self.db
            .with_tx(|tx| {
                tx.execute(
                    "UPDATE task_folders SET repositories_json = ?1 WHERE root = ?2",
                    rusqlite::params![&repos_json, &tf_root],
                )?;
                Ok(())
            })
            .map_err(|e| task_err("add-repository", &e))?;

        let mut updated = tf_val;
        updated.as_object_mut().unwrap().insert("repositories".into(), Value::Array(repos));
        Ok(updated)
    }

    // -----------------------------------------------------------------------
    // workspace.layoutCommands & workspace.approveLayoutCommands
    // -----------------------------------------------------------------------
    pub async fn layout_commands(&self, input: &Value) -> Result<Value, RpcDispatchError> {
        let project_id = input
            .get("projectId")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| task_err("read", "projectId is required."))?;

        let project = self
            .db
            .with_conn(|conn| read_project_row_sync(conn, project_id, false))
            .map_err(|_| task_err("read", "Could not read project"))?
            .ok_or_else(|| task_err("read", &format!("Project {project_id} was not found.")))?;

        let (create_cmd, remove_cmd) = read_t3_project_worktree_layout(Path::new(&project.workspace_root));
        let mut commands = Vec::new();
        for (kind, maybe_cmd) in [("create", create_cmd), ("remove", remove_cmd)] {
            if let Some(cmd) = maybe_cmd {
                let hash = sha256_hex(&cmd);
                let approved = self
                    .db
                    .with_conn(|conn| is_layout_command_approved_sync(conn, project_id, kind, &hash))
                    .map_err(|e| task_err("approve", &e))?;
                commands.push(json!({
                    "kind": kind,
                    "command": cmd,
                    "approved": approved,
                }));
            }
        }
        Ok(json!({ "commands": commands }))
    }

    pub async fn approve_layout_commands(&self, input: &Value) -> Result<Value, RpcDispatchError> {
        let project_id = input
            .get("projectId")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| task_err("approve", "projectId is required."))?;
        let approvals = input
            .get("approvals")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();

        self.db
            .with_tx(|tx| {
                let now = now_iso();
                for ap in &approvals {
                    let kind = ap.get("kind").and_then(Value::as_str).unwrap_or("");
                    if kind != "create" && kind != "remove" {
                        continue;
                    }
                    match ap.get("command").and_then(Value::as_str) {
                        None => {
                            tx.execute(
                                "DELETE FROM layout_command_approvals WHERE project_id = ?1 AND kind = ?2",
                                rusqlite::params![project_id, kind],
                            )?;
                        }
                        Some(cmd) => {
                            let hash = sha256_hex(cmd);
                            tx.execute(
                                "INSERT INTO layout_command_approvals (project_id, kind, command_hash, approved_at)
                                VALUES (?1, ?2, ?3, ?4)
                                ON CONFLICT(project_id, kind) DO UPDATE SET command_hash = excluded.command_hash, approved_at = excluded.approved_at",
                                rusqlite::params![project_id, kind, &hash, &now],
                            )?;
                        }
                    }
                }
                Ok(())
            })
            .map_err(|e| task_err("approve", &format!("Could not update layout command approvals: {e}")))?;

        self.layout_commands(input).await
    }
}

// ---------------------------------------------------------------------------
// Blocking implementations
// ---------------------------------------------------------------------------

fn normalize_and_validate_cwd_for_entries(cwd: &str, mode: &str) -> Result<PathBuf, RpcDispatchError> {
    let expanded = expand_home_path(cwd);
    let p = normalize_path_buf(Path::new(&expanded));
    let p_str = p.to_string_lossy().to_string();
    match std::fs::metadata(&p) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if mode == "searchEntries" {
                Err(search_entries_err(cwd, 0, 1, "workspace_root_not_found", Some(&p_str), None))
            } else if mode == "searchContents" {
                Err(search_contents_err(cwd, 0, 1, "workspace_root_not_found", Some(&p_str), None))
            } else {
                Err(list_entries_err(cwd, "workspace_root_not_found", Some(&p_str), None))
            }
        }
        Err(_) => {
            if mode == "searchEntries" {
                Err(search_entries_err(cwd, 0, 1, "workspace_root_stat_failed", Some(&p_str), Some("validate-existing")))
            } else if mode == "searchContents" {
                Err(search_contents_err(cwd, 0, 1, "workspace_root_stat_failed", Some(&p_str), Some("validate-existing")))
            } else {
                Err(list_entries_err(cwd, "workspace_root_stat_failed", Some(&p_str), Some("validate-existing")))
            }
        }
        Ok(m) if !m.is_dir() => {
            if mode == "searchEntries" {
                Err(search_entries_err(cwd, 0, 1, "workspace_root_not_directory", Some(&p_str), None))
            } else if mode == "searchContents" {
                Err(search_contents_err(cwd, 0, 1, "workspace_root_not_directory", Some(&p_str), None))
            } else {
                Err(list_entries_err(cwd, "workspace_root_not_directory", Some(&p_str), None))
            }
        }
        Ok(_) => Ok(p),
    }
}

fn list_entries_sync(cwd: &str, directory_path: Option<&str>) -> Result<Value, RpcDispatchError> {
    let root = normalize_and_validate_cwd_for_entries(cwd, "listEntries")?;
    let root_real = std::fs::canonicalize(&root).unwrap_or_else(|_| root.clone());

    if let Some(rel_dir) = directory_path {
        let rel_clean = rel_dir.trim_matches('/');
        let (target_abs, rel_prefix) = if rel_clean.is_empty() {
            (root.clone(), String::new())
        } else {
            let candidate = root.join(rel_clean);
            let norm = normalize_path_buf(&candidate);
            if !is_within_root(&norm, &root) || norm.components().any(|c| c.as_os_str() == ".git") {
                return Err(list_entries_err(
                    cwd,
                    "directory_list_failed",
                    Some(&root.to_string_lossy()),
                    Some("Directory path is invalid or outside root."),
                ));
            }
            (norm, rel_clean.to_string())
        };
        let target_real = std::fs::canonicalize(&target_abs).map_err(|e| {
            list_entries_err(
                cwd,
                "directory_list_failed",
                Some(&root.to_string_lossy()),
                Some(&e.to_string()),
            )
        })?;
        let dirents = std::fs::read_dir(&target_real).map_err(|e| {
            list_entries_err(
                cwd,
                "directory_list_failed",
                Some(&root.to_string_lossy()),
                Some(&e.to_string()),
            )
        })?;

        let mut entries = Vec::new();
        for entry in dirents.flatten() {
            let fname = entry.file_name().to_string_lossy().to_string();
            if fname == ".git" {
                continue;
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            let kind = if ft.is_dir() {
                "directory"
            } else if ft.is_file() {
                "file"
            } else if ft.is_symlink() {
                let Ok(resolved) = std::fs::canonicalize(entry.path()) else {
                    continue;
                };
                if resolved.components().any(|c| c.as_os_str() == ".git") {
                    continue;
                }
                if resolved.is_dir() {
                    if root_real.starts_with(&resolved) {
                        continue; // cycle guard
                    }
                    "directory"
                } else if resolved.is_file() {
                    "file"
                } else {
                    continue;
                }
            } else {
                continue;
            };
            let rel_path = if rel_prefix.is_empty() {
                fname
            } else {
                format!("{rel_prefix}/{fname}")
            };
            entries.push((rel_path, kind));
        }

        // Sort: directories before files, then natural name
        entries.sort_by(|a, b| a.0.cmp(&b.0));

        // Check gitignore status best-effort via `git check-ignore`
        let ignored_set = check_git_ignored_paths(&root, &entries);
        let json_entries: Vec<Value> = entries
            .into_iter()
            .map(|(p, kind)| {
                let mut obj = json!({ "path": p, "kind": kind });
                if ignored_set.contains(&p) {
                    obj.as_object_mut().unwrap().insert("ignored".into(), json!(true));
                }
                obj
            })
            .collect();

        return Ok(json!({
            "entries": json_entries,
            "truncated": false,
        }));
    }

    // Full workspace walk (non-ignored via ignore crate)
    let walker = WalkBuilder::new(&root)
        .hidden(false)
        .git_ignore(true)
        .git_global(true)
        .git_exclude(true)
        .filter_entry(|e| e.file_name() != ".git")
        .build();

    let mut entries = Vec::new();
    let mut truncated = false;
    for res in walker {
        let Ok(entry) = res else {
            continue;
        };
        let path = entry.path();
        if path == root {
            continue;
        }
        let Ok(rel) = path.strip_prefix(&root) else {
            continue;
        };
        let rel_posix = to_posix_rel(rel);
        if rel_posix.is_empty() {
            continue;
        }
        let kind = if entry.file_type().map(|ft| ft.is_dir()).unwrap_or(false) {
            "directory"
        } else {
            "file"
        };
        entries.push(json!({ "path": rel_posix, "kind": kind }));
        if entries.len() >= WORKSPACE_LIST_MAX_ENTRIES {
            truncated = true;
            break;
        }
    }

    Ok(json!({
        "entries": entries,
        "truncated": truncated,
    }))
}

fn check_git_ignored_paths(root: &Path, entries: &[(String, &str)]) -> HashSet<String> {
    if entries.is_empty() || !root.join(".git").exists() {
        return HashSet::new();
    }
    let mut child = match Command::new("git")
        .args(["-C", &root.to_string_lossy(), "check-ignore", "--stdin", "-z"])
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(_) => return HashSet::new(),
    };
    if let Some(mut stdin) = child.stdin.take() {
        use std::io::Write;
        for (p, kind) in entries {
            if *kind == "directory" {
                let _ = write!(stdin, "{p}/\0");
            } else {
                let _ = write!(stdin, "{p}\0");
            }
        }
    }
    let Ok(out) = child.wait_with_output() else {
        return HashSet::new();
    };
    if !out.status.success() && out.stdout.is_empty() {
        return HashSet::new();
    }
    out.stdout
        .split(|b| *b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| {
            String::from_utf8_lossy(s)
                .trim_end_matches('/')
                .to_string()
        })
        .collect()
}

fn list_ignored_files_sync(cwd: &str, query: &str) -> Result<Value, RpcDispatchError> {
    let root = normalize_and_validate_cwd_for_entries(cwd, "listEntries")?;
    let out = Command::new("git")
        .args([
            "-C",
            &root.to_string_lossy(),
            "-c",
            "core.fsmonitor=false",
            "ls-files",
            "--others",
            "--ignored",
            "--exclude-standard",
            "--directory",
            "--no-empty-directory",
            "-z",
        ])
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output();

    let Ok(output) = out else {
        return Ok(json!({ "files": [], "truncated": false }));
    };
    if !output.status.success() {
        return Ok(json!({ "files": [], "truncated": false }));
    }

    let mut matched: Vec<String> = Vec::new();
    for raw in output.stdout.split(|b| *b == 0) {
        if raw.is_empty() {
            continue;
        }
        let s = String::from_utf8_lossy(raw).to_string();
        if s.ends_with('/') {
            continue;
        }
        if !query.is_empty() && !s.to_lowercase().contains(query) {
            continue;
        }
        matched.push(s);
    }
    matched.sort();
    let truncated = matched.len() > IGNORED_FILES_LIMIT;
    matched.truncate(IGNORED_FILES_LIMIT);

    let mut files = Vec::new();
    for rel in matched {
        if let Ok(meta) = std::fs::symlink_metadata(root.join(&rel)) {
            if meta.is_file() {
                files.push(json!({
                    "path": rel,
                    "byteLength": meta.len(),
                }));
            }
        }
    }
    Ok(json!({
        "files": files,
        "truncated": truncated,
    }))
}

fn search_entries_sync(
    cwd: &str,
    query: &str,
    limit: usize,
    kind_filter: Option<&str>,
    image_only: bool,
) -> Result<Value, RpcDispatchError> {
    let root = normalize_and_validate_cwd_for_entries(cwd, "searchEntries")?;
    let clean_query = query
        .trim()
        .trim_start_matches("./")
        .trim_start_matches(".\\")
        .to_lowercase();

    let walker = WalkBuilder::new(&root)
        .hidden(false)
        .git_ignore(true)
        .git_global(true)
        .git_exclude(true)
        .filter_entry(|e| e.file_name() != ".git")
        .build();

    let mut candidates: Vec<(i32, String, &'static str)> = Vec::new();
    let mut visited = 0usize;
    for res in walker {
        let Ok(entry) = res else {
            continue;
        };
        let p = entry.path();
        if p == root {
            continue;
        }
        let Ok(rel) = p.strip_prefix(&root) else {
            continue;
        };
        let rel_posix = to_posix_rel(rel);
        if rel_posix.is_empty() {
            continue;
        }
        let kind = if entry.file_type().map(|ft| ft.is_dir()).unwrap_or(false) {
            "directory"
        } else {
            "file"
        };
        if let Some(kf) = kind_filter {
            if kind != kf {
                continue;
            }
        }
        if image_only {
            if kind != "file" {
                continue;
            }
            let is_img = Path::new(&rel_posix)
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| IMAGE_EXTENSIONS.contains(&e.to_lowercase().as_str()))
                .unwrap_or(false);
            if !is_img {
                continue;
            }
        }

        if clean_query.is_empty() {
            candidates.push((0, rel_posix, kind));
            if candidates.len() > limit {
                break;
            }
        } else if let Some(score) = score_entry_match(&rel_posix, &clean_query) {
            candidates.push((score, rel_posix, kind));
        }
        visited += 1;
        if visited >= WORKSPACE_LIST_MAX_ENTRIES {
            break;
        }
    }

    candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.len().cmp(&b.1.len())).then_with(|| a.1.cmp(&b.1)));
    let truncated = candidates.len() > limit;
    let entries: Vec<Value> = candidates
        .into_iter()
        .take(limit)
        .map(|(_, path, kind)| json!({ "path": path, "kind": kind }))
        .collect();

    Ok(json!({
        "entries": entries,
        "truncated": truncated,
    }))
}

fn score_entry_match(path: &str, query_lower: &str) -> Option<i32> {
    let lower = path.to_lowercase();
    let file_name = lower.rsplit('/').next().unwrap_or(&lower);
    if file_name == query_lower {
        return Some(10_000);
    }
    if lower == query_lower {
        return Some(9_500);
    }
    if file_name.starts_with(query_lower) {
        return Some(8_000 - path.len() as i32);
    }
    if file_name.contains(query_lower) {
        return Some(6_000 - path.len() as i32);
    }
    if lower.contains(query_lower) {
        return Some(4_000 - path.len() as i32);
    }
    // Subsequence match
    let mut qi = query_lower.chars().peekable();
    for ch in lower.chars() {
        if qi.peek() == Some(&ch) {
            qi.next();
        }
    }
    if qi.peek().is_none() {
        Some(1_000 - path.len() as i32)
    } else {
        None
    }
}

fn search_contents_sync(
    cwd: &str,
    query: &str,
    limit: usize,
    case_sensitive: bool,
    whole_word: bool,
    use_regex: bool,
) -> Result<Value, RpcDispatchError> {
    let root = normalize_and_validate_cwd_for_entries(cwd, "searchContents")?;

    let mut regex_fallback_error: Option<String> = None;
    let compiled = if use_regex {
        let base_pat = if whole_word {
            format!(r"\b(?:{query})\b")
        } else {
            query.to_string()
        };
        match RegexBuilder::new(&base_pat)
            .case_insensitive(!case_sensitive)
            .build()
        {
            Ok(r) => r,
            Err(err) => {
                regex_fallback_error = Some(err.to_string());
                let escaped = regex::escape(query);
                let pat = if whole_word {
                    format!(r"\b{escaped}\b")
                } else {
                    escaped
                };
                RegexBuilder::new(&pat)
                    .case_insensitive(!case_sensitive)
                    .build()
                    .map_err(|e| {
                        search_contents_err(
                            cwd,
                            query.len(),
                            limit,
                            "search_index_search_failed",
                            Some(&root.to_string_lossy()),
                            Some(&e.to_string()),
                        )
                    })?
            }
        }
    } else {
        let escaped = regex::escape(query);
        let pat = if whole_word {
            format!(r"\b{escaped}\b")
        } else {
            escaped
        };
        RegexBuilder::new(&pat)
            .case_insensitive(!case_sensitive)
            .build()
            .map_err(|e| {
                search_contents_err(
                    cwd,
                    query.len(),
                    limit,
                    "search_index_search_failed",
                    Some(&root.to_string_lossy()),
                    Some(&e.to_string()),
                )
            })?
    };

    let walker = WalkBuilder::new(&root)
        .hidden(false)
        .git_ignore(true)
        .git_global(true)
        .git_exclude(true)
        .filter_entry(|e| e.file_name() != ".git")
        .build();

    let mut matches: Vec<Value> = Vec::new();
    let mut truncated = false;

    'walk: for res in walker {
        let Ok(entry) = res else {
            continue;
        };
        if !entry.file_type().map(|ft| ft.is_file()).unwrap_or(false) {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if meta.len() > CONTENT_SEARCH_MAX_FILE_BYTES {
            continue;
        }
        let Ok(bytes) = std::fs::read(entry.path()) else {
            continue;
        };
        if bytes.contains(&0) {
            continue;
        }
        let Ok(text) = std::str::from_utf8(&bytes) else {
            continue;
        };
        let Ok(rel) = entry.path().strip_prefix(&root) else {
            continue;
        };
        let rel_posix = to_posix_rel(rel);
        let mut file_matches = 0usize;

        for (idx, line) in text.lines().enumerate() {
            let line_num = idx + 1;
            let trimmed_line = truncate_chars(line, CONTENT_LINE_MAX_CHARS);
            let mut ranges = Vec::new();
            for m in compiled.find_iter(line) {
                if m.start() >= trimmed_line.len() {
                    continue;
                }
                let start_u16 = line[..m.start()].encode_utf16().count();
                let end_byte = m.end().min(trimmed_line.len());
                let end_u16 = line[..end_byte].encode_utf16().count();
                ranges.push(json!({ "start": start_u16, "end": end_u16 }));
            }
            if ranges.is_empty() && compiled.find(line).is_none() {
                continue;
            }
            matches.push(json!({
                "path": rel_posix,
                "lineNumber": line_num,
                "lineContent": trimmed_line,
                "matchRanges": ranges,
            }));
            file_matches += 1;
            if matches.len() >= limit {
                truncated = true;
                break 'walk;
            }
            if file_matches >= CONTENT_SEARCH_MAX_MATCHES_PER_FILE {
                break;
            }
        }
    }

    let mut out = json!({
        "matches": matches,
        "truncated": truncated,
    });
    if let Some(err) = regex_fallback_error {
        out.as_object_mut()
            .unwrap()
            .insert("regexFallbackError".into(), json!(err));
    }
    Ok(out)
}

fn read_file_sync(
    assets: &AssetManager,
    cwd: &str,
    rel_input: &str,
    allow_missing: bool,
) -> Result<Value, RpcDispatchError> {
    let cwd_expanded = expand_home_path(cwd);
    let root = normalize_path_buf(Path::new(&cwd_expanded));
    let real_root = std::fs::canonicalize(&root).map_err(|e| {
        read_file_err(
            cwd,
            rel_input,
            "operation_failed",
            Some(&root.to_string_lossy()),
            Some(&e.to_string()),
        )
    })?;

    let rel_expanded = expand_home_path(rel_input);
    let rel_path_obj = Path::new(&rel_expanded);
    let (target_abs, rel_out, is_absolute_outside) = if rel_path_obj.is_absolute() {
        let norm = normalize_path_buf(rel_path_obj);
        if is_within_root(&norm, &root) {
            let rel_s = norm
                .strip_prefix(&root)
                .map(to_posix_rel)
                .unwrap_or_else(|_| rel_input.to_string());
            (norm, rel_s, false)
        } else {
            (norm.clone(), norm.to_string_lossy().to_string(), true)
        }
    } else {
        let norm = normalize_path_buf(&root.join(rel_input));
        if !is_within_root(&norm, &root) {
            return Err(read_file_err(
                cwd,
                rel_input,
                "workspace_path_outside_root",
                None,
                None,
            ));
        }
        let rel_s = norm
            .strip_prefix(&root)
            .map(to_posix_rel)
            .unwrap_or_else(|_| rel_input.to_string());
        (norm, rel_s, false)
    };

    if is_git_metadata_path(&target_abs, Some(&root)) {
        return Err(read_file_err(
            cwd,
            rel_input,
            "workspace_path_outside_root",
            None,
            None,
        ));
    }

    let absent = json!({
        "relativePath": rel_out,
        "contents": "",
        "byteLength": 0,
        "truncated": false,
        "exists": false,
    });

    let real_target = match std::fs::canonicalize(&target_abs) {
        Ok(r) => r,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if allow_missing {
                return Ok(absent);
            }
            return Err(read_file_err(
                cwd,
                rel_input,
                "operation_failed",
                Some(&target_abs.to_string_lossy()),
                Some("open"),
            ));
        }
        Err(e) => {
            return Err(read_file_err(
                cwd,
                rel_input,
                "operation_failed",
                Some(&target_abs.to_string_lossy()),
                Some(&e.to_string()),
            ));
        }
    };

    if assets.is_server_internal_path(&real_target) || is_git_metadata_path(&real_target, None) {
        return Err(read_file_err(
            cwd,
            rel_input,
            "workspace_path_outside_root",
            None,
            None,
        ));
    }

    let read_only = is_absolute_outside || !is_within_root(&real_target, &real_root);
    let meta = std::fs::metadata(&real_target).map_err(|_| {
        read_file_err(
            cwd,
            rel_input,
            "operation_failed",
            Some(&real_target.to_string_lossy()),
            Some("stat"),
        )
    })?;
    if !meta.is_file() {
        return Err(read_file_err(
            cwd,
            rel_input,
            "path_not_file",
            Some(&real_target.to_string_lossy()),
            None,
        ));
    }

    let total_len = meta.len() as usize;
    let truncated = total_len > PROJECT_READ_FILE_MAX_BYTES;
    let to_read = total_len.min(PROJECT_READ_FILE_MAX_BYTES);
    let mut file = std::fs::File::open(&real_target).map_err(|_| {
        read_file_err(
            cwd,
            rel_input,
            "operation_failed",
            Some(&real_target.to_string_lossy()),
            Some("open"),
        )
    })?;
    let mut buf = vec![0u8; to_read];
    file.read_exact(&mut buf).map_err(|_| {
        read_file_err(
            cwd,
            rel_input,
            "operation_failed",
            Some(&real_target.to_string_lossy()),
            Some("read"),
        )
    })?;

    if buf.contains(&0) {
        return Err(read_file_err(
            cwd,
            rel_input,
            "binary_file",
            Some(&real_target.to_string_lossy()),
            None,
        ));
    }

    // If truncated right in the middle of a multi-byte UTF-8 sequence, trim up to 3 trailing continuation bytes
    let decode_slice = if truncated {
        trim_incomplete_utf8_tail(&buf)
    } else {
        &buf[..]
    };
    let text = std::str::from_utf8(decode_slice)
        .map_err(|_| {
            read_file_err(
                cwd,
                rel_input,
                "binary_file",
                Some(&real_target.to_string_lossy()),
                None,
            )
        })?
        .strip_prefix('\u{FEFF}')
        .unwrap_or_else(|| std::str::from_utf8(decode_slice).unwrap())
        .to_string();

    let mut out = json!({
        "relativePath": rel_out,
        "contents": text,
        "byteLength": if truncated { total_len } else { buf.len() },
        "truncated": truncated,
    });
    if read_only {
        out.as_object_mut().unwrap().insert("readOnly".into(), json!(true));
    }
    Ok(out)
}

fn write_file_sync(
    assets: &AssetManager,
    cwd: &str,
    rel_input: &str,
    contents: &str,
) -> Result<Value, RpcDispatchError> {
    let cwd_expanded = expand_home_path(cwd);
    let root = normalize_path_buf(Path::new(&cwd_expanded));
    if Path::new(rel_input).is_absolute() {
        return Err(write_file_err(
            cwd,
            rel_input,
            "workspace_path_outside_root",
            None,
            None,
        ));
    }
    let target_abs = normalize_path_buf(&root.join(rel_input));
    if !is_within_root(&target_abs, &root) || target_abs == root {
        return Err(write_file_err(
            cwd,
            rel_input,
            "workspace_path_outside_root",
            None,
            None,
        ));
    }
    let rel_out = target_abs
        .strip_prefix(&root)
        .map(to_posix_rel)
        .unwrap_or_else(|_| rel_input.to_string());

    if is_git_metadata_path(&target_abs, Some(&root)) || assets.is_server_internal_path(&target_abs)
    {
        return Err(write_file_err(
            cwd,
            rel_input,
            "resolved_path_outside_root",
            Some(&target_abs.to_string_lossy()),
            None,
        ));
    }

    let real_root = std::fs::canonicalize(&root).map_err(|_| {
        write_file_err(
            cwd,
            rel_input,
            "operation_failed",
            Some(&root.to_string_lossy()),
            Some("realpath-workspace-root"),
        )
    })?;

    // Check deepest existing ancestor stays inside real_root (no dangling symlink escapes)
    let mut probe = target_abs.clone();
    loop {
        if probe.exists() || std::fs::symlink_metadata(&probe).is_ok() {
            let real_probe = std::fs::canonicalize(&probe).map_err(|_| {
                write_file_err(
                    cwd,
                    rel_input,
                    "resolved_path_outside_root",
                    Some(&probe.to_string_lossy()),
                    None,
                )
            })?;
            if !is_within_root(&real_probe, &real_root)
                || is_git_metadata_path(&real_probe, Some(&real_root))
                || assets.is_server_internal_path(&real_probe)
            {
                return Err(write_file_err(
                    cwd,
                    rel_input,
                    "resolved_path_outside_root",
                    Some(&real_probe.to_string_lossy()),
                    None,
                ));
            }
            break;
        }
        if !probe.pop() {
            break;
        }
    }

    if let Some(parent) = target_abs.parent() {
        std::fs::create_dir_all(parent).map_err(|_| {
            write_file_err(
                cwd,
                rel_input,
                "operation_failed",
                Some(&target_abs.to_string_lossy()),
                Some("make-directory"),
            )
        })?;
    }

    // Refuse symlink at target itself
    if let Ok(meta) = std::fs::symlink_metadata(&target_abs) {
        if meta.file_type().is_symlink() {
            return Err(write_file_err(
                cwd,
                rel_input,
                "operation_failed",
                Some(&target_abs.to_string_lossy()),
                Some("write-file"),
            ));
        }
    }

    // Preserve UTF-8 BOM if existing file has one
    let keeps_bom = if !contents.starts_with('\u{FEFF}') {
        std::fs::read(&target_abs)
            .map(|b| b.starts_with(&[0xEF, 0xBB, 0xBF]))
            .unwrap_or(false)
    } else {
        false
    };
    let final_contents = if keeps_bom {
        format!("\u{FEFF}{contents}")
    } else {
        contents.to_string()
    };

    std::fs::write(&target_abs, final_contents.as_bytes()).map_err(|_| {
        write_file_err(
            cwd,
            rel_input,
            "operation_failed",
            Some(&target_abs.to_string_lossy()),
            Some("write-file"),
        )
    })?;

    Ok(json!({ "relativePath": rel_out }))
}

fn browse_sync(partial_path: &str, cwd: Option<&str>) -> Result<Value, RpcDispatchError> {
    if is_windows_drive_path(partial_path) && cfg!(not(target_os = "windows")) {
        return Err(RpcDispatchError::Fail(json!({
            "_tag": "FilesystemBrowseError",
            "partialPath": partial_path,
            "failure": "windows_path_unsupported",
            "platform": std::env::consts::OS,
            "message": format!("Windows-style workspace path '{partial_path}' is not supported."),
        })));
    }

    let expanded = expand_home_path(partial_path);
    let ends_with_sep = partial_path.ends_with('/') || partial_path.ends_with('\\') || partial_path == "~";
    let resolved_path = if Path::new(&expanded).is_absolute() {
        normalize_path_buf(Path::new(&expanded))
    } else if let Some(base) = cwd.filter(|s| !s.trim().is_empty()) {
        normalize_path_buf(&Path::new(base).join(&expanded))
    } else {
        return Err(RpcDispatchError::Fail(json!({
            "_tag": "FilesystemBrowseError",
            "partialPath": partial_path,
            "failure": "current_project_required",
            "message": format!("A current project is required to browse relative workspace path '{partial_path}'."),
        })));
    };

    let (parent_path, prefix) = if ends_with_sep {
        (resolved_path.clone(), String::new())
    } else {
        let p = resolved_path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("/"));
        let pref = resolved_path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        (p, pref)
    };

    let dirents = match std::fs::read_dir(&parent_path) {
        Ok(d) => d,
        Err(e) => {
            if e.kind() == std::io::ErrorKind::PermissionDenied {
                return Ok(json!({
                    "parentPath": parent_path.to_string_lossy(),
                    "entries": [],
                }));
            }
            let mut err_obj = json!({
                "_tag": "FilesystemBrowseError",
                "partialPath": partial_path,
                "failure": "read_directory_failed",
                "parentPath": parent_path.to_string_lossy(),
                "message": format!("Failed to read workspace directory '{}' while browsing '{partial_path}'.", parent_path.display()),
            });
            if e.kind() == std::io::ErrorKind::NotFound {
                err_obj
                    .as_object_mut()
                    .unwrap()
                    .insert("pathMissing".into(), json!(true));
            }
            return Err(RpcDispatchError::Fail(err_obj));
        }
    };

    let show_hidden = ends_with_sep || prefix.starts_with('.');
    let lower_prefix = prefix.to_lowercase();
    let mut entries = Vec::new();
    for entry in dirents.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.to_lowercase().starts_with(&lower_prefix)
            || (!show_hidden && name.starts_with('.'))
            || name.trim_end() != name
        {
            continue;
        }
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        let is_dir = ft.is_dir() || (ft.is_symlink() && entry.path().is_dir());
        if is_dir {
            let full = parent_path.join(&name);
            entries.push((name, full.to_string_lossy().to_string()));
        }
    }
    entries.sort_by(|a, b| a.0.to_lowercase().cmp(&b.0.to_lowercase()).then(a.0.cmp(&b.0)));

    let json_entries: Vec<Value> = entries
        .into_iter()
        .map(|(name, full)| json!({ "name": name, "fullPath": full }))
        .collect();

    Ok(json!({
        "parentPath": parent_path.to_string_lossy(),
        "entries": json_entries,
    }))
}

fn get_metadata_sync(assets: &AssetManager, paths: &[String]) -> Value {
    let mut out = Vec::with_capacity(paths.len());
    for raw in paths {
        let expanded = expand_home_path(raw.trim());
        let p = Path::new(&expanded);
        if !p.is_absolute() || assets.is_server_internal_path(p) {
            out.push(Value::Null);
            continue;
        }
        let Ok(meta) = std::fs::metadata(p) else {
            out.push(Value::Null);
            continue;
        };
        if meta.is_dir() {
            out.push(json!({ "kind": "directory" }));
        } else if meta.is_file() {
            let byte_length = meta.len();
            let mime = detect_mime_from_file(p, byte_length);
            let mut obj = json!({
                "kind": "file",
                "byteLength": byte_length,
            });
            if let Some(m) = mime {
                obj.as_object_mut().unwrap().insert("mimeType".into(), json!(m));
            }
            out.push(obj);
        } else {
            out.push(json!({ "kind": "other" }));
        }
    }
    json!({ "entries": out })
}

fn detect_mime_from_file(path: &Path, byte_len: u64) -> Option<String> {
    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        let lower = ext.to_lowercase();
        let mime = match lower.as_str() {
            "png" => Some("image/png"),
            "jpg" | "jpeg" => Some("image/jpeg"),
            "gif" => Some("image/gif"),
            "webp" => Some("image/webp"),
            "svg" => Some("image/svg+xml"),
            "avif" => Some("image/avif"),
            "ico" => Some("image/x-icon"),
            "pdf" => Some("application/pdf"),
            "json" => Some("application/json"),
            "md" => Some("text/markdown"),
            "txt" | "rs" | "ts" | "tsx" | "js" | "jsx" => Some("text/plain"),
            "html" | "htm" => Some("text/html"),
            _ => None,
        };
        if let Some(m) = mime {
            return Some(m.to_string());
        }
    }
    if byte_len == 0 {
        return None;
    }
    let Ok(mut f) = std::fs::File::open(path) else {
        return None;
    };
    let mut header = [0u8; 64];
    let n = f.read(&mut header).unwrap_or(0);
    let h = &header[..n];
    if h.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png".into())
    } else if h.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some("image/jpeg".into())
    } else if h.starts_with(b"GIF87a") || h.starts_with(b"GIF89a") {
        Some("image/gif".into())
    } else if h.len() >= 12 && &h[0..4] == b"RIFF" && &h[8..12] == b"WEBP" {
        Some("image/webp".into())
    } else if h.starts_with(b"%PDF-") {
        Some("application/pdf".into())
    } else {
        None
    }
}

fn classify_workspace_folder(path: &Path) -> (&'static str, Option<bool>) {
    if !path.is_dir() {
        return ("missing", None);
    }
    if !path.join(".git").exists() {
        return ("plain", None);
    }
    let out = Command::new("git")
        .args(["-C", &path.to_string_lossy(), "rev-parse", "--verify", "--quiet", "HEAD^{commit}"])
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output();
    let has_commits = match out {
        Ok(o) if o.status.code() == Some(1) => Some(false),
        _ => None,
    };
    ("git", has_commits)
}

fn scan_folders_sync(raw_root: &str) -> Result<Value, RpcDispatchError> {
    let expanded = expand_home_path(raw_root.trim());
    let root = normalize_path_buf(Path::new(&expanded));
    let dirents = std::fs::read_dir(&root).map_err(|_| {
        RpcDispatchError::Fail(json!({
            "_tag": "WorkspaceFoldersError",
            "operation": "scan",
            "detail": format!("Could not read {}.", root.display()),
        }))
    })?;

    let mut file_names = Vec::new();
    let mut dir_names = Vec::new();
    for entry in dirents.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if let Ok(ft) = entry.file_type() {
            if ft.is_file() && name.ends_with(".code-workspace") {
                file_names.push(name);
            } else if (ft.is_dir() || ft.is_symlink())
                && name != ".git"
                && name != "node_modules"
            {
                dir_names.push(name);
            }
        }
    }
    file_names.sort();
    dir_names.sort();

    let mut code_workspace_file: Option<String> = None;
    let mut workspace_folders_entries: Vec<(String, String)> = Vec::new();
    for wf in file_names {
        if let Ok(raw) = std::fs::read_to_string(root.join(&wf)) {
            if let Ok(doc) = serde_json::from_str::<Value>(&raw) {
                if let Some(arr) = doc.get("folders").and_then(Value::as_array) {
                    code_workspace_file = Some(wf);
                    for item in arr {
                        if let Some(p_raw) = item.get("path").and_then(Value::as_str) {
                            if p_raw.is_empty() {
                                continue;
                            }
                            let resolved = normalize_path_buf(&root.join(p_raw));
                            let name = item
                                .get("name")
                                .and_then(Value::as_str)
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(str::to_string)
                                .unwrap_or_else(|| {
                                    resolved
                                        .file_name()
                                        .map(|n| n.to_string_lossy().to_string())
                                        .unwrap_or_default()
                                });
                            workspace_folders_entries
                                .push((resolved.to_string_lossy().to_string(), name));
                        }
                    }
                    break;
                }
            }
        }
    }

    let mut scanned = Vec::new();
    let mut seen_paths = HashSet::new();
    for (p_str, name) in workspace_folders_entries {
        if seen_paths.insert(p_str.clone()) {
            let is_git = Path::new(&p_str).join(".git").exists();
            scanned.push(json!({
                "path": p_str,
                "name": name,
                "isGitRepository": is_git,
                "source": "code-workspace",
            }));
        }
    }

    for discovered in discover_child_git_folders(&root) {
        let p_str = discovered["path"].as_str().unwrap_or("").to_string();
        if seen_paths.insert(p_str.clone()) {
            scanned.push(json!({
                "path": p_str,
                "name": discovered["name"],
                "isGitRepository": true,
                "source": "child",
            }));
        }
    }

    Ok(json!({
        "workspaceRoot": root.to_string_lossy(),
        "isGitRepository": root.join(".git").exists(),
        "codeWorkspaceFile": code_workspace_file,
        "folders": scanned,
    }))
}

fn find_task_folder_by_candidates_sync(
    conn: &rusqlite::Connection,
    candidates: &[String],
) -> Result<Option<Value>, rusqlite::Error> {
    if candidates.is_empty() {
        return Ok(None);
    }
    let placeholders: String = (1..=candidates.len())
        .map(|i| format!("?{i}"))
        .collect::<Vec<_>>()
        .join(",");
    let sql = format!(
        "SELECT root, project_id, project_root, anchor, project_path, project_is_worktree, repositories_json
         FROM task_folders
         WHERE root IN ({placeholders}) OR real_root IN ({placeholders})
         ORDER BY length(root) DESC LIMIT 1"
    );
    let mut stmt = conn.prepare(&sql)?;
    let params = rusqlite::params_from_iter(candidates.iter());
    let mut rows = stmt.query(params)?;
    if let Some(r) = rows.next()? {
        let repos_json: String = r.get(6)?;
        let repos: Value = serde_json::from_str(&repos_json).unwrap_or_else(|_| json!([]));
        Ok(Some(json!({
            "root": r.get::<_, String>(0)?,
            "projectId": r.get::<_, String>(1)?,
            "projectRoot": r.get::<_, String>(2)?,
            "anchor": r.get::<_, String>(3)?,
            "projectPath": r.get::<_, String>(4)?,
            "projectIsWorktree": r.get::<_, i64>(5)? != 0,
            "repositories": repos,
        })))
    } else {
        Ok(None)
    }
}

fn create_git_worktree_sync(
    repo_path: &Path,
    wt_dest: &Path,
    branch: &str,
    folder_name: &str,
) -> Result<(), RpcDispatchError> {
    if let Some(parent) = wt_dest.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|_| task_err("add-repository", &format!("Could not create the {folder_name} worktree")))?;
    }
    let exists_branch = Command::new("git")
        .args(["-C", &repo_path.to_string_lossy(), "show-ref", "--verify", "--quiet", &format!("refs/heads/{branch}")])
        .env("GIT_TERMINAL_PROMPT", "0")
        .status()
        .map(|s| s.success())
        .unwrap_or(false);

    let out = if exists_branch {
        Command::new("git")
            .args([
                "-C",
                &repo_path.to_string_lossy(),
                "worktree",
                "add",
                &wt_dest.to_string_lossy(),
                branch,
            ])
            .env("GIT_TERMINAL_PROMPT", "0")
            .output()
    } else {
        Command::new("git")
            .args([
                "-C",
                &repo_path.to_string_lossy(),
                "worktree",
                "add",
                "-b",
                branch,
                &wt_dest.to_string_lossy(),
            ])
            .env("GIT_TERMINAL_PROMPT", "0")
            .output()
    };

    match out {
        Ok(o) if o.status.success() => Ok(()),
        _ => Err(task_err(
            "add-repository",
            &format!("Could not create the {folder_name} worktree"),
        )),
    }
}

fn git_current_branch(dir: &Path) -> Option<String> {
    let out = Command::new("git")
        .args(["-C", &dir.to_string_lossy(), "rev-parse", "--abbrev-ref", "HEAD"])
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (!s.is_empty() && s != "HEAD").then_some(s)
}

fn read_t3_project_worktree_layout(workspace_root: &Path) -> (Option<String>, Option<String>) {
    let Ok(raw) = std::fs::read_to_string(workspace_root.join("t3.json")) else {
        return (None, None);
    };
    let Ok(val) = serde_json::from_str::<Value>(&raw) else {
        return (None, None);
    };
    let layout = val.get("worktreeLayout");
    let create = layout
        .and_then(|l| l.get("create"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let remove = layout
        .and_then(|l| l.get("remove"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    (create, remove)
}

fn is_layout_command_approved_sync(
    conn: &rusqlite::Connection,
    project_id: &str,
    kind: &str,
    hash: &str,
) -> Result<bool, rusqlite::Error> {
    let existing: Option<String> = conn
        .query_row(
            "SELECT command_hash FROM layout_command_approvals WHERE project_id = ?1 AND kind = ?2",
            rusqlite::params![project_id, kind],
            |r| r.get(0),
        )
        .ok();
    Ok(existing.as_deref() == Some(hash))
}

fn sha256_hex(text: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(text.as_bytes());
    let digest = hasher.finalize();
    let mut s = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn path_ancestors(target: &str) -> Vec<String> {
    let mut cur = PathBuf::from(target);
    let mut list = vec![cur.to_string_lossy().to_string()];
    if let Ok(real) = std::fs::canonicalize(&cur) {
        let rs = real.to_string_lossy().to_string();
        if !list.contains(&rs) {
            list.push(rs);
        }
    }
    while cur.pop() {
        let s = cur.to_string_lossy().to_string();
        if s.is_empty() {
            list.push("/".to_string());
            break;
        }
        if !list.contains(&s) {
            list.push(s);
        }
    }
    list
}

fn is_git_metadata_path(path: &Path, root: Option<&Path>) -> bool {
    let rel = root
        .and_then(|r| path.strip_prefix(r).ok())
        .unwrap_or(path);
    rel.components().any(|comp| {
        if let Component::Normal(os) = comp {
            let s = os.to_string_lossy();
            let base = s.split(':').next().unwrap_or("");
            let trimmed = base.trim_end_matches(&['.', ' '][..]).to_uppercase();
            trimmed == ".GIT" || trimmed == "GIT~1"
        } else {
            false
        }
    })
}

fn is_windows_drive_path(p: &str) -> bool {
    let bytes = p.as_bytes();
    (bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
        || p.starts_with("\\\\")
}

fn to_posix_rel(p: &Path) -> String {
    p.components()
        .filter_map(|c| match c {
            Component::Normal(os) => Some(os.to_string_lossy().to_string()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

fn trim_incomplete_utf8_tail(bytes: &[u8]) -> &[u8] {
    let len = bytes.len();
    for back in 0..4 {
        if back > len {
            break;
        }
        if std::str::from_utf8(&bytes[..len - back]).is_ok() {
            return &bytes[..len - back];
        }
    }
    bytes
}

fn task_err(operation: &str, detail: &str) -> RpcDispatchError {
    RpcDispatchError::Fail(json!({
        "_tag": "TaskFolderError",
        "operation": operation,
        "detail": detail,
    }))
}

fn list_entries_err(
    cwd: &str,
    failure: &str,
    normalized_cwd: Option<&str>,
    detail: Option<&str>,
) -> RpcDispatchError {
    let mut obj = json!({
        "_tag": "ProjectListEntriesError",
        "cwd": cwd,
        "failure": failure,
        "message": format!("Failed to list workspace entries in '{cwd}'."),
    });
    let m = obj.as_object_mut().unwrap();
    if let Some(nc) = normalized_cwd {
        m.insert("normalizedCwd".into(), json!(nc));
    }
    if let Some(d) = detail {
        m.insert("detail".into(), json!(d));
    }
    RpcDispatchError::Fail(obj)
}

fn search_entries_err(
    cwd: &str,
    query_len: usize,
    limit: usize,
    failure: &str,
    normalized_cwd: Option<&str>,
    detail: Option<&str>,
) -> RpcDispatchError {
    let mut obj = json!({
        "_tag": "ProjectSearchEntriesError",
        "cwd": cwd,
        "queryLength": query_len,
        "limit": limit,
        "failure": failure,
        "message": format!("Failed to search workspace entries in '{cwd}'."),
    });
    let m = obj.as_object_mut().unwrap();
    if let Some(nc) = normalized_cwd {
        m.insert("normalizedCwd".into(), json!(nc));
    }
    if let Some(d) = detail {
        m.insert("detail".into(), json!(d));
    }
    RpcDispatchError::Fail(obj)
}

fn search_contents_err(
    cwd: &str,
    query_len: usize,
    limit: usize,
    failure: &str,
    normalized_cwd: Option<&str>,
    detail: Option<&str>,
) -> RpcDispatchError {
    let mut obj = json!({
        "_tag": "ProjectSearchContentsError",
        "cwd": cwd,
        "queryLength": query_len,
        "limit": limit,
        "failure": failure,
        "message": format!("Failed to search workspace contents in '{cwd}'."),
    });
    let m = obj.as_object_mut().unwrap();
    if let Some(nc) = normalized_cwd {
        m.insert("normalizedCwd".into(), json!(nc));
    }
    if let Some(d) = detail {
        m.insert("detail".into(), json!(d));
    }
    RpcDispatchError::Fail(obj)
}

fn read_file_err(
    cwd: &str,
    rel: &str,
    failure: &str,
    resolved_path: Option<&str>,
    operation: Option<&str>,
) -> RpcDispatchError {
    let mut obj = json!({
        "_tag": "ProjectReadFileError",
        "cwd": cwd,
        "relativePath": rel,
        "failure": failure,
        "message": format!("Failed to read workspace file '{rel}' in '{cwd}'."),
    });
    let m = obj.as_object_mut().unwrap();
    if let Some(rp) = resolved_path {
        m.insert("resolvedPath".into(), json!(rp));
    }
    if let Some(op) = operation {
        m.insert("operation".into(), json!(op));
    }
    RpcDispatchError::Fail(obj)
}

fn write_file_err(
    cwd: &str,
    rel: &str,
    failure: &str,
    resolved_path: Option<&str>,
    operation: Option<&str>,
) -> RpcDispatchError {
    let mut obj = json!({
        "_tag": "ProjectWriteFileError",
        "cwd": cwd,
        "relativePath": rel,
        "failure": failure,
        "message": format!("Failed to write workspace file '{rel}' in '{cwd}'."),
    });
    let m = obj.as_object_mut().unwrap();
    if let Some(rp) = resolved_path {
        m.insert("resolvedPath".into(), json!(rp));
    }
    if let Some(op) = operation {
        m.insert("operation".into(), json!(op));
    }
    RpcDispatchError::Fail(obj)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::AuthManager;
    use crate::config::ServerConfig;
    use crate::db::Db;

    struct TempDir(PathBuf);
    impl TempDir {
        fn new() -> Self {
            let p = std::env::temp_dir().join(format!("t3rs-ws-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn workspace_search_read_write_browse_and_layout_approvals() {
        let dir = TempDir::new();
        let repo = dir.path().join("workspace");
        std::fs::create_dir_all(repo.join("src")).unwrap();
        std::fs::write(repo.join(".gitignore"), "ignored.log\n").unwrap();
        std::fs::write(repo.join("ignored.log"), "secret log").unwrap();
        std::fs::write(repo.join("src/hello.rs"), "fn hello_world() {}\n").unwrap();
        std::fs::write(
            repo.join("t3.json"),
            r#"{"worktreeLayout":{"create":"echo setup","remove":"echo cleanup"}}"#,
        )
        .unwrap();

        let cfg = Arc::new(ServerConfig::for_test(dir.path()));
        let db = Arc::new(Db::open_at(&cfg.db_path).unwrap());
        let auth = Arc::new(AuthManager::new(db.clone(), cfg.clone()).unwrap());
        let assets = AssetManager::new(db.clone(), cfg.clone(), auth);
        let ws = WorkspaceManager::new(db.clone(), assets);

        // Search entries respects .gitignore
        let se = ws
            .search_entries(&json!({
                "cwd": repo.to_string_lossy(),
                "query": "hello",
                "limit": 10,
            }))
            .await
            .unwrap();
        assert_eq!(se["entries"].as_array().unwrap()[0]["path"], "src/hello.rs");

        // Search contents with regex fallback
        let sc = ws
            .search_contents(&json!({
                "cwd": repo.to_string_lossy(),
                "query": "[unclosed",
                "limit": 10,
                "caseSensitive": false,
                "wholeWord": false,
                "useRegex": true,
            }))
            .await
            .unwrap();
        assert!(sc["regexFallbackError"].as_str().is_some());

        let sc2 = ws
            .search_contents(&json!({
                "cwd": repo.to_string_lossy(),
                "query": "hello_world",
                "limit": 10,
                "caseSensitive": true,
                "wholeWord": true,
                "useRegex": false,
            }))
            .await
            .unwrap();
        assert_eq!(sc2["matches"].as_array().unwrap().len(), 1);
        assert_eq!(sc2["matches"][0]["lineNumber"], 1);
        assert_eq!(sc2["matches"][0]["matchRanges"][0]["start"], 3);
        assert_eq!(sc2["matches"][0]["matchRanges"][0]["end"], 14);

        // Write + readFile + guard .git
        ws.write_file(&json!({
            "cwd": repo.to_string_lossy(),
            "relativePath": "src/new_file.txt",
            "contents": "alpha beta",
        }))
        .await
        .unwrap();
        let rf = ws
            .read_file(&json!({
                "cwd": repo.to_string_lossy(),
                "relativePath": "src/new_file.txt",
            }))
            .await
            .unwrap();
        assert_eq!(rf["contents"], "alpha beta");

        let git_err = ws
            .write_file(&json!({
                "cwd": repo.to_string_lossy(),
                "relativePath": ".git/config",
                "contents": "evil",
            }))
            .await
            .unwrap_err();
        assert!(matches!(git_err, RpcDispatchError::Fail(_)));

        // Browse & getMetadata
        let br = ws
            .browse(&json!({ "partialPath": format!("{}/", repo.to_string_lossy()) }))
            .await
            .unwrap();
        assert_eq!(br["entries"].as_array().unwrap()[0]["name"], "src");

        let meta = ws
            .get_metadata(&json!({
                "paths": [
                    repo.join("src/new_file.txt").to_string_lossy(),
                    repo.join("src").to_string_lossy(),
                    repo.join("missing.txt").to_string_lossy(),
                ]
            }))
            .await
            .unwrap();
        assert_eq!(meta["entries"][0]["kind"], "file");
        assert_eq!(meta["entries"][1]["kind"], "directory");
        assert!(meta["entries"][2].is_null());

        // Layout commands + approvals in SQLite
        db.with_tx(|tx| {
            tx.execute(
                "INSERT INTO projection_projects (project_id, title, workspace_root, scripts_json, created_at, updated_at) VALUES ('p1','P1',?1,'[]','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')",
                [repo.to_string_lossy().as_ref()],
            )?;
            Ok(())
        })
        .unwrap();
        let lc1 = ws.layout_commands(&json!({ "projectId": "p1" })).await.unwrap();
        assert_eq!(lc1["commands"][0]["approved"], false);

        let lc2 = ws
            .approve_layout_commands(&json!({
                "projectId": "p1",
                "approvals": [{ "kind": "create", "command": "echo setup" }],
            }))
            .await
            .unwrap();
        assert_eq!(lc2["commands"][0]["approved"], true);
        assert_eq!(lc2["commands"][1]["approved"], false);
    }
}
