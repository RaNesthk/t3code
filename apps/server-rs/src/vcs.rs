//! Git/VCS runner, live status & branch subscriptions (`notify` watchers),
//! stacked actions stream, and worktree setup tracking matching
//! `packages/contracts/src/{vcs,git,worktreeSetup}.ts` and
//! `apps/server/src/{vcs,git,project/WorktreeSetupTracker}.ts`.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use notify::{Event, RecommendedWatcher, RecursiveMode, Watcher};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::sync::{broadcast, Mutex};

use crate::config::ServerConfig;
use crate::db::now_iso;
use crate::projects::expand_home_path;
use crate::ws::{RpcDispatchError, StreamSender};

const WORKTREE_SETUP_STAGE_ORDER: &[&str] = &[
    "check-project",
    "fetch",
    "checkout",
    "submodules",
    "setup-script",
    "agent",
];

#[derive(Debug, Clone)]
pub struct GitOutput {
    pub exit_code: i32,
    pub stdout: String,
}

pub fn run_git(
    operation: &str,
    cwd: &Path,
    args: &[&str],
    allow_non_zero: bool,
) -> Result<GitOutput, RpcDispatchError> {
    let cwd_str = cwd.to_string_lossy().to_string();
    let mut cmd = Command::new("git");
    cmd.args(["-C", &cwd_str, "-c", "core.fsmonitor=false"])
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let output = cmd.output().map_err(|err| {
        RpcDispatchError::Fail(json!({
            "_tag": "VcsProcessSpawnError",
            "operation": operation,
            "command": format!("git {}", args.join(" ")),
            "cwd": cwd_str,
            "argumentCount": args.len(),
            "cause": err.to_string(),
        }))
    })?;

    let exit_code = output.status.code().unwrap_or(1);
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();

    if exit_code != 0 && !allow_non_zero {
        return Err(classify_git_command_error(
            operation,
            args,
            &cwd_str,
            exit_code,
            &stdout,
            &stderr,
        ));
    }

    Ok(GitOutput { exit_code, stdout })
}

pub fn classify_git_command_error(
    operation: &str,
    args: &[&str],
    cwd: &str,
    exit_code: i32,
    stdout: &str,
    stderr: &str,
) -> RpcDispatchError {
    let lower = stderr.to_lowercase();
    let reason: Option<&str> = if lower.contains("not a git repository") {
        Some("not_a_repository")
    } else if lower.contains("could not lock config") || lower.contains(".git/config.lock") {
        Some("config_locked")
    } else if lower.contains("authentication failed")
        || lower.contains("could not read username")
        || lower.contains("permission denied (publickey)")
    {
        Some("authentication_failed")
    } else if lower.contains("host key verification failed") {
        Some("host_key_unverified")
    } else if lower.contains("already exists") && lower.contains("branch") {
        Some("branch_already_exists")
    } else if lower.contains("already checked out at") || lower.contains("used by worktree") {
        Some("branch_checked_out_in_worktree")
    } else if lower.contains("already exists") {
        Some("path_already_exists")
    } else if lower.contains("pre-push") || lower.contains("hook declined") {
        Some("push_hook_failed")
    } else if lower.contains("non-fast-forward") || lower.contains("fetch first") {
        Some("push_rejected_non_fast_forward")
    } else if lower.contains("[remote rejected]") || lower.contains("[rejected]") {
        Some("push_rejected_by_remote")
    } else if lower.contains("unknown revision")
        || lower.contains("did not match any")
        || lower.contains("invalid reference")
        || lower.contains("couldn't find remote ref")
    {
        Some("ref_not_found")
    } else if lower.contains("could not resolve host") || lower.contains("connection refused") {
        Some("remote_unreachable")
    } else {
        None
    };

    let detail = stderr
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .next_back()
        .unwrap_or("Git command failed.")
        .to_string();

    let mut obj = json!({
        "_tag": "GitCommandError",
        "operation": operation,
        "command": format!("git {}", args.join(" ")),
        "cwd": cwd,
        "argumentCount": args.len(),
        "exitCode": exit_code,
        "stdoutLength": stdout.len(),
        "stderrLength": stderr.len(),
        "outputLength": stdout.len() + stderr.len(),
        "detail": detail,
    });
    if let Some(r) = reason {
        obj.as_object_mut().unwrap().insert("reason".into(), json!(r));
    }
    RpcDispatchError::Fail(obj)
}

#[derive(Clone)]
struct CachedVcsStatus {
    local: Value,
    remote: Value,
}

pub struct VcsManager {
    config: Arc<ServerConfig>,
    cache: Mutex<HashMap<String, CachedVcsStatus>>,
    refs_revision: AtomicU64,
    status_tx: broadcast::Sender<(String, Value)>,
    branch_tx: broadcast::Sender<(String, Value)>,
    watched_dirs: Mutex<HashMap<String, RecommendedWatcher>>,
    worktree_setups: Mutex<HashMap<String, Value>>,
    worktree_setup_tx: broadcast::Sender<(String, Value)>,
    setup_seq: AtomicU64,
    cancelled_setups: Mutex<HashSet<String>>,
}

impl VcsManager {
    pub fn new(config: Arc<ServerConfig>) -> Arc<Self> {
        let (status_tx, _) = broadcast::channel(512);
        let (branch_tx, _) = broadcast::channel(512);
        let (worktree_setup_tx, _) = broadcast::channel(256);
        Arc::new(Self {
            config,
            cache: Mutex::new(HashMap::new()),
            refs_revision: AtomicU64::new(1),
            status_tx,
            branch_tx,
            watched_dirs: Mutex::new(HashMap::new()),
            worktree_setups: Mutex::new(HashMap::new()),
            worktree_setup_tx,
            setup_seq: AtomicU64::new(0),
            cancelled_setups: Mutex::new(HashSet::new()),
        })
    }

    pub async fn refresh_status(&self, input: &Value) -> Result<Value, RpcDispatchError> {
        let cwd = extract_cwd(input, "vcs.refreshStatus")?;
        let local_only = input.get("localOnly").and_then(Value::as_bool).unwrap_or(false);
        let omit_result = input
            .get("omitResult")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let cwd_clone = cwd.clone();
        let (local, remote, refs_digest) =
            tokio::task::spawn_blocking(move || compute_full_vcs_status(&cwd_clone, local_only))
                .await
                .map_err(|e| RpcDispatchError::Die(e.to_string()))??;

        let refs_rev = self.refs_revision.load(Ordering::Relaxed);
        let mut remote_with_rev = remote;
        if let Some(m) = remote_with_rev.as_object_mut() {
            m.insert("refsRevision".into(), json!(refs_rev));
        }

        let key = normalize_cwd_key(&cwd);
        let (local_changed, remote_changed) = {
            let mut guard = self.cache.lock().await;
            let prev = guard.get(&key);
            let lc = prev.map(|p| p.local != local).unwrap_or(true);
            let rc = prev.map(|p| p.remote != remote_with_rev).unwrap_or(true);
            guard.insert(
                key.clone(),
                CachedVcsStatus {
                    local: local.clone(),
                    remote: remote_with_rev.clone(),
                },
            );
            (lc, rc)
        };

        if local_changed {
            let branch_ev = json!({
                "refName": local.get("refName").cloned().unwrap_or(Value::Null),
                "isRepo": local.get("isRepo").and_then(Value::as_bool).unwrap_or(false),
            });
            let _ = self.branch_tx.send((key.clone(), branch_ev));
            let _ = self.status_tx.send((
                key.clone(),
                json!({ "_tag": "localUpdated", "local": local.clone() }),
            ));
        }
        if remote_changed && !local_only {
            let _ = self.status_tx.send((
                key,
                json!({ "_tag": "remoteUpdated", "remote": remote_with_rev.clone() }),
            ));
        }

        if omit_result {
            let mut obj = json!({ "omitted": true });
            if let Some(rd) = refs_digest {
                obj.as_object_mut().unwrap().insert("refsDigest".into(), json!(rd));
            }
            return Ok(obj);
        }

        let mut merged = local.as_object().cloned().unwrap_or_default();
        if let Some(rm) = remote_with_rev.as_object() {
            for (k, v) in rm {
                merged.insert(k.clone(), v.clone());
            }
        }
        if let Some(rd) = refs_digest {
            merged.insert("refsDigest".into(), json!(rd));
        }
        Ok(Value::Object(merged))
    }

    pub async fn refresh_branch(&self, input: &Value) -> Result<(), RpcDispatchError> {
        let cwd = extract_cwd(input, "vcs.refreshBranch")?;
        let cwd_clone = cwd.clone();
        let branch = tokio::task::spawn_blocking(move || read_branch_status(&cwd_clone))
            .await
            .map_err(|e| RpcDispatchError::Die(e.to_string()))?;
        let key = normalize_cwd_key(&cwd);
        let _ = self.branch_tx.send((key, branch));
        Ok(())
    }

    pub async fn subscribe_status(
        self: Arc<Self>,
        input: &Value,
        sender: Arc<StreamSender>,
    ) -> Result<(), RpcDispatchError> {
        let cwd = extract_cwd(input, "subscribeVcsStatus")?;
        let omit_files = input
            .get("omitWorkingTreeFiles")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let include_remote = input
            .get("includeRemote")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let key = normalize_cwd_key(&cwd);

        let mut rx = self.status_tx.subscribe();
        self.ensure_watcher(&key, &cwd).await;

        let cwd_clone = cwd.clone();
        let (local, remote, _) = tokio::task::spawn_blocking(move || {
            compute_full_vcs_status(&cwd_clone, !include_remote)
        })
        .await
        .map_err(|e| RpcDispatchError::Die(e.to_string()))??;

        let refs_rev = self.refs_revision.load(Ordering::Relaxed);
        let mut remote_with_rev = remote;
        if let Some(m) = remote_with_rev.as_object_mut() {
            m.insert("refsRevision".into(), json!(refs_rev));
        }

        {
            let mut guard = self.cache.lock().await;
            guard.insert(
                key.clone(),
                CachedVcsStatus {
                    local: local.clone(),
                    remote: remote_with_rev.clone(),
                },
            );
        }

        let init_ev = project_status_event(
            json!({
                "_tag": "snapshot",
                "local": local,
                "remote": if include_remote { remote_with_rev } else { Value::Null },
            }),
            omit_files,
        );
        if sender.send_chunk(init_ev).await.is_err() {
            return Ok(());
        }

        loop {
            match rx.recv().await {
                Ok((ev_key, ev)) if ev_key == key => {
                    let projected = project_status_event(ev, omit_files);
                    if sender.send_chunk(projected).await.is_err() {
                        break;
                    }
                }
                Ok(_) => {}
                Err(broadcast::error::RecvError::Lagged(_)) => {}
                Err(broadcast::error::RecvError::Closed) => break,
            }
        }
        Ok(())
    }

    pub async fn subscribe_branch(
        self: Arc<Self>,
        input: &Value,
        sender: Arc<StreamSender>,
    ) -> Result<(), RpcDispatchError> {
        let cwd = extract_cwd(input, "subscribeVcsBranch")?;
        let key = normalize_cwd_key(&cwd);
        let mut rx = self.branch_tx.subscribe();
        self.ensure_watcher(&key, &cwd).await;

        let cwd_clone = cwd.clone();
        let initial = tokio::task::spawn_blocking(move || read_branch_status(&cwd_clone))
            .await
            .map_err(|e| RpcDispatchError::Die(e.to_string()))?;

        if sender.send_chunk(initial).await.is_err() {
            return Ok(());
        }

        loop {
            match rx.recv().await {
                Ok((ev_key, ev)) if ev_key == key => {
                    if sender.send_chunk(ev).await.is_err() {
                        break;
                    }
                }
                Ok(_) => {}
                Err(broadcast::error::RecvError::Lagged(_)) => {}
                Err(broadcast::error::RecvError::Closed) => break,
            }
        }
        Ok(())
    }

    async fn ensure_watcher(self: &Arc<Self>, key: &str, cwd: &str) {
        let mut guard = self.watched_dirs.lock().await;
        if guard.contains_key(key) {
            return;
        }
        let path = PathBuf::from(expand_home_path(cwd));
        if !path.is_dir() {
            return;
        }

        let mgr = Arc::downgrade(self);
        let key_owned = key.to_string();
        let cwd_owned = cwd.to_string();
        let handle = tokio::runtime::Handle::current();
        let last_poke = Arc::new(AtomicU64::new(0));

        let watcher_res = notify::recommended_watcher(move |res: notify::Result<Event>| {
            let Ok(ev) = res else {
                return;
            };
            if ev.kind.is_access() {
                return;
            }
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            let prev = last_poke.load(Ordering::Relaxed);
            if now_ms.saturating_sub(prev) < 250 {
                return;
            }
            last_poke.store(now_ms, Ordering::Relaxed);

            let Some(mgr_arc) = mgr.upgrade() else {
                return;
            };
            let cwd_task = cwd_owned.clone();
            let _ = key_owned;
            handle.spawn(async move {
                tokio::time::sleep(Duration::from_millis(120)).await;
                let _ = mgr_arc
                    .refresh_status(&json!({ "cwd": cwd_task, "localOnly": true, "omitResult": true }))
                    .await;
            });
        });

        if let Ok(mut watcher) = watcher_res {
            let _ = watcher.watch(&path, RecursiveMode::NonRecursive);
            let dot_git = path.join(".git");
            if dot_git.is_dir() {
                let _ = watcher.watch(&dot_git, RecursiveMode::NonRecursive);
            }
            guard.insert(key.to_string(), watcher);
        }
    }

    pub async fn list_refs(&self, input: &Value) -> Result<Value, RpcDispatchError> {
        let cwd = extract_cwd(input, "vcs.listRefs")?;
        let query = input
            .get("query")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_lowercase())
            .unwrap_or_default();
        let cursor = input.get("cursor").and_then(Value::as_u64).unwrap_or(0) as usize;
        let limit = input
            .get("limit")
            .and_then(Value::as_u64)
            .map(|n| (n as usize).clamp(1, 200))
            .unwrap_or(200);
        let ref_kind = input
            .get("refKind")
            .and_then(Value::as_str)
            .unwrap_or("all")
            .to_string();
        let include_matching_remote = input
            .get("includeMatchingRemoteRefs")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let refresh = input
            .get("refresh")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        tokio::task::spawn_blocking(move || {
            list_refs_sync(&cwd, &query, cursor, limit, &ref_kind, include_matching_remote, refresh)
        })
        .await
        .map_err(|e| RpcDispatchError::Die(e.to_string()))?
    }

    pub async fn pull(&self, input: &Value) -> Result<Value, RpcDispatchError> {
        let cwd = extract_cwd(input, "vcs.pull")?;
        let cwd_clone = cwd.clone();
        let res = tokio::task::spawn_blocking(move || pull_sync(&cwd_clone))
            .await
            .map_err(|e| RpcDispatchError::Die(e.to_string()))??;
        self.refs_revision.fetch_add(1, Ordering::Relaxed);
        let _ = self
            .refresh_status(&json!({ "cwd": cwd, "omitResult": true }))
            .await;
        Ok(res)
    }

    pub async fn create_worktree(&self, input: &Value) -> Result<Value, RpcDispatchError> {
        let cwd = extract_cwd(input, "vcs.createWorktree")?;
        let ref_name = input
            .get("refName")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| git_invalid_err("vcs.createWorktree", &cwd, "refName is required"))?
            .to_string();
        let new_ref_name = input
            .get("newRefName")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let base_ref_name = input
            .get("baseRefName")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let requested_path = input
            .get("path")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let worktrees_dir = self.config.worktrees_dir.clone();

        tokio::task::spawn_blocking(move || {
            create_worktree_sync(
                &cwd,
                &ref_name,
                new_ref_name.as_deref(),
                base_ref_name.as_deref(),
                requested_path.as_deref(),
                &worktrees_dir,
            )
        })
        .await
        .map_err(|e| RpcDispatchError::Die(e.to_string()))?
    }

    pub async fn remove_worktree(&self, input: &Value) -> Result<(), RpcDispatchError> {
        let cwd = extract_cwd(input, "vcs.removeWorktree")?;
        let wt_path = input
            .get("path")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| git_invalid_err("vcs.removeWorktree", &cwd, "path is required"))?
            .to_string();
        let force = input.get("force").and_then(Value::as_bool).unwrap_or(false);

        let cwd_clone = cwd.clone();
        tokio::task::spawn_blocking(move || remove_worktree_sync(&cwd_clone, &wt_path, force))
            .await
            .map_err(|e| RpcDispatchError::Die(e.to_string()))??;
        let _ = self
            .refresh_status(&json!({ "cwd": cwd, "omitResult": true }))
            .await;
        Ok(())
    }

    pub async fn create_ref(&self, input: &Value) -> Result<Value, RpcDispatchError> {
        let cwd = extract_cwd(input, "vcs.createRef")?;
        let ref_name = input
            .get("refName")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.starts_with('-'))
            .ok_or_else(|| git_invalid_err("vcs.createRef", &cwd, "Invalid refName"))?
            .to_string();
        let switch_ref = input
            .get("switchRef")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let cwd_clone = cwd.clone();
        let ref_clone = ref_name.clone();
        tokio::task::spawn_blocking(move || create_ref_sync(&cwd_clone, &ref_clone, switch_ref))
            .await
            .map_err(|e| RpcDispatchError::Die(e.to_string()))??;

        self.refs_revision.fetch_add(1, Ordering::Relaxed);
        let _ = self
            .refresh_status(&json!({ "cwd": cwd, "localOnly": true, "omitResult": true }))
            .await;
        Ok(json!({ "refName": ref_name }))
    }

    pub async fn switch_ref(&self, input: &Value) -> Result<Value, RpcDispatchError> {
        let cwd = extract_cwd(input, "vcs.switchRef")?;
        let ref_name = input
            .get("refName")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty() && (s == &"-" || !s.starts_with('-')))
            .ok_or_else(|| git_invalid_err("vcs.switchRef", &cwd, "Invalid refName"))?
            .to_string();

        let cwd_clone = cwd.clone();
        let res = tokio::task::spawn_blocking(move || switch_ref_sync(&cwd_clone, &ref_name))
            .await
            .map_err(|e| RpcDispatchError::Die(e.to_string()))??;

        self.refs_revision.fetch_add(1, Ordering::Relaxed);
        let _ = self
            .refresh_status(&json!({ "cwd": cwd, "omitResult": true }))
            .await;
        Ok(res)
    }

    pub async fn init_repo(&self, input: &Value) -> Result<(), RpcDispatchError> {
        let cwd = extract_cwd(input, "vcs.init")?;
        let cwd_clone = cwd.clone();
        tokio::task::spawn_blocking(move || {
            let expanded = expand_home_path(&cwd_clone);
            let p = Path::new(&expanded);
            run_git("vcs.init", p, &["init"], false)?;
            Ok::<_, RpcDispatchError>(())
        })
        .await
        .map_err(|e| RpcDispatchError::Die(e.to_string()))??;
        let _ = self
            .refresh_status(&json!({ "cwd": cwd, "omitResult": true }))
            .await;
        Ok(())
    }

    pub async fn run_stacked_action_stream(
        self: Arc<Self>,
        input: Value,
        sender: Arc<StreamSender>,
    ) {
        let action_id = input
            .get("actionId")
            .and_then(Value::as_str)
            .unwrap_or("action")
            .to_string();
        let cwd = input
            .get("cwd")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let action = input
            .get("action")
            .and_then(Value::as_str)
            .unwrap_or("commit")
            .to_string();
        let commit_message = input
            .get("commitMessage")
            .and_then(Value::as_str)
            .map(str::to_string);
        let feature_branch = input
            .get("featureBranch")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let expected_branch = input
            .get("expectedBranch")
            .and_then(Value::as_str)
            .map(str::to_string);
        let file_paths: Option<Vec<String>> = input
            .get("filePaths")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            });

        let mut phases = Vec::new();
        if feature_branch {
            phases.push("branch");
        }
        if matches!(action.as_str(), "commit" | "commit_push" | "commit_push_pr") {
            phases.push("commit");
        }
        if matches!(action.as_str(), "push" | "commit_push" | "commit_push_pr") {
            phases.push("push");
        }
        if matches!(action.as_str(), "create_pr" | "commit_push_pr") {
            phases.push("pr");
        }

        if sender
            .send_chunk(json!({
                "actionId": action_id,
                "cwd": cwd,
                "action": action,
                "kind": "action_started",
                "phases": phases,
            }))
            .await
            .is_err()
        {
            return;
        }

        let res = tokio::task::spawn_blocking({
            let cwd = cwd.clone();
            let action = action.clone();
            move || {
                execute_stacked_action_sync(
                    &cwd,
                    &action,
                    commit_message.as_deref(),
                    feature_branch,
                    expected_branch.as_deref(),
                    file_paths.as_deref(),
                )
            }
        })
        .await;

        match res {
            Ok(Ok(events_and_result)) => {
                for ev_body in events_and_result.progress_events {
                    let mut obj = ev_body.as_object().cloned().unwrap_or_default();
                    obj.insert("actionId".into(), json!(action_id));
                    obj.insert("cwd".into(), json!(cwd));
                    obj.insert("action".into(), json!(action));
                    if sender.send_chunk(Value::Object(obj)).await.is_err() {
                        return;
                    }
                }
                let _ = sender
                    .send_chunk(json!({
                        "actionId": action_id,
                        "cwd": cwd,
                        "action": action,
                        "kind": "action_finished",
                        "result": events_and_result.result,
                    }))
                    .await;
                self.refs_revision.fetch_add(1, Ordering::Relaxed);
                let _ = self
                    .refresh_status(&json!({ "cwd": cwd, "omitResult": true }))
                    .await;
            }
            Ok(Err((phase, msg, created_branch))) => {
                let mut fail_ev = json!({
                    "actionId": action_id,
                    "cwd": cwd,
                    "action": action,
                    "kind": "action_failed",
                    "phase": phase,
                    "message": msg,
                });
                if let Some(cb) = created_branch {
                    fail_ev
                        .as_object_mut()
                        .unwrap()
                        .insert("createdBranch".into(), json!(cb));
                }
                let _ = sender.send_chunk(fail_ev).await;
            }
            Err(e) => {
                let _ = sender
                    .send_chunk(json!({
                        "actionId": action_id,
                        "cwd": cwd,
                        "action": action,
                        "kind": "action_failed",
                        "phase": Value::Null,
                        "message": e.to_string(),
                    }))
                    .await;
            }
        }
    }

    pub async fn subscribe_worktree_setup(
        self: Arc<Self>,
        input: &Value,
        sender: Arc<StreamSender>,
    ) {
        let thread_id = input
            .get("threadId")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let include_check = input
            .get("includeProjectCheck")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let mut rx = self.worktree_setup_tx.subscribe();
        let current = {
            let guard = self.worktree_setups.lock().await;
            guard.get(&thread_id).cloned()
        };
        let init_val = match current {
            Some(s) => filter_worktree_setup_stages(s, include_check),
            None => Value::Null,
        };
        if sender.send_chunk(init_val).await.is_err() {
            return;
        }
        loop {
            match rx.recv().await {
                Ok((tid, snap)) if tid == thread_id => {
                    let ev = if snap.is_null() {
                        Value::Null
                    } else {
                        filter_worktree_setup_stages(snap, include_check)
                    };
                    if sender.send_chunk(ev).await.is_err() {
                        break;
                    }
                }
                Ok(_) => {}
                Err(broadcast::error::RecvError::Lagged(_)) => {}
                Err(broadcast::error::RecvError::Closed) => break,
            }
        }
    }

    pub async fn cancel_worktree_setup(&self, input: &Value) -> Value {
        let thread_id = input
            .get("threadId")
            .and_then(Value::as_str)
            .unwrap_or("");
        let mut guard = self.worktree_setups.lock().await;
        if let Some(existing) = guard.get_mut(thread_id) {
            if existing.get("phase").and_then(Value::as_str) == Some("running") {
                self.cancelled_setups
                    .lock()
                    .await
                    .insert(thread_id.to_string());
                if let Some(obj) = existing.as_object_mut() {
                    let seq = self.setup_seq.fetch_add(1, Ordering::Relaxed) + 1;
                    obj.insert("phase".into(), json!("cancelled"));
                    obj.insert("endedAt".into(), json!(now_iso()));
                    obj.insert("sequence".into(), json!(seq));
                }
                let snap = existing.clone();
                let _ = self.worktree_setup_tx.send((thread_id.to_string(), snap));
                return json!({ "cancelled": true });
            }
        }
        json!({ "cancelled": false })
    }
}

fn filter_worktree_setup_stages(mut snap: Value, include_check: bool) -> Value {
    if !include_check {
        if let Some(stages) = snap.get_mut("stages").and_then(Value::as_array_mut) {
            stages.retain(|s| s.get("id").and_then(Value::as_str) != Some("check-project"));
        }
    }
    let _ = WORKTREE_SETUP_STAGE_ORDER;
    snap
}

fn extract_cwd(input: &Value, op: &str) -> Result<String, RpcDispatchError> {
    input
        .get("cwd")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .ok_or_else(|| git_invalid_err(op, "", "cwd is required"))
}

fn normalize_cwd_key(cwd: &str) -> String {
    let expanded = expand_home_path(cwd);
    std::fs::canonicalize(&expanded)
        .unwrap_or_else(|_| PathBuf::from(expanded))
        .to_string_lossy()
        .to_string()
}

fn git_invalid_err(op: &str, cwd: &str, detail: &str) -> RpcDispatchError {
    RpcDispatchError::Fail(json!({
        "_tag": "GitCommandError",
        "operation": op,
        "command": "git",
        "cwd": cwd,
        "detail": detail,
    }))
}

fn project_status_event(mut ev: Value, omit_files: bool) -> Value {
    if !omit_files {
        return ev;
    }
    let tag = ev.get("_tag").and_then(Value::as_str).unwrap_or("");
    if tag == "snapshot" || tag == "localUpdated" {
        if let Some(local) = ev.get_mut("local").and_then(Value::as_object_mut) {
            if let Some(wt) = local.get_mut("workingTree").and_then(Value::as_object_mut) {
                let files = wt
                    .get("files")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let count = files.len();
                let digest = if count > 0 {
                    let payload = serde_json::to_string(&files).unwrap_or_default();
                    Some(sha256_prefix(&payload, 32))
                } else {
                    None
                };
                wt.insert("files".into(), Value::Array(Vec::new()));
                wt.insert("filesOmitted".into(), json!(true));
                wt.insert("fileCount".into(), json!(count));
                if let Some(d) = digest {
                    wt.insert("filesDigest".into(), json!(d));
                }
            }
        }
    }
    ev
}

fn read_branch_status(cwd: &str) -> Value {
    let path = PathBuf::from(expand_home_path(cwd));
    if !path.is_dir() {
        return json!({ "refName": Value::Null, "isRepo": false });
    }
    let inside = Command::new("git")
        .args(["-C", &path.to_string_lossy(), "rev-parse", "--is-inside-work-tree"])
        .env("GIT_TERMINAL_PROMPT", "0")
        .output();
    let is_repo = inside
        .ok()
        .map(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "true")
        .unwrap_or(false);
    if !is_repo {
        return json!({ "refName": Value::Null, "isRepo": false });
    }
    let sym = Command::new("git")
        .args(["-C", &path.to_string_lossy(), "symbolic-ref", "--quiet", "--short", "HEAD"])
        .env("GIT_TERMINAL_PROMPT", "0")
        .output();
    let ref_name = sym
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty());
    json!({
        "refName": ref_name,
        "isRepo": true,
    })
}

fn compute_full_vcs_status(
    cwd: &str,
    local_only: bool,
) -> Result<(Value, Value, Option<String>), RpcDispatchError> {
    let root_input = PathBuf::from(expand_home_path(cwd));
    if !root_input.is_dir() {
        return Ok((non_repo_local_status(), non_repo_remote_status(), None));
    }

    let top = run_git("vcs.status.toplevel", &root_input, &["rev-parse", "--show-toplevel"], true)?;
    if top.exit_code != 0 {
        return Ok((non_repo_local_status(), non_repo_remote_status(), None));
    }
    let wt_root = top.stdout.trim().to_string();
    let root = Path::new(&wt_root);

    let sym = run_git("vcs.status.headBranch", root, &["symbolic-ref", "--quiet", "--short", "HEAD"], true)?;
    let ref_name = if sym.exit_code == 0 {
        let s = sym.stdout.trim().to_string();
        (!s.is_empty()).then_some(s)
    } else {
        None
    };

    let head_sha_out = run_git("vcs.status.headSha", root, &["rev-parse", "--verify", "--quiet", "HEAD"], true)?;
    let head_sha = if head_sha_out.exit_code == 0 {
        let s = head_sha_out.stdout.trim().to_string();
        (!s.is_empty()).then_some(s)
    } else {
        None
    };

    let remotes_out = run_git("vcs.status.remotes", root, &["remote"], true)?;
    let has_primary_remote = remotes_out
        .stdout
        .lines()
        .any(|l| !l.trim().is_empty());

    let default_branch = detect_default_branch(root);
    let is_default_ref = ref_name
        .as_deref()
        .zip(default_branch.as_deref())
        .map(|(r, d)| r == d)
        .unwrap_or(false);

    // Working tree files + numstat
    let diff_out = if head_sha.is_some() {
        run_git("vcs.status.numstat", root, &["diff", "--numstat", "HEAD"], true)?
    } else {
        run_git("vcs.status.numstat", root, &["diff", "--cached", "--numstat"], true)?
    };
    let mut files = Vec::new();
    let mut total_ins: u64 = 0;
    let mut total_del: u64 = 0;
    let mut seen_paths = HashSet::new();

    for line in diff_out.stdout.lines() {
        let parts: Vec<&str> = line.split('\t').collect();
        if parts.len() >= 3 {
            let ins = parts[0].parse::<u64>().unwrap_or(0);
            let del = parts[1].parse::<u64>().unwrap_or(0);
            let path = parts[2].to_string();
            seen_paths.insert(path.clone());
            total_ins += ins;
            total_del += del;
            files.push(json!({
                "path": path,
                "insertions": ins,
                "deletions": del,
            }));
        }
    }

    let untracked = run_git(
        "vcs.status.untracked",
        root,
        &["ls-files", "--others", "--exclude-standard", "-z"],
        true,
    )?;
    for raw in untracked.stdout.split('\0') {
        if raw.is_empty() || seen_paths.contains(raw) {
            continue;
        }
        files.push(json!({
            "path": raw,
            "insertions": 0,
            "deletions": 0,
        }));
    }

    let status_out = run_git("vcs.status.porcelain", root, &["status", "--porcelain"], true)?;
    let has_working_tree_changes = !status_out.stdout.trim().is_empty() || !files.is_empty();

    let mut local = json!({
        "isRepo": true,
        "hasPrimaryRemote": has_primary_remote,
        "isDefaultRef": is_default_ref,
        "refName": ref_name,
        "hasWorkingTreeChanges": has_working_tree_changes,
        "workingTree": {
            "rootPath": wt_root,
            "files": files,
            "insertions": total_ins,
            "deletions": total_del,
        },
    });
    if let Some(sha) = &head_sha {
        local.as_object_mut().unwrap().insert("headSha".into(), json!(sha));
    }
    if let (Some(base), Some(_)) = (&default_branch, &ref_name) {
        if let Some((b_ins, b_del)) = compute_branch_diff_totals(root, base) {
            local.as_object_mut().unwrap().insert(
                "branchChanges".into(),
                json!({
                    "baseRef": base,
                    "insertions": b_ins,
                    "deletions": b_del,
                }),
            );
        }
    }

    // Remote upstream ahead/behind & refsDigest
    let mut has_upstream = false;
    let mut ahead_count: u64 = 0;
    let mut behind_count: u64 = 0;
    let mut ahead_of_default: u64 = 0;

    if !local_only && ref_name.is_some() {
        let up = run_git(
            "vcs.status.upstream",
            root,
            &["rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}"],
            true,
        )?;
        if up.exit_code == 0 && !up.stdout.trim().is_empty() {
            has_upstream = true;
            let rev_list = run_git(
                "vcs.status.aheadBehind",
                root,
                &["rev-list", "--left-right", "--count", "HEAD...@{u}"],
                true,
            )?;
            if rev_list.exit_code == 0 {
                let nums: Vec<u64> = rev_list
                    .stdout
                    .split_whitespace()
                    .filter_map(|s| s.parse::<u64>().ok())
                    .collect();
                if nums.len() >= 2 {
                    ahead_count = nums[0];
                    behind_count = nums[1];
                }
            }
        }
        if let Some(ref def_b) = default_branch {
            if ref_name.as_deref() != Some(def_b.as_str()) {
                let rev_def = run_git(
                    "vcs.status.aheadDefault",
                    root,
                    &["rev-list", "--count", &format!("{def_b}..HEAD")],
                    true,
                )?;
                if rev_def.exit_code == 0 {
                    ahead_of_default = rev_def.stdout.trim().parse::<u64>().unwrap_or(0);
                }
            }
        }
    }

    let remote = json!({
        "hasUpstream": has_upstream,
        "aheadCount": ahead_count,
        "behindCount": behind_count,
        "aheadOfDefaultCount": ahead_of_default,
        "pr": Value::Null,
    });

    let refs_raw = run_git("vcs.status.refsDigest", root, &["show-ref"], true)?;
    let refs_digest = if refs_raw.exit_code == 0 {
        Some(sha256_prefix(&refs_raw.stdout, 32))
    } else {
        None
    };

    Ok((local, remote, refs_digest))
}

fn non_repo_local_status() -> Value {
    json!({
        "isRepo": false,
        "hasPrimaryRemote": false,
        "isDefaultRef": false,
        "refName": Value::Null,
        "hasWorkingTreeChanges": false,
        "workingTree": {
            "files": [],
            "insertions": 0,
            "deletions": 0,
        },
    })
}

fn non_repo_remote_status() -> Value {
    json!({
        "hasUpstream": false,
        "aheadCount": 0,
        "behindCount": 0,
        "aheadOfDefaultCount": 0,
        "pr": Value::Null,
    })
}

fn compute_branch_diff_totals(root: &Path, base_ref: &str) -> Option<(u64, u64)> {
    let mb = run_git("vcs.status.mergeBase", root, &["merge-base", base_ref, "HEAD"], true).ok()?;
    if mb.exit_code != 0 {
        return None;
    }
    let merge_base = mb.stdout.trim();
    if merge_base.is_empty() {
        return None;
    }
    let diff = run_git("vcs.status.branchNumstat", root, &["diff", "--numstat", merge_base, "HEAD"], true).ok()?;
    let mut ins = 0u64;
    let mut del = 0u64;
    for line in diff.stdout.lines() {
        let parts: Vec<&str> = line.split('\t').collect();
        if parts.len() >= 2 {
            ins += parts[0].parse::<u64>().unwrap_or(0);
            del += parts[1].parse::<u64>().unwrap_or(0);
        }
    }
    Some((ins, del))
}

pub fn detect_default_branch(root: &Path) -> Option<String> {
    if let Ok(sym) = run_git(
        "vcs.defaultBranch",
        root,
        &["symbolic-ref", "--quiet", "--short", "refs/remotes/origin/HEAD"],
        true,
    ) {
        if sym.exit_code == 0 {
            let trimmed = sym.stdout.trim();
            if let Some(name) = trimmed.strip_prefix("origin/") {
                return Some(name.to_string());
            }
        }
    }
    for cand in ["main", "master"] {
        if let Ok(r) = run_git(
            "vcs.defaultBranch.check",
            root,
            &["show-ref", "--verify", "--quiet", &format!("refs/heads/{cand}")],
            true,
        ) {
            if r.exit_code == 0 {
                return Some(cand.to_string());
            }
        }
    }
    None
}

fn list_refs_sync(
    cwd: &str,
    query: &str,
    cursor: usize,
    limit: usize,
    ref_kind: &str,
    include_matching_remote: bool,
    refresh: bool,
) -> Result<Value, RpcDispatchError> {
    let root_path = PathBuf::from(expand_home_path(cwd));
    if !root_path.is_dir() {
        return Ok(json!({
            "refs": [],
            "isRepo": false,
            "hasPrimaryRemote": false,
            "nextCursor": Value::Null,
            "totalCount": 0,
        }));
    }
    let top = run_git("vcs.listRefs.toplevel", &root_path, &["rev-parse", "--show-toplevel"], true)?;
    if top.exit_code != 0 {
        return Ok(json!({
            "refs": [],
            "isRepo": false,
            "hasPrimaryRemote": false,
            "nextCursor": Value::Null,
            "totalCount": 0,
        }));
    }
    let repo_root_str = top.stdout.trim().to_string();
    let repo_root = Path::new(&repo_root_str);
    let is_at_root = std::fs::canonicalize(&root_path).ok() == std::fs::canonicalize(repo_root).ok();

    if refresh {
        let _ = run_git("vcs.listRefs.fetch", repo_root, &["fetch", "--prune"], true);
    }

    let remotes_out = run_git("vcs.listRefs.remotes", repo_root, &["remote"], true)?;
    let has_primary_remote = remotes_out.stdout.lines().any(|l| !l.trim().is_empty());
    let default_branch = detect_default_branch(repo_root);
    let current_branch = read_branch_status(&repo_root_str)
        .get("refName")
        .and_then(Value::as_str)
        .map(str::to_string);

    // Map branch -> worktree path
    let wt_out = run_git("vcs.listRefs.worktrees", repo_root, &["worktree", "list", "--porcelain"], true)?;
    let mut worktree_by_branch: HashMap<String, String> = HashMap::new();
    let mut cur_wt: Option<String> = None;
    for line in wt_out.stdout.lines() {
        if let Some(p) = line.strip_prefix("worktree ") {
            cur_wt = Some(p.to_string());
        } else if let Some(b) = line.strip_prefix("branch refs/heads/") {
            if let Some(ref w) = cur_wt {
                worktree_by_branch.insert(b.to_string(), w.clone());
            }
        }
    }

    let refs_out = run_git(
        "vcs.listRefs",
        repo_root,
        &[
            "for-each-ref",
            "--format=%(refname)%09%(refname:short)%09%(upstream)",
            "refs/heads",
            "refs/remotes",
        ],
        true,
    )?;

    let mut local_names = HashSet::new();
    let mut all_refs = Vec::new();
    for line in refs_out.stdout.lines() {
        let parts: Vec<&str> = line.split('\t').collect();
        if parts.len() < 2 {
            continue;
        }
        let full_ref = parts[0];
        let short_name = parts[1];
        let upstream = parts.get(2).copied().unwrap_or("");
        let is_remote = full_ref.starts_with("refs/remotes/");
        if is_remote {
            if ref_kind == "local" || full_ref.ends_with("/HEAD") {
                continue;
            }
        } else {
            if ref_kind == "remote" {
                continue;
            }
            local_names.insert(short_name.to_string());
        }

        if !query.is_empty() && !short_name.to_lowercase().contains(query) {
            continue;
        }
        if is_remote && !include_matching_remote {
            if let Some((_, short_tail)) = short_name.split_once('/') {
                if local_names.contains(short_tail) {
                    continue;
                }
            }
        }

        let is_current = !is_remote && current_branch.as_deref() == Some(short_name);
        let is_default = !is_remote && default_branch.as_deref() == Some(short_name);
        let wt_path = if !is_remote {
            worktree_by_branch.get(short_name).cloned()
        } else {
            None
        };

        let mut obj = json!({
            "name": short_name,
            "current": is_current,
            "isDefault": is_default,
            "worktreePath": wt_path,
        });
        let m = obj.as_object_mut().unwrap();
        if is_remote {
            m.insert("isRemote".into(), json!(true));
            if let Some((rname, _)) = short_name.split_once('/') {
                m.insert("remoteName".into(), json!(rname));
            }
        } else if !upstream.is_empty() {
            m.insert("upstreamRef".into(), json!(upstream));
        }
        all_refs.push((is_current, is_default, short_name.to_string(), obj));
    }

    // Sort: current first, default next, then local refs before remotes alphabetically
    all_refs.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| a.2.cmp(&b.2))
    });

    let total_count = all_refs.len();
    let sliced: Vec<Value> = all_refs
        .into_iter()
        .skip(cursor)
        .take(limit)
        .map(|(_, _, _, v)| v)
        .collect();
    let next_cursor = if cursor + sliced.len() < total_count {
        Some(cursor + sliced.len())
    } else {
        None
    };

    Ok(json!({
        "isAtRepositoryRoot": is_at_root,
        "refs": sliced,
        "isRepo": true,
        "hasPrimaryRemote": has_primary_remote,
        "nextCursor": next_cursor,
        "totalCount": total_count,
    }))
}

fn pull_sync(cwd: &str) -> Result<Value, RpcDispatchError> {
    let root = PathBuf::from(expand_home_path(cwd));
    let branch_out = run_git(
        "vcs.pull.branch",
        &root,
        &["symbolic-ref", "--quiet", "--short", "HEAD"],
        false,
    )?;
    let branch = branch_out.stdout.trim().to_string();

    let upstream_out = run_git(
        "vcs.pull.upstream",
        &root,
        &["rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}"],
        true,
    )?;
    let upstream_ref = if upstream_out.exit_code == 0 {
        let s = upstream_out.stdout.trim().to_string();
        (!s.is_empty()).then_some(s)
    } else {
        None
    };
    if upstream_ref.is_none() {
        return Ok(json!({
            "status": "skipped_up_to_date",
            "refName": branch,
            "upstreamRef": Value::Null,
        }));
    }

    let head_before = run_git("vcs.pull.headBefore", &root, &["rev-parse", "HEAD"], false)?
        .stdout
        .trim()
        .to_string();
    run_git("vcs.pull", &root, &["pull", "--ff-only"], false)?;
    let head_after = run_git("vcs.pull.headAfter", &root, &["rev-parse", "HEAD"], false)?
        .stdout
        .trim()
        .to_string();
    let status = if head_before == head_after {
        "skipped_up_to_date"
    } else {
        "pulled"
    };
    Ok(json!({
        "status": status,
        "refName": branch,
        "upstreamRef": upstream_ref,
    }))
}

fn create_worktree_sync(
    cwd: &str,
    ref_name: &str,
    new_ref_name: Option<&str>,
    base_ref_name: Option<&str>,
    requested_path: Option<&str>,
    worktrees_dir: &Path,
) -> Result<Value, RpcDispatchError> {
    let root = PathBuf::from(expand_home_path(cwd));
    let target_branch = new_ref_name.unwrap_or(ref_name);
    let dest = if let Some(rp) = requested_path {
        PathBuf::from(expand_home_path(rp))
    } else {
        let repo_name = root
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "repo".into());
        let branch_slug = target_branch.replace('/', "-");
        worktrees_dir.join(repo_name).join(branch_slug)
    };
    if let Some(parent) = dest.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let dest_str = dest.to_string_lossy().to_string();

    if let Some(new_b) = new_ref_name {
        let start_point = base_ref_name.unwrap_or(ref_name);
        run_git(
            "vcs.createWorktree",
            &root,
            &["worktree", "add", "-b", new_b, &dest_str, start_point],
            false,
        )?;
    } else {
        run_git(
            "vcs.createWorktree",
            &root,
            &["worktree", "add", &dest_str, ref_name],
            false,
        )?;
    }

    Ok(json!({
        "worktree": {
            "path": dest_str,
            "refName": target_branch,
        }
    }))
}

fn remove_worktree_sync(cwd: &str, wt_path: &str, force: bool) -> Result<(), RpcDispatchError> {
    let root = PathBuf::from(expand_home_path(cwd));
    let expanded_wt = expand_home_path(wt_path);
    if force {
        run_git(
            "vcs.removeWorktree",
            &root,
            &["worktree", "remove", "--force", &expanded_wt],
            false,
        )?;
    } else {
        run_git(
            "vcs.removeWorktree",
            &root,
            &["worktree", "remove", &expanded_wt],
            false,
        )?;
    }
    let _ = run_git("vcs.removeWorktree.prune", &root, &["worktree", "prune"], true);
    Ok(())
}

fn create_ref_sync(cwd: &str, ref_name: &str, switch_ref: bool) -> Result<(), RpcDispatchError> {
    let root = PathBuf::from(expand_home_path(cwd));
    if switch_ref {
        run_git("vcs.createRef", &root, &["checkout", "-b", ref_name], false)?;
    } else {
        run_git("vcs.createRef", &root, &["branch", ref_name], false)?;
    }
    Ok(())
}

fn switch_ref_sync(cwd: &str, ref_name: &str) -> Result<Value, RpcDispatchError> {
    let root = PathBuf::from(expand_home_path(cwd));
    run_git("vcs.switchRef", &root, &["checkout", ref_name], false)?;
    let status = read_branch_status(cwd);
    Ok(json!({
        "refName": status.get("refName").cloned().unwrap_or(Value::Null),
    }))
}

struct StackedActionOutcome {
    progress_events: Vec<Value>,
    result: Value,
}

fn execute_stacked_action_sync(
    cwd: &str,
    action: &str,
    commit_message: Option<&str>,
    feature_branch: bool,
    expected_branch: Option<&str>,
    file_paths: Option<&[String]>,
) -> Result<StackedActionOutcome, (Option<&'static str>, String, Option<String>)> {
    let root = PathBuf::from(expand_home_path(cwd));
    let mut progress_events = Vec::new();
    let mut created_branch: Option<String> = None;

    let initial_branch = read_branch_status(cwd)
        .get("refName")
        .and_then(Value::as_str)
        .map(str::to_string);

    if let Some(exp) = expected_branch {
        if initial_branch.as_deref() != Some(exp) {
            return Err((
                None,
                format!(
                    "Checked out branch changed from {exp} to {}.",
                    initial_branch.as_deref().unwrap_or("detached HEAD")
                ),
                None,
            ));
        }
    }

    let mut active_branch = initial_branch.clone();
    if feature_branch {
        let new_branch = format!(
            "t3/{}",
            chrono::Utc::now().format("%Y%m%d-%H%M%S")
        );
        progress_events.push(json!({
            "kind": "phase_started",
            "phase": "branch",
            "label": format!("Creating branch {new_branch}"),
            "createdBranch": new_branch,
        }));
        if let Err(err) = run_git("git.runStackedAction.branch", &root, &["checkout", "-b", &new_branch], false) {
            return Err((Some("branch"), rpc_err_detail(&err), None));
        }
        created_branch = Some(new_branch.clone());
        active_branch = Some(new_branch);
    }

    let mut commit_status = "skipped_not_requested";
    let mut commit_sha: Option<String> = None;
    let mut commit_subject: Option<String> = None;

    if matches!(action, "commit" | "commit_push" | "commit_push_pr") {
        progress_events.push(json!({
            "kind": "phase_started",
            "phase": "commit",
            "label": "Committing changes",
        }));
        if let Some(paths) = file_paths {
            let mut args = vec!["add", "--"];
            for p in paths {
                args.push(p.as_str());
            }
            if let Err(err) = run_git("git.runStackedAction.add", &root, &args, false) {
                return Err((Some("commit"), rpc_err_detail(&err), created_branch));
            }
        } else if let Err(err) = run_git("git.runStackedAction.addAll", &root, &["add", "-A"], false) {
            return Err((Some("commit"), rpc_err_detail(&err), created_branch));
        }

        let staged = run_git(
            "git.runStackedAction.diffCached",
            &root,
            &["diff", "--cached", "--quiet"],
            true,
        )
        .map(|o| o.exit_code == 0)
        .unwrap_or(true);

        if staged {
            commit_status = "skipped_no_changes";
        } else {
            let msg = commit_message
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("Update changes");
            if let Err(err) = run_git("git.runStackedAction.commit", &root, &["commit", "-m", msg], false) {
                return Err((Some("commit"), rpc_err_detail(&err), created_branch));
            }
            commit_status = "created";
            if let Ok(o) = run_git("git.runStackedAction.sha", &root, &["rev-parse", "HEAD"], true) {
                let s = o.stdout.trim().to_string();
                if !s.is_empty() {
                    commit_sha = Some(s);
                }
            }
            if let Ok(o) = run_git("git.runStackedAction.subject", &root, &["log", "-1", "--format=%s"], true) {
                let s = o.stdout.trim().to_string();
                if !s.is_empty() {
                    commit_subject = Some(s);
                }
            }
        }
    }

    let mut push_status = "skipped_not_requested";
    let mut upstream_branch: Option<String> = None;
    let mut set_upstream = false;
    if matches!(action, "push" | "commit_push" | "commit_push_pr") {
        progress_events.push(json!({
            "kind": "phase_started",
            "phase": "push",
            "label": "Pushing branch",
        }));
        let branch_name = active_branch.clone().ok_or_else(|| {
            (
                Some("push"),
                "Cannot push a detached HEAD.".to_string(),
                created_branch.clone(),
            )
        })?;
        let has_up = run_git(
            "git.runStackedAction.upstream",
            &root,
            &["rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}"],
            true,
        )
        .map(|o| o.exit_code == 0 && !o.stdout.trim().is_empty())
        .unwrap_or(false);

        let push_res = if has_up {
            run_git("git.runStackedAction.push", &root, &["push"], false)
        } else {
            set_upstream = true;
            run_git(
                "git.runStackedAction.pushUpstream",
                &root,
                &["push", "--set-upstream", "origin", &branch_name],
                false,
            )
        };
        if let Err(err) = push_res {
            return Err((Some("push"), rpc_err_detail(&err), created_branch));
        }
        push_status = "pushed";
        upstream_branch = Some(format!("origin/{branch_name}"));
    }

    if matches!(action, "create_pr" | "commit_push_pr") {
        return Err((
            Some("pr"),
            "Pull request creation requires source-control forge integration (Milestone 3)."
                .to_string(),
            created_branch,
        ));
    }

    let mut commit_obj = json!({ "status": commit_status });
    if let Some(ref sha) = commit_sha {
        commit_obj.as_object_mut().unwrap().insert("commitSha".into(), json!(sha));
    }
    if let Some(ref subj) = commit_subject {
        commit_obj.as_object_mut().unwrap().insert("subject".into(), json!(subj));
    }

    let mut push_obj = json!({ "status": push_status });
    if let Some(ref b) = active_branch {
        if push_status == "pushed" {
            push_obj.as_object_mut().unwrap().insert("branch".into(), json!(b));
        }
    }
    if let Some(ref ub) = upstream_branch {
        push_obj
            .as_object_mut()
            .unwrap()
            .insert("upstreamBranch".into(), json!(ub));
        push_obj
            .as_object_mut()
            .unwrap()
            .insert("setUpstream".into(), json!(set_upstream));
    }

    let mut branch_obj = json!({
        "status": if created_branch.is_some() { "created" } else { "skipped_not_requested" }
    });
    if let Some(ref cb) = created_branch {
        branch_obj.as_object_mut().unwrap().insert("name".into(), json!(cb));
    }

    let toast_title = if commit_status == "created" {
        if push_status == "pushed" {
            "Committed and pushed changes"
        } else {
            "Committed changes"
        }
    } else if push_status == "pushed" {
        "Pushed branch"
    } else {
        "No changes to commit"
    };

    let result = json!({
        "action": action,
        "branch": branch_obj,
        "commit": commit_obj,
        "push": push_obj,
        "pr": { "status": "skipped_not_requested" },
        "toast": {
            "title": toast_title,
            "cta": { "kind": "none" },
        }
    });

    Ok(StackedActionOutcome {
        progress_events,
        result,
    })
}

fn rpc_err_detail(err: &RpcDispatchError) -> String {
    match err {
        RpcDispatchError::Fail(v) => v
            .get("detail")
            .or_else(|| v.get("message"))
            .and_then(Value::as_str)
            .unwrap_or("Git operation failed.")
            .to_string(),
        RpcDispatchError::Die(s) => s.clone(),
    }
}

fn sha256_prefix(input: &str, hex_chars: usize) -> String {
    let mut h = Sha256::new();
    h.update(input.as_bytes());
    let dig = h.finalize();
    let mut hex = String::with_capacity(64);
    for b in dig {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex.chars().take(hex_chars).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command as StdCommand;
    use tokio::sync::mpsc;

    struct TempDir(PathBuf);
    impl TempDir {
        fn new() -> Self {
            let p = std::env::temp_dir().join(format!("t3rs-vcs-{}", uuid::Uuid::new_v4()));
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

    fn init_temp_git(repo: &Path) {
        assert!(StdCommand::new("git").args(["init", "-b", "main"]).current_dir(repo).status().unwrap().success());
        assert!(StdCommand::new("git").args(["config", "user.email", "t@t.dev"]).current_dir(repo).status().unwrap().success());
        assert!(StdCommand::new("git").args(["config", "user.name", "Test"]).current_dir(repo).status().unwrap().success());
        std::fs::write(repo.join("a.txt"), "one\n").unwrap();
        assert!(StdCommand::new("git").args(["add", "."]).current_dir(repo).status().unwrap().success());
        assert!(StdCommand::new("git").args(["commit", "-m", "initial"]).current_dir(repo).status().unwrap().success());
    }

    #[tokio::test]
    async fn vcs_status_refs_branches_worktree_and_stacked_commit() {
        let dir = TempDir::new();
        let repo = dir.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        init_temp_git(&repo);

        let cfg = Arc::new(ServerConfig::for_test(dir.path()));
        let vcs = VcsManager::new(cfg);
        let cwd = repo.to_string_lossy().to_string();

        // 1. Dirty change shows in refreshStatus & subscribeVcsStatus stream
        std::fs::write(repo.join("a.txt"), "one\ntwo\n").unwrap();
        std::fs::write(repo.join("new.txt"), "brand new\n").unwrap();

        let (tx, mut rx) = mpsc::channel(32);
        let sender = Arc::new(StreamSender::for_test(tx));
        let vcs_sub = vcs.clone();
        let cwd_sub = cwd.clone();
        tokio::spawn(async move {
            let _ = vcs_sub
                .subscribe_status(&json!({ "cwd": cwd_sub }), sender)
                .await;
        });

        let snap_ev = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(snap_ev["_tag"], "snapshot");
        assert_eq!(snap_ev["local"]["isRepo"], true);
        assert_eq!(snap_ev["local"]["refName"], "main");
        assert_eq!(snap_ev["local"]["hasWorkingTreeChanges"], true);

        // 2. Create & switch branch
        vcs.create_ref(&json!({ "cwd": cwd, "refName": "feat-1", "switchRef": true }))
            .await
            .unwrap();
        let refs = vcs.list_refs(&json!({ "cwd": cwd })).await.unwrap();
        assert!(refs["refs"].as_array().unwrap().iter().any(|r| r["name"] == "feat-1" && r["current"] == true));

        // 3. Stacked action commit
        let (stx, mut srx) = mpsc::channel(32);
        let ssender = Arc::new(StreamSender::for_test(stx));
        vcs.clone()
            .run_stacked_action_stream(
                json!({
                    "actionId": "act-1",
                    "cwd": cwd,
                    "action": "commit",
                    "commitMessage": "Add new line",
                }),
                ssender,
            )
            .await;

        let mut finished = None;
        while let Ok(ev) = srx.try_recv() {
            if ev["kind"] == "action_finished" {
                finished = Some(ev);
            }
        }
        let fin = finished.expect("action_finished expected");
        assert_eq!(fin["result"]["commit"]["status"], "created");
        assert_eq!(fin["result"]["commit"]["subject"], "Add new line");

        // 4. Create & remove worktree
        vcs.switch_ref(&json!({ "cwd": cwd, "refName": "main" })).await.unwrap();
        let wt_dest = dir.path().join("wt-feat-1");
        let wt = vcs
            .create_worktree(&json!({
                "cwd": cwd,
                "refName": "feat-1",
                "path": wt_dest.to_string_lossy(),
            }))
            .await
            .unwrap();
        assert_eq!(wt["worktree"]["refName"], "feat-1");
        assert!(wt_dest.join("new.txt").is_file());

        vcs.remove_worktree(&json!({
            "cwd": cwd,
            "path": wt_dest.to_string_lossy(),
            "force": true,
        }))
        .await
        .unwrap();
        assert!(!wt_dest.exists());
    }
}
