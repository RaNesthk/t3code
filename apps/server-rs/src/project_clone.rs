//! Background `git clone --progress` tracker and `subscribeProjectClones` stream
//! matching `packages/contracts/src/projectClone.ts`,
//! `apps/server/src/project/ProjectCloneTracker.ts`, and `gitCloneProgress.ts`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, Weak};
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::sync::{broadcast, Mutex};
use tokio::task::JoinHandle;

use crate::db::now_iso;
use crate::projects::{expand_home_path, normalize_path_buf, ProjectManager, ProjectServiceError};
use crate::ws::{RpcDispatchError, StreamSender};

const PROJECT_CLONE_DETAIL_MAX_LENGTH: usize = 200;
const PROJECT_CLONE_ERROR_MAX_LENGTH: usize = 1000;
const DONE_RETENTION_SECS: u64 = 30;
const STALL_AFTER_SECS: u64 = 20;

#[derive(Debug, Clone)]
pub struct ProjectCloneSnapshot {
    pub project_id: String,
    pub remote_url: String,
    pub destination_path: String,
    pub repository: Option<Value>,
    pub phase: String,
    pub stage: String,
    pub percent: Option<u64>,
    pub detail: Option<String>,
    pub stalled: bool,
    pub error: Option<String>,
    pub started_at: String,
    pub ended_at: Option<String>,
    pub sequence: u64,
}

impl ProjectCloneSnapshot {
    pub fn to_json(&self) -> Value {
        json!({
            "projectId": self.project_id,
            "remoteUrl": self.remote_url,
            "destinationPath": self.destination_path,
            "repository": self.repository,
            "phase": self.phase,
            "stage": self.stage,
            "percent": self.percent,
            "detail": self.detail,
            "stalled": self.stalled,
            "error": self.error,
            "startedAt": self.started_at,
            "endedAt": self.ended_at,
            "sequence": self.sequence,
        })
    }
}

struct TrackedClone {
    snapshot: ProjectCloneSnapshot,
    task: Option<JoinHandle<()>>,
    clone_url: String,
    subdirectory: Option<String>,
}

struct ManagerInner {
    clones: HashMap<String, TrackedClone>,
}

pub struct ProjectCloneManager {
    inner: Mutex<ManagerInner>,
    sequence: AtomicU64,
    tx: broadcast::Sender<Vec<Value>>,
    projects: OnceLock<Weak<ProjectManager>>,
}

impl ProjectCloneManager {
    pub fn new() -> Arc<Self> {
        let (tx, _) = broadcast::channel(256);
        Arc::new(Self {
            inner: Mutex::new(ManagerInner {
                clones: HashMap::new(),
            }),
            sequence: AtomicU64::new(0),
            tx,
            projects: OnceLock::new(),
        })
    }

    pub fn bind_projects(&self, projects: &Arc<ProjectManager>) {
        let _ = self.projects.set(Arc::downgrade(projects));
    }

    pub async fn start(
        self: &Arc<Self>,
        input: &Value,
    ) -> Result<Value, RpcDispatchError> {
        let project_id = input
            .get("projectId")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| repo_err("github", "cloneRepository", "projectId is required"))?
            .to_string();
        let title = input
            .get("title")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&project_id)
            .to_string();
        let provider = input
            .get("provider")
            .and_then(Value::as_str)
            .unwrap_or("github")
            .to_string();
        let protocol = input
            .get("protocol")
            .and_then(Value::as_str)
            .unwrap_or("https")
            .to_string();
        let repository_slug = input
            .get("repository")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let remote_url_raw = input
            .get("remoteUrl")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let dest_raw = input
            .get("destinationPath")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| repo_err(&provider, "cloneRepository", "destinationPath is required"))?;
        let subdirectory = input
            .get("subdirectory")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        let dest_path = normalize_path_buf(Path::new(&expand_home_path(dest_raw)));
        let dest_str = dest_path.to_string_lossy().to_string();

        if dest_path.exists() {
            if let Ok(mut rd) = std::fs::read_dir(&dest_path) {
                if rd.next().is_some() {
                    return Err(repo_err(
                        &provider,
                        "cloneRepository",
                        &format!("Destination directory '{}' already exists and is not empty.", dest_str),
                    ));
                }
            }
        }

        let (clone_url, repository_info) = match (remote_url_raw, repository_slug) {
            (Some(url), slug) => {
                let info = slug.map(|s| {
                    json!({
                        "provider": provider,
                        "nameWithOwner": s,
                        "url": format!("https://{}.com/{s}", provider),
                        "sshUrl": format!("git@{}.com:{s}.git", provider),
                    })
                });
                (url, info)
            }
            (None, Some(slug)) => {
                let host = match provider.as_str() {
                    "gitlab" => "gitlab.com",
                    "bitbucket" => "bitbucket.org",
                    _ => "github.com",
                };
                let https_url = format!("https://{host}/{slug}.git");
                let ssh_url = format!("git@{host}:{slug}.git");
                let url = if protocol == "ssh" {
                    ssh_url.clone()
                } else {
                    https_url.clone()
                };
                let info = json!({
                    "provider": provider,
                    "nameWithOwner": slug,
                    "url": format!("https://{host}/{slug}"),
                    "sshUrl": ssh_url,
                });
                (url, Some(info))
            }
            (None, None) => {
                return Err(repo_err(
                    &provider,
                    "cloneRepository",
                    "Either remoteUrl or repository must be provided.",
                ));
            }
        };

        let Some(projects) = self.projects.get().and_then(Weak::upgrade) else {
            return Err(RpcDispatchError::Die("ProjectManager not bound".into()));
        };

        match projects
            .mutate(&json!({
                "type": "project.create",
                "commandId": format!("project-clone-create:{project_id}"),
                "projectId": project_id,
                "title": title,
                "workspaceRoot": dest_str,
                "createWorkspaceRootIfMissing": true,
            }))
            .await
        {
            Ok(_) => {}
            Err(ProjectServiceError::Conflict {
                conflicting_project_id,
                ..
            }) => {
                return Err(RpcDispatchError::Fail(json!({
                    "_tag": "SourceControlRepositoryError",
                    "provider": provider,
                    "operation": "cloneRepository",
                    "detail": format!("Another project ({conflicting_project_id}) already uses directory '{dest_str}'."),
                })));
            }
            Err(err) => {
                return Err(RpcDispatchError::Fail(json!({
                    "_tag": "OrchestrationDispatchCommandError",
                    "message": format!("Failed to create clone project: {}", err.detail()),
                })));
            }
        }

        let seq = self.next_seq();
        let snap = ProjectCloneSnapshot {
            project_id: project_id.clone(),
            remote_url: clone_url.clone(),
            destination_path: dest_str.clone(),
            repository: repository_info.clone(),
            phase: "running".into(),
            stage: "connecting".into(),
            percent: None,
            detail: None,
            stalled: false,
            error: None,
            started_at: now_iso(),
            ended_at: None,
            sequence: seq,
        };

        self.spawn_clone_task(project_id.clone(), snap, clone_url.clone(), subdirectory)
            .await;

        Ok(json!({
            "projectId": project_id,
            "cwd": dest_str,
            "remoteUrl": clone_url,
            "repository": repository_info,
        }))
    }

    pub async fn cancel(&self, project_id: &str) -> Value {
        let mut applied = false;
        {
            let mut guard = self.inner.lock().await;
            if let Some(tracked) = guard.clones.get_mut(project_id) {
                if tracked.snapshot.phase == "running" {
                    if let Some(handle) = tracked.task.take() {
                        handle.abort();
                    }
                    let dest = PathBuf::from(&tracked.snapshot.destination_path);
                    let _ = std::fs::remove_dir_all(&dest);
                    let _ = std::fs::create_dir_all(&dest);
                    tracked.snapshot.phase = "cancelled".into();
                    tracked.snapshot.ended_at = Some(now_iso());
                    tracked.snapshot.stalled = false;
                    tracked.snapshot.error = None;
                    tracked.snapshot.sequence = self.next_seq();
                    applied = true;
                }
            }
            if applied {
                self.emit_locked(&guard);
            }
        }
        json!({ "applied": applied })
    }

    pub async fn retry(self: &Arc<Self>, project_id: &str) -> Result<Value, RpcDispatchError> {
        let retry_spec = {
            let mut guard = self.inner.lock().await;
            let Some(tracked) = guard.clones.get_mut(project_id) else {
                return Ok(json!({ "applied": false }));
            };
            if tracked.snapshot.phase == "running" || tracked.snapshot.phase == "done" {
                return Ok(json!({ "applied": false }));
            }
            let dest = PathBuf::from(&tracked.snapshot.destination_path);
            let _ = std::fs::remove_dir_all(&dest);
            let _ = std::fs::create_dir_all(&dest);
            let snap = ProjectCloneSnapshot {
                project_id: tracked.snapshot.project_id.clone(),
                remote_url: tracked.snapshot.remote_url.clone(),
                destination_path: tracked.snapshot.destination_path.clone(),
                repository: tracked.snapshot.repository.clone(),
                phase: "running".into(),
                stage: "connecting".into(),
                percent: None,
                detail: None,
                stalled: false,
                error: None,
                started_at: now_iso(),
                ended_at: None,
                sequence: self.next_seq(),
            };
            Some((snap, tracked.clone_url.clone(), tracked.subdirectory.clone()))
        };
        if let Some((snap, url, sub)) = retry_spec {
            self.spawn_clone_task(project_id.to_string(), snap, url, sub)
                .await;
            Ok(json!({ "applied": true }))
        } else {
            Ok(json!({ "applied": false }))
        }
    }

    pub async fn discard(&self, project_id: &str) {
        let mut guard = self.inner.lock().await;
        if let Some(mut tracked) = guard.clones.remove(project_id) {
            if let Some(handle) = tracked.task.take() {
                handle.abort();
            }
            self.emit_locked(&guard);
        }
    }

    pub async fn subscribe_stream(self: Arc<Self>, sender: Arc<StreamSender>) {
        let (initial, mut rx) = {
            let guard = self.inner.lock().await;
            let list = snapshot_list_locked(&guard);
            (list, self.tx.subscribe())
        };
        if sender.send_chunk(Value::Array(initial)).await.is_err() {
            return;
        }
        loop {
            match rx.recv().await {
                Ok(list) => {
                    if sender.send_chunk(Value::Array(list)).await.is_err() {
                        break;
                    }
                }
                Err(broadcast::error::RecvError::Lagged(_)) => {
                    let guard = self.inner.lock().await;
                    let list = snapshot_list_locked(&guard);
                    drop(guard);
                    if sender.send_chunk(Value::Array(list)).await.is_err() {
                        break;
                    }
                }
                Err(broadcast::error::RecvError::Closed) => break,
            }
        }
    }

    async fn spawn_clone_task(
        self: &Arc<Self>,
        project_id: String,
        snap: ProjectCloneSnapshot,
        clone_url: String,
        subdirectory: Option<String>,
    ) {
        let mgr = Arc::clone(self);
        let pid_task = project_id.clone();
        let url_task = clone_url.clone();
        let dest_task = snap.destination_path.clone();
        let sub_task = subdirectory.clone();

        let handle = tokio::spawn(async move {
            let outcome = run_git_clone(&mgr, &pid_task, &url_task, &dest_task).await;
            match outcome {
                Ok(()) => {
                    if let Some(projects) = mgr.projects.get().and_then(Weak::upgrade) {
                        let _ = projects
                            .finish_clone(&pid_task, &dest_task, sub_task.as_deref())
                            .await;
                    }
                    mgr.finish_clone(&pid_task, "done", None).await;
                }
                Err(err_msg) => {
                    mgr.finish_clone(&pid_task, "failed", Some(err_msg)).await;
                }
            }
        });

        let mut guard = self.inner.lock().await;
        if let Some(old) = guard.clones.get_mut(&project_id).and_then(|t| t.task.take()) {
            old.abort();
        }
        guard.clones.insert(
            project_id,
            TrackedClone {
                snapshot: snap,
                task: Some(handle),
                clone_url,
                subdirectory,
            },
        );
        self.emit_locked(&guard);
    }

    async fn update_progress(
        &self,
        project_id: &str,
        stage: &str,
        percent: Option<u64>,
        detail: Option<String>,
    ) {
        let mut guard = self.inner.lock().await;
        if let Some(tracked) = guard.clones.get_mut(project_id) {
            if tracked.snapshot.phase != "running" {
                return;
            }
            tracked.snapshot.stage = stage.to_string();
            tracked.snapshot.percent = percent;
            tracked.snapshot.detail = detail.map(|d| clamp_str(&d, PROJECT_CLONE_DETAIL_MAX_LENGTH));
            tracked.snapshot.stalled = false;
            tracked.snapshot.sequence = self.next_seq();
            self.emit_locked(&guard);
        }
    }

    async fn mark_stalled(&self, project_id: &str) {
        let mut guard = self.inner.lock().await;
        if let Some(tracked) = guard.clones.get_mut(project_id) {
            if tracked.snapshot.phase == "running" && !tracked.snapshot.stalled {
                tracked.snapshot.stalled = true;
                tracked.snapshot.sequence = self.next_seq();
                self.emit_locked(&guard);
            }
        }
    }

    async fn finish_clone(self: &Arc<Self>, project_id: &str, phase: &str, error: Option<String>) {
        {
            let mut guard = self.inner.lock().await;
            if let Some(tracked) = guard.clones.get_mut(project_id) {
                if tracked.snapshot.phase != "running" {
                    return;
                }
                tracked.task = None;
                tracked.snapshot.phase = phase.to_string();
                tracked.snapshot.ended_at = Some(now_iso());
                if phase == "done" {
                    tracked.snapshot.percent = Some(100);
                }
                tracked.snapshot.stalled = false;
                tracked.snapshot.error =
                    error.map(|e| clamp_str(&e, PROJECT_CLONE_ERROR_MAX_LENGTH));
                tracked.snapshot.sequence = self.next_seq();
                self.emit_locked(&guard);
            } else {
                return;
            }
        }

        if phase == "done" {
            let mgr = Arc::clone(self);
            let pid = project_id.to_string();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(DONE_RETENTION_SECS)).await;
                let mut guard = mgr.inner.lock().await;
                let remove = guard
                    .clones
                    .get(&pid)
                    .map(|t| t.snapshot.phase == "done")
                    .unwrap_or(false);
                if remove {
                    guard.clones.remove(&pid);
                    mgr.emit_locked(&guard);
                }
            });
        }
    }

    fn next_seq(&self) -> u64 {
        self.sequence.fetch_add(1, Ordering::Relaxed) + 1
    }

    fn emit_locked(&self, guard: &ManagerInner) {
        let _ = self.tx.send(snapshot_list_locked(guard));
    }
}

fn snapshot_list_locked(guard: &ManagerInner) -> Vec<Value> {
    let mut list: Vec<&TrackedClone> = guard.clones.values().collect();
    list.sort_by(|a, b| a.snapshot.started_at.cmp(&b.snapshot.started_at));
    list.into_iter().map(|t| t.snapshot.to_json()).collect()
}

async fn run_git_clone(
    mgr: &ProjectCloneManager,
    project_id: &str,
    clone_url: &str,
    destination: &str,
) -> Result<(), String> {
    // Git complains if existing empty target directory already exists on some setups only when non-empty;
    // empty dir works cleanly with `git clone <url> <dir>`!
    let mut cmd = Command::new("git");
    cmd.args(["clone", "--progress", clone_url, destination])
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed to spawn git clone: {e}"))?;

    let mut stderr = child.stderr.take().ok_or("Missing git clone stderr")?;
    let mut buf = [0u8; 4096];
    let mut line_acc = Vec::<u8>::new();
    let mut recent_lines = Vec::<String>::new();

    loop {
        let read_res =
            tokio::time::timeout(Duration::from_secs(STALL_AFTER_SECS), stderr.read(&mut buf))
                .await;
        match read_res {
            Err(_) => {
                mgr.mark_stalled(project_id).await;
            }
            Ok(Err(e)) => {
                return Err(format!("Failed reading git clone output: {e}"));
            }
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                for &b in &buf[..n] {
                    if b == b'\r' || b == b'\n' {
                        if !line_acc.is_empty() {
                            let line = String::from_utf8_lossy(&line_acc).to_string();
                            line_acc.clear();
                            if !line.trim().is_empty() {
                                recent_lines.push(line.clone());
                                if recent_lines.len() > 20 {
                                    recent_lines.remove(0);
                                }
                                if let Some((stage, pct, detail)) = parse_git_clone_progress(&line) {
                                    mgr.update_progress(project_id, stage, pct, detail).await;
                                }
                            }
                        }
                    } else {
                        line_acc.push(b);
                    }
                }
            }
        }
    }

    let status = child
        .wait()
        .await
        .map_err(|e| format!("Failed waiting for git clone: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        let msg = recent_lines
            .into_iter()
            .rfind(|l| !l.trim().is_empty())
            .unwrap_or_else(|| format!("git clone exited with status {status}"));
        Err(msg)
    }
}

pub fn parse_git_clone_progress(line: &str) -> Option<(&'static str, Option<u64>, Option<String>)> {
    let trimmed = line.trim();
    let stage = if trimmed.starts_with("remote: Enumerating objects")
        || trimmed.starts_with("remote: Counting objects")
        || trimmed.starts_with("remote: Compressing objects")
    {
        "counting"
    } else if trimmed.starts_with("Receiving objects") {
        "receiving"
    } else if trimmed.starts_with("Resolving deltas") {
        "resolving"
    } else if trimmed.starts_with("Updating files")
        || trimmed.starts_with("Checking out files")
        || trimmed.starts_with("Filtering content")
    {
        "checkout"
    } else {
        return None;
    };

    let re = regex::Regex::new(r":\s+(\d+)%\s+\((\d+)/(\d+)\)(.*)$").ok()?;
    let Some(caps) = re.captures(trimmed) else {
        return Some((stage, None, None));
    };
    let pct = caps
        .get(1)
        .and_then(|m| m.as_str().parse::<u64>().ok())
        .map(|n| n.min(100));
    let mut tail = caps.get(4).map(|m| m.as_str().trim_end()).unwrap_or("");
    if let Some(stripped) = tail.strip_suffix(", done.") {
        tail = stripped.trim_end();
    }
    if !tail.is_empty() && !tail.starts_with(',') {
        return Some((stage, None, None));
    }
    let raw_detail = tail.strip_prefix(',').unwrap_or(tail).trim();
    let detail = (!raw_detail.is_empty() && raw_detail != "done.")
        .then(|| raw_detail.to_string());
    Some((stage, pct, detail))
}

fn clamp_str(s: &str, max_len: usize) -> String {
    if s.chars().count() <= max_len {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max_len.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

fn repo_err(provider: &str, operation: &str, detail: &str) -> RpcDispatchError {
    RpcDispatchError::Fail(json!({
        "_tag": "SourceControlRepositoryError",
        "provider": provider,
        "operation": operation,
        "detail": detail,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assets::AssetManager;
    use crate::auth::AuthManager;
    use crate::config::ServerConfig;
    use crate::db::Db;
    use crate::settings::SettingsManager;
    use std::process::Command as StdCommand;
    use tokio::sync::mpsc;

    struct TempDir(PathBuf);
    impl TempDir {
        fn new() -> Self {
            let p = std::env::temp_dir().join(format!("t3rs-clone-{}", uuid::Uuid::new_v4()));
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

    #[test]
    fn parses_git_clone_stderr_progress_lines() {
        let r1 = parse_git_clone_progress("remote: Counting objects: 100% (42/42), done.").unwrap();
        assert_eq!(r1, ("counting", Some(100), None));

        let r2 = parse_git_clone_progress("Receiving objects:  45% (180/400), 1.20 MiB | 2.40 MiB/s").unwrap();
        assert_eq!(r2.0, "receiving");
        assert_eq!(r2.1, Some(45));
        assert_eq!(r2.2.as_deref(), Some("1.20 MiB | 2.40 MiB/s"));
    }

    #[tokio::test]
    async fn clones_local_bare_repo_and_streams_done_snapshot() {
        let dir = TempDir::new();
        let src_work = dir.path().join("src-work");
        let bare = dir.path().join("upstream.git");
        let dest = dir.path().join("cloned-dest");
        std::fs::create_dir_all(&src_work).unwrap();

        assert!(StdCommand::new("git").args(["init"]).current_dir(&src_work).status().unwrap().success());
        assert!(StdCommand::new("git").args(["config", "user.email", "t@t.dev"]).current_dir(&src_work).status().unwrap().success());
        assert!(StdCommand::new("git").args(["config", "user.name", "Test"]).current_dir(&src_work).status().unwrap().success());
        std::fs::write(src_work.join("README.md"), "# Hello").unwrap();
        assert!(StdCommand::new("git").args(["add", "."]).current_dir(&src_work).status().unwrap().success());
        assert!(StdCommand::new("git").args(["commit", "-m", "init"]).current_dir(&src_work).status().unwrap().success());
        assert!(StdCommand::new("git").args(["clone", "--bare", src_work.to_str().unwrap(), bare.to_str().unwrap()]).status().unwrap().success());

        let cfg = Arc::new(ServerConfig::for_test(dir.path()));
        let db = Arc::new(Db::open_at(&cfg.db_path).unwrap());
        let auth = Arc::new(AuthManager::new(db.clone(), cfg.clone()).unwrap());
        let settings = SettingsManager::load(cfg.settings_path.clone()).unwrap();
        let assets = AssetManager::new(db.clone(), cfg.clone(), auth);
        let projects = ProjectManager::new(db.clone(), cfg.clone(), assets, settings);
        let clones = ProjectCloneManager::new();
        clones.bind_projects(&projects);

        let (tx, mut rx) = mpsc::channel(32);
        let sender = Arc::new(StreamSender::for_test(tx));
        let sub_mgr = clones.clone();
        tokio::spawn(async move {
            sub_mgr.subscribe_stream(sender).await;
        });

        let started = clones
            .start(&json!({
                "projectId": "clone-p1",
                "title": "Cloned Project",
                "createdAt": now_iso(),
                "remoteUrl": bare.to_string_lossy(),
                "destinationPath": dest.to_string_lossy(),
            }))
            .await
            .unwrap();
        assert_eq!(started["projectId"], "clone-p1");

        let mut saw_done = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while tokio::time::Instant::now() < deadline {
            if let Ok(Some(msg)) = tokio::time::timeout(Duration::from_secs(2), rx.recv()).await {
                if let Some(arr) = msg.as_array() {
                    if arr.iter().any(|s| s["projectId"] == "clone-p1" && s["phase"] == "done") {
                        saw_done = true;
                        break;
                    }
                }
            }
        }
        assert!(saw_done, "expected subscribeProjectClones stream to emit done phase");
        assert!(dest.join("README.md").is_file());
    }
}
