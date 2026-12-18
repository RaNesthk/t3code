//! Code review diff & file-content inspection service matching
//! `packages/contracts/src/review.ts`, `apps/server/src/review/ReviewService.ts`,
//! and the review methods in `apps/server/src/vcs/GitVcsDriverCore.ts`.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::config::ServerConfig;
use crate::db::{now_iso, Db};
use crate::projects::{expand_home_path, is_within_root, normalize_path_buf};
use crate::vcs::{detect_default_branch, run_git};
use crate::ws::RpcDispatchError;

pub const REVIEW_DIFF_PATCH_MAX_OUTPUT_BYTES: usize = 120_000;
pub const REVIEW_DIFF_FILE_MAX_OUTPUT_BYTES: usize = 1024 * 1024;
pub const CHECKPOINT_DIFF_TRUNCATED_MARKER: &str = "\n\n[truncated]";
const REVIEW_MAX_COMMITS: usize = 200;

pub struct ReviewManager {
    db: Arc<Db>,
    config: Arc<ServerConfig>,
}

impl ReviewManager {
    pub fn new(db: Arc<Db>, config: Arc<ServerConfig>) -> Arc<Self> {
        Arc::new(Self { db, config })
    }

    fn assert_workspace_bound_cwd(
        &self,
        operation: &str,
        raw_cwd: &str,
    ) -> Result<PathBuf, RpcDispatchError> {
        let trimmed = raw_cwd.trim();
        if trimmed.is_empty() {
            return Err(vcs_repo_detection_error(
                operation,
                raw_cwd,
                "Review working directory is required.",
            ));
        }

        let expanded = PathBuf::from(expand_home_path(trimmed));
        let candidate = std::fs::canonicalize(&expanded).unwrap_or_else(|_| normalize_path_buf(&expanded));

        let mut allowed_roots: Vec<PathBuf> = vec![
            normalize_or_canonical(&self.config.cwd),
            normalize_or_canonical(&self.config.worktrees_dir),
        ];

        let _ = self.db.with_conn(|conn| {
            if let Ok(mut stmt) = conn.prepare(
                "SELECT workspace_root, tracked_folders_json FROM projection_projects WHERE deleted_at IS NULL",
            ) {
                if let Ok(rows) = stmt.query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, Option<String>>(1)?,
                    ))
                }) {
                    for row in rows.flatten() {
                        allowed_roots.push(normalize_or_canonical(Path::new(&row.0)));
                        if let Some(tracked_json) = row.1 {
                            if let Ok(Value::Array(items)) = serde_json::from_str::<Value>(&tracked_json) {
                                for item in items {
                                    if let Some(p) = item.get("path").and_then(Value::as_str) {
                                        allowed_roots.push(normalize_or_canonical(Path::new(p)));
                                    }
                                }
                            }
                        }
                    }
                }
            }

            if let Ok(mut stmt) = conn.prepare(
                "SELECT json_extract(payload_json, '$.worktreePath'), json_extract(payload_json, '$.workspacePath') \
                 FROM orchestration_v2_projection_threads WHERE deleted_at IS NULL",
            ) {
                if let Ok(rows) = stmt.query_map([], |row| {
                    Ok((
                        row.get::<_, Option<String>>(0)?,
                        row.get::<_, Option<String>>(1)?,
                    ))
                }) {
                    for row in rows.flatten() {
                        if let Some(wt) = row.0.filter(|s| !s.trim().is_empty()) {
                            allowed_roots.push(normalize_or_canonical(Path::new(&wt)));
                        }
                        if let Some(ws) = row.1.filter(|s| !s.trim().is_empty()) {
                            allowed_roots.push(normalize_or_canonical(Path::new(&ws)));
                        }
                    }
                }
            }

            // Include legacy projection_threads worktree paths if present.
            if let Ok(mut stmt) = conn.prepare(
                "SELECT worktree_path FROM projection_threads WHERE deleted_at IS NULL AND worktree_path IS NOT NULL",
            ) {
                if let Ok(rows) = stmt.query_map([], |row| row.get::<_, String>(0)) {
                    for wt in rows.flatten() {
                        if !wt.trim().is_empty() {
                            allowed_roots.push(normalize_or_canonical(Path::new(&wt)));
                        }
                    }
                }
            }
            Ok(())
        });

        let allowed = allowed_roots
            .iter()
            .any(|root| is_within_root(&candidate, root));
        if !allowed {
            return Err(vcs_repo_detection_error(
                operation,
                raw_cwd,
                "Requested review directory is outside the configured workspace or known projects.",
            ));
        }

        Ok(candidate)
    }

    pub async fn get_branch_commits(&self, input: &Value) -> Result<Value, RpcDispatchError> {
        let operation = "ReviewService.getBranchCommits";
        let raw_cwd = input
            .get("cwd")
            .and_then(Value::as_str)
            .ok_or_else(|| vcs_repo_detection_error(operation, "", "cwd is required"))?;
        let cwd = self.assert_workspace_bound_cwd(operation, raw_cwd)?;
        let merge_base = input
            .get("mergeBase")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_string());

        tokio::task::spawn_blocking(move || get_branch_commits_sync(&cwd, merge_base.as_deref()))
            .await
            .map_err(|e| RpcDispatchError::Die(e.to_string()))?
    }

    pub async fn get_diff_preview(&self, input: &Value) -> Result<Value, RpcDispatchError> {
        let operation = "ReviewService.getDiffPreview";
        let raw_cwd = input
            .get("cwd")
            .and_then(Value::as_str)
            .ok_or_else(|| vcs_repo_detection_error(operation, "", "cwd is required"))?;
        let cwd = self.assert_workspace_bound_cwd(operation, raw_cwd)?;
        let input_clone = input.clone();
        let raw_cwd_str = raw_cwd.to_string();

        tokio::task::spawn_blocking(move || get_diff_preview_sync(&cwd, &raw_cwd_str, &input_clone))
            .await
            .map_err(|e| RpcDispatchError::Die(e.to_string()))?
    }

    pub async fn get_diff_file_contents(&self, input: &Value) -> Result<Value, RpcDispatchError> {
        let operation = "ReviewService.getDiffFileContents";
        let raw_cwd = input
            .get("cwd")
            .and_then(Value::as_str)
            .ok_or_else(|| vcs_repo_detection_error(operation, "", "cwd is required"))?;
        let cwd = self.assert_workspace_bound_cwd(operation, raw_cwd)?;
        let input_clone = input.clone();
        let raw_cwd_str = raw_cwd.to_string();

        tokio::task::spawn_blocking(move || {
            get_diff_file_contents_sync(&cwd, &raw_cwd_str, &input_clone)
        })
        .await
        .map_err(|e| RpcDispatchError::Die(e.to_string()))?
    }
}

fn normalize_or_canonical(p: &Path) -> PathBuf {
    std::fs::canonicalize(p).unwrap_or_else(|_| normalize_path_buf(p))
}

fn vcs_repo_detection_error(operation: &str, cwd: &str, detail: &str) -> RpcDispatchError {
    RpcDispatchError::Fail(json!({
        "_tag": "VcsRepositoryDetectionError",
        "operation": operation,
        "cwd": cwd,
        "detail": detail,
    }))
}

fn git_cmd_error(operation: &str, command: &str, cwd: &str, detail: &str) -> RpcDispatchError {
    RpcDispatchError::Fail(json!({
        "_tag": "GitCommandError",
        "operation": operation,
        "command": command,
        "cwd": cwd,
        "detail": detail,
    }))
}

fn is_valid_review_rev(rev: &str) -> bool {
    if rev == "HEAD" {
        return true;
    }
    (rev.len() == 40 || rev.len() == 64)
        && rev
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn resolve_repo_root(cwd: &Path) -> Option<PathBuf> {
    if !cwd.is_dir() {
        return None;
    }
    let out = run_git(
        "ReviewService.resolveRepository",
        cwd,
        &["rev-parse", "--show-toplevel"],
        true,
    )
    .ok()?;
    if out.exit_code != 0 {
        return None;
    }
    let trimmed = out.stdout.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(PathBuf::from(trimmed))
    }
}

fn is_unborn_head(repo_root: &Path) -> bool {
    run_git(
        "ReviewService.checkHead",
        repo_root,
        &["rev-parse", "--verify", "HEAD^{commit}"],
        true,
    )
    .map(|o| o.exit_code != 0)
    .unwrap_or(true)
}

fn read_empty_tree_hash(repo_root: &Path) -> Result<String, RpcDispatchError> {
    let out = run_git(
        "ReviewService.emptyTree",
        repo_root,
        &["hash-object", "-t", "tree", "/dev/null"],
        false,
    )?;
    Ok(out.stdout.trim().to_string())
}

fn current_branch_name(repo_root: &Path) -> Option<String> {
    let out = run_git(
        "ReviewService.currentBranch",
        repo_root,
        &["symbolic-ref", "--short", "HEAD"],
        true,
    )
    .ok()?;
    if out.exit_code != 0 {
        return None;
    }
    let trimmed = out.stdout.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn resolve_merge_base(repo_root: &Path, base_ref: &str) -> Option<String> {
    let out = run_git(
        "ReviewService.mergeBase",
        repo_root,
        &["merge-base", "HEAD", base_ref],
        true,
    )
    .ok()?;
    if out.exit_code != 0 {
        return None;
    }
    let trimmed = out.stdout.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn get_branch_commits_sync(
    cwd: &Path,
    explicit_merge_base: Option<&str>,
) -> Result<Value, RpcDispatchError> {
    let Some(repo_root) = resolve_repo_root(cwd) else {
        return Ok(json!({ "commits": [], "truncated": false }));
    };

    if is_unborn_head(&repo_root) {
        return Ok(json!({ "commits": [], "truncated": false }));
    }

    let merge_base = if let Some(mb) = explicit_merge_base {
        if !is_valid_review_rev(mb) {
            return Err(git_cmd_error(
                "GitVcsDriver.getReviewBranchCommits",
                "git log",
                &cwd.to_string_lossy(),
                &format!("Invalid mergeBase revision: {mb}"),
            ));
        }
        Some(mb.to_string())
    } else {
        let base_ref = detect_default_branch(&repo_root);
        base_ref.and_then(|b| resolve_merge_base(&repo_root, &b))
    };

    let Some(mb) = merge_base else {
        return Ok(json!({ "commits": [], "truncated": false }));
    };
    if mb == "HEAD" {
        return Ok(json!({ "commits": [], "truncated": false }));
    }

    let range = format!("{mb}..HEAD");
    let out = run_git(
        "GitVcsDriver.getReviewBranchCommits",
        &repo_root,
        &["log", "-n", "201", "--format=%H%x1f%s%x1f%aI", &range],
        false,
    )?;

    let mut commits = Vec::new();
    for line in out.stdout.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let mut parts = line.splitn(3, '\x1f');
        let sha = parts.next().unwrap_or("").trim();
        let subject = parts.next().unwrap_or("").trim();
        let committed_at = parts.next().unwrap_or("").trim();
        if sha.is_empty() {
            continue;
        }
        commits.push(json!({
            "sha": sha,
            "subject": subject,
            "committedAt": committed_at,
        }));
    }

    let truncated = commits.len() > REVIEW_MAX_COMMITS;
    if truncated {
        commits.truncate(REVIEW_MAX_COMMITS);
    }

    Ok(json!({
        "commits": commits,
        "truncated": truncated,
    }))
}

#[derive(Debug, Clone)]
struct FileStat {
    path: String,
    previous_path: Option<String>,
    change_type: Option<&'static str>,
    additions: u64,
    deletions: u64,
}

impl FileStat {
    fn to_json(&self) -> Value {
        let mut obj = serde_json::Map::new();
        obj.insert("path".into(), json!(self.path));
        obj.insert(
            "previousPath".into(),
            match &self.previous_path {
                Some(p) => json!(p),
                None => Value::Null,
            },
        );
        if let Some(ct) = self.change_type {
            obj.insert("changeType".into(), json!(ct));
        }
        obj.insert("additions".into(), json!(self.additions));
        obj.insert("deletions".into(), json!(self.deletions));
        Value::Object(obj)
    }
}

fn raw_change_type(status: &str) -> &'static str {
    match status.as_bytes().first().copied() {
        Some(b'A') => "new",
        Some(b'D') => "deleted",
        Some(b'R') => {
            if status == "R100" {
                "rename-pure"
            } else {
                "rename-changed"
            }
        }
        _ => "change",
    }
}

fn parse_review_numstat_with_meta(stdout: &str) -> Vec<FileStat> {
    let fields: Vec<&str> = stdout.split('\0').collect();
    let mut change_types: HashMap<String, &'static str> = HashMap::new();
    let mut symlinks: HashSet<String> = HashSet::new();
    let mut files: Vec<FileStat> = Vec::new();
    let mut idx = 0usize;

    while idx < fields.len() {
        let field = fields[idx];
        if let Some(meta) = field.strip_prefix(':') {
            let parts: Vec<&str> = meta.split(' ').collect();
            let status = parts.last().copied().unwrap_or("");
            if status.starts_with('R') || status.starts_with('C') {
                idx += 1;
            }
            if idx + 1 < fields.len() {
                idx += 1;
                let file_path = fields[idx].to_string();
                change_types.insert(file_path.clone(), raw_change_type(status));
                if parts.len() >= 2
                    && (parts[0] == "120000" || parts[0] == "000000")
                    && (parts[1] == "120000" || parts[1] == "000000")
                    && !(parts[0] == "000000" && parts[1] == "000000")
                {
                    symlinks.insert(file_path);
                }
            }
            idx += 1;
            continue;
        }

        if let Some((add_str, rest)) = field.split_once('\t') {
            if let Some((del_str, path_part)) = rest.split_once('\t') {
                let (previous_path, file_path) = if path_part.is_empty() {
                    let prev = fields.get(idx + 1).map(|s| s.to_string());
                    let curr = fields.get(idx + 2).map(|s| s.to_string()).unwrap_or_default();
                    idx += 2;
                    (prev, curr)
                } else {
                    (None, path_part.to_string())
                };
                if !file_path.is_empty() {
                    let is_symlink = symlinks.contains(&file_path);
                    let is_bin =
                        add_str == "-" || (!is_symlink && is_binary_format(&file_path));
                    let additions = if is_bin {
                        0
                    } else {
                        add_str.parse::<u64>().unwrap_or(0)
                    };
                    let deletions = if is_bin {
                        0
                    } else {
                        del_str.parse::<u64>().unwrap_or(0)
                    };
                    let change_type = change_types.get(&file_path).copied();
                    files.push(FileStat {
                        path: file_path,
                        previous_path,
                        change_type,
                        additions,
                        deletions,
                    });
                }
            }
        }
        idx += 1;
    }

    files
}

/// Binary file extensions matching `apps/server/src/vcs/binaryFormatDiff.ts` + `packages/shared/src/filePreview.ts`.
pub fn is_binary_format(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    if lower.ends_with(".svg") || lower.ends_with(".db") {
        return false;
    }
    const BINARY_EXTS: &[&str] = &[
        ".pdf", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".tiff", ".tif", ".avif",
        ".heic", ".heif", ".icns", ".mp4", ".m4v", ".mov", ".webm", ".mkv", ".avi", ".ogv",
        ".mp3", ".m4a", ".aac", ".ogg", ".opus", ".wav", ".flac", ".aiff", ".aif", ".wma",
        ".ttf", ".otf", ".woff", ".woff2", ".zip", ".jar", ".tar", ".gz", ".tgz", ".dmg",
        ".sqlite", ".sqlite3", ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".epub",
    ];
    BINARY_EXTS.iter().any(|ext| lower.ends_with(ext))
}

fn patch_path_token(s: &str) -> &str {
    s.strip_suffix('\t').unwrap_or(s)
}

/// Collapse text hunks of binary-format files matching `apps/server/src/vcs/binaryFormatDiff.ts`.
pub fn collapse_binary_format_patches(output: &str) -> String {
    let truncated = output.ends_with(CHECKPOINT_DIFF_TRUNCATED_MARKER);
    let patch = if truncated {
        &output[..output.len() - CHECKPOINT_DIFF_TRUNCATED_MARKER.len()]
    } else {
        output
    };
    let lines: Vec<&str> = patch.split('\n').collect();
    let mut kept: Option<Vec<String>> = None;
    let mut in_header = false;
    let mut skipping = false;

    for (idx, line) in lines.iter().enumerate() {
        if line.starts_with("diff --git ") {
            in_header = true;
            skipping = false;
        } else if skipping {
            continue;
        } else if in_header
            && ((line.starts_with("index ") && line.ends_with(" 120000"))
                || *line == "new file mode 120000"
                || *line == "deleted file mode 120000")
        {
            in_header = false;
        } else if line.starts_with("@@") {
            in_header = false;
        } else if in_header
            && line.starts_with("--- ")
            && lines.get(idx + 1).is_some_and(|n| n.starts_with("+++ "))
        {
            let old_path = patch_path_token(&line[4..]);
            let new_path = patch_path_token(&lines[idx + 1][4..]);
            let target = if new_path == "/dev/null" {
                old_path
            } else {
                new_path
            };
            let cleaned = target.trim_matches('"');
            if is_binary_format(cleaned) {
                let buf = kept.get_or_insert_with(|| {
                    lines[..idx].iter().map(|s| (*s).to_string()).collect()
                });
                buf.push(format!("Binary files {old_path} and {new_path} differ"));
                skipping = true;
                continue;
            }
        }
        if let Some(buf) = kept.as_mut() {
            buf.push((*line).to_string());
        }
    }

    let Some(buf) = kept else {
        return output.to_string();
    };
    let mut out = buf.join("\n");
    if skipping && patch.ends_with('\n') {
        out.push('\n');
    }
    if truncated {
        out.push_str(CHECKPOINT_DIFF_TRUNCATED_MARKER);
    }
    out
}

fn run_git_diff_bounded(
    operation: &str,
    repo_root: &Path,
    args: &[&str],
    env_override: Option<(&str, &Path)>,
    max_bytes: usize,
) -> Result<(String, bool, i32, String), RpcDispatchError> {
    let cwd_str = repo_root.to_string_lossy().to_string();
    let mut cmd = Command::new("git");
    cmd.args(["-C", &cwd_str, "-c", "core.fsmonitor=false"])
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some((k, v)) = env_override {
        cmd.env(k, v);
    }

    let output = cmd.output().map_err(|err| {
        RpcDispatchError::Fail(json!({
            "_tag": "VcsProcessSpawnError",
            "operation": operation,
            "command": format!("git {}", args.join(" ")),
            "cwd": cwd_str,
            "cause": err.to_string(),
        }))
    })?;

    let exit_code = output.status.code().unwrap_or(1);
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    let raw_bytes = &output.stdout;
    let truncated = raw_bytes.len() > max_bytes;
    let mut text = if truncated {
        let mut end = max_bytes.saturating_sub(CHECKPOINT_DIFF_TRUNCATED_MARKER.len());
        while end > 0 && (raw_bytes[end] & 0b1100_0000) == 0b1000_0000 {
            end -= 1;
        }
        String::from_utf8_lossy(&raw_bytes[..end]).to_string()
    } else {
        String::from_utf8_lossy(raw_bytes).to_string()
    };
    if truncated {
        text.push_str(CHECKPOINT_DIFF_TRUNCATED_MARKER);
    }
    Ok((collapse_binary_format_patches(&text), truncated, exit_code, stderr))
}

struct TempIndexGuard(Option<PathBuf>);
impl Drop for TempIndexGuard {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = std::fs::remove_file(p);
        }
    }
}

fn prepare_temp_untracked_index(
    repo_root: &Path,
    single_file: Option<&str>,
) -> Option<TempIndexGuard> {
    let mut ls_args: Vec<&str> = vec!["ls-files", "--others", "--exclude-standard", "-z"];
    let pathspec;
    if let Some(f) = single_file {
        pathspec = format!(":(top,literal){f}");
        ls_args.push("--");
        ls_args.push(&pathspec);
    }
    let others = run_git("ReviewService.untracked", repo_root, &ls_args, true).ok()?;
    if others.exit_code != 0 || others.stdout.is_empty() {
        return None;
    }
    let paths: Vec<&str> = others
        .stdout
        .split('\0')
        .filter(|s| !s.is_empty())
        .collect();
    if paths.is_empty() {
        return None;
    }

    let git_dir_out = run_git(
        "ReviewService.gitDir",
        repo_root,
        &["rev-parse", "--git-dir"],
        true,
    )
    .ok()?;
    let git_dir_raw = PathBuf::from(git_dir_out.stdout.trim());
    let git_dir = if git_dir_raw.is_absolute() {
        git_dir_raw
    } else {
        repo_root.join(git_dir_raw)
    };
    let real_index = git_dir.join("index");
    let tmp_index = std::env::temp_dir().join(format!("t3rs-rev-idx-{}", uuid::Uuid::new_v4()));
    if real_index.is_file() {
        std::fs::copy(&real_index, &tmp_index).ok()?;
    } else {
        std::fs::write(&tmp_index, &[]).ok()?;
    }
    let guard = TempIndexGuard(Some(tmp_index.clone()));

    let mut add_cmd = Command::new("git");
    add_cmd
        .args(["-C", &repo_root.to_string_lossy(), "-c", "core.fsmonitor=false"])
        .args(["add", "-N", "--intent-to-add", "--"])
        .args(&paths)
        .env("GIT_INDEX_FILE", &tmp_index)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let status = add_cmd.status().ok()?;
    if status.success() {
        Some(guard)
    } else {
        None
    }
}

fn hash_diff(diff: &str, files: &[FileStat]) -> String {
    let files_val: Vec<Value> = files.iter().map(FileStat::to_json).collect();
    let payload = json!([diff, files_val]).to_string();
    let mut hasher = Sha256::new();
    hasher.update(payload.as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

fn get_diff_preview_sync(
    cwd: &Path,
    raw_cwd: &str,
    input: &Value,
) -> Result<Value, RpcDispatchError> {
    let Some(repo_root) = resolve_repo_root(cwd) else {
        return Ok(json!({
            "cwd": raw_cwd,
            "generatedAt": now_iso(),
            "sources": [],
        }));
    };

    let file_obj = input.get("file").and_then(Value::as_object);
    let file_source_kind = file_obj
        .and_then(|f| f.get("sourceKind"))
        .and_then(Value::as_str);
    let input_source_kind = input.get("sourceKind").and_then(Value::as_str);
    if let (Some(sk), Some(fsk)) = (input_source_kind, file_source_kind) {
        if sk != fsk {
            return Err(git_cmd_error(
                "GitVcsDriver.getReviewDiffPreview",
                "git diff",
                raw_cwd,
                "Review source selectors must agree.",
            ));
        }
    }

    let source_kind_filter = file_source_kind.or(input_source_kind);
    let metadata_only = input
        .get("metadataOnly")
        .and_then(Value::as_bool)
        .unwrap_or(false)
        && file_obj.is_none();
    let ignore_whitespace = input
        .get("ignoreWhitespace")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let tracked_only = input
        .get("trackedOnly")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let commit_sha = input.get("commitSha").and_then(Value::as_str).map(str::trim);

    let mut path_args: Vec<String> = Vec::new();
    let mut single_file_path: Option<String> = None;
    if let Some(f) = file_obj {
        if let Some(p) = f.get("path").and_then(Value::as_str) {
            single_file_path = Some(p.to_string());
            path_args.push(format!(":(top,literal){p}"));
        }
        if let Some(pp) = f.get("previousPath").and_then(Value::as_str) {
            if !pp.is_empty() {
                path_args.push(format!(":(top,literal){pp}"));
            }
        }
    }

    let patch_limit = if file_obj.is_some() {
        REVIEW_DIFF_FILE_MAX_OUTPUT_BYTES
    } else {
        REVIEW_DIFF_PATCH_MAX_OUTPUT_BYTES
    };

    let mut base_diff_args: Vec<&str> = vec![
        "-c",
        "diff.suppressBlankEmpty=false",
        "diff",
        "--find-renames",
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
        "--submodule=short",
        "--src-prefix=a/",
        "--dst-prefix=b/",
    ];
    if ignore_whitespace {
        base_diff_args.push("--ignore-all-space");
    }

    // Single-commit preview mode
    if commit_sha.is_some() || file_source_kind == Some("commit") {
        let Some(sha) = commit_sha.filter(|s| !s.is_empty()) else {
            return Err(git_cmd_error(
                "GitVcsDriver.getReviewDiffPreview",
                "git show",
                raw_cwd,
                "Selected commit request is invalid.",
            ));
        };
        if !is_valid_review_rev(sha) {
            return Err(git_cmd_error(
                "GitVcsDriver.getReviewDiffPreview",
                "git diff",
                raw_cwd,
                &format!("Invalid commit revision: {sha}"),
            ));
        }

        let log_out = run_git(
            "GitVcsDriver.getReviewDiffPreview.commitStat",
            &repo_root,
            &["log", "-n", "1", "--format=%s%x1f%P", sha],
            false,
        )?;
        let line = log_out.stdout.trim_end();
        let (subject, parents) = line.split_once('\x1f').unwrap_or((line, ""));
        let first_parent = parents.split_whitespace().next();
        let base_ref = match first_parent {
            Some(p) => p.to_string(),
            None => read_empty_tree_hash(&repo_root)?,
        };

        let mut stat_args = base_diff_args.clone();
        stat_args.extend(["--raw", "--no-abbrev", "--numstat", "-z", &base_ref, sha]);
        if !path_args.is_empty() {
            stat_args.push("--");
            for p in &path_args {
                stat_args.push(p.as_str());
            }
        }
        let stat_out = run_git(
            "GitVcsDriver.getReviewDiffPreview.commitStat",
            &repo_root,
            &stat_args,
            false,
        )?;
        let files = parse_review_numstat_with_meta(&stat_out.stdout);

        let (diff, truncated) = if metadata_only || files.is_empty() {
            (String::new(), false)
        } else {
            let mut p_args = base_diff_args.clone();
            p_args.extend(["--patch", &base_ref, sha]);
            if !path_args.is_empty() {
                p_args.push("--");
                for p in &path_args {
                    p_args.push(p.as_str());
                }
            }
            let (txt, trunc, code, err) =
                run_git_diff_bounded("GitVcsDriver.getReviewDiffPreview.commitPatch", &repo_root, &p_args, None, patch_limit)?;
            if code != 0 {
                return Err(git_cmd_error(
                    "GitVcsDriver.getReviewDiffPreview.commitPatch",
                    "git diff",
                    raw_cwd,
                    err.trim(),
                ));
            }
            (txt, trunc)
        };

        let diff_hash = hash_diff(&diff, &files);
        let short_sha: String = sha.chars().take(7).collect();
        let mut src = json!({
            "id": "commit",
            "kind": "commit",
            "title": short_sha,
            "baseRef": base_ref,
            "headRef": sha,
            "diff": diff,
            "files": files.iter().map(FileStat::to_json).collect::<Vec<_>>(),
            "diffHash": diff_hash,
            "truncated": truncated,
        });
        if !subject.is_empty() {
            src["commitSubject"] = json!(subject);
        }
        if metadata_only {
            src["patchesDeferred"] = json!(true);
        }

        return Ok(json!({
            "cwd": raw_cwd,
            "generatedAt": now_iso(),
            "sources": [src],
        }));
    }

    // Working-tree and branch-range sources
    let temp_guard = if tracked_only {
        None
    } else {
        prepare_temp_untracked_index(&repo_root, single_file_path.as_deref())
    };
    let idx_path = temp_guard.as_ref().and_then(|g| g.0.as_deref());
    let env_pair = idx_path.map(|p| ("GIT_INDEX_FILE", p));

    let unborn = is_unborn_head(&repo_root);
    let head_or_empty = if unborn {
        read_empty_tree_hash(&repo_root)?
    } else {
        "HEAD".to_string()
    };

    let want_working_tree = source_kind_filter.is_none() || source_kind_filter == Some("working-tree");
    let want_branch_range = source_kind_filter.is_none() || source_kind_filter == Some("branch-range");

    let read_source = |base_ref_rev: Option<&str>| -> Result<(Vec<FileStat>, String, bool), RpcDispatchError> {
        let Some(rev) = base_ref_rev else {
            return Ok((Vec::new(), String::new(), false));
        };
        let mut s_args = base_diff_args.clone();
        s_args.extend(["--raw", "--no-abbrev", "--numstat", "-z", rev]);
        if !path_args.is_empty() {
            s_args.push("--");
            for p in &path_args {
                s_args.push(p.as_str());
            }
        }
        let mut cmd = Command::new("git");
        cmd.args(["-C", &repo_root.to_string_lossy(), "-c", "core.fsmonitor=false"])
            .args(&s_args)
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_OPTIONAL_LOCKS", "0")
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some((k, v)) = env_pair {
            cmd.env(k, v);
        }
        let out = cmd.output().map_err(|e| {
            git_cmd_error(
                "GitVcsDriver.getReviewDiffPreview.stat",
                "git diff",
                raw_cwd,
                &e.to_string(),
            )
        })?;
        let files = if out.status.success() {
            parse_review_numstat_with_meta(&String::from_utf8_lossy(&out.stdout))
        } else {
            return Err(git_cmd_error(
                "GitVcsDriver.getReviewDiffPreview.stat",
                "git diff --numstat",
                raw_cwd,
                String::from_utf8_lossy(&out.stderr).trim(),
            ));
        };

        if metadata_only || files.is_empty() {
            return Ok((files, String::new(), false));
        }

        let mut p_args = base_diff_args.clone();
        p_args.extend(["--patch", rev]);
        if !path_args.is_empty() {
            p_args.push("--");
            for p in &path_args {
                p_args.push(p.as_str());
            }
        }
        let (diff, truncated, code, err) = run_git_diff_bounded(
            "GitVcsDriver.getReviewDiffPreview.patch",
            &repo_root,
            &p_args,
            env_pair,
            patch_limit,
        )?;
        if code != 0 {
            return Err(git_cmd_error(
                "GitVcsDriver.getReviewDiffPreview.patch",
                "git diff --patch",
                raw_cwd,
                err.trim(),
            ));
        }
        Ok((files, diff, truncated))
    };

    let mut sources: Vec<Value> = Vec::new();
    if want_working_tree {
        let (files, diff, truncated) = read_source(Some(&head_or_empty))?;
        let diff_hash = hash_diff(&diff, &files);
        let mut src = json!({
            "id": "working-tree",
            "kind": "working-tree",
            "title": "Uncommitted",
            "baseRef": "HEAD",
            "headRef": Value::Null,
            "diff": diff,
            "files": files.iter().map(FileStat::to_json).collect::<Vec<_>>(),
            "diffHash": diff_hash,
            "truncated": truncated,
        });
        if metadata_only {
            src["patchesDeferred"] = json!(true);
        }
        sources.push(src);
    }

    if want_branch_range {
        let explicit_mb = input
            .get("mergeBase")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if let Some(mb) = explicit_mb {
            if !is_valid_review_rev(mb) {
                return Err(git_cmd_error(
                    "GitVcsDriver.getReviewDiffPreview",
                    "git diff",
                    raw_cwd,
                    &format!("Invalid mergeBase: {mb}"),
                ));
            }
        }
        let current_branch = current_branch_name(&repo_root);
        let default_base = detect_default_branch(&repo_root);
        let base_ref = default_base.as_deref();
        let merge_base = if let Some(mb) = explicit_mb {
            Some(mb.to_string())
        } else if unborn {
            None
        } else {
            base_ref.and_then(|b| resolve_merge_base(&repo_root, b))
        };

        let (files, diff, truncated) = read_source(merge_base.as_deref())?;
        let diff_hash = hash_diff(&diff, &files);
        let title = match base_ref {
            Some(b) => format!("Changes vs {b}"),
            None => "Changes".to_string(),
        };
        let mut src = json!({
            "id": "branch-range",
            "kind": "branch-range",
            "title": title,
            "baseRef": base_ref.map(Value::from).unwrap_or(Value::Null),
            "headRef": current_branch.as_deref().unwrap_or("HEAD"),
            "diff": diff,
            "files": files.iter().map(FileStat::to_json).collect::<Vec<_>>(),
            "diffHash": diff_hash,
            "truncated": truncated,
        });
        if let Some(mb) = &merge_base {
            src["mergeBase"] = json!(mb);
        }
        if metadata_only {
            src["patchesDeferred"] = json!(true);
        }
        sources.push(src);
    }

    drop(temp_guard);

    let mut result = json!({
        "cwd": raw_cwd,
        "generatedAt": now_iso(),
        "sources": sources,
    });
    if tracked_only {
        result["incomplete"] = json!(true);
    }
    Ok(result)
}

fn read_revision_file(
    repo_root: &Path,
    raw_cwd: &str,
    revision: &str,
    rel_path: &str,
) -> Result<String, RpcDispatchError> {
    if rel_path.trim().is_empty() {
        return Ok(String::new());
    }
    let spec = format!("{revision}:{rel_path}");
    let cwd_str = repo_root.to_string_lossy().to_string();
    let out = Command::new("git")
        .args([
            "-C",
            &cwd_str,
            "-c",
            "core.fsmonitor=false",
            "show",
            "--end-of-options",
            &spec,
        ])
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| {
            git_cmd_error(
                "GitVcsDriver.getReviewDiffFileContents",
                "git show",
                raw_cwd,
                &e.to_string(),
            )
        })?;
    if !out.status.success() {
        return Err(git_cmd_error(
            "GitVcsDriver.getReviewDiffFileContents.revision",
            "git show",
            raw_cwd,
            String::from_utf8_lossy(&out.stderr).trim(),
        ));
    }
    if out.stdout.len() > REVIEW_DIFF_FILE_MAX_OUTPUT_BYTES {
        return Err(git_cmd_error(
            "GitVcsDriver.getReviewDiffFileContents.revision",
            "git show",
            raw_cwd,
            &format!("Diff file '{rel_path}' exceeds the 1 MB expansion limit."),
        ));
    }
    if out.stdout.contains(&0) {
        return Err(git_cmd_error(
            "GitVcsDriver.getReviewDiffFileContents",
            "git show",
            raw_cwd,
            &format!("Cannot expand binary file '{rel_path}'."),
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

fn read_working_tree_file(
    repo_root: &Path,
    raw_cwd: &str,
    rel_path: &str,
) -> Result<String, RpcDispatchError> {
    let real_root = normalize_or_canonical(repo_root);
    let candidate = normalize_path_buf(&real_root.join(rel_path));
    if !is_within_root(&candidate, &real_root) {
        return Err(git_cmd_error(
            "GitVcsDriver.getReviewDiffFileContents.workingTree.path.resolve",
            "path.resolve",
            raw_cwd,
            &format!("Diff file '{rel_path}' resolves outside the review workspace."),
        ));
    }
    let real_target = std::fs::canonicalize(&candidate).map_err(|e| {
        git_cmd_error(
            "GitVcsDriver.getReviewDiffFileContents.workingTree.fs.realPath",
            "fs.realPath",
            raw_cwd,
            &format!("Could not resolve diff file '{rel_path}': {e}"),
        )
    })?;
    if !is_within_root(&real_target, &real_root) {
        return Err(git_cmd_error(
            "GitVcsDriver.getReviewDiffFileContents.workingTree.fs.realPath",
            "fs.realPath",
            raw_cwd,
            &format!("Diff file '{rel_path}' resolves outside the review workspace."),
        ));
    }
    let meta = std::fs::metadata(&real_target).map_err(|e| {
        git_cmd_error(
            "GitVcsDriver.getReviewDiffFileContents.workingTree.fs.stat",
            "fs.stat",
            raw_cwd,
            &format!("Could not inspect diff file '{rel_path}': {e}"),
        )
    })?;
    if !meta.is_file() {
        return Err(git_cmd_error(
            "GitVcsDriver.getReviewDiffFileContents.workingTree.fs.stat",
            "fs.stat",
            raw_cwd,
            &format!("Diff path '{rel_path}' is not a file."),
        ));
    }
    if meta.len() > REVIEW_DIFF_FILE_MAX_OUTPUT_BYTES as u64 {
        return Err(git_cmd_error(
            "GitVcsDriver.getReviewDiffFileContents.workingTree.fs.stat",
            "fs.stat",
            raw_cwd,
            &format!("Diff file '{rel_path}' exceeds the 1 MB expansion limit."),
        ));
    }
    let bytes = std::fs::read(&real_target).map_err(|e| {
        git_cmd_error(
            "GitVcsDriver.getReviewDiffFileContents.workingTree.fs.readFile",
            "fs.readFile",
            raw_cwd,
            &format!("Could not read diff file '{rel_path}': {e}"),
        )
    })?;
    if bytes.contains(&0) {
        return Err(git_cmd_error(
            "GitVcsDriver.getReviewDiffFileContents.workingTree.fs.readFile",
            "fs.readFile",
            raw_cwd,
            &format!("Cannot expand binary file '{rel_path}'."),
        ));
    }
    Ok(String::from_utf8_lossy(&bytes).to_string())
}

fn get_diff_file_contents_sync(
    cwd: &Path,
    raw_cwd: &str,
    input: &Value,
) -> Result<Value, RpcDispatchError> {
    let repo_root = resolve_repo_root(cwd).ok_or_else(|| {
        vcs_repo_detection_error(
            "ReviewService.getDiffFileContents",
            raw_cwd,
            "Requested directory is not inside a git repository.",
        )
    })?;

    let source_kind = input
        .get("sourceKind")
        .and_then(Value::as_str)
        .unwrap_or("working-tree");
    let change_type = input.get("changeType").and_then(Value::as_str);
    let new_path = input
        .get("newPath")
        .or_else(|| input.get("path"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let old_path = input
        .get("oldPath")
        .or_else(|| input.get("previousPath"))
        .or_else(|| input.get("path"))
        .and_then(Value::as_str)
        .unwrap_or(new_path);

    let (old_rev, is_commit) = match source_kind {
        "commit" => {
            let sha = input
                .get("commitSha")
                .or_else(|| input.get("headRef"))
                .and_then(Value::as_str)
                .unwrap_or("HEAD");
            let base_ref = input.get("baseRef").and_then(Value::as_str);
            let old_r = if let Some(b) = base_ref {
                b.to_string()
            } else {
                let log_out = run_git(
                    "GitVcsDriver.getReviewDiffFileContents.parent",
                    &repo_root,
                    &["log", "-n", "1", "--format=%P", sha],
                    false,
                )?;
                match log_out.stdout.split_whitespace().next() {
                    Some(p) => p.to_string(),
                    None => read_empty_tree_hash(&repo_root)?,
                }
            };
            (old_r, Some(sha.to_string()))
        }
        "branch-range" => {
            let mb = input
                .get("mergeBase")
                .or_else(|| input.get("baseRef"))
                .and_then(Value::as_str)
                .unwrap_or("HEAD")
                .to_string();
            (mb, None)
        }
        _ => {
            let base_r = input
                .get("baseRef")
                .and_then(Value::as_str)
                .unwrap_or("HEAD")
                .to_string();
            (base_r, None)
        }
    };

    let empty_tree = if change_type != Some("new") {
        None
    } else {
        Some(String::new())
    };
    let old_contents = if let Some(empty) = empty_tree {
        empty
    } else if old_path.is_empty() {
        String::new()
    } else {
        let unborn = old_rev == "HEAD" && is_unborn_head(&repo_root);
        if unborn {
            String::new()
        } else {
            read_revision_file(&repo_root, raw_cwd, &old_rev, old_path)?
        }
    };

    let new_contents = if change_type == Some("deleted") || new_path.is_empty() {
        String::new()
    } else if let Some(sha) = is_commit {
        read_revision_file(&repo_root, raw_cwd, &sha, new_path)?
    } else {
        read_working_tree_file(&repo_root, raw_cwd, new_path)?
    };

    Ok(json!({
        "oldContents": old_contents,
        "newContents": new_contents,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command as StdCommand;

    struct TempDir(PathBuf);
    impl TempDir {
        fn new() -> Self {
            let p = std::env::temp_dir().join(format!("t3rs-rev-{}", uuid::Uuid::new_v4()));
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

    fn git(repo: &Path, args: &[&str]) -> String {
        let out = StdCommand::new("git")
            .args(args)
            .current_dir(repo)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    #[tokio::test]
    async fn review_commits_preview_file_contents_and_workspace_bound() {
        let dir = TempDir::new();
        let repo = dir.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        git(&repo, &["init", "-b", "main"]);
        git(&repo, &["config", "user.email", "t@t.dev"]);
        git(&repo, &["config", "user.name", "Test"]);
        std::fs::write(repo.join("hello.txt"), "v1\n").unwrap();
        git(&repo, &["add", "."]);
        git(&repo, &["commit", "-m", "root commit"]);
        let main_sha = git(&repo, &["rev-parse", "HEAD"]);

        git(&repo, &["checkout", "-b", "feat"]);
        std::fs::write(repo.join("hello.txt"), "v1\nv2\n").unwrap();
        git(&repo, &["add", "."]);
        git(&repo, &["commit", "-m", "feature commit"]);
        let feat_sha = git(&repo, &["rev-parse", "HEAD"]);

        // Working tree edit + untracked file
        std::fs::write(repo.join("hello.txt"), "v1\nv2\nv3\n").unwrap();
        std::fs::write(repo.join("added.txt"), "brand new\n").unwrap();

        let db_dir = dir.path().join("db");
        std::fs::create_dir_all(&db_dir).unwrap();
        let mut cfg = ServerConfig::for_test(&db_dir);
        cfg.cwd = dir.path().to_path_buf();
        let db = Arc::new(Db::open_at(&cfg.db_path).unwrap());
        let review = ReviewManager::new(db, Arc::new(cfg));
        let cwd = repo.to_string_lossy().to_string();

        // 1. Out-of-workspace rejected with VcsRepositoryDetectionError
        let err = review
            .get_diff_preview(&json!({ "cwd": "/etc" }))
            .await
            .unwrap_err();
        match err {
            RpcDispatchError::Fail(v) => assert_eq!(v["_tag"], "VcsRepositoryDetectionError"),
            other => panic!("unexpected err: {other:?}"),
        }

        // 2. Branch commits
        let commits = review
            .get_branch_commits(&json!({ "cwd": cwd, "mergeBase": main_sha }))
            .await
            .unwrap();
        assert_eq!(commits["truncated"], false);
        let list = commits["commits"].as_array().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0]["sha"], feat_sha);
        assert_eq!(list[0]["subject"], "feature commit");

        // 3. Diff preview (working-tree + branch-range including untracked)
        let preview = review
            .get_diff_preview(&json!({ "cwd": cwd }))
            .await
            .unwrap();
        let sources = preview["sources"].as_array().unwrap();
        assert_eq!(sources.len(), 2);
        assert_eq!(sources[0]["kind"], "working-tree");
        let wt_files = sources[0]["files"].as_array().unwrap();
        assert!(wt_files.iter().any(|f| f["path"] == "added.txt" && f["changeType"] == "new"));
        assert!(wt_files.iter().any(|f| f["path"] == "hello.txt" && f["additions"] == 1));
        assert!(sources[0]["diff"].as_str().unwrap().contains("+v3"));
        assert_eq!(sources[1]["kind"], "branch-range");
        assert!(sources[1]["diff"].as_str().unwrap().contains("+v2"));

        // 4. Commit diff preview
        let c_preview = review
            .get_diff_preview(&json!({ "cwd": cwd, "commitSha": feat_sha }))
            .await
            .unwrap();
        assert_eq!(c_preview["sources"][0]["kind"], "commit");
        assert_eq!(c_preview["sources"][0]["commitSubject"], "feature commit");
        assert!(c_preview["sources"][0]["diff"].as_str().unwrap().contains("+v2"));

        // 5. File contents
        let contents = review
            .get_diff_file_contents(&json!({
                "cwd": cwd,
                "sourceKind": "working-tree",
                "newPath": "hello.txt",
                "oldPath": "hello.txt",
                "changeType": "change",
            }))
            .await
            .unwrap();
        assert_eq!(contents["oldContents"], "v1\nv2\n");
        assert_eq!(contents["newContents"], "v1\nv2\nv3\n");

        let new_contents = review
            .get_diff_file_contents(&json!({
                "cwd": cwd,
                "sourceKind": "working-tree",
                "newPath": "added.txt",
                "oldPath": "added.txt",
                "changeType": "new",
            }))
            .await
            .unwrap();
        assert_eq!(new_contents["oldContents"], "");
        assert_eq!(new_contents["newContents"], "brand new\n");
    }
}
