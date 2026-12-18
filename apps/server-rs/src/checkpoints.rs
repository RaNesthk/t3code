//! Checkpoint ref resolution and turn / full-thread diff queries matching
//! `packages/contracts/src/checkpointDiff.ts`,
//! `apps/server/src/checkpointing/{CheckpointDiffQuery,Diffs,Errors}.ts`,
//! and `apps/server/src/orchestration-v2/CheckpointService.ts`.

use std::collections::{HashMap, HashSet};
use std::path::{Component, Path};
use std::process::{Command, Stdio};
use std::sync::Arc;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::db::Db;
use crate::projects::normalize_path_buf;
use crate::review::{collapse_binary_format_patches, CHECKPOINT_DIFF_TRUNCATED_MARKER};
use crate::vcs::run_git;
use crate::ws::RpcDispatchError;

pub const CHECKPOINT_REFS_PREFIX: &str = "refs/t3/orchestration-v2/checkpoints";
pub const CHECKPOINT_DIFF_MAX_OUTPUT_BYTES: usize = 10_000_000;

pub struct CheckpointManager {
    db: Arc<Db>,
}

impl CheckpointManager {
    pub fn new(db: Arc<Db>) -> Arc<Self> {
        Arc::new(Self { db })
    }

    pub async fn get_turn_diff(&self, input: &Value) -> Result<Value, RpcDispatchError> {
        self.compute_diff(input, false)
            .await
            .map_err(|cause| wrap_turn_diff_error("OrchestrationGetTurnDiffError", "Failed to load turn diff", cause))
    }

    pub async fn get_full_thread_diff(&self, input: &Value) -> Result<Value, RpcDispatchError> {
        self.compute_diff(input, true).await.map_err(|cause| {
            wrap_turn_diff_error(
                "OrchestrationGetFullThreadDiffError",
                "Failed to load full thread diff",
                cause,
            )
        })
    }

    async fn compute_diff(&self, input: &Value, full_thread: bool) -> Result<Value, Value> {
        let operation = if full_thread {
            "CheckpointDiffQuery.getFullThreadDiff"
        } else {
            "CheckpointDiffQuery.getTurnDiff"
        };
        let thread_id = input
            .get("threadId")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| json!({ "_tag": "CheckpointThreadNotFoundError", "operation": operation, "threadId": "" }))?
            .to_string();

        let to_turn = input
            .get("toTurnCount")
            .and_then(Value::as_u64)
            .ok_or_else(|| {
                json!({
                    "_tag": "CheckpointDiffResultInvalidError",
                    "operation": operation,
                    "threadId": thread_id,
                })
            })?;
        let from_turn = if full_thread {
            0
        } else {
            input.get("fromTurnCount").and_then(Value::as_u64).unwrap_or(0)
        };
        let ignore_whitespace = input
            .get("ignoreWhitespace")
            .and_then(Value::as_bool)
            .unwrap_or(true);

        if full_thread && to_turn == 0 {
            return Ok(json!({
                "threadId": thread_id,
                "fromTurnCount": 0,
                "toTurnCount": 0,
                "diff": "",
            }));
        }

        let ctx = self.load_context(&thread_id, operation)?;
        tokio::task::spawn_blocking(move || {
            compute_diff_sync(&ctx, &thread_id, from_turn, to_turn, ignore_whitespace, operation)
        })
        .await
        .map_err(|e| json!({ "_tag": "CheckpointDiffResultInvalidError", "operation": operation, "message": e.to_string() }))?
    }

    fn load_context(&self, thread_id: &str, operation: &str) -> Result<CheckpointContext, Value> {
        let maybe_ctx = self
            .db
            .with_conn(|conn| {
                let thread_row = conn.query_row(
                    "SELECT payload_json FROM orchestration_v2_projection_threads WHERE thread_id = ?1 LIMIT 1",
                    [thread_id],
                    |row| row.get::<_, String>(0),
                );
                let thread_payload_str = match thread_row {
                    Ok(s) => s,
                    Err(_) => return Ok(None),
                };
                let thread_payload: Value =
                    serde_json::from_str(&thread_payload_str).unwrap_or(Value::Null);
                let thread_cwd = thread_payload
                    .get("worktreePath")
                    .or_else(|| thread_payload.get("workspacePath"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);

                let mut runs = Vec::new();
                if let Ok(mut stmt) = conn.prepare(
                    "SELECT run_id, ordinal, status FROM orchestration_v2_projection_runs \
                     WHERE thread_id = ?1 ORDER BY ordinal ASC",
                ) {
                    if let Ok(rows) = stmt.query_map([thread_id], |row| {
                        Ok(RunMeta {
                            id: row.get(0)?,
                            ordinal: row.get(1)?,
                            status: row.get(2)?,
                        })
                    }) {
                        for r in rows.flatten() {
                            runs.push(r);
                        }
                    }
                }

                let mut scopes = Vec::new();
                if let Ok(mut stmt) = conn.prepare(
                    "SELECT scope_id, run_id, kind, advances_app_run_count, \
                     json_extract(payload_json, '$.cwd'), \
                     json_extract(payload_json, '$.label'), \
                     json_extract(payload_json, '$.repositoryPath') \
                     FROM orchestration_v2_projection_checkpoint_scopes \
                     WHERE thread_id = ?1 ORDER BY ordinal_within_parent ASC, scope_id ASC",
                ) {
                    if let Ok(rows) = stmt.query_map([thread_id], |row| {
                        Ok(ScopeMeta {
                            id: row.get(0)?,
                            run_id: row.get(1)?,
                            kind: row.get(2)?,
                            advances_app_run_count: row.get::<_, i64>(3)? != 0,
                            cwd: row.get::<_, Option<String>>(4)?.unwrap_or_default(),
                            label: row.get(5)?,
                            repository_path: row.get(6)?,
                        })
                    }) {
                        for s in rows.flatten() {
                            scopes.push(s);
                        }
                    }
                }

                let mut checkpoints = Vec::new();
                if let Ok(mut stmt) = conn.prepare(
                    "SELECT scope_id, run_id, ordinal_within_scope, app_run_ordinal, status, \
                     json_extract(payload_json, '$.ref') \
                     FROM orchestration_v2_projection_checkpoints \
                     WHERE thread_id = ?1 ORDER BY scope_id ASC, ordinal_within_scope ASC",
                ) {
                    if let Ok(rows) = stmt.query_map([thread_id], |row| {
                        Ok(CheckpointMeta {
                            scope_id: row.get(0)?,
                            run_id: row.get(1)?,
                            ordinal_within_scope: row.get(2)?,
                            app_run_ordinal: row.get(3)?,
                            status: row.get(4)?,
                            git_ref: row.get(5)?,
                        })
                    }) {
                        for c in rows.flatten() {
                            checkpoints.push(c);
                        }
                    }
                }

                Ok(Some(CheckpointContext {
                    thread_cwd,
                    runs,
                    scopes,
                    checkpoints,
                }))
            })
            .map_err(|e| {
                json!({
                    "_tag": "ProjectionRepositoryError",
                    "operation": operation,
                    "detail": e,
                })
            })?;

        maybe_ctx.ok_or_else(|| {
            json!({
                "_tag": "CheckpointThreadNotFoundError",
                "operation": operation,
                "threadId": thread_id,
            })
        })
    }
}

/// Exact ref encoding matching `CheckpointService.ts:296-308`:
/// SHA-256 hex lowercase `[..32]` -> UTF-8 ASCII bytes -> base64url no pad.
pub fn checkpoint_ref_for_scope_ordinal(scope_id: &str, ordinal: u64) -> String {
    let mut h = Sha256::new();
    h.update(scope_id.as_bytes());
    let dig = h.finalize();
    let mut hex = String::with_capacity(64);
    for b in dig {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    let scope_key = &hex[..32];
    let encoded = URL_SAFE_NO_PAD.encode(scope_key.as_bytes());
    format!("{CHECKPOINT_REFS_PREFIX}/{encoded}/ordinal/{ordinal}")
}

#[derive(Debug, Clone)]
struct RunMeta {
    id: String,
    ordinal: u64,
    status: String,
}

#[derive(Debug, Clone)]
struct ScopeMeta {
    id: String,
    run_id: Option<String>,
    kind: String,
    advances_app_run_count: bool,
    cwd: String,
    label: Option<String>,
    repository_path: Option<String>,
}

#[derive(Debug, Clone)]
struct CheckpointMeta {
    scope_id: String,
    run_id: Option<String>,
    ordinal_within_scope: u64,
    app_run_ordinal: Option<u64>,
    status: String,
    git_ref: Option<String>,
}

struct CheckpointContext {
    thread_cwd: Option<String>,
    runs: Vec<RunMeta>,
    scopes: Vec<ScopeMeta>,
    checkpoints: Vec<CheckpointMeta>,
}

fn wrap_turn_diff_error(tag: &str, message: &str, cause: Value) -> RpcDispatchError {
    RpcDispatchError::Fail(json!({
        "_tag": tag,
        "message": message,
        "cause": cause,
    }))
}

fn compute_diff_sync(
    ctx: &CheckpointContext,
    thread_id: &str,
    from_turn: u64,
    to_turn: u64,
    ignore_whitespace: bool,
    operation: &str,
) -> Result<Value, Value> {
    if from_turn == to_turn && to_turn == 0 {
        return Ok(json!({
            "threadId": thread_id,
            "fromTurnCount": 0,
            "toTurnCount": 0,
            "diff": "",
        }));
    }

    let rolled_back_runs: HashSet<&str> = ctx
        .runs
        .iter()
        .filter(|r| r.status == "rolled_back")
        .map(|r| r.id.as_str())
        .collect();
    let run_ordinals: HashMap<&str, u64> = ctx
        .runs
        .iter()
        .map(|r| (r.id.as_str(), r.ordinal))
        .collect();
    let scope_by_id: HashMap<&str, &ScopeMeta> =
        ctx.scopes.iter().map(|s| (s.id.as_str(), s)).collect();

    // Active app-level turn checkpoints (exclude rolled back runs and repository-only scopes).
    let active_turn_cps: Vec<&CheckpointMeta> = ctx
        .checkpoints
        .iter()
        .filter(|cp| {
            let Some(app_ord) = cp.app_run_ordinal else {
                return false;
            };
            if app_ord == 0 || cp.status == "error" {
                return false;
            }
            if let Some(rid) = cp.run_id.as_deref() {
                if rolled_back_runs.contains(rid) {
                    return false;
                }
            }
            if let Some(sc) = scope_by_id.get(cp.scope_id.as_str()) {
                if sc.repository_path.is_some() || (!sc.advances_app_run_count && sc.kind == "tool") {
                    return false;
                }
            }
            true
        })
        .collect();

    let available_turn_count = active_turn_cps
        .iter()
        .filter_map(|cp| cp.app_run_ordinal)
        .max()
        .unwrap_or(0);

    if to_turn > available_turn_count || from_turn >= to_turn {
        return Err(json!({
            "_tag": "CheckpointTurnRangeUnavailableError",
            "operation": operation,
            "threadId": thread_id,
            "requestedTurnCount": to_turn,
            "availableTurnCount": available_turn_count,
        }));
    }

    let to_cp = active_turn_cps
        .iter()
        .copied()
        .rfind(|cp| cp.app_run_ordinal == Some(to_turn))
        .ok_or_else(|| {
            json!({
                "_tag": "CheckpointRefUnavailableError",
                "operation": operation,
                "threadId": thread_id,
                "turnCount": to_turn,
                "checkpoint": "to",
            })
        })?;

    let primary_scope = scope_by_id
        .get(to_cp.scope_id.as_str())
        .copied()
        .or_else(|| {
            ctx.scopes
                .iter()
                .find(|s| s.repository_path.is_none() && s.kind != "tool")
        });
    let primary_cwd_str = primary_scope
        .map(|s| s.cwd.as_str())
        .filter(|s| !s.is_empty())
        .or(ctx.thread_cwd.as_deref())
        .ok_or_else(|| {
            json!({
                "_tag": "CheckpointWorkspacePathMissingError",
                "operation": operation,
                "threadId": thread_id,
            })
        })?;
    let primary_cwd = Path::new(primary_cwd_str);

    let to_ref = to_cp
        .git_ref
        .clone()
        .unwrap_or_else(|| checkpoint_ref_for_scope_ordinal(&to_cp.scope_id, to_cp.ordinal_within_scope));

    let from_ref = if from_turn == 0 {
        // Prefer an explicit baseline checkpoint row (run_id IS NULL or ordinal 0) in to_cp's scope,
        // otherwise look up first turn's scope baseline, else synthesized ordinal 0 / HEAD.
        let baseline = ctx
            .checkpoints
            .iter()
            .filter(|cp| {
                cp.scope_id == to_cp.scope_id
                    && cp.run_id.is_none()
                    && cp.ordinal_within_scope < to_cp.ordinal_within_scope
                    && cp.status != "error"
            })
            .max_by_key(|cp| cp.ordinal_within_scope);
        if let Some(b) = baseline {
            b.git_ref.clone().unwrap_or_else(|| {
                checkpoint_ref_for_scope_ordinal(&b.scope_id, b.ordinal_within_scope)
            })
        } else if let Some(first_cp) = active_turn_cps.iter().find(|cp| cp.app_run_ordinal == Some(1)) {
            let first_base = ctx
                .checkpoints
                .iter()
                .filter(|cp| {
                    cp.scope_id == first_cp.scope_id
                        && cp.run_id.is_none()
                        && cp.ordinal_within_scope < first_cp.ordinal_within_scope
                        && cp.status != "error"
                })
                .max_by_key(|cp| cp.ordinal_within_scope);
            if let Some(b) = first_base {
                b.git_ref.clone().unwrap_or_else(|| {
                    checkpoint_ref_for_scope_ordinal(&b.scope_id, b.ordinal_within_scope)
                })
            } else {
                checkpoint_ref_for_scope_ordinal(
                    &first_cp.scope_id,
                    first_cp.ordinal_within_scope.saturating_sub(1),
                )
            }
        } else {
            checkpoint_ref_for_scope_ordinal(
                &to_cp.scope_id,
                to_cp.ordinal_within_scope.saturating_sub(1),
            )
        }
    } else {
        let from_cp = active_turn_cps
            .iter()
            .copied()
            .rfind(|cp| cp.app_run_ordinal == Some(from_turn))
            .ok_or_else(|| {
                json!({
                    "_tag": "CheckpointRefUnavailableError",
                    "operation": operation,
                    "threadId": thread_id,
                    "turnCount": from_turn,
                    "checkpoint": "from",
                })
            })?;
        from_cp.git_ref.clone().unwrap_or_else(|| {
            checkpoint_ref_for_scope_ordinal(&from_cp.scope_id, from_cp.ordinal_within_scope)
        })
    };

    // Determine additional tracked repository scopes that were present in this turn range.
    let to_run_ord = to_cp
        .run_id
        .as_deref()
        .and_then(|rid| run_ordinals.get(rid).copied())
        .unwrap_or(to_turn);
    let from_run_ord = if from_turn == 0 {
        0
    } else {
        active_turn_cps
            .iter()
            .find(|cp| cp.app_run_ordinal == Some(from_turn))
            .and_then(|cp| cp.run_id.as_deref())
            .and_then(|rid| run_ordinals.get(rid).copied())
            .unwrap_or(from_turn)
    };

    let mut repo_exclude_paths: Vec<String> = Vec::new();
    let mut repo_comparisons: Vec<(&ScopeMeta, String, String)> = Vec::new();
    for scope in &ctx.scopes {
        if scope.repository_path.is_none() || scope.cwd.is_empty() {
            continue;
        }
        let scope_cps: Vec<&CheckpointMeta> = ctx
            .checkpoints
            .iter()
            .filter(|cp| cp.scope_id == scope.id && cp.status != "error")
            .collect();
        if scope_cps.is_empty() {
            continue;
        }

        // Check if scope had any baseline/activity by to_run_ord
        let cps_up_to_end: Vec<&CheckpointMeta> = scope_cps
            .iter()
            .copied()
            .filter(|cp| {
                let ord = cp
                    .run_id
                    .as_deref()
                    .and_then(|rid| run_ordinals.get(rid).copied())
                    .or_else(|| {
                        cp.run_id
                            .is_none()
                            .then_some(scope.run_id.as_deref().and_then(|rid| run_ordinals.get(rid).copied()).unwrap_or(0))
                    });
                match cp.run_id.as_deref() {
                    Some(rid) => {
                        !rolled_back_runs.contains(rid)
                            && run_ordinals.get(rid).is_some_and(|&o| o <= to_run_ord)
                    }
                    None => ord.is_some_and(|o| o <= to_run_ord) || cp.ordinal_within_scope == 0,
                }
            })
            .collect();

        if let Some(end_cp) = cps_up_to_end
            .iter()
            .copied()
            .filter(|cp| {
                cp.run_id.as_deref().is_some_and(|rid| {
                    run_ordinals
                        .get(rid)
                        .is_some_and(|&o| o > from_run_ord && o <= to_run_ord)
                })
            })
            .max_by_key(|cp| cp.ordinal_within_scope)
        {
            let start_cp = cps_up_to_end
                .iter()
                .copied()
                .filter(|cp| {
                    cp.ordinal_within_scope < end_cp.ordinal_within_scope
                        && match cp.run_id.as_deref() {
                            None => true,
                            Some(rid) => run_ordinals
                                .get(rid)
                                .is_some_and(|&o| o <= from_run_ord),
                        }
                })
                .max_by_key(|cp| cp.ordinal_within_scope);

            if let Some(sc_from) = start_cp {
                let rel = relative_posix(primary_cwd, Path::new(&scope.cwd));
                if !rel.is_empty() && !rel.starts_with("../") && rel != ".." {
                    repo_exclude_paths.push(rel);
                }
                let f_ref = sc_from.git_ref.clone().unwrap_or_else(|| {
                    checkpoint_ref_for_scope_ordinal(&sc_from.scope_id, sc_from.ordinal_within_scope)
                });
                let t_ref = end_cp.git_ref.clone().unwrap_or_else(|| {
                    checkpoint_ref_for_scope_ordinal(&end_cp.scope_id, end_cp.ordinal_within_scope)
                });
                repo_comparisons.push((scope, f_ref, t_ref));
            }
        }
    }

    let resolved_from = resolve_commit_or_head(primary_cwd, &from_ref, operation).map_err(|_| {
        json!({
            "_tag": "CheckpointRefUnavailableError",
            "operation": operation,
            "threadId": thread_id,
            "turnCount": from_turn,
            "checkpoint": "from",
        })
    })?;

    let diff = diff_checkpoints_patch(
        primary_cwd,
        &resolved_from,
        &to_ref,
        ignore_whitespace,
        &repo_exclude_paths,
        CHECKPOINT_DIFF_MAX_OUTPUT_BYTES,
        operation,
    )?;

    let mut remaining_bytes = CHECKPOINT_DIFF_MAX_OUTPUT_BYTES.saturating_sub(diff.len());
    let mut repositories = Vec::new();
    for (scope, f_ref, t_ref) in repo_comparisons {
        let sc_cwd = Path::new(&scope.cwd);
        if !sc_cwd.is_dir() {
            continue;
        }
        let Ok(patch) = diff_checkpoints_patch(
            sc_cwd,
            &f_ref,
            &t_ref,
            ignore_whitespace,
            &[],
            remaining_bytes,
            operation,
        ) else {
            continue;
        };
        if patch.is_empty() {
            continue;
        }
        remaining_bytes = remaining_bytes.saturating_sub(patch.len());
        let name = scope
            .label
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| {
                Path::new(&scope.cwd)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("repository")
                    .to_string()
            });
        repositories.push(json!({
            "name": name,
            "repositoryPath": scope.repository_path.as_deref().unwrap_or(&scope.cwd),
            "relativePath": relative_posix(primary_cwd, sc_cwd),
            "diff": patch,
        }));
    }

    let mut out = json!({
        "threadId": thread_id,
        "fromTurnCount": from_turn,
        "toTurnCount": to_turn,
        "diff": diff,
    });
    if !repositories.is_empty() {
        out["repositories"] = Value::Array(repositories);
    }
    Ok(out)
}

fn resolve_commit_or_head(cwd: &Path, ref_name: &str, operation: &str) -> Result<String, Value> {
    let spec = format!("{ref_name}^{{commit}}");
    if let Ok(out) = run_git(operation, cwd, &["rev-parse", "--verify", &spec], true) {
        if out.exit_code == 0 {
            let trimmed = out.stdout.trim();
            if !trimmed.is_empty() {
                return Ok(trimmed.to_string());
            }
        }
    }
    if let Ok(out) = run_git(operation, cwd, &["rev-parse", "--verify", "HEAD^{commit}"], true) {
        if out.exit_code == 0 {
            let trimmed = out.stdout.trim();
            if !trimmed.is_empty() {
                return Ok(trimmed.to_string());
            }
        }
    }
    Err(json!({
        "_tag": "VcsProcessExitError",
        "operation": operation,
        "command": "git rev-parse",
        "cwd": cwd.to_string_lossy(),
        "exitCode": 1,
        "detail": "Checkpoint ref is unavailable for diff operation.",
    }))
}

fn diff_checkpoints_patch(
    cwd: &Path,
    from_rev: &str,
    to_rev: &str,
    ignore_whitespace: bool,
    exclude_paths: &[String],
    max_bytes: usize,
    operation: &str,
) -> Result<String, Value> {
    if max_bytes == 0 {
        return Ok(String::new());
    }

    let cwd_str = cwd.to_string_lossy().to_string();
    let from_spec = format!("{from_rev}^{{commit}}");
    let to_spec = format!("{to_rev}^{{commit}}");
    let mut args: Vec<String> = vec![
        "-C".into(),
        cwd_str.clone(),
        "-c".into(),
        "core.fsmonitor=false".into(),
        "-c".into(),
        "diff.relative=false".into(),
        "-c".into(),
        "diff.suppressBlankEmpty=false".into(),
        "diff".into(),
        "--patch".into(),
        "--no-color".into(),
        "--no-ext-diff".into(),
        "--no-textconv".into(),
        "--submodule=short".into(),
        "--src-prefix=a/".into(),
        "--dst-prefix=b/".into(),
    ];
    if ignore_whitespace {
        args.push("--ignore-all-space".into());
    }
    args.push(from_spec);
    args.push(to_spec);
    if !exclude_paths.is_empty() {
        args.push("--".into());
        args.push(":(top)".into());
        for p in exclude_paths {
            args.push(format!(":(exclude,literal){p}"));
        }
    }

    let out = Command::new("git")
        .args(&args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| {
            json!({
                "_tag": "VcsProcessSpawnError",
                "operation": operation,
                "command": "git diff",
                "cwd": cwd_str,
                "cause": e.to_string(),
            })
        })?;

    if !out.status.success() {
        return Err(json!({
            "_tag": "VcsProcessExitError",
            "operation": operation,
            "command": "git diff",
            "cwd": cwd_str,
            "exitCode": out.status.code().unwrap_or(1),
            "detail": String::from_utf8_lossy(&out.stderr).trim().to_string(),
        }));
    }

    let raw = &out.stdout;
    let text = if raw.len() > max_bytes {
        let mut end = max_bytes.saturating_sub(CHECKPOINT_DIFF_TRUNCATED_MARKER.len());
        while end > 0 && (raw[end] & 0b1100_0000) == 0b1000_0000 {
            end -= 1;
        }
        format!(
            "{}{}",
            String::from_utf8_lossy(&raw[..end]),
            CHECKPOINT_DIFF_TRUNCATED_MARKER
        )
    } else {
        String::from_utf8_lossy(raw).to_string()
    };

    Ok(collapse_binary_format_patches(&text))
}

fn relative_posix(base: &Path, target: &Path) -> String {
    let b = normalize_path_buf(base);
    let t = normalize_path_buf(target);
    let b_comps: Vec<Component<'_>> = b.components().collect();
    let t_comps: Vec<Component<'_>> = t.components().collect();
    let mut common = 0usize;
    while common < b_comps.len() && common < t_comps.len() && b_comps[common] == t_comps[common] {
        common += 1;
    }
    let mut parts: Vec<String> = Vec::new();
    for _ in common..b_comps.len() {
        parts.push("..".into());
    }
    for comp in &t_comps[common..] {
        parts.push(comp.as_os_str().to_string_lossy().to_string());
    }
    parts.join("/")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ServerConfig;
    use std::path::PathBuf;
    use std::process::Command as StdCommand;

    struct TempDir(PathBuf);
    impl TempDir {
        fn new() -> Self {
            let p = std::env::temp_dir().join(format!("t3rs-ckpt-{}", uuid::Uuid::new_v4()));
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

    #[test]
    fn checkpoint_ref_matches_node_encoding() {
        // CheckpointService.ts encodes the first 32 ASCII hex chars (not raw bytes) with URL-safe base64 no-pad.
        let r = checkpoint_ref_for_scope_ordinal("scope:test", 1);
        assert!(r.starts_with("refs/t3/orchestration-v2/checkpoints/"));
        assert!(r.ends_with("/ordinal/1"));
        let encoded_part = r
            .strip_prefix("refs/t3/orchestration-v2/checkpoints/")
            .unwrap()
            .strip_suffix("/ordinal/1")
            .unwrap();
        // 32 ASCII bytes base64url no-pad = 43 characters.
        assert_eq!(encoded_part.len(), 43);
        let decoded = URL_SAFE_NO_PAD.decode(encoded_part).unwrap();
        assert_eq!(decoded.len(), 32);
        assert!(decoded.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
    }

    #[tokio::test]
    async fn turn_and_full_thread_diff_queries_checkpoints_and_missing_thread() {
        let dir = TempDir::new();
        let repo = dir.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        git(&repo, &["init", "-b", "main"]);
        git(&repo, &["config", "user.email", "t@t.dev"]);
        git(&repo, &["config", "user.name", "Test"]);
        std::fs::write(repo.join("file.txt"), "base\n").unwrap();
        git(&repo, &["add", "."]);
        git(&repo, &["commit", "-m", "base"]);
        let c0 = git(&repo, &["rev-parse", "HEAD"]);

        let scope_id = "scope-1";
        let ref0 = checkpoint_ref_for_scope_ordinal(scope_id, 0);
        let ref1 = checkpoint_ref_for_scope_ordinal(scope_id, 1);
        let ref2 = checkpoint_ref_for_scope_ordinal(scope_id, 2);

        git(&repo, &["update-ref", &ref0, &c0]);
        std::fs::write(repo.join("file.txt"), "base\nturn1\n").unwrap();
        git(&repo, &["add", "."]);
        git(&repo, &["commit", "-m", "turn1"]);
        let c1 = git(&repo, &["rev-parse", "HEAD"]);
        git(&repo, &["update-ref", &ref1, &c1]);

        std::fs::write(repo.join("file.txt"), "base\nturn1\nturn2\n").unwrap();
        git(&repo, &["add", "."]);
        git(&repo, &["commit", "-m", "turn2"]);
        let c2 = git(&repo, &["rev-parse", "HEAD"]);
        git(&repo, &["update-ref", &ref2, &c2]);

        let db_dir = dir.path().join("db");
        std::fs::create_dir_all(&db_dir).unwrap();
        let cfg = ServerConfig::for_test(&db_dir);
        let db = Arc::new(Db::open_at(&cfg.db_path).unwrap());

        let cwd = repo.to_string_lossy().to_string();
        db.with_conn(|conn| {
            conn.execute(
                "INSERT INTO orchestration_v2_projection_threads \
                 (thread_id, project_id, title, default_provider, runtime_mode, interaction_mode, created_at, updated_at, payload_json) \
                 VALUES ('t1', 'p1', 'Thread 1', 'codex', 'full-access', 'default', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', ?1)",
                [json!({ "worktreePath": cwd }).to_string()],
            )?;
            conn.execute(
                "INSERT INTO orchestration_v2_projection_runs (run_id, thread_id, ordinal, provider, status, requested_at, payload_json) \
                 VALUES ('r1', 't1', 1, 'codex', 'completed', '2026-01-01T00:00:00Z', '{}'), \
                        ('r2', 't1', 2, 'codex', 'completed', '2026-01-01T00:01:00Z', '{}')",
                [],
            )?;
            conn.execute(
                "INSERT INTO orchestration_v2_projection_checkpoint_scopes \
                 (scope_id, thread_id, run_id, node_id, kind, ordinal_within_parent, advances_app_run_count, created_at, payload_json) \
                 VALUES ('scope-1', 't1', 'r1', 'n1', 'workspace', 0, 1, '2026-01-01T00:00:00Z', ?1)",
                [json!({ "cwd": cwd }).to_string()],
            )?;
            conn.execute(
                "INSERT INTO orchestration_v2_projection_checkpoints \
                 (checkpoint_id, thread_id, scope_id, run_id, node_id, ordinal_within_scope, app_run_ordinal, status, captured_at, payload_json) \
                 VALUES ('cp0', 't1', 'scope-1', NULL, 'n0', 0, NULL, 'ready', '2026-01-01T00:00:00Z', ?1), \
                        ('cp1', 't1', 'scope-1', 'r1', 'n1', 1, 1, 'ready', '2026-01-01T00:00:00Z', ?2), \
                        ('cp2', 't1', 'scope-1', 'r2', 'n2', 2, 2, 'ready', '2026-01-01T00:01:00Z', ?3)",
                [
                    json!({ "ref": ref0 }).to_string(),
                    json!({ "ref": ref1 }).to_string(),
                    json!({ "ref": ref2 }).to_string(),
                ],
            )?;
            Ok(())
        })
        .unwrap();

        let mgr = CheckpointManager::new(db);

        // Turn 1 -> 2 diff
        let turn_diff = mgr
            .get_turn_diff(&json!({ "threadId": "t1", "fromTurnCount": 1, "toTurnCount": 2 }))
            .await
            .unwrap();
        assert_eq!(turn_diff["fromTurnCount"], 1);
        assert_eq!(turn_diff["toTurnCount"], 2);
        let td = turn_diff["diff"].as_str().unwrap();
        assert!(td.contains("+turn2"));
        assert!(!td.contains("+turn1"));

        // Full thread diff 0 -> 2
        let full_diff = mgr
            .get_full_thread_diff(&json!({ "threadId": "t1", "toTurnCount": 2 }))
            .await
            .unwrap();
        let fd = full_diff["diff"].as_str().unwrap();
        assert!(fd.contains("+turn1"));
        assert!(fd.contains("+turn2"));

        // Zero turn diff
        let zero_diff = mgr
            .get_full_thread_diff(&json!({ "threadId": "t1", "toTurnCount": 0 }))
            .await
            .unwrap();
        assert_eq!(zero_diff["diff"], "");

        // Unknown thread error
        let err = mgr
            .get_turn_diff(&json!({ "threadId": "missing", "fromTurnCount": 0, "toTurnCount": 1 }))
            .await
            .unwrap_err();
        match err {
            RpcDispatchError::Fail(v) => {
                assert_eq!(v["_tag"], "OrchestrationGetTurnDiffError");
                assert_eq!(v["cause"]["_tag"], "CheckpointThreadNotFoundError");
            }
            other => panic!("unexpected err: {other:?}"),
        }
    }
}
