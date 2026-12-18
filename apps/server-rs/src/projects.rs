//! Project persistence, validation, enrichment, scratch/new project creation,
//! thread workspace promotion/moves, and HTTP handlers matching
//! `apps/server/src/project/{ProjectService,ProjectCommands,ManagedProjectFolders,ThreadWorkspaceService,ProjectEnrichmentService,http}.ts`.

use std::collections::{HashMap, HashSet};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;

use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::Response;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use tokio::sync::{broadcast, Mutex};
use uuid::Uuid;

use crate::assets::AssetManager;
use crate::config::ServerConfig;
use crate::db::{now_iso, Db};
use crate::http::{
    http_internal_error, http_request_invalid, http_scope_required, json_response,
    require_http_auth, AppState,
};
use crate::project_clone::ProjectCloneManager;
use crate::settings::SettingsManager;
use crate::ws::RpcDispatchError;

const PROJECT_TRACKED_FOLDERS_MAX: usize = 128;
const MAX_SCRIPT_ID_LENGTH: usize = 64;
const FOLDER_NAME_MAX: usize = 128;

const FAVICON_CANDIDATES: &[&str] = &[
    "favicon.svg",
    "favicon.ico",
    "favicon.png",
    "public/favicon.svg",
    "public/favicon.ico",
    "public/favicon.png",
    "web/public/favicon.svg",
    "web/public/favicon.ico",
    "web/public/favicon.png",
    "app/favicon.ico",
    "app/favicon.png",
    "app/icon.svg",
    "app/icon.png",
    "app/icon.ico",
    "src/favicon.ico",
    "src/favicon.svg",
    "src/app/favicon.ico",
    "src/app/icon.svg",
    "src/app/icon.png",
    "assets/icon.svg",
    "assets/icon.png",
    "assets/logo.svg",
    "assets/logo.png",
    ".idea/icon.svg",
    "Resources/AppIcon.icns",
    "AppIcon.icns",
];

const FALLBACK_FAVICON_CANDIDATES: &[&str] = &[
    "web/favicon.png",
    "static/favicon.svg",
    "static/favicon.ico",
    "static/favicon.png",
    "src/lib/assets/favicon.svg",
];

const ICON_SOURCE_FILES: &[&str] = &[
    "index.html",
    "public/index.html",
    "app/routes/__root.tsx",
    "src/routes/__root.tsx",
    "app/root.tsx",
    "src/root.tsx",
    "src/index.html",
    "web/index.html",
];

#[derive(Debug, Clone)]
pub struct ProjectRow {
    pub project_id: String,
    pub title: String,
    pub has_custom_title: bool,
    pub workspace_root: String,
    pub default_model_selection: Option<Value>,
    pub default_thread_env_mode: Option<String>,
    pub auto_pull: bool,
    pub favicon_path: Option<String>,
    pub project_icon: Option<Value>,
    pub scripts: Vec<Value>,
    pub tracked_folders: Vec<Value>,
    pub pinned_at: Option<String>,
    pub archived_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    pub deleted_at: Option<String>,
}

#[derive(Debug, Clone)]
pub enum ProjectServiceError {
    NotFound(String),
    Conflict {
        workspace_root: String,
        conflicting_project_id: String,
    },
    NotEmpty(String),
    Invalid {
        detail: String,
    },
    Operation(String),
}

impl From<rusqlite::Error> for ProjectServiceError {
    fn from(err: rusqlite::Error) -> Self {
        Self::Operation(err.to_string())
    }
}

impl ProjectServiceError {
    pub fn detail(&self) -> String {
        match self {
            Self::NotFound(id) => format!("Project {id} was not found."),
            Self::Conflict {
                workspace_root,
                conflicting_project_id,
                ..
            } => format!(
                "Active project '{conflicting_project_id}' already exists for workspace root '{workspace_root}'."
            ),
            Self::NotEmpty(id) => format!("Project {id} still has active threads."),
            Self::Invalid { detail, .. } => detail.clone(),
            Self::Operation(msg) => msg.clone(),
        }
    }

    pub fn into_mutation_rpc_error(self, command_id: &str) -> RpcDispatchError {
        let message = match &self {
            Self::NotEmpty(_) | Self::Invalid { .. } => self.detail(),
            _ => "Failed to mutate project.".to_string(),
        };
        RpcDispatchError::Fail(json!({
            "_tag": "ProjectMutationError",
            "commandId": command_id,
            "message": message,
        }))
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "_tag")]
enum ProjectCommandRejection {
    ProjectCommandInvariantError {
        #[serde(rename = "commandType")]
        command_type: String,
        detail: String,
    },
    ProjectCommandMissingProjectError {
        #[serde(rename = "commandType")]
        command_type: String,
        #[serde(rename = "projectId")]
        project_id: String,
    },
    ProjectWorkspaceConflictError {
        #[serde(rename = "workspaceRoot")]
        workspace_root: String,
        #[serde(rename = "conflictingProjectId")]
        conflicting_project_id: String,
    },
}

#[derive(Debug, Clone)]
struct CachedEnrichment {
    repository_identity: Option<Value>,
    favicon_path: Option<String>,
}

pub struct ProjectManager {
    db: Arc<Db>,
    config: Arc<ServerConfig>,
    assets: Arc<AssetManager>,
    settings: Arc<SettingsManager>,
    events_tx: broadcast::Sender<Value>,
    op_lock: Mutex<()>,
    enrichment_cache: Mutex<HashMap<String, CachedEnrichment>>,
}

impl ProjectManager {
    pub fn new(
        db: Arc<Db>,
        config: Arc<ServerConfig>,
        assets: Arc<AssetManager>,
        settings: Arc<SettingsManager>,
    ) -> Arc<Self> {
        let (events_tx, _) = broadcast::channel(512);
        Arc::new(Self {
            db,
            config,
            assets,
            settings,
            events_tx,
            op_lock: Mutex::new(()),
            enrichment_cache: Mutex::new(HashMap::new()),
        })
    }

    pub fn subscribe_events(&self) -> broadcast::Receiver<Value> {
        self.events_tx.subscribe()
    }

    pub async fn get_by_workspace_root(
        &self,
        workspace_root: &str,
        include_deleted: bool,
    ) -> Result<Option<Value>, String> {
        let normalized = normalize_path_string(workspace_root);
        let rows = self
            .db
            .with_conn(|conn| list_project_rows_sync(conn, include_deleted))?;
        let found = rows
            .into_iter()
            .find(|r| r.workspace_root == normalized || r.workspace_root == workspace_root);
        match found {
            None => Ok(None),
            Some(r) => Ok(Some(self.hydrate_row(&r).await)),
        }
    }

    pub async fn snapshot(&self) -> Result<Value, String> {
        let rows = self.db.with_conn(|conn| list_project_rows_sync(conn, false))?;
        let mut projects = Vec::with_capacity(rows.len());
        for row in rows {
            projects.push(self.hydrate_row(&row).await);
        }
        Ok(json!({
            "projects": projects,
            "updatedAt": now_iso(),
        }))
    }

    pub async fn list_shells(&self) -> Result<Vec<Value>, String> {
        let rows = self.db.with_conn(|conn| list_project_rows_sync(conn, false))?;
        let mut shells = Vec::with_capacity(rows.len());
        for row in rows {
            let enrichment = if row.deleted_at.is_none() {
                self.get_enrichment(&row.workspace_root, row.favicon_path.as_deref())
                    .await
            } else {
                None
            };
            shells.push(to_project_shell(&row, enrichment.as_ref()));
        }
        Ok(shells)
    }

    pub async fn mutate(&self, input: &Value) -> Result<Value, ProjectServiceError> {
        let _guard = self.op_lock.lock().await;
        self.mutate_locked(input).await
    }

    pub async fn mutate_with_clone(
        &self,
        clones: &ProjectCloneManager,
        input: &Value,
    ) -> Result<Value, ProjectServiceError> {
        let is_delete = input.get("type").and_then(Value::as_str) == Some("project.delete");
        let project_id = input
            .get("projectId")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let res = self.mutate(input).await?;
        if is_delete && !project_id.is_empty() {
            clones.discard(&project_id).await;
        }
        Ok(res)
    }

    async fn mutate_locked(&self, input: &Value) -> Result<Value, ProjectServiceError> {
        let mutation_type = input
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("");
        let command_id = input
            .get("commandId")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ProjectServiceError::Operation("Missing commandId".to_string()))?
            .to_string();
        let project_id = input
            .get("projectId")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ProjectServiceError::Operation("Missing projectId".to_string()))?
            .to_string();

        let expected_receipt_cmd_type = match mutation_type {
            "project.create" => "project.create",
            "project.update" => "project.meta.update",
            "project.delete" => "project.delete",
            other => {
                return Err(ProjectServiceError::Invalid {
                    detail: format!("Unknown project mutation type: {other}"),
                });
            }
        };

        // Check existing receipt first so retries bypass transient folder/thread preconditions
        if let Some(existing_receipt) = self
            .db
            .with_conn(|conn| read_command_receipt_sync(conn, &command_id))
            .map_err(ProjectServiceError::Operation)?
        {
            if existing_receipt.aggregate_id != project_id
                || existing_receipt.command_type != expected_receipt_cmd_type
            {
                return Err(ProjectServiceError::Operation(format!(
                    "Command {command_id} was already used by {} for {}.",
                    existing_receipt.command_type, existing_receipt.aggregate_id
                )));
            }
            if existing_receipt.status == "accepted" {
                let row = self
                    .db
                    .with_conn(|conn| read_project_row_sync(conn, &project_id, true))
                    .map_err(ProjectServiceError::Operation)?
                    .ok_or_else(|| {
                        ProjectServiceError::Operation(
                            "The accepted project command did not produce a project row."
                                .to_string(),
                        )
                    })?;
                return Ok(self.hydrate_row(&row).await);
            }
            return Err(decode_rejection_error(
                &project_id,
                existing_receipt.error.as_deref(),
            ));
        }

        match mutation_type {
            "project.create" => {
                let title = input
                    .get("title")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| ProjectServiceError::Invalid {
                        detail: "Project title is required.".to_string(),
                    })?
                    .to_string();
                let raw_root = input
                    .get("workspaceRoot")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| ProjectServiceError::Invalid {
                        detail: "Project workspaceRoot is required.".to_string(),
                    })?;
                let create_if_missing = input
                    .get("createWorkspaceRootIfMissing")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let workspace_root =
                    self.validate_workspace_root(&project_id, raw_root, create_if_missing)?;
                let scripts: Vec<Value> = input
                    .get("scripts")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let raw_tracked: Vec<Value> = input
                    .get("trackedFolders")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let tracked_folders = normalize_tracked_folders(
                    &project_id,
                    &workspace_root,
                    &raw_tracked,
                    &[],
                )?;
                let default_model_selection = input.get("defaultModelSelection").and_then(|v| {
                    if v.is_null() {
                        None
                    } else {
                        Some(v.clone())
                    }
                });

                let input_scripts_present = input.get("scripts").is_some();
                let input_model_present = input.get("defaultModelSelection").is_some();

                let (committed_row, emitted_event, rejected_err) = self
                    .db
                    .with_tx_err::<_, _, ProjectServiceError>(|tx| {
                        // Re-check receipt inside transaction
                        if let Some(rcpt) = read_command_receipt_sync(tx, &command_id)
                            .map_err(|e| ProjectServiceError::Operation(e.to_string()))?
                        {
                            if rcpt.status == "accepted" {
                                let r = read_project_row_sync(tx, &project_id, true)
                                    .map_err(|e| ProjectServiceError::Operation(e.to_string()))?
                                    .ok_or_else(|| {
                                        ProjectServiceError::Operation("Missing project row".into())
                                    })?;
                                return Ok((Some(r), None, None));
                            }
                            return Ok((
                                None,
                                None,
                                Some(decode_rejection_error(&project_id, rcpt.error.as_deref())),
                            ));
                        }

                        let existing = read_project_row_sync(tx, &project_id, true)
                            .map_err(|e| ProjectServiceError::Operation(e.to_string()))?;
                        let now = now_iso();
                        if existing.is_some() {
                            let rej = ProjectCommandRejection::ProjectCommandInvariantError {
                                command_type: "project.create".into(),
                                detail: format!(
                                    "Project '{project_id}' already exists and cannot be created twice."
                                ),
                            };
                            insert_command_receipt_sync(
                                tx,
                                &command_id,
                                "project",
                                &project_id,
                                "project.create",
                                &now,
                                0,
                                "rejected",
                                Some(&serde_json::to_string(&rej).unwrap_or_default()),
                            )?;
                            return Ok((
                                None,
                                None,
                                Some(ProjectServiceError::Invalid {
                                    detail: match rej {
                                        ProjectCommandRejection::ProjectCommandInvariantError {
                                            detail,
                                            ..
                                        } => detail,
                                        _ => String::new(),
                                    },
                                }),
                            ));
                        }

                        if let Some(invalid_detail) = validate_script_ids(&scripts, &HashSet::new())
                        {
                            let rej = ProjectCommandRejection::ProjectCommandInvariantError {
                                command_type: "project.create".into(),
                                detail: invalid_detail.clone(),
                            };
                            insert_command_receipt_sync(
                                tx,
                                &command_id,
                                "project",
                                &project_id,
                                "project.create",
                                &now,
                                0,
                                "rejected",
                                Some(&serde_json::to_string(&rej).unwrap_or_default()),
                            )?;
                            return Ok((
                                None,
                                None,
                                Some(ProjectServiceError::Invalid {
                                    detail: invalid_detail,
                                }),
                            ));
                        }

                        if let Some(owner) = find_active_by_workspace_root_sync(tx, &workspace_root)
                            .map_err(|e| ProjectServiceError::Operation(e.to_string()))?
                        {
                            if owner.project_id != project_id {
                                let rej = ProjectCommandRejection::ProjectWorkspaceConflictError {
                                    workspace_root: workspace_root.clone(),
                                    conflicting_project_id: owner.project_id.clone(),
                                };
                                insert_command_receipt_sync(
                                    tx,
                                    &command_id,
                                    "project",
                                    &project_id,
                                    "project.create",
                                    &now,
                                    0,
                                    "rejected",
                                    Some(&serde_json::to_string(&rej).unwrap_or_default()),
                                )?;
                                return Ok((
                                    None,
                                    None,
                                    Some(ProjectServiceError::Conflict {
                                        workspace_root: workspace_root.clone(),
                                        conflicting_project_id: owner.project_id,
                                    }),
                                ));
                            }
                        }

                        let mut payload = json!({
                            "projectId": project_id,
                            "title": title,
                            "workspaceRoot": workspace_root,
                            "defaultModelSelection": default_model_selection,
                            "faviconPath": Value::Null,
                            "projectIcon": Value::Null,
                            "scripts": scripts,
                            "createdAt": now,
                            "updatedAt": now,
                        });
                        if !tracked_folders.is_empty() {
                            payload
                                .as_object_mut()
                                .unwrap()
                                .insert("trackedFolders".into(), json!(tracked_folders));
                        }

                        let (seq, ev) = append_project_event_sync(
                            tx,
                            &project_id,
                            "project.created",
                            &now,
                            &command_id,
                            &payload,
                        )?;
                        let row = ProjectRow {
                            project_id: project_id.clone(),
                            title: title.clone(),
                            has_custom_title: false,
                            workspace_root: workspace_root.clone(),
                            default_model_selection: default_model_selection.clone(),
                            default_thread_env_mode: None,
                            auto_pull: false,
                            favicon_path: None,
                            project_icon: None,
                            scripts: scripts.clone(),
                            tracked_folders: tracked_folders.clone(),
                            pinned_at: None,
                            archived_at: None,
                            created_at: now.clone(),
                            updated_at: now.clone(),
                            deleted_at: None,
                        };
                        upsert_project_row_sync(tx, &row)?;
                        insert_command_receipt_sync(
                            tx,
                            &command_id,
                            "project",
                            &project_id,
                            "project.create",
                            &now,
                            seq,
                            "accepted",
                            None,
                        )?;
                        Ok((Some(row), Some(ev), None))
                    })?;

                if let Some(err) = rejected_err {
                    return Err(err);
                }
                if input_scripts_present || input_model_present {
                    self.save_project_settings_best_effort(&project_id, input)
                        .await;
                }
                if let Some(ev) = emitted_event {
                    self.invalidate_enrichment(&[&workspace_root]).await;
                    let _ = self.events_tx.send(ev);
                }
                let row = committed_row.ok_or_else(|| {
                    ProjectServiceError::Operation("Missing project row after create".into())
                })?;
                Ok(self.hydrate_row(&row).await)
            }

            "project.update" => {
                let existing = self
                    .db
                    .with_conn(|conn| read_project_row_sync(conn, &project_id, false))
                    .map_err(ProjectServiceError::Operation)?
                    .ok_or_else(|| ProjectServiceError::NotFound(project_id.clone()))?;
                let previous_root = existing.workspace_root.clone();
                let workspace_root = match input.get("workspaceRoot").and_then(Value::as_str) {
                    Some(raw) => {
                        let trimmed = raw.trim();
                        if trimmed.is_empty() {
                            return Err(ProjectServiceError::Invalid {
                                detail: "Project workspaceRoot cannot be empty.".into(),
                            });
                        }
                        if trimmed != previous_root {
                            self.validate_workspace_root(&project_id, trimmed, false)?
                        } else {
                            previous_root.clone()
                        }
                    }
                    None => previous_root.clone(),
                };

                let new_title = input
                    .get("title")
                    .and_then(Value::as_str)
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                let new_scripts = input
                    .get("scripts")
                    .and_then(Value::as_array)
                    .cloned();
                let has_default_model = input.get("defaultModelSelection").is_some();
                let new_default_model = input
                    .get("defaultModelSelection")
                    .map(|v| if v.is_null() { None } else { Some(v.clone()) });
                let new_auto_pull = input.get("autoPull").and_then(Value::as_bool);
                let has_project_icon = input.get("projectIcon").is_some();
                let new_project_icon = input
                    .get("projectIcon")
                    .map(|v| if v.is_null() { None } else { Some(v.clone()) });
                let has_favicon_path = input.get("faviconPath").is_some();
                let new_favicon_path = input
                    .get("faviconPath")
                    .map(|v| v.as_str().map(str::to_string));
                let has_env_mode = input.get("defaultThreadEnvMode").is_some();
                let new_env_mode = input
                    .get("defaultThreadEnvMode")
                    .map(|v| v.as_str().map(str::to_string));
                let new_pinned = input.get("pinned").and_then(Value::as_bool);
                let new_archived = input.get("archived").and_then(Value::as_bool);

                let expected_missing = input
                    .get("expectedMissingWorkspaceRoot")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                let input_tracked = input.get("trackedFolders").and_then(Value::as_array).cloned();
                let track_folders = input.get("trackFolders").and_then(Value::as_array).cloned();
                let untrack_folders: HashSet<String> = input
                    .get("untrackFolders")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(normalize_path_string)
                            .collect()
                    })
                    .unwrap_or_default();

                let (committed_row, emitted_event, rejected_err, _topology_changed) = self
                    .db
                    .with_tx_err(|tx| {
                        let current_opt = read_project_row_sync(tx, &project_id, true)
                            .map_err(|e| ProjectServiceError::Operation(e.to_string()))?;
                        let now = now_iso();
                        let Some(current) = current_opt.filter(|r| r.deleted_at.is_none()) else {
                            let rej =
                                ProjectCommandRejection::ProjectCommandMissingProjectError {
                                    command_type: "project.meta.update".into(),
                                    project_id: project_id.clone(),
                                };
                            insert_command_receipt_sync(
                                tx,
                                &command_id,
                                "project",
                                &project_id,
                                "project.meta.update",
                                &now,
                                0,
                                "rejected",
                                Some(&serde_json::to_string(&rej).unwrap_or_default()),
                            )?;
                            return Ok((
                                None,
                                None,
                                Some(ProjectServiceError::NotFound(project_id.clone())),
                                false,
                            ));
                        };

                        if let Some(ref exp_missing) = expected_missing {
                            let path_status = match std::fs::metadata(&current.workspace_root) {
                                Ok(m) if m.is_dir() => "present",
                                Ok(_) => "missing",
                                Err(e) if e.kind() == std::io::ErrorKind::NotFound => "missing",
                                Err(_) => "unreadable",
                            };
                            if path_status == "unreadable" {
                                return Err(ProjectServiceError::Invalid {
                                    detail: format!(
                                        "Could not check the project directory: {}",
                                        current.workspace_root
                                    ),
                                });
                            }
                            if &current.workspace_root != exp_missing || path_status == "present" {
                                return Err(ProjectServiceError::Invalid {
                                    detail: "The project directory is available. Reopen the thread and try again.".into(),
                                });
                            }
                        }

                        if let Some(Some(ref icon_val)) = new_project_icon {
                            if icon_val.get("kind").and_then(Value::as_str) == Some("monogram") {
                                if let Some(text) = icon_val.get("text").and_then(Value::as_str) {
                                    if count_graphemes(text) > 2 {
                                        let detail = "Project monograms must contain at most two characters.".to_string();
                                        let rej = ProjectCommandRejection::ProjectCommandInvariantError {
                                            command_type: "project.meta.update".into(),
                                            detail: detail.clone(),
                                        };
                                        insert_command_receipt_sync(
                                            tx,
                                            &command_id,
                                            "project",
                                            &project_id,
                                            "project.meta.update",
                                            &now,
                                            0,
                                            "rejected",
                                            Some(&serde_json::to_string(&rej).unwrap_or_default()),
                                        )?;
                                        return Ok((
                                            None,
                                            None,
                                            Some(ProjectServiceError::Invalid { detail }),
                                            false,
                                        ));
                                    }
                                }
                            }
                        }

                        if let Some(ref scripts) = new_scripts {
                            let existing_ids: HashSet<String> = current
                                .scripts
                                .iter()
                                .filter_map(|s| s.get("id").and_then(Value::as_str).map(str::to_string))
                                .collect();
                            if let Some(detail) = validate_script_ids(scripts, &existing_ids) {
                                let rej = ProjectCommandRejection::ProjectCommandInvariantError {
                                    command_type: "project.meta.update".into(),
                                    detail: detail.clone(),
                                };
                                insert_command_receipt_sync(
                                    tx,
                                    &command_id,
                                    "project",
                                    &project_id,
                                    "project.meta.update",
                                    &now,
                                    0,
                                    "rejected",
                                    Some(&serde_json::to_string(&rej).unwrap_or_default()),
                                )?;
                                return Ok((
                                    None,
                                    None,
                                    Some(ProjectServiceError::Invalid { detail }),
                                    false,
                                ));
                            }
                        }

                        let root_changed = workspace_root != current.workspace_root;
                        if root_changed {
                            if let Some(owner) = find_active_by_workspace_root_sync(tx, &workspace_root)
                                .map_err(|e| ProjectServiceError::Operation(e.to_string()))?
                            {
                                if owner.project_id != project_id {
                                    let rej = ProjectCommandRejection::ProjectWorkspaceConflictError {
                                        workspace_root: workspace_root.clone(),
                                        conflicting_project_id: owner.project_id.clone(),
                                    };
                                    insert_command_receipt_sync(
                                        tx,
                                        &command_id,
                                        "project",
                                        &project_id,
                                        "project.meta.update",
                                        &now,
                                        0,
                                        "rejected",
                                        Some(&serde_json::to_string(&rej).unwrap_or_default()),
                                    )?;
                                    return Ok((
                                        None,
                                        None,
                                        Some(ProjectServiceError::Conflict {
                                            workspace_root: workspace_root.clone(),
                                            conflicting_project_id: owner.project_id,
                                        }),
                                        false,
                                    ));
                                }
                            }
                        }

                        let tracked_changed = input_tracked.is_some()
                            || !untrack_folders.is_empty()
                            || track_folders.as_ref().map(|v| !v.is_empty()).unwrap_or(false)
                            || root_changed;
                        let final_tracked = if tracked_changed {
                            let listed = input_tracked.as_ref().unwrap_or(&current.tracked_folders);
                            let mut kept: Vec<Value> = listed
                                .iter()
                                .filter(|f| {
                                    if f.get("discovered").and_then(Value::as_bool) == Some(true) {
                                        return false;
                                    }
                                    let p = f
                                        .get("path")
                                        .and_then(Value::as_str)
                                        .map(normalize_path_string)
                                        .unwrap_or_default();
                                    !untrack_folders.contains(&p)
                                })
                                .cloned()
                                .collect();
                            if let Some(ref extra) = track_folders {
                                for f in extra {
                                    let p = f
                                        .get("path")
                                        .and_then(Value::as_str)
                                        .map(normalize_path_string)
                                        .unwrap_or_default();
                                    if !kept.iter().any(|e| {
                                        e.get("path")
                                            .and_then(Value::as_str)
                                            .map(normalize_path_string)
                                            .unwrap_or_default()
                                            == p
                                    }) {
                                        kept.push(f.clone());
                                    }
                                }
                            }
                            Some(normalize_tracked_folders(
                                &project_id,
                                &workspace_root,
                                &kept,
                                &current.tracked_folders,
                            )?)
                        } else {
                            None
                        };

                        let mut payload = Map::new();
                        payload.insert("projectId".into(), json!(project_id));
                        if let Some(ref t) = new_title {
                            payload.insert("title".into(), json!(t));
                        }
                        if root_changed {
                            payload.insert("workspaceRoot".into(), json!(workspace_root));
                        }
                        if let Some(ref dm) = new_default_model {
                            payload.insert(
                                "defaultModelSelection".into(),
                                dm.clone().unwrap_or(Value::Null),
                            );
                        }
                        if let Some(ref em) = new_env_mode {
                            payload.insert(
                                "defaultThreadEnvMode".into(),
                                em.clone().map(Value::String).unwrap_or(Value::Null),
                            );
                        }
                        if let Some(ap) = new_auto_pull {
                            payload.insert("autoPull".into(), json!(ap));
                        }
                        if let Some(ref fp) = new_favicon_path {
                            payload.insert(
                                "faviconPath".into(),
                                fp.clone().map(Value::String).unwrap_or(Value::Null),
                            );
                        }
                        if let Some(ref pi) = new_project_icon {
                            payload.insert("projectIcon".into(), pi.clone().unwrap_or(Value::Null));
                        }
                        if let Some(ref sc) = new_scripts {
                            payload.insert("scripts".into(), json!(sc));
                        }
                        if let Some(ref tf) = final_tracked {
                            payload.insert("trackedFolders".into(), json!(tf));
                        }
                        let next_pinned_at = match new_pinned {
                            Some(true) => Some(current.pinned_at.clone().unwrap_or_else(|| now.clone())),
                            Some(false) => None,
                            None => current.pinned_at.clone(),
                        };
                        if new_pinned.is_some() {
                            payload.insert(
                                "pinnedAt".into(),
                                next_pinned_at.clone().map(Value::String).unwrap_or(Value::Null),
                            );
                        }
                        let next_archived_at = match new_archived {
                            Some(true) => {
                                Some(current.archived_at.clone().unwrap_or_else(|| now.clone()))
                            }
                            Some(false) => None,
                            None => current.archived_at.clone(),
                        };
                        if new_archived.is_some() {
                            payload.insert(
                                "archivedAt".into(),
                                next_archived_at
                                    .clone()
                                    .map(Value::String)
                                    .unwrap_or(Value::Null),
                            );
                        }
                        payload.insert("updatedAt".into(), json!(now));

                        let payload_val = Value::Object(payload);
                        let (seq, ev) = append_project_event_sync(
                            tx,
                            &project_id,
                            "project.meta-updated",
                            &now,
                            &command_id,
                            &payload_val,
                        )?;

                        let updated = ProjectRow {
                            project_id: current.project_id,
                            title: new_title.clone().unwrap_or(current.title),
                            has_custom_title: current.has_custom_title || new_title.is_some(),
                            workspace_root: if root_changed {
                                workspace_root.clone()
                            } else {
                                current.workspace_root
                            },
                            default_model_selection: if has_default_model {
                                new_default_model.flatten()
                            } else {
                                current.default_model_selection
                            },
                            default_thread_env_mode: if has_env_mode {
                                new_env_mode.flatten()
                            } else {
                                current.default_thread_env_mode
                            },
                            auto_pull: new_auto_pull.unwrap_or(current.auto_pull),
                            favicon_path: if has_favicon_path {
                                new_favicon_path.flatten()
                            } else {
                                current.favicon_path
                            },
                            project_icon: if has_project_icon {
                                new_project_icon.flatten()
                            } else {
                                current.project_icon
                            },
                            scripts: new_scripts.clone().unwrap_or(current.scripts),
                            tracked_folders: final_tracked
                                .clone()
                                .unwrap_or(current.tracked_folders),
                            pinned_at: next_pinned_at,
                            archived_at: next_archived_at,
                            created_at: current.created_at,
                            updated_at: now.clone(),
                            deleted_at: None,
                        };
                        upsert_project_row_sync(tx, &updated)?;
                        insert_command_receipt_sync(
                            tx,
                            &command_id,
                            "project",
                            &project_id,
                            "project.meta.update",
                            &now,
                            seq,
                            "accepted",
                            None,
                        )?;
                        Ok((
                            Some(updated),
                            Some(ev),
                            None,
                            root_changed || final_tracked.is_some(),
                        ))
                    })?;

                if let Some(err) = rejected_err {
                    return Err(err);
                }
                if input.get("scripts").is_some() || input.get("defaultModelSelection").is_some() {
                    self.save_project_settings_best_effort(&project_id, input)
                        .await;
                }
                if let Some(ev) = emitted_event {
                    if workspace_root != previous_root || has_favicon_path {
                        self.invalidate_enrichment(&[&previous_root, &workspace_root])
                            .await;
                    }
                    let _ = self.events_tx.send(ev);
                }
                let row = committed_row.ok_or_else(|| {
                    ProjectServiceError::Operation("Missing project row after update".into())
                })?;
                Ok(self.hydrate_row(&row).await)
            }

            "project.delete" => {
                let force = input.get("force").and_then(Value::as_bool).unwrap_or(false);
                let expected_thread_ids: Option<HashSet<String>> = input
                    .get("expectedThreadIds")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(str::to_string)
                            .collect()
                    });
                let snapshot_sequence = input
                    .get("snapshotSequence")
                    .and_then(Value::as_i64);

                let (deleted_row, emitted_events, rejected_err, was_first_delete) = self
                    .db
                    .with_tx_err(|tx| {
                        let existing_opt = read_project_row_sync(tx, &project_id, true)
                            .map_err(|e| ProjectServiceError::Operation(e.to_string()))?;
                        let Some(existing) = existing_opt else {
                            return Err(ProjectServiceError::NotFound(project_id.clone()));
                        };
                        let now = now_iso();
                        let first_delete = existing.deleted_at.is_none();
                        if !first_delete {
                            // Already deleted previously; write rejection if different commandId
                            let rej =
                                ProjectCommandRejection::ProjectCommandMissingProjectError {
                                    command_type: "project.delete".into(),
                                    project_id: project_id.clone(),
                                };
                            insert_command_receipt_sync(
                                tx,
                                &command_id,
                                "project",
                                &project_id,
                                "project.delete",
                                &now,
                                0,
                                "rejected",
                                Some(&serde_json::to_string(&rej).unwrap_or_default()),
                            )?;
                            return Ok((
                                None,
                                Vec::new(),
                                Some(ProjectServiceError::NotFound(project_id.clone())),
                                false,
                            ));
                        }

                        // Check non-deleted threads belonging to this project
                        let child_threads = list_active_project_threads_sync(tx, &project_id)
                            .map_err(|e| ProjectServiceError::Operation(e.to_string()))?;
                        if !child_threads.is_empty() && !force {
                            return Err(ProjectServiceError::NotEmpty(project_id.clone()));
                        }

                        if let (Some(ref expected), Some(snap_seq)) =
                            (&expected_thread_ids, snapshot_sequence)
                        {
                            for th in &child_threads {
                                if th.archived_at.is_some()
                                    || expected.contains(&th.thread_id)
                                    || !th.is_listed
                                {
                                    continue;
                                }
                                let latest_seq: i64 = tx
                                    .query_row(
                                        "SELECT COALESCE(MAX(sequence), 0) FROM orchestration_events WHERE application_event_version = 2 AND aggregate_kind = 'thread' AND stream_id = ?1",
                                        rusqlite::params![&th.thread_id],
                                        |r| r.get(0),
                                    )
                                    .unwrap_or(0);
                                if latest_seq > snap_seq {
                                    return Err(ProjectServiceError::Invalid {
                                        detail: "The project has new threads since removal was confirmed. Review them and try again.".into(),
                                    });
                                }
                            }
                        }

                        let mut events = Vec::new();
                        // Soft-delete child threads newest-first
                        for th in &child_threads {
                            let del_cmd_id = format!("{command_id}:delete-thread:{}", th.thread_id);
                            soft_delete_thread_sync(tx, &th.thread_id, &del_cmd_id, &now)
                                .map_err(|e| ProjectServiceError::Operation(e.to_string()))?;
                        }

                        let payload = json!({
                            "projectId": project_id,
                            "deletedAt": now,
                        });
                        let (seq, ev) = append_project_event_sync(
                            tx,
                            &project_id,
                            "project.deleted",
                            &now,
                            &command_id,
                            &payload,
                        )?;
                        events.push(ev);

                        let updated = ProjectRow {
                            deleted_at: Some(now.clone()),
                            updated_at: now.clone(),
                            ..existing
                        };
                        upsert_project_row_sync(tx, &updated)?;
                        insert_command_receipt_sync(
                            tx,
                            &command_id,
                            "project",
                            &project_id,
                            "project.delete",
                            &now,
                            seq,
                            "accepted",
                            None,
                        )?;
                        Ok((Some(updated), events, None, true))
                    })?;

                if let Some(err) = rejected_err {
                    return Err(err);
                }
                if was_first_delete {
                    self.clear_project_settings_overrides_best_effort(&project_id)
                        .await;
                }
                for ev in emitted_events {
                    let _ = self.events_tx.send(ev);
                }
                let row = deleted_row.ok_or_else(|| {
                    ProjectServiceError::Operation("Missing project row after delete".into())
                })?;
                Ok(self.hydrate_row(&row).await)
            }

            _ => unreachable!(),
        }
    }

    pub async fn ensure_scratch(&self) -> Result<Value, RpcDispatchError> {
        let base_dir = &self.config.base_dir;
        if let Some(repo_root) = detect_git_toplevel(base_dir) {
            return Err(RpcDispatchError::Fail(json!({
                "_tag": "OrchestrationDispatchCommandError",
                "message": format!(
                    "Threads without a project are off because the T3 home {} is inside the Git repository {}. If that repository was created by mistake, move {}/.git out of the way; otherwise point T3CODE_HOME (or --base-dir) at a folder outside it. Then restart T3 Code.",
                    base_dir.display(),
                    repo_root,
                    repo_root
                ),
            })));
        }

        let scratch_dir = self.config.base_dir.join("scratch");
        if let Err(err) = std::fs::create_dir_all(&scratch_dir) {
            return Err(RpcDispatchError::Fail(json!({
                "_tag": "OrchestrationDispatchCommandError",
                "message": format!("Failed to create the folder for threads without a project: {err}"),
            })));
        }
        let workspace_root = std::fs::canonicalize(&scratch_dir)
            .unwrap_or(scratch_dir)
            .to_string_lossy()
            .to_string();

        if let Some(existing) = self
            .get_by_workspace_root(&workspace_root, false)
            .await
            .map_err(|e| {
                RpcDispatchError::Fail(json!({
                    "_tag": "OrchestrationDispatchCommandError",
                    "message": e,
                }))
            })?
        {
            if let Some(id) = existing.get("id").and_then(Value::as_str) {
                return Ok(json!({ "projectId": id }));
            }
        }

        let id = Uuid::new_v4().to_string();
        match self
            .mutate(&json!({
                "type": "project.create",
                "commandId": format!("scratch-project:{id}"),
                "projectId": id,
                "title": "No project",
                "workspaceRoot": workspace_root,
            }))
            .await
        {
            Ok(proj) => {
                let pid = proj["id"].as_str().unwrap_or(&id).to_string();
                let _ = self
                    .mutate(&json!({
                        "type": "project.update",
                        "commandId": format!("scratch-project-icon:{pid}"),
                        "projectId": pid,
                        "projectIcon": { "kind": "lucide", "name": "message-square-dashed", "color": "gray" },
                    }))
                    .await;
                Ok(json!({ "projectId": pid }))
            }
            Err(ProjectServiceError::Conflict {
                conflicting_project_id,
                ..
            }) => Ok(json!({ "projectId": conflicting_project_id })),
            Err(err) => Err(RpcDispatchError::Fail(json!({
                "_tag": "OrchestrationDispatchCommandError",
                "message": format!("Failed to create the project for threads without a project: {}", err.detail()),
            }))),
        }
    }

    pub async fn create_new(&self, input: &Value) -> Result<Value, RpcDispatchError> {
        let name = input
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.chars().count() <= 200)
            .ok_or_else(|| {
                RpcDispatchError::Fail(json!({
                    "_tag": "OrchestrationDispatchCommandError",
                    "message": "Invalid project name.",
                }))
            })?;

        let projects_root = self.config.base_dir.join("projects");
        std::fs::create_dir_all(&projects_root).map_err(|err| {
            RpcDispatchError::Fail(json!({
                "_tag": "OrchestrationDispatchCommandError",
                "message": format!("Failed to create the project folder: {err}"),
            }))
        })?;

        let slug = sanitize_new_project_folder_name(name);
        let mut claimed_dir: Option<PathBuf> = None;
        for attempt in 1..=100usize {
            let folder_name = if attempt == 1 {
                slug.clone()
            } else {
                format!("{slug}-{attempt}")
            };
            let candidate = projects_root.join(folder_name);
            match std::fs::create_dir(&candidate) {
                Ok(()) => {
                    claimed_dir = Some(candidate);
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(RpcDispatchError::Fail(json!({
                        "_tag": "OrchestrationDispatchCommandError",
                        "message": format!("Failed to create the project folder: {e}"),
                    })));
                }
            }
        }
        let workspace_dir = claimed_dir.ok_or_else(|| {
            RpcDispatchError::Fail(json!({
                "_tag": "OrchestrationDispatchCommandError",
                "message": format!("Every folder name for \"{slug}\" is taken."),
            }))
        })?;

        let commit_error = match scaffold_git_repository(&workspace_dir, name) {
            Ok(maybe_err) => maybe_err,
            Err(err_msg) => {
                let _ = std::fs::remove_dir_all(&workspace_dir);
                return Err(RpcDispatchError::Fail(json!({
                    "_tag": "OrchestrationDispatchCommandError",
                    "message": err_msg,
                })));
            }
        };

        let id = Uuid::new_v4().to_string();
        let workspace_root = workspace_dir.to_string_lossy().to_string();
        match self
            .mutate(&json!({
                "type": "project.create",
                "commandId": format!("named-project:{id}"),
                "projectId": id,
                "title": name,
                "workspaceRoot": workspace_root,
            }))
            .await
        {
            Ok(proj) => {
                let mut out = json!({
                    "projectId": proj["id"],
                    "workspaceRoot": proj["workspaceRoot"],
                });
                if let Some(ce) = commit_error {
                    out.as_object_mut().unwrap().insert("commitError".into(), json!(ce));
                }
                Ok(out)
            }
            Err(err) => {
                let _ = std::fs::remove_dir_all(&workspace_dir);
                Err(RpcDispatchError::Fail(json!({
                    "_tag": "OrchestrationDispatchCommandError",
                    "message": err.detail(),
                })))
            }
        }
    }

    pub async fn create_from_thread(&self, input: &Value) -> Result<Value, RpcDispatchError> {
        let thread_id = input
            .get("threadId")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                RpcDispatchError::Fail(json!({
                    "_tag": "OrchestrationDispatchCommandError",
                    "message": "Thread not found.",
                }))
            })?;

        let scratch_dir = self.config.base_dir.join("scratch");
        let real_scratch = std::fs::canonicalize(&scratch_dir).unwrap_or(scratch_dir);

        let thread_info = self
            .db
            .with_conn(|conn| read_thread_basic_sync(conn, thread_id))
            .map_err(|e| {
                RpcDispatchError::Fail(json!({
                    "_tag": "OrchestrationDispatchCommandError",
                    "message": e,
                }))
            })?
            .ok_or_else(|| {
                RpcDispatchError::Fail(json!({
                    "_tag": "OrchestrationDispatchCommandError",
                    "message": "Thread not found.",
                }))
            })?;

        let proj_row = self
            .db
            .with_conn(|conn| read_project_row_sync(conn, &thread_info.project_id, false))
            .map_err(|e| {
                RpcDispatchError::Fail(json!({
                    "_tag": "OrchestrationDispatchCommandError",
                    "message": e,
                }))
            })?;

        let folder = thread_info
            .worktree_path
            .clone()
            .or_else(|| proj_row.as_ref().map(|p| p.workspace_root.clone()));

        let is_scratch = proj_row
            .as_ref()
            .map(|p| normalize_path_string(&p.workspace_root) == normalize_path_string(&real_scratch.to_string_lossy()))
            .unwrap_or(false);

        let already_promoted = proj_row
            .as_ref()
            .zip(folder.as_ref())
            .map(|(p, f)| normalize_path_string(&p.workspace_root) == normalize_path_string(f) && !is_scratch)
            .unwrap_or(false);

        let valid_parent = folder
            .as_ref()
            .and_then(|f| Path::new(f).parent())
            .map(|parent| {
                let real_p = std::fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
                real_p == real_scratch
            })
            .unwrap_or(false);

        let Some(folder_path) = folder.filter(|_| valid_parent && (is_scratch || already_promoted))
        else {
            return Err(RpcDispatchError::Fail(json!({
                "_tag": "OrchestrationDispatchCommandError",
                "message": "Only a No project thread with its own folder can become a project.",
            })));
        };

        // Check active runs
        let busy = self
            .db
            .with_conn(|conn| has_active_run_sync(conn, thread_id))
            .unwrap_or(false);
        if busy {
            return Err(RpcDispatchError::Fail(json!({
                "_tag": "OrchestrationDispatchCommandError",
                "message": format!("\"{}\" is still working. Finish or stop it first.", thread_info.title),
            })));
        }

        let target_project_id = if let Some(existing) = self
            .get_by_workspace_root(&folder_path, false)
            .await
            .unwrap_or(None)
        {
            existing["id"].as_str().unwrap_or("").to_string()
        } else {
            let new_id = Uuid::new_v4().to_string();
            match self
                .mutate(&json!({
                    "type": "project.create",
                    "commandId": format!("scratch-promotion-project:{new_id}"),
                    "projectId": new_id,
                    "title": thread_info.title,
                    "workspaceRoot": folder_path,
                }))
                .await
            {
                Ok(p) => p["id"].as_str().unwrap_or(&new_id).to_string(),
                Err(ProjectServiceError::Conflict {
                    conflicting_project_id,
                    ..
                }) => conflicting_project_id,
                Err(err) => {
                    return Err(RpcDispatchError::Fail(json!({
                        "_tag": "OrchestrationDispatchCommandError",
                        "message": err.detail(),
                    })));
                }
            }
        };

        // Adopt thread into promoted project
        let target_pid_clone = target_project_id.clone();
        self.db
            .with_tx(|tx| {
                let now = now_iso();
                update_thread_workspace_sync(tx, thread_id, &target_pid_clone, None, &now)?;
                let _ = tx.execute(
                    "UPDATE scheduled_tasks SET project_id = ?1 WHERE thread_id = ?2",
                    rusqlite::params![&target_pid_clone, thread_id],
                );
                Ok(())
            })
            .map_err(|e| {
                RpcDispatchError::Fail(json!({
                    "_tag": "OrchestrationDispatchCommandError",
                    "message": e,
                }))
            })?;

        Ok(json!({ "projectId": target_project_id }))
    }

    pub async fn move_workspace(&self, input: &Value) -> Result<Value, RpcDispatchError> {
        let thread_id = input
            .get("threadId")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                RpcDispatchError::Fail(json!({
                    "_tag": "OrchestrationDispatchCommandError",
                    "message": "Thread is unavailable.",
                }))
            })?;
        let target = input.get("target").ok_or_else(|| {
            RpcDispatchError::Fail(json!({
                "_tag": "OrchestrationDispatchCommandError",
                "message": "Missing target workspace destination.",
            }))
        })?;
        let target_type = target.get("type").and_then(Value::as_str).unwrap_or("");

        let thread_info = self
            .db
            .with_conn(|conn| read_thread_basic_sync(conn, thread_id))
            .map_err(|e| {
                RpcDispatchError::Fail(json!({
                    "_tag": "OrchestrationDispatchCommandError",
                    "message": e,
                }))
            })?
            .ok_or_else(|| {
                RpcDispatchError::Fail(json!({
                    "_tag": "OrchestrationDispatchCommandError",
                    "message": "Thread is unavailable.",
                }))
            })?;
        if thread_info.archived_at.is_some() || thread_info.is_subagent {
            return Err(RpcDispatchError::Fail(json!({
                "_tag": "OrchestrationDispatchCommandError",
                "message": "Thread is unavailable.",
            })));
        }
        let busy = self
            .db
            .with_conn(|conn| has_active_run_sync(conn, thread_id))
            .unwrap_or(false);
        if busy {
            return Err(RpcDispatchError::Fail(json!({
                "_tag": "OrchestrationDispatchCommandError",
                "message": "Finish or stop the thread's current work before moving it.",
            })));
        }

        let target_project_id = match target_type {
            "scratch" => {
                let res = self.ensure_scratch().await?;
                res["projectId"].as_str().unwrap_or("").to_string()
            }
            "project" => target
                .get("projectId")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            _ => thread_info.project_id.clone(),
        };

        let project_row = self
            .db
            .with_conn(|conn| read_project_row_sync(conn, &target_project_id, false))
            .map_err(|e| {
                RpcDispatchError::Fail(json!({
                    "_tag": "OrchestrationDispatchCommandError",
                    "message": e,
                }))
            })?
            .filter(|p| p.archived_at.is_none())
            .ok_or_else(|| {
                RpcDispatchError::Fail(json!({
                    "_tag": "OrchestrationDispatchCommandError",
                    "message": "The destination project is unavailable.",
                }))
            })?;

        let scratch_dir = normalize_path_string(&self.config.base_dir.join("scratch").to_string_lossy());
        let is_scratch = normalize_path_string(&project_row.workspace_root) == scratch_dir;

        if target_type == "project-directory" {
            let raw_dir = target.get("path").and_then(Value::as_str).unwrap_or("");
            let expanded = expand_home_path(raw_dir);
            if !Path::new(&expanded).is_absolute() {
                return Err(RpcDispatchError::Fail(json!({
                    "_tag": "OrchestrationDispatchCommandError",
                    "message": "Enter an absolute path on the thread's machine.",
                })));
            }
            if is_scratch || thread_info.worktree_path.is_some() {
                return Err(RpcDispatchError::Fail(json!({
                    "_tag": "OrchestrationDispatchCommandError",
                    "message": "This thread does not use the project directory.",
                })));
            }
            let updated = self
                .mutate(&json!({
                    "type": "project.update",
                    "commandId": format!("repair-project-directory:{}", Uuid::new_v4()),
                    "projectId": target_project_id,
                    "workspaceRoot": expanded,
                    "expectedMissingWorkspaceRoot": project_row.workspace_root,
                }))
                .await
                .map_err(|e| {
                    RpcDispatchError::Fail(json!({
                        "_tag": "OrchestrationDispatchCommandError",
                        "message": e.detail(),
                    }))
                })?;
            return Ok(json!({
                "projectId": target_project_id,
                "cwd": updated["workspaceRoot"],
            }));
        }

        let worktree_path: Option<String> = if target_type == "directory" {
            let raw_dir = target.get("path").and_then(Value::as_str).unwrap_or("");
            let expanded = expand_home_path(raw_dir);
            if !Path::new(&expanded).is_absolute() {
                return Err(RpcDispatchError::Fail(json!({
                    "_tag": "OrchestrationDispatchCommandError",
                    "message": "Enter an absolute path on the thread's machine.",
                })));
            }
            let real = std::fs::canonicalize(&expanded).map_err(|_| {
                RpcDispatchError::Fail(json!({
                    "_tag": "OrchestrationDispatchCommandError",
                    "message": format!("The destination directory is unavailable: {expanded}"),
                }))
            })?;
            Some(real.to_string_lossy().to_string())
        } else if is_scratch {
            if thread_info.project_id == target_project_id {
                if let Some(ref existing_wt) = thread_info.worktree_path {
                    if Path::new(existing_wt).is_dir() {
                        Some(existing_wt.clone())
                    } else {
                        Some(create_scratch_thread_folder(
                            &project_row.workspace_root,
                            thread_id,
                            &thread_info.title,
                        ))
                    }
                } else {
                    Some(create_scratch_thread_folder(
                        &project_row.workspace_root,
                        thread_id,
                        &thread_info.title,
                    ))
                }
            } else {
                Some(create_scratch_thread_folder(
                    &project_row.workspace_root,
                    thread_id,
                    &thread_info.title,
                ))
            }
        } else {
            None
        };

        let wt_clone = worktree_path.clone();
        let tid_str = thread_id.to_string();
        let tpid_str = target_project_id.clone();
        self.db
            .with_tx(|tx| {
                let now = now_iso();
                update_thread_workspace_sync(tx, &tid_str, &tpid_str, wt_clone.as_deref(), &now)?;
                let _ = tx.execute(
                    "UPDATE scheduled_tasks SET project_id = ?1 WHERE thread_id = ?2",
                    rusqlite::params![&tpid_str, &tid_str],
                );
                Ok(())
            })
            .map_err(|e| {
                RpcDispatchError::Fail(json!({
                    "_tag": "OrchestrationDispatchCommandError",
                    "message": e,
                }))
            })?;

        let cwd = worktree_path.unwrap_or(project_row.workspace_root);
        Ok(json!({
            "projectId": target_project_id,
            "cwd": cwd,
        }))
    }

    pub async fn finish_clone(
        &self,
        project_id: &str,
        workspace_root: &str,
        subdirectory: Option<&str>,
    ) -> Result<(), ProjectServiceError> {
        let settled_root = if let Some(sub) = subdirectory.filter(|s| !s.is_empty()) {
            let candidate = Path::new(workspace_root).join(sub);
            if candidate.is_dir() && is_within_root(&candidate, Path::new(workspace_root)) {
                candidate.to_string_lossy().to_string()
            } else {
                workspace_root.to_string()
            }
        } else {
            workspace_root.to_string()
        };
        self.invalidate_enrichment(&[workspace_root, &settled_root])
            .await;
        let _ = self
            .mutate(&json!({
                "type": "project.update",
                "commandId": format!("project-clone-done:{project_id}"),
                "projectId": project_id,
                "workspaceRoot": settled_root,
            }))
            .await?;
        Ok(())
    }

    fn validate_workspace_root(
        &self,
        _project_id: &str,
        raw_root: &str,
        create_if_missing: bool,
    ) -> Result<String, ProjectServiceError> {
        let expanded = expand_home_path(raw_root);
        let p = Path::new(&expanded);
        let resolved = if p.is_absolute() {
            normalize_pathbuf(p)
        } else {
            return Err(ProjectServiceError::Invalid {
                detail: format!("Workspace root must be an absolute path: {raw_root}"),
            });
        };

        if self.assets.is_server_internal_path(&resolved) {
            return Err(ProjectServiceError::Invalid {
                detail: format!(
                    "Workspace root cannot point inside server state or secrets: {}",
                    resolved.display()
                ),
            });
        }

        if !resolved.exists() {
            if create_if_missing {
                std::fs::create_dir_all(&resolved).map_err(|e| ProjectServiceError::Invalid {
                    detail: format!(
                        "Failed to create workspace root '{}': {e}",
                        resolved.display()
                    ),
                })?;
            } else {
                return Err(ProjectServiceError::Invalid {
                    detail: format!("Workspace root does not exist: {}", resolved.display()),
                });
            }
        } else if !resolved.is_dir() {
            return Err(ProjectServiceError::Invalid {
                detail: format!("Workspace root is not a directory: {}", resolved.display()),
            });
        }

        if is_worktree_container(&resolved) {
            return Err(ProjectServiceError::Invalid {
                detail: format!(
                    "{} holds a repository's worktrees but is not a checkout itself. Add one of its worktrees as the project instead.",
                    resolved.display()
                ),
            });
        }

        Ok(resolved.to_string_lossy().to_string())
    }

    async fn hydrate_row(&self, row: &ProjectRow) -> Value {
        let enrichment = self
            .get_enrichment(&row.workspace_root, row.favicon_path.as_deref())
            .await;
        to_project(row, enrichment.as_ref())
    }

    async fn get_enrichment(
        &self,
        workspace_root: &str,
        explicit_favicon: Option<&str>,
    ) -> Option<CachedEnrichment> {
        let key = format!("{workspace_root}\0{}", explicit_favicon.unwrap_or(""));
        {
            let guard = self.enrichment_cache.lock().await;
            if let Some(cached) = guard.get(&key) {
                return Some(cached.clone());
            }
        }
        let root_owned = workspace_root.to_string();
        let explicit_owned = explicit_favicon.map(str::to_string);
        let computed = tokio::task::spawn_blocking(move || {
            let repo_id = resolve_repository_identity(Path::new(&root_owned));
            let fav = explicit_owned
                .filter(|s| !s.is_empty())
                .or_else(|| resolve_favicon_path(Path::new(&root_owned)));
            CachedEnrichment {
                repository_identity: repo_id,
                favicon_path: fav,
            }
        })
        .await
        .ok()?;
        let mut guard = self.enrichment_cache.lock().await;
        guard.insert(key, computed.clone());
        Some(computed)
    }

    async fn invalidate_enrichment(&self, roots: &[&str]) {
        let mut guard = self.enrichment_cache.lock().await;
        guard.retain(|k, _| {
            !roots
                .iter()
                .any(|root| k.starts_with(&format!("{root}\0")))
        });
    }

    async fn save_project_settings_best_effort(&self, project_id: &str, input: &Value) {
        let mut patch = Map::new();
        if let Some(sc) = input.get("scripts") {
            patch.insert("defaultProjectScripts".into(), sc.clone());
        }
        if let Some(dm) = input.get("defaultModelSelection") {
            patch.insert("defaultModelSelection".into(), dm.clone());
        }
        if patch.is_empty() {
            return;
        }
        let _ = self
            .settings
            .update_settings(
                &json!({
                    "projectSettingsOverrides": {
                        project_id: Value::Object(patch),
                    }
                }),
                None,
            )
            .await;
    }

    async fn clear_project_settings_overrides_best_effort(&self, project_id: &str) {
        let current = self.settings.get_settings();
        let had = current
            .get("projectSettingsOverrides")
            .and_then(|v| v.get(project_id))
            .is_some();
        if !had {
            return;
        }
        let _ = self
            .settings
            .update_settings(
                &json!({
                    "projectSettingsOverrides": {
                        project_id: Value::Null,
                    }
                }),
                None,
            )
            .await;
    }
}

pub async fn get_projects_http(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    let session = match require_http_auth(&state, &headers) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if !session.has_scope("orchestration:read") {
        return http_scope_required("orchestration:read");
    }
    match state.projects.snapshot().await {
        Ok(snap) => json_response(snap),
        Err(err) => http_internal_error("project_snapshot_failed", Some(&err)),
    }
}

pub async fn post_projects_mutate_http(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let session = match require_http_auth(&state, &headers) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let payload: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => {
            return http_request_invalid("invalid_command");
        }
    };
    let mtype = payload.get("type").and_then(Value::as_str).unwrap_or("");
    if !session.has_scope("orchestration:operate") {
        return http_scope_required("orchestration:operate");
    }
    if mtype != "project.delete"
        && payload.get("scripts").is_some()
        && !session.has_scope("settings:write")
    {
        return http_scope_required("settings:write");
    }

    match state
        .projects
        .mutate_with_clone(&state.project_clones, &payload)
        .await
    {
        Ok(proj) => json_response(proj),
        Err(ProjectServiceError::NotEmpty(_)) => http_request_invalid("project_not_empty"),
        Err(
            ProjectServiceError::NotFound(_)
            | ProjectServiceError::Conflict { .. }
            | ProjectServiceError::Invalid { .. },
        ) => http_request_invalid("invalid_command"),
        Err(ProjectServiceError::Operation(msg)) => {
            http_internal_error("project_mutation_failed", Some(&msg))
        }
    }
}

// ---------------------------------------------------------------------------
// SQLite persistence helpers
// ---------------------------------------------------------------------------

pub fn read_project_row_sync(
    conn: &rusqlite::Connection,
    project_id: &str,
    include_deleted: bool,
) -> Result<Option<ProjectRow>, rusqlite::Error> {
    let sql = if include_deleted {
        "SELECT project_id, title, has_custom_title, workspace_root, default_model_selection_json, default_thread_env_mode, auto_pull, favicon_path, project_icon_json, scripts_json, tracked_folders_json, pinned_at, archived_at, created_at, updated_at, deleted_at FROM projection_projects WHERE project_id = ?1 LIMIT 1"
    } else {
        "SELECT project_id, title, has_custom_title, workspace_root, default_model_selection_json, default_thread_env_mode, auto_pull, favicon_path, project_icon_json, scripts_json, tracked_folders_json, pinned_at, archived_at, created_at, updated_at, deleted_at FROM projection_projects WHERE project_id = ?1 AND deleted_at IS NULL LIMIT 1"
    };
    let mut stmt = conn.prepare(sql)?;
    let mut rows = stmt.query([project_id])?;
    if let Some(r) = rows.next()? {
        Ok(Some(row_from_sql(r)?))
    } else {
        Ok(None)
    }
}

pub fn list_project_rows_sync(
    conn: &rusqlite::Connection,
    include_deleted: bool,
) -> Result<Vec<ProjectRow>, rusqlite::Error> {
    let sql = if include_deleted {
        "SELECT project_id, title, has_custom_title, workspace_root, default_model_selection_json, default_thread_env_mode, auto_pull, favicon_path, project_icon_json, scripts_json, tracked_folders_json, pinned_at, archived_at, created_at, updated_at, deleted_at FROM projection_projects ORDER BY created_at ASC, project_id ASC"
    } else {
        "SELECT project_id, title, has_custom_title, workspace_root, default_model_selection_json, default_thread_env_mode, auto_pull, favicon_path, project_icon_json, scripts_json, tracked_folders_json, pinned_at, archived_at, created_at, updated_at, deleted_at FROM projection_projects WHERE deleted_at IS NULL ORDER BY created_at ASC, project_id ASC"
    };
    let mut stmt = conn.prepare(sql)?;
    let rows = stmt.query_map([], row_from_sql)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

fn find_active_by_workspace_root_sync(
    conn: &rusqlite::Connection,
    workspace_root: &str,
) -> Result<Option<ProjectRow>, rusqlite::Error> {
    let mut stmt = conn.prepare(
        "SELECT project_id, title, has_custom_title, workspace_root, default_model_selection_json, default_thread_env_mode, auto_pull, favicon_path, project_icon_json, scripts_json, tracked_folders_json, pinned_at, archived_at, created_at, updated_at, deleted_at FROM projection_projects WHERE deleted_at IS NULL AND workspace_root = ?1 LIMIT 1",
    )?;
    let mut rows = stmt.query([workspace_root])?;
    if let Some(r) = rows.next()? {
        Ok(Some(row_from_sql(r)?))
    } else {
        Ok(None)
    }
}

fn row_from_sql(r: &rusqlite::Row<'_>) -> Result<ProjectRow, rusqlite::Error> {
    let model_json: Option<String> = r.get(4)?;
    let icon_json: Option<String> = r.get(8)?;
    let scripts_json: String = r.get(9)?;
    let tracked_json: String = r.get(10)?;
    Ok(ProjectRow {
        project_id: r.get(0)?,
        title: r.get(1)?,
        has_custom_title: r.get::<_, i64>(2)? != 0,
        workspace_root: r.get(3)?,
        default_model_selection: model_json.and_then(|s| serde_json::from_str(&s).ok()),
        default_thread_env_mode: r.get(5)?,
        auto_pull: r.get::<_, i64>(6)? != 0,
        favicon_path: r.get(7)?,
        project_icon: icon_json.and_then(|s| serde_json::from_str(&s).ok()),
        scripts: serde_json::from_str(&scripts_json).unwrap_or_default(),
        tracked_folders: serde_json::from_str(&tracked_json).unwrap_or_default(),
        pinned_at: r.get(11)?,
        archived_at: r.get(12)?,
        created_at: r.get(13)?,
        updated_at: r.get(14)?,
        deleted_at: r.get(15)?,
    })
}

fn upsert_project_row_sync(
    tx: &rusqlite::Transaction<'_>,
    row: &ProjectRow,
) -> Result<(), ProjectServiceError> {
    let model_str = row
        .default_model_selection
        .as_ref()
        .map(serde_json::to_string)
        .transpose()
        .map_err(|e| ProjectServiceError::Operation(e.to_string()))?;
    let icon_str = row
        .project_icon
        .as_ref()
        .map(serde_json::to_string)
        .transpose()
        .map_err(|e| ProjectServiceError::Operation(e.to_string()))?;
    let scripts_str = serde_json::to_string(&row.scripts)
        .map_err(|e| ProjectServiceError::Operation(e.to_string()))?;
    let tracked_str = serde_json::to_string(&row.tracked_folders)
        .map_err(|e| ProjectServiceError::Operation(e.to_string()))?;

    tx.execute(
        "INSERT INTO projection_projects (
            project_id, title, has_custom_title, workspace_root,
            default_model_selection_json, default_thread_env_mode, auto_pull,
            favicon_path, project_icon_json, scripts_json, tracked_folders_json,
            pinned_at, archived_at, created_at, updated_at, deleted_at
        ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16)
        ON CONFLICT(project_id) DO UPDATE SET
            title = CASE WHEN projection_projects.has_custom_title = 1 AND excluded.has_custom_title = 0 THEN projection_projects.title ELSE excluded.title END,
            has_custom_title = MAX(projection_projects.has_custom_title, excluded.has_custom_title),
            workspace_root = excluded.workspace_root,
            default_model_selection_json = excluded.default_model_selection_json,
            default_thread_env_mode = excluded.default_thread_env_mode,
            auto_pull = excluded.auto_pull,
            favicon_path = excluded.favicon_path,
            project_icon_json = excluded.project_icon_json,
            scripts_json = excluded.scripts_json,
            tracked_folders_json = excluded.tracked_folders_json,
            pinned_at = excluded.pinned_at,
            archived_at = excluded.archived_at,
            created_at = excluded.created_at,
            updated_at = excluded.updated_at,
            deleted_at = excluded.deleted_at",
        rusqlite::params![
            &row.project_id,
            &row.title,
            if row.has_custom_title { 1 } else { 0 },
            &row.workspace_root,
            &model_str,
            &row.default_thread_env_mode,
            if row.auto_pull { 1 } else { 0 },
            &row.favicon_path,
            &icon_str,
            &scripts_str,
            &tracked_str,
            &row.pinned_at,
            &row.archived_at,
            &row.created_at,
            &row.updated_at,
            &row.deleted_at,
        ],
    )
    .map_err(|e| ProjectServiceError::Operation(e.to_string()))?;
    Ok(())
}

struct StoredCommandReceipt {
    aggregate_id: String,
    command_type: String,
    status: String,
    error: Option<String>,
}

fn read_command_receipt_sync(
    conn: &rusqlite::Connection,
    command_id: &str,
) -> Result<Option<StoredCommandReceipt>, rusqlite::Error> {
    let mut stmt = conn.prepare(
        "SELECT aggregate_id, command_type, status, error FROM orchestration_command_receipts WHERE command_id = ?1 LIMIT 1",
    )?;
    let mut rows = stmt.query([command_id])?;
    if let Some(r) = rows.next()? {
        Ok(Some(StoredCommandReceipt {
            aggregate_id: r.get(0)?,
            command_type: r.get(1)?,
            status: r.get(2)?,
            error: r.get(3)?,
        }))
    } else {
        Ok(None)
    }
}

fn insert_command_receipt_sync(
    tx: &rusqlite::Transaction<'_>,
    command_id: &str,
    aggregate_kind: &str,
    aggregate_id: &str,
    command_type: &str,
    accepted_at: &str,
    result_sequence: i64,
    status: &str,
    error: Option<&str>,
) -> Result<(), ProjectServiceError> {
    tx.execute(
        "INSERT OR IGNORE INTO orchestration_command_receipts (
            command_id, aggregate_kind, aggregate_id, accepted_at, result_sequence, status, error, command_type
        ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
        rusqlite::params![
            command_id,
            aggregate_kind,
            aggregate_id,
            accepted_at,
            result_sequence,
            status,
            error,
            command_type,
        ],
    )
    .map_err(|e| ProjectServiceError::Operation(e.to_string()))?;
    Ok(())
}

fn append_project_event_sync(
    tx: &rusqlite::Transaction<'_>,
    project_id: &str,
    event_type: &str,
    occurred_at: &str,
    command_id: &str,
    payload: &Value,
) -> Result<(i64, Value), ProjectServiceError> {
    let event_id = Uuid::new_v4().to_string();
    let payload_str = serde_json::to_string(payload)
        .map_err(|e| ProjectServiceError::Operation(e.to_string()))?;
    let sequence: i64 = tx
        .query_row(
            "INSERT INTO orchestration_events (
                event_id, aggregate_kind, stream_id, stream_version, event_type,
                occurred_at, command_id, causation_event_id, correlation_id,
                actor_kind, payload_json, metadata_json, application_event_version
            ) VALUES (
                ?1, 'project', ?2,
                COALESCE((SELECT stream_version + 1 FROM orchestration_events WHERE aggregate_kind = 'project' AND stream_id = ?2 ORDER BY stream_version DESC LIMIT 1), 0),
                ?3, ?4, ?5, NULL, ?5, 'server', ?6, '{}', 2
            ) RETURNING sequence",
            rusqlite::params![&event_id, project_id, event_type, occurred_at, command_id, &payload_str],
            |r| r.get(0),
        )
        .map_err(|e| ProjectServiceError::Operation(e.to_string()))?;
    let ev = json!({
        "sequence": sequence,
        "eventId": event_id,
        "type": event_type,
        "aggregateKind": "project",
        "aggregateId": project_id,
        "occurredAt": occurred_at,
        "commandId": command_id,
        "causationEventId": Value::Null,
        "correlationId": command_id,
        "payload": payload,
        "metadata": {},
    });
    Ok((sequence, ev))
}

struct ActiveThreadSummary {
    thread_id: String,
    archived_at: Option<String>,
    is_listed: bool,
}

fn list_active_project_threads_sync(
    conn: &rusqlite::Connection,
    project_id: &str,
) -> Result<Vec<ActiveThreadSummary>, rusqlite::Error> {
    let mut stmt = conn.prepare(
        "SELECT thread_id, archived_at, payload_json FROM orchestration_v2_projection_threads WHERE project_id = ?1 AND deleted_at IS NULL ORDER BY created_at DESC",
    )?;
    let rows = stmt.query_map([project_id], |r| {
        let tid: String = r.get(0)?;
        let archived: Option<String> = r.get(1)?;
        let payload_json: String = r.get(2)?;
        let is_listed = serde_json::from_str::<Value>(&payload_json)
            .ok()
            .and_then(|v| v.get("lineage").and_then(|l| l.get("relationshipToParent")).and_then(Value::as_str).map(|s| s.to_string()))
            .map(|rel| rel != "subagent" && rel != "side-chat")
            .unwrap_or(true);
        Ok(ActiveThreadSummary {
            thread_id: tid,
            archived_at: archived,
            is_listed,
        })
    })?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

fn soft_delete_thread_sync(
    tx: &rusqlite::Transaction<'_>,
    thread_id: &str,
    command_id: &str,
    deleted_at: &str,
) -> Result<(), rusqlite::Error> {
    let event_id = Uuid::new_v4().to_string();
    let payload = json!({ "threadId": thread_id, "deletedAt": deleted_at });
    let payload_str = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".into());
    tx.execute(
        "UPDATE orchestration_v2_projection_threads SET deleted_at = ?1, updated_at = ?1, payload_json = json_set(payload_json, '$.deletedAt', ?1, '$.updatedAt', ?1) WHERE thread_id = ?2",
        rusqlite::params![deleted_at, thread_id],
    )?;
    let seq: i64 = tx.query_row(
        "INSERT INTO orchestration_events (
            event_id, aggregate_kind, stream_id, stream_version, event_type,
            occurred_at, command_id, causation_event_id, correlation_id,
            actor_kind, payload_json, metadata_json, application_event_version
        ) VALUES (
            ?1, 'thread', ?2,
            COALESCE((SELECT MAX(stream_version) + 1 FROM orchestration_events WHERE aggregate_kind = 'thread' AND stream_id = ?2), 0),
            'thread.deleted', ?3, ?4, NULL, ?4, 'server', ?5, '{}', 2
        ) RETURNING sequence",
        rusqlite::params![&event_id, thread_id, deleted_at, command_id, &payload_str],
        |r| r.get(0),
    )?;
    tx.execute(
        "INSERT OR IGNORE INTO orchestration_command_receipts (command_id, aggregate_kind, aggregate_id, accepted_at, result_sequence, status, error, command_type) VALUES (?1, 'thread', ?2, ?3, ?4, 'accepted', NULL, 'thread.delete')",
        rusqlite::params![command_id, thread_id, deleted_at, seq],
    )?;
    Ok(())
}

struct ThreadBasic {
    project_id: String,
    title: String,
    worktree_path: Option<String>,
    archived_at: Option<String>,
    is_subagent: bool,
}

fn read_thread_basic_sync(
    conn: &rusqlite::Connection,
    thread_id: &str,
) -> Result<Option<ThreadBasic>, rusqlite::Error> {
    let mut stmt = conn.prepare(
        "SELECT project_id, title, archived_at, payload_json FROM orchestration_v2_projection_threads WHERE thread_id = ?1 AND deleted_at IS NULL LIMIT 1",
    )?;
    let mut rows = stmt.query([thread_id])?;
    if let Some(r) = rows.next()? {
        let project_id: String = r.get(0)?;
        let title: String = r.get(1)?;
        let archived_at: Option<String> = r.get(2)?;
        let payload_json: String = r.get(3)?;
        let val: Value = serde_json::from_str(&payload_json).unwrap_or(Value::Null);
        let worktree_path = val
            .get("worktreePath")
            .and_then(Value::as_str)
            .map(str::to_string);
        let is_subagent = val
            .get("lineage")
            .and_then(|l| l.get("relationshipToParent"))
            .and_then(Value::as_str)
            == Some("subagent");
        Ok(Some(ThreadBasic {
            project_id,
            title,
            worktree_path,
            archived_at,
            is_subagent,
        }))
    } else {
        Ok(None)
    }
}

fn has_active_run_sync(conn: &rusqlite::Connection, thread_id: &str) -> Result<bool, rusqlite::Error> {
    let run_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM orchestration_v2_projection_runs WHERE thread_id = ?1 AND status IN ('running', 'queued')",
            [thread_id],
            |r| r.get(0),
        )
        .unwrap_or(0);
    if run_count > 0 {
        return Ok(true);
    }
    let req_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM orchestration_v2_projection_runtime_requests WHERE thread_id = ?1 AND status = 'pending'",
            [thread_id],
            |r| r.get(0),
        )
        .unwrap_or(0);
    Ok(req_count > 0)
}

fn update_thread_workspace_sync(
    tx: &rusqlite::Transaction<'_>,
    thread_id: &str,
    project_id: &str,
    worktree_path: Option<&str>,
    now: &str,
) -> Result<(), rusqlite::Error> {
    let wt_val = worktree_path
        .map(|s| Value::String(s.to_string()))
        .unwrap_or(Value::Null);
    tx.execute(
        "UPDATE orchestration_v2_projection_threads SET project_id = ?1, updated_at = ?2, payload_json = json_set(payload_json, '$.projectId', ?1, '$.worktreePath', ?3, '$.updatedAt', ?2) WHERE thread_id = ?4",
        rusqlite::params![
            project_id,
            now,
            match &wt_val {
                Value::String(s) => Some(s.clone()),
                _ => None,
            },
            thread_id
        ],
    )?;
    let ev_id = Uuid::new_v4().to_string();
    let payload = json!({
        "threadId": thread_id,
        "projectId": project_id,
        "worktreePath": wt_val,
        "updatedAt": now,
    });
    let payload_str = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".into());
    tx.execute(
        "INSERT INTO orchestration_events (
            event_id, aggregate_kind, stream_id, stream_version, event_type,
            occurred_at, command_id, causation_event_id, correlation_id,
            actor_kind, payload_json, metadata_json, application_event_version
        ) VALUES (
            ?1, 'thread', ?2,
            COALESCE((SELECT MAX(stream_version) + 1 FROM orchestration_events WHERE aggregate_kind = 'thread' AND stream_id = ?2), 0),
            'thread.workspace.moved', ?3, NULL, NULL, NULL, 'server', ?4, '{}', 2
        )",
        rusqlite::params![&ev_id, thread_id, now, &payload_str],
    )?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Wire encoding & pure helpers
// ---------------------------------------------------------------------------

fn to_project(row: &ProjectRow, enrichment: Option<&CachedEnrichment>) -> Value {
    let repo_id = enrichment
        .and_then(|e| e.repository_identity.clone())
        .unwrap_or(Value::Null);
    let favicon = row
        .favicon_path
        .clone()
        .or_else(|| enrichment.and_then(|e| e.favicon_path.clone()));
    json!({
        "id": row.project_id,
        "title": row.title,
        "workspaceRoot": row.workspace_root,
        "repositoryIdentity": repo_id,
        "faviconPath": favicon,
        "projectIcon": row.project_icon,
        "defaultModelSelection": row.default_model_selection,
        "defaultThreadEnvMode": row.default_thread_env_mode,
        "autoPull": row.auto_pull,
        "scripts": row.scripts,
        "trackedFolders": row.tracked_folders,
        "pinnedAt": row.pinned_at,
        "archivedAt": row.archived_at,
        "createdAt": row.created_at,
        "updatedAt": row.updated_at,
        "deletedAt": row.deleted_at,
    })
}

fn to_project_shell(row: &ProjectRow, enrichment: Option<&CachedEnrichment>) -> Value {
    let repo_id = enrichment
        .and_then(|e| e.repository_identity.clone())
        .unwrap_or(Value::Null);
    let favicon = row
        .favicon_path
        .clone()
        .or_else(|| enrichment.and_then(|e| e.favicon_path.clone()));
    json!({
        "id": row.project_id,
        "title": row.title,
        "hasCustomTitle": row.has_custom_title,
        "workspaceRoot": row.workspace_root,
        "repositoryIdentity": repo_id,
        "defaultModelSelection": row.default_model_selection,
        "defaultThreadEnvMode": row.default_thread_env_mode,
        "autoPull": row.auto_pull,
        "faviconPath": favicon,
        "projectIcon": row.project_icon,
        "scripts": row.scripts,
        "trackedFolders": row.tracked_folders,
        "pinnedAt": row.pinned_at,
        "archivedAt": row.archived_at,
        "createdAt": row.created_at,
        "updatedAt": row.updated_at,
    })
}

fn decode_rejection_error(project_id: &str, raw: Option<&str>) -> ProjectServiceError {
    if let Some(json_str) = raw {
        if let Ok(parsed) = serde_json::from_str::<ProjectCommandRejection>(json_str) {
            return match parsed {
                ProjectCommandRejection::ProjectWorkspaceConflictError {
                    workspace_root,
                    conflicting_project_id,
                } => ProjectServiceError::Conflict {
                    workspace_root,
                    conflicting_project_id,
                },
                ProjectCommandRejection::ProjectCommandMissingProjectError { .. } => {
                    ProjectServiceError::NotFound(project_id.to_string())
                }
                ProjectCommandRejection::ProjectCommandInvariantError { detail, .. } => {
                    ProjectServiceError::Invalid { detail }
                }
            };
        }
    }
    ProjectServiceError::Operation(
        raw.unwrap_or("The command was previously rejected.").to_string(),
    )
}

fn validate_script_ids(scripts: &[Value], existing_ids: &HashSet<String>) -> Option<String> {
    for sc in scripts {
        let Some(id) = sc.get("id").and_then(Value::as_str) else {
            return Some("Script ID is missing.".to_string());
        };
        if existing_ids.contains(id) {
            continue;
        }
        let valid = !id.is_empty()
            && id.len() <= MAX_SCRIPT_ID_LENGTH
            && id.bytes().next().is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            && id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !valid {
            return Some(format!(
                "Script IDs must be 1-{MAX_SCRIPT_ID_LENGTH} lowercase letters, digits or hyphens, starting with a letter or digit (got {} characters).",
                id.len()
            ));
        }
    }
    None
}

fn count_graphemes(s: &str) -> usize {
    // Simple approximation sufficient for monogram <= 2 check: treat ZWJ sequences as 1 cluster
    let mut clusters = 0usize;
    let mut in_zwj = false;
    for ch in s.chars() {
        if ch == '\u{200d}' || ch == '\u{200c}' {
            in_zwj = true;
            continue;
        }
        if matches!(ch, '\u{0300}'..='\u{036f}' | '\u{fe00}'..='\u{fe0f}') {
            continue;
        }
        if !in_zwj {
            clusters += 1;
        }
        in_zwj = false;
    }
    clusters
}

pub fn expand_home_path(raw: &str) -> String {
    if raw == "~" {
        if let Some(home) = std::env::var_os("HOME") {
            return home.to_string_lossy().to_string();
        }
    } else if let Some(rest) = raw.strip_prefix("~/").or_else(|| raw.strip_prefix("~\\")) {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home).join(rest).to_string_lossy().to_string();
        }
    }
    raw.to_string()
}

pub fn normalize_path_buf(path: &Path) -> PathBuf {
    normalize_pathbuf(path)
}

fn normalize_pathbuf(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !matches!(
                    out.components().next_back(),
                    Some(Component::RootDir | Component::Prefix(_))
                ) {
                    out.pop();
                }
            }
            c => out.push(c.as_os_str()),
        }
    }
    out
}

pub fn normalize_path_string(raw: &str) -> String {
    let expanded = expand_home_path(raw.trim());
    let p = Path::new(&expanded);
    if p.is_absolute() {
        normalize_pathbuf(p).to_string_lossy().to_string()
    } else {
        expanded
    }
}

pub fn is_within_root(child: &Path, root: &Path) -> bool {
    let c = normalize_pathbuf(child);
    let r = normalize_pathbuf(root);
    c == r || c.starts_with(&r)
}

fn normalize_tracked_folders(
    _project_id: &str,
    workspace_root: &str,
    folders: &[Value],
    known: &[Value],
) -> Result<Vec<Value>, ProjectServiceError> {
    let root_path = Path::new(workspace_root);
    let real_root = std::fs::canonicalize(root_path).unwrap_or_else(|_| root_path.to_path_buf());
    let mut normalized = Vec::new();
    let mut seen = HashSet::new();

    for folder in folders {
        if folder.get("discovered").and_then(Value::as_bool) == Some(true) {
            continue;
        }
        let Some(raw_path) = folder.get("path").and_then(Value::as_str) else {
            continue;
        };
        let p = Path::new(raw_path);
        if !p.is_absolute() {
            return Err(ProjectServiceError::Invalid {
                detail: format!("Tracked folder '{raw_path}' must be an absolute path."),
            });
        }
        let folder_buf = normalize_pathbuf(p);
        let folder_str = folder_buf.to_string_lossy().to_string();
        let real = std::fs::canonicalize(&folder_buf).unwrap_or_else(|_| folder_buf.clone());

        if is_within_root(&folder_buf, root_path) || is_within_root(&real, &real_root) {
            let msg = if folder_buf == root_path || real == real_root {
                "The project's own folder is always part of it; track other folders.".to_string()
            } else {
                format!("Tracked folder '{folder_str}' contains the project's own folder.")
            };
            return Err(ProjectServiceError::Invalid { detail: msg });
        }
        let real_key = real.to_string_lossy().to_string();
        if !seen.insert(real_key) {
            return Err(ProjectServiceError::Invalid {
                detail: format!("Tracked folder '{folder_str}' is listed twice."),
            });
        }
        let name = folder
            .get("name")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                folder_buf
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| folder_str.clone())
            });
        normalized.push(json!({
            "path": folder_str,
            "name": name.chars().take(FOLDER_NAME_MAX).collect::<String>(),
        }));
    }

    if normalized.len() > PROJECT_TRACKED_FOLDERS_MAX {
        return Err(ProjectServiceError::Invalid {
            detail: format!(
                "A project tracks at most {PROJECT_TRACKED_FOLDERS_MAX} added folders; {} were given.",
                normalized.len()
            ),
        });
    }

    for entry in &normalized {
        let ep = entry["path"].as_str().unwrap_or("");
        let already_known = known.iter().any(|k| k.get("path").and_then(Value::as_str) == Some(ep));
        if !already_known && !Path::new(ep).is_dir() {
            return Err(ProjectServiceError::Invalid {
                detail: format!("'{ep}' is not a folder on this machine."),
            });
        }
    }

    Ok(merge_discovered_folders(root_path, normalized))
}

pub fn discover_child_git_folders(workspace_root: &Path) -> Vec<Value> {
    let Ok(entries) = std::fs::read_dir(workspace_root) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().map(|ft| ft.is_dir() || ft.is_symlink()).unwrap_or(false))
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| n != ".git" && n != "node_modules" && !n.starts_with('.'))
        .collect();
    names.sort();

    let mut discovered = Vec::new();
    for name in names {
        let folder = workspace_root.join(&name);
        let dot_git = folder.join(".git");
        if dot_git.is_dir() {
            discovered.push(json!({
                "path": folder.to_string_lossy(),
                "name": name.chars().take(FOLDER_NAME_MAX).collect::<String>(),
                "discovered": true,
            }));
        }
    }
    discovered
}

pub fn merge_discovered_folders(workspace_root: &Path, added: Vec<Value>) -> Vec<Value> {
    let discovered = discover_child_git_folders(workspace_root);
    let found_paths: HashSet<String> = discovered
        .iter()
        .filter_map(|d| d.get("path").and_then(Value::as_str).map(str::to_string))
        .collect();
    let kept_added: Vec<Value> = added
        .into_iter()
        .filter(|f| {
            f.get("discovered").and_then(Value::as_bool) != Some(true)
                && f.get("path")
                    .and_then(Value::as_str)
                    .map(|p| !found_paths.contains(p))
                    .unwrap_or(false)
        })
        .take(PROJECT_TRACKED_FOLDERS_MAX)
        .collect();
    let disc_cap = PROJECT_TRACKED_FOLDERS_MAX.saturating_sub(kept_added.len());
    let mut out: Vec<Value> = discovered.into_iter().take(disc_cap).collect();
    out.extend(kept_added);
    out
}

fn is_worktree_container(workspace_root: &Path) -> bool {
    let dot_git = workspace_root.join(".git");
    let Ok(meta) = std::fs::symlink_metadata(&dot_git) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    let Ok(contents) = std::fs::read_to_string(&dot_git) else {
        return false;
    };
    let Some(target_rel) = contents
        .strip_prefix("gitdir: ")
        .map(|s| s.trim_end_matches(&['\r', '\n'][..]))
        .filter(|s| !s.is_empty())
    else {
        return false;
    };
    let Ok(root_real) = std::fs::canonicalize(workspace_root) else {
        return false;
    };
    let Ok(git_real) = std::fs::canonicalize(workspace_root.join(target_rel)) else {
        return false;
    };
    if !git_real.starts_with(&root_real) || git_real == root_real {
        return false;
    }
    let out = Command::new("git")
        .args(["-C", &workspace_root.to_string_lossy(), "rev-parse", "--is-bare-repository"])
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output();
    match out {
        Ok(o) if o.status.success() => {
            String::from_utf8_lossy(&o.stdout).trim() == "true"
        }
        _ => false,
    }
}

fn detect_git_toplevel(dir: &Path) -> Option<String> {
    let out = Command::new("git")
        .args(["-C", &dir.to_string_lossy(), "rev-parse", "--show-toplevel"])
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (!s.is_empty()).then_some(s)
}

fn resolve_repository_identity(workspace_root: &Path) -> Option<Value> {
    if !workspace_root.is_dir() {
        return None;
    }
    let root_out = Command::new("git")
        .args(["-C", &workspace_root.to_string_lossy(), "rev-parse", "--show-toplevel"])
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !root_out.status.success() {
        return None;
    }
    let git_root = String::from_utf8_lossy(&root_out.stdout).trim().to_string();
    if git_root.is_empty() {
        return None;
    }
    let remotes_out = Command::new("git")
        .args(["-C", &git_root, "remote", "-v"])
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !remotes_out.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&remotes_out.stdout);
    let mut remotes: HashMap<String, String> = HashMap::new();
    for line in stdout.lines() {
        let Some((name, rest)) = line.split_once('\t') else {
            continue;
        };
        let Some(url) = rest.strip_suffix(" (fetch)") else {
            continue;
        };
        if url.is_empty() || url.starts_with('/') || url.starts_with("file://") {
            continue;
        }
        remotes.insert(name.to_string(), url.to_string());
    }
    let (remote_name, remote_url) = if let Some(u) = remotes.get("upstream") {
        ("upstream".to_string(), u.clone())
    } else if let Some(u) = remotes.get("origin") {
        ("origin".to_string(), u.clone())
    } else {
        let mut keys: Vec<String> = remotes.keys().cloned().collect();
        keys.sort();
        let k = keys.into_iter().next()?;
        let u = remotes.remove(&k)?;
        (k, u)
    };

    let (canonical_key, display_name, provider, owner, repo_name) =
        parse_remote_identity(&remote_url)?;
    let mut obj = json!({
        "canonicalKey": canonical_key,
        "locator": {
            "source": "git-remote",
            "remoteName": remote_name,
            "remoteUrl": remote_url,
        },
        "rootPath": git_root,
    });
    let m = obj.as_object_mut().unwrap();
    if let Some(dn) = display_name {
        m.insert("displayName".into(), json!(dn));
    }
    if let Some(p) = provider {
        m.insert("provider".into(), json!(p));
    }
    if let Some(o) = owner {
        m.insert("owner".into(), json!(o));
    }
    if let Some(rn) = repo_name {
        m.insert("name".into(), json!(rn));
    }
    Some(obj)
}

fn parse_remote_identity(
    remote_url: &str,
) -> Option<(String, Option<String>, Option<&'static str>, Option<String>, Option<String>)> {
    let trimmed = remote_url.trim();
    let (host, raw_path) = if let Some(rest) = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .or_else(|| trimmed.strip_prefix("ssh://"))
        .or_else(|| trimmed.strip_prefix("git://"))
    {
        let without_user = rest.rsplit_once('@').map(|(_, r)| r).unwrap_or(rest);
        let (h, p) = without_user.split_once('/')?;
        (h.to_lowercase(), p.to_string())
    } else if let Some(after_at) = trimmed.split_once('@').map(|(_, r)| r).or(Some(trimmed)) {
        let (h, p) = after_at.split_once(':')?;
        (h.to_lowercase(), p.to_string())
    } else {
        return None;
    };

    let clean_path = raw_path
        .trim_start_matches('/')
        .trim_end_matches('/')
        .trim_end_matches(".git")
        .to_string();
    if clean_path.is_empty() {
        return None;
    }
    let host_no_port = host.split(':').next().unwrap_or(&host);
    let provider = if host_no_port == "github.com" || host_no_port.ends_with(".github.com") {
        Some("github")
    } else if host_no_port == "gitlab.com" || host_no_port.ends_with(".gitlab.com") {
        Some("gitlab")
    } else if host_no_port == "bitbucket.org" {
        Some("bitbucket")
    } else {
        None
    };
    let segments: Vec<&str> = clean_path.split('/').filter(|s| !s.is_empty()).collect();
    let owner = segments.first().map(|s| (*s).to_string());
    let name = segments.last().map(|s| (*s).to_string());
    let canonical_key = format!("{}/{}", host, clean_path.to_lowercase());
    Some((canonical_key, Some(clean_path), provider, owner, name))
}

fn resolve_favicon_path(workspace_root: &Path) -> Option<String> {
    if !workspace_root.is_dir() {
        return None;
    }
    if let Ok(t3_str) = std::fs::read_to_string(workspace_root.join("t3.json")) {
        if let Ok(v) = serde_json::from_str::<Value>(&t3_str) {
            if let Some(ip) = v.get("iconPath").and_then(Value::as_str).map(str::trim) {
                if !ip.is_empty() && workspace_root.join(ip).is_file() {
                    return Some(ip.to_string());
                }
            }
        }
    }
    for rel in FAVICON_CANDIDATES {
        if workspace_root.join(rel).is_file() {
            return Some((*rel).to_string());
        }
    }
    // Check HTML <link rel="...icon..."> in known entry HTML files
    for rel in ICON_SOURCE_FILES {
        let html_path = workspace_root.join(rel);
        if !html_path.is_file() {
            continue;
        }
        if let Ok(content) = std::fs::read_to_string(&html_path) {
            let snippet = &content[..content.len().min(64 * 1024)];
            if let Ok(re) = regex::Regex::new(r#"(?i)<link\b[^>]*rel=["'][^"']*\bicon\b[^"']*["'][^>]*href=["']([^"']+)["']"#) {
                if let Some(cap) = re.captures(snippet) {
                    if let Some(href) = cap.get(1).map(|m| m.as_str().trim()) {
                        let cleaned = href.trim_start_matches("./").trim_start_matches('/');
                        let base_dir = Path::new(rel).parent().unwrap_or(Path::new(""));
                        if !cleaned.is_empty() {
                            if workspace_root.join(base_dir).join(cleaned).is_file() {
                                return Some(base_dir.join(cleaned).to_string_lossy().to_string());
                            }
                            if workspace_root.join("public").join(cleaned).is_file() {
                                return Some(format!("public/{cleaned}"));
                            }
                        }
                    }
                }
            }
        }
    }
    for rel in FALLBACK_FAVICON_CANDIDATES {
        if workspace_root.join(rel).is_file() {
            return Some((*rel).to_string());
        }
    }
    None
}

fn sanitize_new_project_folder_name(name: &str) -> String {
    let mut slug = String::new();
    let mut prev_dash = true;
    for ch in name.to_lowercase().chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch);
            prev_dash = false;
        } else if !prev_dash {
            slug.push('-');
            prev_dash = true;
        }
    }
    let trimmed = slug.trim_matches('-').to_string();
    if trimmed.is_empty() {
        "new-project".to_string()
    } else {
        trimmed.chars().take(64).collect()
    }
}

fn scaffold_git_repository(cwd: &Path, name: &str) -> Result<Option<String>, String> {
    let branch_out = Command::new("git")
        .args(["-C", &cwd.to_string_lossy(), "config", "--get", "init.defaultBranch"])
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output();
    let branch = branch_out
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "main".to_string());

    let init = Command::new("git")
        .args(["-C", &cwd.to_string_lossy(), "init", &format!("--initial-branch={branch}")])
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("Git isn't installed on this machine. Install Git to create a project. ({e})"))?;
    if !init.status.success() {
        return Err(format!(
            "Failed to initialize git repository: {}",
            String::from_utf8_lossy(&init.stderr).trim()
        ));
    }

    std::fs::write(
        cwd.join("README.md"),
        format!("<img src=\"assets/icon.svg\" width=\"64\" height=\"64\" alt=\"\">\n\n# {name}\n\nCreated in [T3 Code](https://t3.codes).\n"),
    )
    .map_err(|e| format!("Failed to write README.md: {e}"))?;

    let assets_dir = cwd.join("assets");
    std::fs::create_dir_all(&assets_dir).map_err(|e| format!("Failed to create assets/: {e}"))?;
    let initial_ch = name.trim().chars().next().unwrap_or('?').to_uppercase().to_string();
    let svg = format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 64 64\">\n  <rect width=\"64\" height=\"64\" rx=\"14\" fill=\"#2563eb\"/>\n  <text x=\"32\" y=\"32\" dy=\"0.35em\" text-anchor=\"middle\" font-family=\"ui-sans-serif, system-ui, -apple-system, sans-serif\" font-size=\"32\" font-weight=\"600\" fill=\"#ffffff\">{}</text>\n</svg>\n",
        initial_ch.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
    );
    std::fs::write(assets_dir.join("icon.svg"), svg)
        .map_err(|e| format!("Failed to write assets/icon.svg: {e}"))?;

    let add = Command::new("git")
        .args(["-C", &cwd.to_string_lossy(), "-c", "core.safecrlf=false", "add", "--force", "--", "README.md", "assets/icon.svg"])
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("Failed to stage initial files: {e}"))?;
    if !add.status.success() {
        return Err(format!(
            "Failed to stage initial files: {}",
            String::from_utf8_lossy(&add.stderr).trim()
        ));
    }

    let commit = Command::new("git")
        .args(["-C", &cwd.to_string_lossy(), "commit", "--message", "Initial commit"])
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .output();
    match commit {
        Ok(o) if o.status.success() => Ok(None),
        Ok(o) => {
            let stderr = String::from_utf8_lossy(&o.stderr).to_string();
            let msg = if stderr.to_lowercase().contains("identity unknown")
                || stderr.to_lowercase().contains("tell me who you are")
            {
                "Git has no name or email on this machine. Set user.name and user.email, then commit.".to_string()
            } else {
                stderr
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .last()
                    .unwrap_or("Git could not make the first commit.")
                    .to_string()
            };
            Ok(Some(msg))
        }
        Err(e) => Ok(Some(e.to_string())),
    }
}

fn create_scratch_thread_folder(scratch_root: &str, thread_id: &str, title: &str) -> String {
    let date = now_iso().chars().take(10).collect::<String>();
    let words = sanitize_new_project_folder_name(title);
    let clean_id: String = thread_id
        .to_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    let short_id = if clean_id.len() > 8 {
        &clean_id[clean_id.len() - 8..]
    } else {
        &clean_id
    };
    let folder_name = format!("{date}-{words}-{short_id}");
    let target = Path::new(scratch_root).join(folder_name);
    let _ = std::fs::create_dir_all(&target);
    target.to_string_lossy().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Db;
    use axum::http::StatusCode;
    use tempfile_util::TempDir;

    mod tempfile_util {
        use std::path::{Path, PathBuf};
        use uuid::Uuid;

        pub struct TempDir(PathBuf);
        impl TempDir {
            pub fn new() -> Self {
                let p = std::env::temp_dir().join(format!("t3rs-proj-{}", Uuid::new_v4()));
                std::fs::create_dir_all(&p).unwrap();
                Self(p)
            }
            pub fn path(&self) -> &Path {
                &self.0
            }
        }
        impl Drop for TempDir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
    }

    #[tokio::test]
    async fn project_create_update_delete_and_idempotency_receipts() {
        let dir = TempDir::new();
        let workspace = dir.path().join("my-repo");
        std::fs::create_dir_all(&workspace).unwrap();
        let cfg = Arc::new(ServerConfig::for_test(dir.path()));
        let db = Arc::new(Db::open_at(&cfg.db_path).unwrap());
        let state = crate::http::AppState::new(db, cfg).unwrap();

        // 1. Create project
        let created = state
            .projects
            .mutate(&json!({
                "type": "project.create",
                "commandId": "cmd-c1",
                "projectId": "proj-1",
                "title": "My Repo",
                "workspaceRoot": workspace.to_string_lossy(),
                "scripts": [{
                    "id": "test",
                    "name": "Test",
                    "command": "cargo test",
                    "icon": "test",
                    "runOnWorktreeCreate": false,
                }]
            }))
            .await
            .unwrap();
        assert_eq!(created["id"], "proj-1");
        assert_eq!(created["title"], "My Repo");

        // 2. Retry same commandId -> idempotent
        let retried = state
            .projects
            .mutate(&json!({
                "type": "project.create",
                "commandId": "cmd-c1",
                "projectId": "proj-1",
                "title": "Ignored",
                "workspaceRoot": workspace.to_string_lossy(),
            }))
            .await
            .unwrap();
        assert_eq!(retried["id"], "proj-1");
        assert_eq!(retried["title"], "My Repo");

        // 3. Conflict on duplicate workspaceRoot -> rejects & persists rejected receipt
        let conflict = state
            .projects
            .mutate(&json!({
                "type": "project.create",
                "commandId": "cmd-c2",
                "projectId": "proj-2",
                "title": "Dup",
                "workspaceRoot": workspace.to_string_lossy(),
            }))
            .await
            .unwrap_err();
        assert!(matches!(conflict, ProjectServiceError::Conflict { .. }));

        // 4. Update title, pin, and delete
        let updated = state
            .projects
            .mutate(&json!({
                "type": "project.update",
                "commandId": "cmd-u1",
                "projectId": "proj-1",
                "title": "Renamed Repo",
                "pinned": true,
            }))
            .await
            .unwrap();
        assert_eq!(updated["title"], "Renamed Repo");
        assert!(updated["pinnedAt"].as_str().is_some());

        let snap = state.projects.snapshot().await.unwrap();
        assert_eq!(snap["projects"].as_array().unwrap().len(), 1);

        let deleted = state
            .projects
            .mutate(&json!({
                "type": "project.delete",
                "commandId": "cmd-d1",
                "projectId": "proj-1",
            }))
            .await
            .unwrap();
        assert!(deleted["deletedAt"].as_str().is_some());

        let snap2 = state.projects.snapshot().await.unwrap();
        assert_eq!(snap2["projects"].as_array().unwrap().len(), 0);
    }

    #[tokio::test]
    async fn ensure_scratch_create_new_and_http_project_routes() {
        use axum::body::Body;
        use axum::http::Request;
        use tower::ServiceExt;

        let dir = TempDir::new();
        let cfg = Arc::new(ServerConfig::for_test(dir.path()));
        let db = Arc::new(Db::open_at(&cfg.db_path).unwrap());
        let state = crate::http::AppState::new(db, cfg).unwrap();

        let s1 = state.projects.ensure_scratch().await.unwrap();
        let s2 = state.projects.ensure_scratch().await.unwrap();
        assert_eq!(s1["projectId"], s2["projectId"]);

        let created = state
            .projects
            .create_new(&json!({ "name": "Demo App!" }))
            .await
            .unwrap();
        assert!(created["workspaceRoot"].as_str().unwrap().ends_with("demo-app"));
        assert!(Path::new(created["workspaceRoot"].as_str().unwrap()).join("README.md").is_file());
        assert!(Path::new(created["workspaceRoot"].as_str().unwrap()).join(".git").is_dir());

        // Exercise HTTP GET /api/projects & POST /api/projects/mutate
        let app = crate::http::router(state.clone());
        let (_, token) = state
            .auth
            .issue_session(
                "test-client",
                crate::auth::ALL_GRANT_SCOPES
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect(),
                "bearer-session-token",
                &crate::auth::ClientRequestMeta {
                    label: Some("test".into()),
                    ip_address: None,
                    user_agent: None,
                    device_type: "desktop".into(),
                    os: None,
                    browser: None,
                },
            )
            .unwrap();
        let extra = dir.path().join("http-proj");
        std::fs::create_dir_all(&extra).unwrap();

        let mut_req = Request::builder()
            .method("POST")
            .uri("/api/projects/mutate")
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/json")
            .body(Body::from(
                json!({
                    "type": "project.create",
                    "commandId": "http-cmd-1",
                    "projectId": "http-proj-1",
                    "title": "HTTP Project",
                    "workspaceRoot": extra.to_string_lossy(),
                })
                .to_string(),
            ))
            .unwrap();
        let mut_res = app.clone().oneshot(mut_req).await.unwrap();
        assert_eq!(mut_res.status(), StatusCode::OK);

        let get_req = Request::builder()
            .method("GET")
            .uri("/api/projects")
            .header("authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        let get_res = app.oneshot(get_req).await.unwrap();
        assert_eq!(get_res.status(), StatusCode::OK);
        let body = axum::body::to_bytes(get_res.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        assert!(parsed["projects"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["id"] == "http-proj-1"));
    }
}
