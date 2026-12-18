//! Signed asset URLs, file streaming with Range/ETag/CSP headers, and
//! chunked attachment uploads matching `apps/server/src/assets/AssetAccess.ts`,
//! `AttachmentUpload.ts`, `attachmentStore.ts`, `attachmentPaths.ts`, and `http.ts`.

use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use base64::engine::general_purpose::{STANDARD as BASE64_STD, URL_SAFE_NO_PAD};
use base64::Engine;
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;
use uuid::Uuid;

use crate::auth::{AuthManager, PayloadSigner};
use crate::config::{
    ServerConfig, PROVIDER_SEND_TURN_MAX_DIRECT_FILE_BYTES, PROVIDER_SEND_TURN_MAX_FILE_BYTES,
    PROVIDER_SEND_TURN_MAX_IMAGE_BYTES,
};
use crate::db::{now_ms, Db};
use crate::http::AppState;
use crate::ws::RpcDispatchError;

pub const ASSET_ROUTE_PREFIX: &str = "/api/assets";
pub const ATTACHMENT_UPLOAD_ROUTE_PREFIX: &str = "/api/attachments/upload";

const ASSET_TOKEN_TTL_MS: i64 = 60 * 60 * 1000;
const PROJECT_FAVICON_TOKEN_BUCKET_MS: i64 = 30 * 60 * 1000;
const HTML_ATTACHMENT_TOKEN_BUCKET_MS: i64 = 30 * 60 * 1000;
const ATTACHMENT_UPLOAD_URL_TTL_MS: i64 = 10 * 60 * 1000;
const PENDING_SEGMENT: &str = "pending";
#[cfg(test)]
const HTML_RENDER_FULLSCREEN_PARAM: &str = "t3-fullscreen";
const MCP_APP_MAX_HTML_BYTES: usize = 2 * 1024 * 1024;
const PROJECT_FAVICON_FALLBACK_MARKER: &str = "__t3_fallback__.svg";

const SVG_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; sandbox";
const HTML_CSP: &str = "sandbox allow-scripts allow-forms allow-popups allow-downloads";
const DOWNLOAD_CSP: &str = "default-src 'none'; sandbox";

const HTML_RENDER_ESCAPE_SCRIPT: &str = "<script>\"use strict\";(()=>{var e=\"t3/notifications/keydown\";window.parent!==window&&window.addEventListener(\"keydown\",o=>{if(!o.isTrusted||o.key!==\"Escape\"||o.isComposing||o.repeat||document.fullscreenElement||document.querySelector(\":modal\"))return;let t=n=>{n!==o||o.defaultPrevented||o.cancelBubble||window.parent.postMessage({jsonrpc:\"2.0\",method:e,params:{key:o.key,code:o.code}},\"*\")};window.addEventListener(\"keydown\",t),setTimeout(()=>window.removeEventListener(\"keydown\",t))},!0);})();</script>";
const FILE_PREVIEW_SCROLL_SCRIPT: &str = "<script>\"use strict\";(()=>{var E=\"t3/notifications/file-preview-scroll\",i=\"t3/file-preview/restore-scroll\",r=\"t3/notifications/file-preview-scroll-restored\";var t=window.parent;if(t!==window){let o=0;window.addEventListener(\"scroll\",()=>{o||(o=requestAnimationFrame(()=>{o=0,t.postMessage({jsonrpc:\"2.0\",method:E,params:{x:scrollX,y:scrollY}},\"*\")}))},{passive:!0}),window.addEventListener(\"message\",({source:_,data:e})=>{if(_!==t||e?.jsonrpc!==\"2.0\"||e.method!==i)return;let{x:n,y:s}=e.params??{};typeof n!=\"number\"||typeof s!=\"number\"||(window.scrollTo({left:n,top:s,behavior:\"instant\"}),t.postMessage({jsonrpc:\"2.0\",method:r},\"*\"))})}})();</script>";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AttachmentUploadClaims {
    version: u8,
    kind: String,
    #[serde(rename = "type", default = "default_image_type")]
    attachment_type: String,
    #[serde(rename = "attachmentId")]
    attachment_id: String,
    name: String,
    #[serde(rename = "mimeType")]
    mime_type: String,
    #[serde(rename = "sizeBytes")]
    size_bytes: u64,
    #[serde(rename = "expiresAt")]
    expires_at: i64,
}

fn default_image_type() -> String {
    "image".to_string()
}

pub struct AssetManager {
    db: Arc<Db>,
    config: Arc<ServerConfig>,
    auth: Arc<AuthManager>,
}

impl AssetManager {
    pub fn new(db: Arc<Db>, config: Arc<ServerConfig>, auth: Arc<AuthManager>) -> Arc<Self> {
        Arc::new(Self { db, config, auth })
    }

    pub fn signer(&self) -> &PayloadSigner {
        &self.auth.asset_signer
    }

    pub fn is_server_internal_path(&self, path: &Path) -> bool {
        let canon = std::fs::canonicalize(path).unwrap_or_else(|_| lexical_normalize(path));
        let state_canon = std::fs::canonicalize(&self.config.state_dir)
            .unwrap_or_else(|_| lexical_normalize(&self.config.state_dir));
        let secrets_canon = std::fs::canonicalize(&self.config.secrets_dir)
            .unwrap_or_else(|_| lexical_normalize(&self.config.secrets_dir));
        if canon.starts_with(&secrets_canon) || canon.starts_with("/dev/fd") {
            return true;
        }
        if canon.parent() == Some(state_canon.as_path())
            && canon
                .file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|n| n.contains(".sqlite"))
        {
            return true;
        }
        false
    }

    fn resolve_thread_workspace_root(&self, thread_id: &str) -> Result<Option<PathBuf>, String> {
        self.db
            .with_conn(|conn| {
                let mut stmt = conn.prepare(
                    "SELECT t.project_id, json_extract(t.payload_json, '$.worktreePath'), p.workspace_root
                     FROM orchestration_v2_projection_threads t
                     LEFT JOIN projection_projects p ON p.project_id = t.project_id
                     WHERE t.thread_id = ?1 AND t.deleted_at IS NULL",
                )?;
                let mut rows = stmt.query([thread_id])?;
                if let Some(row) = rows.next()? {
                    let wt: Option<String> = row.get(1)?;
                    let root: Option<String> = row.get(2)?;
                    if let Some(w) = wt.filter(|s| !s.trim().is_empty()) {
                        return Ok(Some(PathBuf::from(w)));
                    }
                    if let Some(r) = root.filter(|s| !s.trim().is_empty()) {
                        return Ok(Some(PathBuf::from(r)));
                    }
                }
                Ok(None)
            })
            .map_err(|e| e.to_string())
    }

    fn resolve_project_favicon_hint(&self, cwd: &Path) -> Option<String> {
        let cwd_str = cwd.to_string_lossy().to_string();
        self.db
            .with_conn(|conn| {
                let mut stmt = conn.prepare(
                    "SELECT favicon_path FROM projection_projects
                     WHERE deleted_at IS NULL AND workspace_root = ?1 LIMIT 1",
                )?;
                let mut rows = stmt.query([cwd_str.as_str()])?;
                if let Some(row) = rows.next()? {
                    let fp: Option<String> = row.get(0)?;
                    return Ok(fp);
                }
                Ok(None)
            })
            .ok()
            .flatten()
    }

    pub fn create_url(&self, input: &Value) -> Result<Value, RpcDispatchError> {
        let resource = input.get("resource").ok_or_else(|| {
            RpcDispatchError::Fail(json!({
                "_tag": "AssetWorkspacePathValidationError",
                "resource": Value::Null,
            }))
        })?;
        let tag = resource.get("_tag").and_then(Value::as_str).unwrap_or("");
        let now = now_ms();
        let mut expires_at = now + ASSET_TOKEN_TTL_MS;
        let claims: Value;
        let file_name: String;
        let mut source_path: Option<String> = None;
        let mut image_dimensions: Option<(u32, u32)> = None;
        let mut file_revision: Option<String> = None;
        let mut mcp_proof_input: Option<String> = None;

        match tag {
            "workspace-file" | "draft-workspace-file" => {
                let raw_root = if tag == "workspace-file" {
                    let tid = resource.get("threadId").and_then(Value::as_str).unwrap_or("");
                    match self.resolve_thread_workspace_root(tid) {
                        Ok(Some(r)) => r,
                        Ok(None) => {
                            return Err(RpcDispatchError::Fail(json!({
                                "_tag": "AssetWorkspaceContextNotFoundError",
                                "resource": resource,
                            })));
                        }
                        Err(err) => {
                            return Err(RpcDispatchError::Fail(json!({
                                "_tag": "AssetWorkspaceContextResolutionError",
                                "resource": resource,
                                "cause": err,
                            })));
                        }
                    }
                } else {
                    let cwd = resource.get("cwd").and_then(Value::as_str).unwrap_or("");
                    if cwd.trim().is_empty() {
                        return Err(RpcDispatchError::Fail(json!({
                            "_tag": "AssetWorkspaceContextNotFoundError",
                            "resource": resource,
                        })));
                    }
                    PathBuf::from(cwd)
                };

                let req_path = resource.get("path").and_then(Value::as_str).unwrap_or("");
                let canon_root = std::fs::canonicalize(&raw_root).map_err(|e| {
                    RpcDispatchError::Fail(json!({
                        "_tag": "AssetWorkspaceResolutionError",
                        "resource": resource,
                        "cause": e.to_string(),
                    }))
                })?;

                let rel = if Path::new(req_path).is_absolute() {
                    path_relative_to(&canon_root, Path::new(req_path)).ok_or_else(|| {
                        RpcDispatchError::Fail(json!({
                            "_tag": "AssetWorkspacePathValidationError",
                            "resource": resource,
                            "cause": "Workspace file path must be relative to the project root.",
                        }))
                    })?
                } else {
                    normalize_relative_subpath(req_path).ok_or_else(|| {
                        RpcDispatchError::Fail(json!({
                            "_tag": "AssetWorkspacePathValidationError",
                            "resource": resource,
                            "cause": "Workspace file path must stay within project root.",
                        }))
                    })?
                };

                let rel_str = rel.to_string_lossy().replace('\\', "/");
                let is_draft_media = tag == "draft-workspace-file"
                    && (resource.get("disposition").and_then(Value::as_str) == Some("attachment")
                        || is_audio_ext(&rel_str)
                        || is_video_ext(&rel_str));
                if !is_draft_media && !is_preview_entry_path(&rel_str) {
                    return Err(RpcDispatchError::Fail(json!({
                        "_tag": "AssetPreviewTypeValidationError",
                        "resource": resource,
                    })));
                }

                let joined = canon_root.join(&rel);
                let canon_file = std::fs::canonicalize(&joined).map_err(|_| {
                    RpcDispatchError::Fail(json!({
                        "_tag": "AssetWorkspaceAssetNotFoundError",
                        "resource": resource,
                        "checkedPath": joined.to_string_lossy(),
                    }))
                })?;
                if self.is_server_internal_path(&canon_file) {
                    return Err(RpcDispatchError::Fail(json!({
                        "_tag": "AssetWorkspaceAssetNotFoundError",
                        "resource": resource,
                    })));
                }
                let meta = std::fs::metadata(&canon_file).map_err(|_| {
                    RpcDispatchError::Fail(json!({
                        "_tag": "AssetWorkspaceAssetNotFoundError",
                        "resource": resource,
                    }))
                })?;
                if !meta.is_file() {
                    return Err(RpcDispatchError::Fail(json!({
                        "_tag": "AssetWorkspaceAssetNotFoundError",
                        "resource": resource,
                    })));
                }

                let inside_root = canon_file.starts_with(&canon_root);
                if inside_root && !is_draft_media {
                    if !is_preview_entry_path(&canon_file.to_string_lossy()) {
                        return Err(RpcDispatchError::Fail(json!({
                            "_tag": "AssetPreviewTypeValidationError",
                            "resource": resource,
                        })));
                    }
                    image_dimensions = read_image_dimensions_from_path(&canon_file);
                    file_name = rel
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("asset")
                        .to_string();
                    if is_html_path(&rel_str) {
                        let rev = metadata_revision(&meta);
                        file_revision = Some(rev);
                        let base_rel = rel
                            .parent()
                            .map(|p| {
                                let s = p.to_string_lossy().replace('\\', "/");
                                if s.is_empty() { ".".to_string() } else { s }
                            })
                            .unwrap_or_else(|| ".".to_string());
                        claims = json!({
                            "version": 1,
                            "kind": "workspace-file",
                            "workspaceRoot": canon_root.to_string_lossy(),
                            "baseRelativePath": base_rel,
                            "entryFileName": file_name,
                            "expiresAt": expires_at,
                        });
                    } else {
                        claims = json!({
                            "version": 1,
                            "kind": "workspace-file-exact",
                            "workspaceRoot": canon_root.to_string_lossy(),
                            "relativePath": rel_str,
                            "expiresAt": expires_at,
                        });
                    }
                } else {
                    // Single-file exact media grant
                    let download = resource.get("disposition").and_then(Value::as_str) == Some("attachment");
                    image_dimensions = read_image_dimensions_from_path(&canon_file);
                    file_revision = Some(metadata_revision(&meta));
                    file_name = canon_file
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("file")
                        .to_string();
                    claims = json!({
                        "version": 1,
                        "kind": "media-file-exact",
                        "filePath": canon_file.to_string_lossy(),
                        "download": download,
                        "expiresAt": expires_at,
                    });
                }
            }
            "media-file" => {
                let raw_path = resource.get("path").and_then(Value::as_str).unwrap_or("");
                let expanded = expand_home(raw_path);
                let abs_path = if Path::new(&expanded).is_absolute() {
                    PathBuf::from(&expanded)
                } else {
                    let tid = resource.get("threadId").and_then(Value::as_str).unwrap_or("");
                    let root = match self.resolve_thread_workspace_root(tid) {
                        Ok(Some(r)) => r,
                        Ok(None) => {
                            return Err(RpcDispatchError::Fail(json!({
                                "_tag": "AssetWorkspaceContextNotFoundError",
                                "resource": resource,
                            })));
                        }
                        Err(err) => {
                            return Err(RpcDispatchError::Fail(json!({
                                "_tag": "AssetWorkspaceContextResolutionError",
                                "resource": resource,
                                "cause": err,
                            })));
                        }
                    };
                    root.join(expanded)
                };

                let canon_file = std::fs::canonicalize(&abs_path).map_err(|_| {
                    RpcDispatchError::Fail(json!({
                        "_tag": "AssetWorkspaceAssetNotFoundError",
                        "resource": resource,
                        "checkedPath": abs_path.to_string_lossy(),
                    }))
                })?;
                if self.is_server_internal_path(&canon_file) {
                    return Err(RpcDispatchError::Fail(json!({
                        "_tag": "AssetWorkspaceAssetNotFoundError",
                        "resource": resource,
                    })));
                }
                let download = resource.get("disposition").and_then(Value::as_str) == Some("attachment");
                let canon_str = canon_file.to_string_lossy().to_string();
                if !download && host_preview_mime_from_path(&canon_str).is_none() {
                    return Err(RpcDispatchError::Fail(json!({
                        "_tag": "AssetPreviewTypeValidationError",
                        "resource": resource,
                    })));
                }
                let meta = std::fs::metadata(&canon_file).map_err(|_| {
                    RpcDispatchError::Fail(json!({
                        "_tag": "AssetWorkspaceAssetNotFoundError",
                        "resource": resource,
                    }))
                })?;
                if !meta.is_file() {
                    return Err(RpcDispatchError::Fail(json!({
                        "_tag": "AssetWorkspaceAssetNotFoundError",
                        "resource": resource,
                    })));
                }
                image_dimensions = read_image_dimensions_from_path(&canon_file);
                file_revision = Some(metadata_revision(&meta));
                file_name = canon_file
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("media")
                    .to_string();
                claims = json!({
                    "version": 1,
                    "kind": "media-file-exact",
                    "filePath": canon_str,
                    "download": download,
                    "expiresAt": expires_at,
                });
            }
            "attachment" => {
                let attachment_id = resource
                    .get("attachmentId")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let att_path = resolve_attachment_path_by_id(&self.config.attachments_dir, attachment_id)
                    .ok_or_else(|| {
                        RpcDispatchError::Fail(json!({
                            "_tag": "AssetAttachmentNotFoundError",
                            "resource": resource,
                        }))
                    })?;

                let ext = parse_attachment_file_extension(attachment_id);
                let is_generic = ext.is_some();
                let req_mime = resource
                    .get("mimeType")
                    .and_then(Value::as_str)
                    .and_then(|m| m.split(';').next())
                    .map(str::trim)
                    .unwrap_or("");
                let is_video = req_mime.to_ascii_lowercase().starts_with("video/");
                let inline_preview_mime = if resource.get("disposition").and_then(Value::as_str)
                    == Some("inline")
                {
                    ext.as_deref().and_then(inline_preview_mime_for_extension)
                } else {
                    None
                };
                if !is_generic {
                    image_dimensions = read_image_dimensions_from_path(&att_path);
                }
                let download = is_generic && !is_video && inline_preview_mime.is_none();
                let resolved_mime = inline_preview_mime
                    .map(str::to_string)
                    .or_else(|| {
                        if is_video {
                            Some(req_mime.to_string())
                        } else if download && !req_mime.is_empty() {
                            Some(req_mime.to_string())
                        } else {
                            None
                        }
                    });
                if resolved_mime.as_deref() == Some("text/html") {
                    expires_at = ((expires_at + HTML_ATTACHMENT_TOKEN_BUCKET_MS - 1)
                        / HTML_ATTACHMENT_TOKEN_BUCKET_MS)
                        * HTML_ATTACHMENT_TOKEN_BUCKET_MS;
                }

                let mut cobj = Map::new();
                cobj.insert("version".into(), json!(1));
                cobj.insert("kind".into(), json!("attachment"));
                cobj.insert("attachmentId".into(), json!(attachment_id));
                if download {
                    cobj.insert("download".into(), json!(true));
                }
                if let Some(fname) = resource.get("fileName").and_then(Value::as_str) {
                    cobj.insert("fileName".into(), json!(fname));
                }
                if let Some(m) = resolved_mime {
                    cobj.insert("mimeType".into(), json!(m));
                }
                if resource.get("renderIntent").and_then(Value::as_str) == Some("mcp-app")
                    && inline_preview_mime == Some("text/html")
                {
                    cobj.insert("renderIntent".into(), json!("mcp-app"));
                    if let Some(doc_id) = resource.get("mcpAppDocumentId").and_then(Value::as_str) {
                        cobj.insert("mcpAppDocumentId".into(), json!(doc_id));
                        mcp_proof_input = Some(doc_id.to_string());
                    }
                }
                cobj.insert("expiresAt".into(), json!(expires_at));
                claims = Value::Object(cobj);
                file_name = resource
                    .get("fileName")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .unwrap_or_else(|| {
                        att_path
                            .file_name()
                            .and_then(|s| s.to_str())
                            .unwrap_or("attachment")
                            .to_string()
                    });
            }
            "tool-output-image" => {
                let tid = resource.get("threadId").and_then(Value::as_str).unwrap_or("");
                let iid = resource.get("itemId").and_then(Value::as_str).unwrap_or("");
                let idx = resource.get("index").and_then(Value::as_u64).unwrap_or(0) as usize;
                let (mime, bytes) = self.read_tool_output_image(tid, iid, idx).ok_or_else(|| {
                    RpcDispatchError::Fail(json!({
                        "_tag": "AssetWorkspaceAssetNotFoundError",
                        "resource": resource,
                    }))
                })?;
                image_dimensions = read_image_dimensions_from_bytes(&bytes);
                let subtype = mime.strip_prefix("image/").unwrap_or("png");
                file_name = format!("image-{}.{}", idx + 1, subtype);
                claims = json!({
                    "version": 1,
                    "kind": "tool-output-image",
                    "threadId": tid,
                    "itemId": iid,
                    "index": idx,
                    "expiresAt": expires_at,
                });
            }
            "project-favicon" => {
                let cwd = resource.get("cwd").and_then(Value::as_str).unwrap_or("");
                let root = PathBuf::from(cwd);
                let canon_root = std::fs::canonicalize(&root).map_err(|e| {
                    RpcDispatchError::Fail(json!({
                        "_tag": "AssetWorkspaceResolutionError",
                        "resource": resource,
                        "cause": e.to_string(),
                    }))
                })?;
                let hint = resource
                    .get("path")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .or_else(|| self.resolve_project_favicon_hint(&canon_root))
                    .or_else(|| discover_favicon_in_dir(&canon_root));

                expires_at = ((now / PROJECT_FAVICON_TOKEN_BUCKET_MS) + 2)
                    * PROJECT_FAVICON_TOKEN_BUCKET_MS;
                if let Some(fav_rel) = hint.filter(|h| is_project_favicon_path(h)) {
                    let candidate = canon_root.join(&fav_rel);
                    if let Ok(canon_fav) = std::fs::canonicalize(&candidate) {
                        if canon_fav.starts_with(&canon_root)
                            && canon_fav.is_file()
                            && !self.is_server_internal_path(&canon_fav)
                        {
                            let bytes = std::fs::read(&canon_fav).map_err(|e| {
                                RpcDispatchError::Fail(json!({
                                    "_tag": "AssetProjectFaviconInspectionError",
                                    "resource": resource,
                                    "cause": e.to_string(),
                                }))
                            })?;
                            let rev = hex::encode_sha256(&bytes);
                            let base = canon_fav
                                .file_name()
                                .and_then(|s| s.to_str())
                                .unwrap_or("favicon.ico");
                            source_path = Some(fav_rel.clone());
                            file_name = format!("v{rev}-{base}");
                            claims = json!({
                                "version": 1,
                                "kind": "project-favicon",
                                "workspaceRoot": canon_root.to_string_lossy(),
                                "relativePath": fav_rel,
                                "expiresAt": expires_at,
                            });
                        } else {
                            file_name = PROJECT_FAVICON_FALLBACK_MARKER.to_string();
                            claims = json!({
                                "version": 1,
                                "kind": "project-favicon",
                                "workspaceRoot": canon_root.to_string_lossy(),
                                "relativePath": null,
                                "expiresAt": expires_at,
                            });
                        }
                    } else {
                        return Err(RpcDispatchError::Fail(json!({
                            "_tag": "AssetProjectFaviconNotFoundError",
                            "resource": resource,
                        })));
                    }
                } else {
                    file_name = PROJECT_FAVICON_FALLBACK_MARKER.to_string();
                    claims = json!({
                        "version": 1,
                        "kind": "project-favicon",
                        "workspaceRoot": canon_root.to_string_lossy(),
                        "relativePath": null,
                        "expiresAt": expires_at,
                    });
                }
            }
            "environment-theme-background" => {
                let theme_id = resource.get("themeId").and_then(Value::as_str).unwrap_or("");
                file_name = format!("{theme_id}-background");
                claims = json!({
                    "version": 1,
                    "kind": "environment-theme-background",
                    "themeId": theme_id,
                    "expiresAt": expires_at,
                });
            }
            "github-media" => {
                return Err(RpcDispatchError::Fail(json!({
                    "_tag": "AssetGitHubMediaUrlValidationError",
                })));
            }
            _ => {
                return Err(RpcDispatchError::Fail(json!({
                    "_tag": "AssetPreviewTypeValidationError",
                    "resource": resource,
                })));
            }
        }

        let payload_json = serde_json::to_vec(&claims).map_err(|e| {
            RpcDispatchError::Fail(json!({
                "_tag": "AssetSigningKeyLoadError",
                "resource": resource,
                "cause": e.to_string(),
            }))
        })?;
        let encoded_payload = URL_SAFE_NO_PAD.encode(payload_json);
        let signature = self.signer().sign_raw(&encoded_payload).map_err(|e| {
            RpcDispatchError::Fail(json!({
                "_tag": "AssetSigningKeyLoadError",
                "resource": resource,
                "cause": e,
            }))
        })?;
        let token = format!("{encoded_payload}.{signature}");

        let mcp_proof = if mcp_proof_input.is_some() {
            Some(
                self.signer()
                    .sign_raw(&format!("mcp-app-document:{encoded_payload}"))
                    .map_err(|e| {
                        RpcDispatchError::Fail(json!({
                            "_tag": "AssetSigningKeyLoadError",
                            "resource": resource,
                            "cause": e,
                        }))
                    })?,
            )
        } else {
            None
        };

        let mut out = Map::new();
        out.insert(
            "relativeUrl".into(),
            json!(format!(
                "{ASSET_ROUTE_PREFIX}/{token}/{}",
                encode_uri_component(&file_name)
            )),
        );
        out.insert("expiresAt".into(), json!(expires_at));
        if let Some(sp) = source_path {
            out.insert("sourcePath".into(), json!(sp));
        }
        if let Some((w, h)) = image_dimensions {
            out.insert("imageDimensions".into(), json!({ "width": w, "height": h }));
        }
        if let Some(fr) = file_revision {
            out.insert("fileRevision".into(), json!(fr));
        }
        if let Some(p) = mcp_proof {
            out.insert("mcpAppDocumentProof".into(), json!(p));
        }
        Ok(Value::Object(out))
    }

    pub fn persist_chat_attachments(&self, input: &Value) -> Result<Value, RpcDispatchError> {
        let thread_id = input.get("threadId").and_then(Value::as_str).unwrap_or("");
        let message_id = input
            .get("messageId")
            .and_then(Value::as_str)
            .unwrap_or("");
        let attachments = input
            .get("attachments")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                RpcDispatchError::Fail(json!({
                    "_tag": "PersistChatAttachmentsError",
                    "message": "Missing attachments array.",
                }))
            })?;

        std::fs::create_dir_all(&self.config.attachments_dir).map_err(|e| {
            RpcDispatchError::Fail(json!({
                "_tag": "PersistChatAttachmentsError",
                "message": format!("Could not prepare attachments directory: {e}"),
            }))
        })?;

        let mut persisted = Vec::with_capacity(attachments.len());
        for (idx, att) in attachments.iter().enumerate() {
            let name = att.get("name").and_then(Value::as_str).unwrap_or("image");
            let mime = att
                .get("mimeType")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();
            let size_bytes = att.get("sizeBytes").and_then(Value::as_u64).unwrap_or(0);
            let data_url = att.get("dataUrl").and_then(Value::as_str).unwrap_or("");

            let (parsed_mime, b64) = parse_base64_data_url(data_url).ok_or_else(|| {
                RpcDispatchError::Fail(json!({
                    "_tag": "PersistChatAttachmentsError",
                    "message": format!("Attachment {name} has an invalid image payload."),
                }))
            })?;
            if parsed_mime != mime {
                return Err(RpcDispatchError::Fail(json!({
                    "_tag": "PersistChatAttachmentsError",
                    "message": format!("Attachment {name} has an invalid image payload."),
                })));
            }
            let bytes = BASE64_STD.decode(b64).map_err(|e| {
                RpcDispatchError::Fail(json!({
                    "_tag": "PersistChatAttachmentsError",
                    "message": format!("Attachment {name} is not valid base64: {e}"),
                }))
            })?;
            if (bytes.len() as u64) != size_bytes || size_bytes > PROVIDER_SEND_TURN_MAX_IMAGE_BYTES {
                return Err(RpcDispatchError::Fail(json!({
                    "_tag": "PersistChatAttachmentsError",
                    "message": format!("Attachment {name} size does not match its payload."),
                })));
            }

            let raw_id =
                create_deterministic_attachment_id(thread_id, message_id, idx, &bytes).ok_or_else(
                    || {
                        RpcDispatchError::Fail(json!({
                            "_tag": "PersistChatAttachmentsError",
                            "message": "Could not allocate an attachment identifier.",
                        }))
                    },
                )?;
            let ext = infer_image_extension(&mime, name);
            let rel = format!("{raw_id}{ext}");
            let target = resolve_attachment_relative_path(&self.config.attachments_dir, &rel)
                .ok_or_else(|| {
                    RpcDispatchError::Fail(json!({
                        "_tag": "PersistChatAttachmentsError",
                        "message": "Invalid attachment destination path.",
                    }))
                })?;
            if let Some(parent) = target.parent() {
                std::fs::create_dir_all(parent).map_err(|e| {
                    RpcDispatchError::Fail(json!({
                        "_tag": "PersistChatAttachmentsError",
                        "message": format!("Could not persist attachment {name}: {e}"),
                    }))
                })?;
            }
            std::fs::write(&target, &bytes).map_err(|e| {
                RpcDispatchError::Fail(json!({
                    "_tag": "PersistChatAttachmentsError",
                    "message": format!("Could not persist attachment {name}: {e}"),
                }))
            })?;
            persisted.push(json!({
                "type": "image",
                "id": raw_id,
                "name": name,
                "mimeType": att.get("mimeType").and_then(Value::as_str).unwrap_or(&mime),
                "sizeBytes": size_bytes,
            }));
        }
        Ok(json!({ "attachments": persisted }))
    }

    pub fn create_upload_url(&self, input: &Value) -> Result<Value, RpcDispatchError> {
        let attachment_type = input
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("image");
        let raw_name = input
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        let mime_type = input
            .get("mimeType")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        let size_bytes = input.get("sizeBytes").and_then(Value::as_u64).unwrap_or(0);

        let max_bytes = if attachment_type == "file" {
            PROVIDER_SEND_TURN_MAX_DIRECT_FILE_BYTES
        } else {
            PROVIDER_SEND_TURN_MAX_IMAGE_BYTES
        };
        if raw_name.is_empty()
            || mime_type.is_empty()
            || size_bytes == 0
            || size_bytes > max_bytes
        {
            return Err(RpcDispatchError::Fail(json!({
                "_tag": "AttachmentUploadSigningKeyError",
                "cause": "Invalid attachment upload parameters.",
            })));
        }

        let name = if attachment_type == "file"
            && (mime_type.eq_ignore_ascii_case("image/svg+xml")
                || raw_name.to_ascii_lowercase().ends_with(".svg"))
            && !raw_name.to_ascii_lowercase().ends_with(".svg")
        {
            format!("{raw_name}.svg")
        } else {
            raw_name.to_string()
        };

        let file_ext_opt = if attachment_type == "file" {
            Some(attachment_file_extension(&name))
        } else {
            None
        };
        let attachment_id = create_pending_attachment_id(file_ext_opt.as_deref());
        let expires_at = now_ms() + ATTACHMENT_UPLOAD_URL_TTL_MS;

        let claims = AttachmentUploadClaims {
            version: 1,
            kind: "attachment-upload".to_string(),
            attachment_type: attachment_type.to_string(),
            attachment_id: attachment_id.clone(),
            name,
            mime_type: mime_type.to_string(),
            size_bytes,
            expires_at,
        };
        let token = self.signer().sign(&claims).map_err(|e| {
            RpcDispatchError::Fail(json!({
                "_tag": "AttachmentUploadSigningKeyError",
                "cause": e,
            }))
        })?;
        Ok(json!({
            "attachmentId": attachment_id,
            "relativeUrl": format!("{ATTACHMENT_UPLOAD_ROUTE_PREFIX}/{token}"),
            "expiresAt": expires_at,
        }))
    }

    pub fn delete_attachment(&self, input: &Value) {
        let attachment_id = input
            .get("attachmentId")
            .and_then(Value::as_str)
            .unwrap_or("");
        if parse_thread_segment_from_attachment_id(attachment_id).as_deref()
            != Some(PENDING_SEGMENT)
        {
            return;
        }
        if let Some(path) =
            resolve_attachment_path_by_id(&self.config.attachments_dir, attachment_id)
        {
            let _ = std::fs::remove_file(&path);
            let _ = std::fs::remove_file(format!("{}.txt", path.display()));
        }
    }

    fn read_tool_output_image(
        &self,
        thread_id: &str,
        item_id: &str,
        index: usize,
    ) -> Option<(String, Vec<u8>)> {
        let payload_json: String = self
            .db
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT payload_json FROM orchestration_v2_projection_turn_items
                     WHERE thread_id = ?1 AND turn_item_id = ?2",
                    [thread_id, item_id],
                    |r| r.get(0),
                )
            })
            .ok()?;
        let item: Value = serde_json::from_str(&payload_json).ok()?;
        let mut images = Vec::new();
        collect_inline_images(&item, &mut images);
        let (mime, b64) = images.get(index)?;
        let bytes = BASE64_STD.decode(b64).ok()?;
        Some((mime.clone(), bytes))
    }

    fn resolve_claims_asset(&self, token: &str, rel_path: &str) -> Option<ResolvedAsset> {
        let (encoded_payload, sig) = token.split_once('.')?;
        if encoded_payload.is_empty() || sig.is_empty() {
            return None;
        }
        if !self.signer().verify_raw(encoded_payload, sig) {
            return None;
        }
        let payload_bytes = URL_SAFE_NO_PAD.decode(encoded_payload).ok()?;
        let claims: Value = serde_json::from_slice(&payload_bytes).ok()?;
        let exp = claims.get("expiresAt").and_then(Value::as_i64)?;
        if exp <= now_ms() {
            return None;
        }
        let kind = claims.get("kind").and_then(Value::as_str)?;
        match kind {
            "attachment" => {
                let id = claims.get("attachmentId").and_then(Value::as_str)?;
                let path = resolve_attachment_path_by_id(&self.config.attachments_dir, id)?;
                let meta = std::fs::metadata(&path).ok()?;
                if !meta.is_file() {
                    return None;
                }
                let mcp_proof = claims
                    .get("mcpAppDocumentId")
                    .and_then(Value::as_str)
                    .and_then(|_| {
                        self.signer()
                            .sign_raw(&format!("mcp-app-document:{encoded_payload}"))
                            .ok()
                    });
                Some(ResolvedAsset::File {
                    path,
                    download: claims
                        .get("download")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    file_name: claims
                        .get("fileName")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                    mime_type: claims
                        .get("mimeType")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                    render_intent: claims
                        .get("renderIntent")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                    mcp_app_document_proof: mcp_proof,
                })
            }
            "workspace-file-exact" => {
                let root = PathBuf::from(claims.get("workspaceRoot")?.as_str()?);
                let rel = claims.get("relativePath")?.as_str()?;
                let candidate = root.join(rel);
                let canon_root = std::fs::canonicalize(&root).ok()?;
                let canon = std::fs::canonicalize(&candidate).ok()?;
                if !canon.starts_with(&canon_root)
                    || !canon.is_file()
                    || self.is_server_internal_path(&canon)
                {
                    return None;
                }
                let render_intent = if is_preview_entry_path(&canon.to_string_lossy()) {
                    Some("file-preview".to_string())
                } else {
                    None
                };
                Some(ResolvedAsset::File {
                    path: canon,
                    download: false,
                    file_name: None,
                    mime_type: None,
                    render_intent,
                    mcp_app_document_proof: None,
                })
            }
            "workspace-file" => {
                let root = PathBuf::from(claims.get("workspaceRoot")?.as_str()?);
                let base_rel = claims.get("baseRelativePath")?.as_str()?;
                let decoded_rel = percent_decode_str(rel_path)?;
                let sub = normalize_relative_subpath(&decoded_rel)?;
                let joined = if base_rel == "." || base_rel.is_empty() {
                    root.join(sub)
                } else {
                    root.join(base_rel).join(sub)
                };
                let canon_root = std::fs::canonicalize(&root).ok()?;
                let canon = std::fs::canonicalize(&joined).ok()?;
                if !canon.starts_with(&canon_root)
                    || !canon.is_file()
                    || self.is_server_internal_path(&canon)
                {
                    return None;
                }
                Some(ResolvedAsset::File {
                    path: canon,
                    download: false,
                    file_name: None,
                    mime_type: None,
                    render_intent: Some("file-preview".to_string()),
                    mcp_app_document_proof: None,
                })
            }
            "media-file-exact" => {
                let fp = PathBuf::from(claims.get("filePath")?.as_str()?);
                let decoded = percent_decode_str(rel_path)?;
                let base = fp.file_name()?.to_str()?;
                if decoded != base {
                    return None;
                }
                let canon = std::fs::canonicalize(&fp).ok()?;
                if canon != fp || !canon.is_file() || self.is_server_internal_path(&canon) {
                    return None;
                }
                Some(ResolvedAsset::File {
                    path: canon,
                    download: claims
                        .get("download")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    file_name: Some(base.to_string()),
                    mime_type: None,
                    render_intent: None,
                    mcp_app_document_proof: None,
                })
            }
            "project-favicon" => {
                let root = PathBuf::from(claims.get("workspaceRoot")?.as_str()?);
                let rel = claims.get("relativePath")?.as_str()?;
                let canon_root = std::fs::canonicalize(&root).ok()?;
                let canon = std::fs::canonicalize(canon_root.join(rel)).ok()?;
                if !canon.starts_with(&canon_root)
                    || !canon.is_file()
                    || self.is_server_internal_path(&canon)
                {
                    return None;
                }
                Some(ResolvedAsset::File {
                    path: canon,
                    download: false,
                    file_name: None,
                    mime_type: None,
                    render_intent: None,
                    mcp_app_document_proof: None,
                })
            }
            "tool-output-image" => {
                let tid = claims.get("threadId")?.as_str()?;
                let iid = claims.get("itemId")?.as_str()?;
                let idx = claims.get("index")?.as_u64()? as usize;
                let (mime, bytes) = self.read_tool_output_image(tid, iid, idx)?;
                Some(ResolvedAsset::Bytes { bytes, mime_type: mime })
            }
            "environment-theme-background" => {
                let tid = claims.get("themeId")?.as_str()?;
                for ext in ["webp", "png", "jpg", "jpeg"] {
                    let candidate = self
                        .config
                        .environment_themes_dir
                        .join(format!("{tid}.{ext}"));
                    if let Ok(canon) = std::fs::canonicalize(&candidate) {
                        if canon.is_file() && !self.is_server_internal_path(&canon) {
                            return Some(ResolvedAsset::File {
                                path: canon,
                                download: false,
                                file_name: None,
                                mime_type: None,
                                render_intent: None,
                                mcp_app_document_proof: None,
                            });
                        }
                    }
                }
                None
            }
            _ => None,
        }
    }
}

enum ResolvedAsset {
    Bytes {
        bytes: Vec<u8>,
        mime_type: String,
    },
    File {
        path: PathBuf,
        download: bool,
        file_name: Option<String>,
        mime_type: Option<String>,
        render_intent: Option<String>,
        mcp_app_document_proof: Option<String>,
    },
}

#[derive(Deserialize)]
pub struct AssetQuery {
    #[serde(rename = "t3-fullscreen")]
    fullscreen: Option<String>,
}

pub async fn get_asset_route(
    State(state): State<Arc<AppState>>,
    method: Method,
    AxumPath(rest): AxumPath<String>,
    Query(query): Query<AssetQuery>,
    headers: HeaderMap,
) -> Response {
    if method != Method::GET && method != Method::HEAD {
        return (StatusCode::METHOD_NOT_ALLOWED, "Method Not Allowed").into_response();
    }
    let Some((token, rel_path)) = rest.split_once('/') else {
        return (StatusCode::NOT_FOUND, "Not Found").into_response();
    };
    let Some(asset) = state.assets.resolve_claims_asset(token, rel_path) else {
        return (StatusCode::NOT_FOUND, "Not Found").into_response();
    };
    let is_head = method == Method::HEAD;
    let if_none_match = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok());
    let range_hdr = if is_head {
        None
    } else {
        headers.get(header::RANGE).and_then(|v| v.to_str().ok())
    };
    let if_range_hdr = headers
        .get(header::IF_RANGE)
        .and_then(|v| v.to_str().ok());

    match asset {
        ResolvedAsset::Bytes { bytes, mime_type } => {
            let hash = hex::encode_sha256(&bytes);
            let etag = format!("W/\"b-{}\"", &hash[..32]);
            let mut resp_headers = HeaderMap::new();
            insert_hdr(&mut resp_headers, header::CACHE_CONTROL, "private, max-age=3600");
            insert_hdr(&mut resp_headers, header::X_CONTENT_TYPE_OPTIONS, "nosniff");
            insert_hdr(&mut resp_headers, header::CONTENT_TYPE, &mime_type);
            insert_hdr(&mut resp_headers, header::ETAG, &etag);
            if matches_if_none_match(if_none_match, Some(&etag)) {
                insert_hdr(&mut resp_headers, header::VARY, "Accept-Encoding");
                return (StatusCode::NOT_MODIFIED, resp_headers).into_response();
            }
            let len = bytes.len();
            insert_hdr(&mut resp_headers, header::CONTENT_LENGTH, &len.to_string());
            let body = if is_head { Body::empty() } else { Body::from(bytes) };
            (StatusCode::OK, resp_headers, body).into_response()
        }
        ResolvedAsset::File {
            path,
            download,
            file_name,
            mime_type,
            render_intent,
            mcp_app_document_proof,
        } => {
            let mut resp_headers = build_asset_response_headers(
                &path,
                download,
                file_name.as_deref(),
                mime_type.as_deref(),
            );
            let is_file_preview = render_intent.as_deref() == Some("file-preview");
            if is_file_preview {
                insert_hdr(&mut resp_headers, header::CACHE_CONTROL, "private, no-cache");
            }
            if mcp_app_document_proof.is_some() {
                insert_hdr(&mut resp_headers, header::CACHE_CONTROL, "private, no-store");
                insert_hdr(&mut resp_headers, header::REFERRER_POLICY, "no-referrer");
            }
            let ctype = resp_headers
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();

            if !download && ctype == "text/html; charset=utf-8" && is_file_preview {
                if let Ok(mut bytes) = tokio::fs::read(&path).await {
                    if bytes.len() <= MCP_APP_MAX_HTML_BYTES {
                        bytes.extend_from_slice(FILE_PREVIEW_SCROLL_SCRIPT.as_bytes());
                        if query.fullscreen.is_some() {
                            bytes.extend_from_slice(HTML_RENDER_ESCAPE_SCRIPT.as_bytes());
                        }
                        return serve_hashed_preview_bytes(
                            bytes,
                            resp_headers,
                            is_head,
                            if_none_match,
                            range_hdr,
                        );
                    }
                }
            }

            if !download && ctype == "text/html; charset=utf-8" && query.fullscreen.is_some() {
                if let Ok(mut bytes) = tokio::fs::read(&path).await {
                    bytes.extend_from_slice(HTML_RENDER_ESCAPE_SCRIPT.as_bytes());
                    let len = bytes.len();
                    insert_hdr(&mut resp_headers, header::CONTENT_LENGTH, &len.to_string());
                    let body = if is_head { Body::empty() } else { Body::from(bytes) };
                    return (StatusCode::OK, resp_headers, body).into_response();
                }
            }

            let Ok(file_bytes) = tokio::fs::read(&path).await else {
                return (StatusCode::NOT_FOUND, "Not Found").into_response();
            };
            let is_media = mime_type
                .as_deref()
                .is_some_and(|m| m.to_ascii_lowercase().starts_with("audio/") || m.to_ascii_lowercase().starts_with("video/"));
            if is_media {
                insert_hdr(&mut resp_headers, header::CACHE_CONTROL, "private, no-store");
            }
            if is_file_preview && !is_media && (range_hdr.is_none() || if_none_match.is_some())
                && file_bytes.len() <= MCP_APP_MAX_HTML_BYTES
            {
                return serve_hashed_preview_bytes(
                    file_bytes,
                    resp_headers,
                    is_head,
                    if_none_match,
                    range_hdr,
                );
            }

            let meta = std::fs::metadata(&path).ok();
            let mut computed_etag: Option<String> = None;
            if !is_media && !is_file_preview {
                if let Some(m) = &meta {
                    let mtime_ms = m
                        .modified()
                        .ok()
                        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                        .map(|d| d.as_millis() as u64)
                        .unwrap_or(0);
                    let etag = format!("W/\"{:x}-{:x}\"", file_bytes.len(), mtime_ms);
                    computed_etag = Some(etag.clone());
                    insert_hdr(&mut resp_headers, header::ETAG, &etag);
                    if let Some(mod_t) = m.modified().ok() {
                        insert_hdr(&mut resp_headers, header::LAST_MODIFIED, &format_http_date(mod_t));
                    }
                }
                if matches_if_none_match(if_none_match, computed_etag.as_deref()) {
                    insert_hdr(&mut resp_headers, header::VARY, "Accept-Encoding");
                    return (StatusCode::NOT_MODIFIED, resp_headers).into_response();
                }
            }

            insert_hdr(&mut resp_headers, header::ACCEPT_RANGES, "bytes");
            let total = file_bytes.len() as u64;
            if !is_head {
                if let Some(rh) = range_hdr.filter(|_| if_range_hdr.is_none()) {
                    match parse_byte_range(rh, total) {
                        Some(ByteRange::Unsatisfiable) => {
                            insert_hdr(
                                &mut resp_headers,
                                header::CONTENT_RANGE,
                                &format!("bytes */{total}"),
                            );
                            return (StatusCode::RANGE_NOT_SATISFIABLE, resp_headers).into_response();
                        }
                        Some(ByteRange::Range { start, len }) => {
                            let s = start as usize;
                            let e = s + (len as usize);
                            insert_hdr(
                                &mut resp_headers,
                                header::CONTENT_RANGE,
                                &format!("bytes {start}-{}/{total}", start + len - 1),
                            );
                            insert_hdr(&mut resp_headers, header::CONTENT_LENGTH, &len.to_string());
                            return (
                                StatusCode::PARTIAL_CONTENT,
                                resp_headers,
                                Body::from(file_bytes[s..e].to_vec()),
                            )
                                .into_response();
                        }
                        None => {}
                    }
                }
            }
            insert_hdr(&mut resp_headers, header::CONTENT_LENGTH, &total.to_string());
            let body = if is_head {
                Body::empty()
            } else {
                Body::from(file_bytes)
            };
            (StatusCode::OK, resp_headers, body).into_response()
        }
    }
}

pub async fn post_attachment_upload(
    State(state): State<Arc<AppState>>,
    AxumPath(token): AxumPath<String>,
    headers: HeaderMap,
    request: axum::extract::Request,
) -> Response {
    let Some(claims) = state.assets.signer().verify::<AttachmentUploadClaims>(&token) else {
        return (StatusCode::NOT_FOUND, "Not Found").into_response();
    };
    if claims.expires_at <= now_ms() {
        return (StatusCode::NOT_FOUND, "Not Found").into_response();
    }

    if let Some(cl_hdr) = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
    {
        match cl_hdr.trim().parse::<u64>() {
            Ok(n) if n == claims.size_bytes => {}
            _ => {
                return (
                    StatusCode::BAD_REQUEST,
                    "Content-Length must match the upload size.",
                )
                    .into_response();
            }
        }
    }

    if claims.size_bytes > (PROVIDER_SEND_TURN_MAX_FILE_BYTES as u64)
        && !is_direct_route(&headers, &state.config)
    {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            "This connection accepts files up to 50 MB.",
        )
            .into_response();
    }

    let ext = if claims.attachment_type == "file" {
        attachment_file_extension(&claims.name)
    } else {
        infer_image_extension(&claims.mime_type, &claims.name).to_string()
    };
    let rel_path = format!("{}{ext}", claims.attachment_id);
    let Some(final_path) =
        resolve_attachment_relative_path(&state.config.attachments_dir, &rel_path)
    else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "Failed to resolve attachment path.")
            .into_response();
    };
    let part_rel = format!("{rel_path}.{}.part", Uuid::new_v4());
    let Some(part_path) =
        resolve_attachment_relative_path(&state.config.attachments_dir, &part_rel)
    else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "Failed to resolve attachment path.")
            .into_response();
    };

    if let Some(parent) = final_path.parent() {
        if let Err(e) = tokio::fs::create_dir_all(parent).await {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Failed to prepare upload directory: {e}"),
            )
                .into_response();
        }
    }

    let mut file = match tokio::fs::File::create(&part_path).await {
        Ok(f) => f,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Failed to persist upload: {e}"),
            )
                .into_response();
        }
    };

    let mut body_stream = request.into_body().into_data_stream();
    let mut received: u64 = 0;
    let mut hasher = Sha256::new();
    while let Some(chunk_res) = body_stream.next().await {
        let Ok(chunk) = chunk_res else {
            let _ = tokio::fs::remove_file(&part_path).await;
            return (StatusCode::BAD_REQUEST, "Failed reading upload body.").into_response();
        };
        received = received.saturating_add(chunk.len() as u64);
        if received > claims.size_bytes {
            let _ = tokio::fs::remove_file(&part_path).await;
            return (
                StatusCode::BAD_REQUEST,
                format!(
                    "Body was {received} bytes, expected {}.",
                    claims.size_bytes
                ),
            )
                .into_response();
        }
        hasher.update(&chunk);
        if file.write_all(&chunk).await.is_err() {
            let _ = tokio::fs::remove_file(&part_path).await;
            return (StatusCode::INTERNAL_SERVER_ERROR, "Failed to persist upload.")
                .into_response();
        }
    }
    if file.flush().await.is_err() {
        let _ = tokio::fs::remove_file(&part_path).await;
        return (StatusCode::INTERNAL_SERVER_ERROR, "Failed to persist upload.").into_response();
    }
    drop(file);

    if received != claims.size_bytes {
        let _ = tokio::fs::remove_file(&part_path).await;
        return (
            StatusCode::BAD_REQUEST,
            format!(
                "Body was {received} bytes, expected {}.",
                claims.size_bytes
            ),
        )
            .into_response();
    }

    let uploaded_hash: [u8; 32] = hasher.finalize().into();

    let published = match std::fs::hard_link(&part_path, &final_path) {
        Ok(()) => true,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => false,
        Err(_) => {
            // Fallback for filesystems disallowing hard_link: try exclusive open/copy
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&final_path)
            {
                Ok(mut dest) => {
                    let ok = std::fs::File::open(&part_path)
                        .and_then(|mut src| std::io::copy(&mut src, &mut dest))
                        .is_ok();
                    if !ok {
                        let _ = std::fs::remove_file(&final_path);
                    }
                    ok
                }
                Err(e2) if e2.kind() == std::io::ErrorKind::AlreadyExists => false,
                Err(_) => false,
            }
        }
    };

    let _ = tokio::fs::remove_file(&part_path).await;

    if !published {
        let existing_match = std::fs::metadata(&final_path)
            .ok()
            .filter(|m| m.len() == claims.size_bytes)
            .and_then(|_| std::fs::read(&final_path).ok())
            .map(|existing| {
                let h: [u8; 32] = Sha256::digest(&existing).into();
                h == uploaded_hash
            })
            .unwrap_or(false);
        if !existing_match {
            return (StatusCode::CONFLICT, "Attachment already uploaded.").into_response();
        }
    }

    StatusCode::NO_CONTENT.into_response()
}

fn is_direct_route(headers: &HeaderMap, config: &ServerConfig) -> bool {
    if headers.contains_key("cf-ray") {
        return false;
    }
    config.is_loopback_host()
}

enum ByteRange {
    Range { start: u64, len: u64 },
    Unsatisfiable,
}

fn parse_byte_range(hdr: &str, size: u64) -> Option<ByteRange> {
    let trimmed = hdr.trim();
    let spec = trimmed
        .strip_prefix("bytes=")
        .or_else(|| trimmed.strip_prefix("BYTES="))?;
    let (first_s, last_s) = spec.split_once('-')?;
    if first_s.is_empty() && last_s.is_empty() {
        return None;
    }
    let first: Option<u64> = if first_s.is_empty() {
        None
    } else {
        Some(first_s.parse().ok()?)
    };
    let last: Option<u64> = if last_s.is_empty() {
        None
    } else {
        Some(last_s.parse().ok()?)
    };
    if let (Some(f), Some(l)) = (first, last) {
        if l < f {
            return None;
        }
    }
    if size == 0 || first.is_some_and(|f| f >= size) || (first.is_none() && last == Some(0)) {
        return Some(ByteRange::Unsatisfiable);
    }
    let start = match first {
        Some(f) => f,
        None => {
            let l = last?;
            size.saturating_sub(l)
        }
    };
    let end = match last {
        Some(l) if l < size => l,
        _ => size - 1,
    };
    Some(ByteRange::Range {
        start,
        len: end - start + 1,
    })
}

fn serve_hashed_preview_bytes(
    bytes: Vec<u8>,
    mut headers: HeaderMap,
    is_head: bool,
    if_none_match: Option<&str>,
    range_hdr: Option<&str>,
) -> Response {
    let hash = hex::encode_sha256(&bytes);
    let etag = format!("W/\"fp-{}\"", &hash[..32]);
    insert_hdr(&mut headers, header::ETAG, &etag);
    if matches_if_none_match(if_none_match, Some(&etag)) {
        insert_hdr(&mut headers, header::VARY, "Accept-Encoding");
        return (StatusCode::NOT_MODIFIED, headers).into_response();
    }
    insert_hdr(&mut headers, header::ACCEPT_RANGES, "bytes");
    let total = bytes.len() as u64;
    if !is_head {
        if let Some(rh) = range_hdr {
            match parse_byte_range(rh, total) {
                Some(ByteRange::Unsatisfiable) => {
                    insert_hdr(
                        &mut headers,
                        header::CONTENT_RANGE,
                        &format!("bytes */{total}"),
                    );
                    return (StatusCode::RANGE_NOT_SATISFIABLE, headers).into_response();
                }
                Some(ByteRange::Range { start, len }) => {
                    let s = start as usize;
                    let e = s + (len as usize);
                    insert_hdr(
                        &mut headers,
                        header::CONTENT_RANGE,
                        &format!("bytes {start}-{}/{total}", start + len - 1),
                    );
                    insert_hdr(&mut headers, header::CONTENT_LENGTH, &len.to_string());
                    return (
                        StatusCode::PARTIAL_CONTENT,
                        headers,
                        Body::from(bytes[s..e].to_vec()),
                    )
                        .into_response();
                }
                None => {}
            }
        }
    }
    insert_hdr(&mut headers, header::CONTENT_LENGTH, &total.to_string());
    let body = if is_head { Body::empty() } else { Body::from(bytes) };
    (StatusCode::OK, headers, body).into_response()
}

fn build_asset_response_headers(
    file_path: &Path,
    download: bool,
    file_name: Option<&str>,
    claimed_mime: Option<&str>,
) -> HeaderMap {
    let mut map = HeaderMap::new();
    insert_hdr(&mut map, header::CACHE_CONTROL, "private, max-age=3600");
    insert_hdr(&mut map, header::X_CONTENT_TYPE_OPTIONS, "nosniff");
    if download {
        insert_hdr(
            &mut map,
            header::CONTENT_DISPOSITION,
            &download_content_disposition(file_name),
        );
        insert_hdr(&mut map, header::CONTENT_SECURITY_POLICY, DOWNLOAD_CSP);
        let ctype = claimed_mime
            .filter(|m| is_safe_download_mime_type(m))
            .unwrap_or("application/octet-stream");
        insert_hdr(&mut map, header::CONTENT_TYPE, ctype);
        return map;
    }

    let ctype = inline_asset_mime_type(file_path, claimed_mime);
    if ctype == "text/html" {
        insert_hdr(&mut map, header::CONTENT_TYPE, "text/html; charset=utf-8");
        insert_hdr(&mut map, header::CONTENT_SECURITY_POLICY, HTML_CSP);
    } else {
        insert_hdr(&mut map, header::CONTENT_TYPE, &ctype);
        if is_xml_mime_type(&ctype) {
            insert_hdr(&mut map, header::CONTENT_SECURITY_POLICY, SVG_CSP);
        }
    }
    map
}

fn download_content_disposition(file_name: Option<&str>) -> String {
    let Some(name) = file_name else {
        return "attachment".to_string();
    };
    let sanitized: String = name
        .chars()
        .map(|c| {
            if c.is_control() || c == '"' || c == '\\' {
                '_'
            } else {
                c
            }
        })
        .collect();
    let ascii: String = sanitized
        .chars()
        .map(|c| {
            if (' '..='~').contains(&c) {
                c
            } else {
                '_'
            }
        })
        .collect();
    if ascii != sanitized {
        let ext = encode_uri_component(&sanitized)
            .replace('\'', "%27")
            .replace('(', "%28")
            .replace(')', "%29")
            .replace('*', "%2A");
        format!("attachment; filename=\"{ascii}\"; filename*=UTF-8''{ext}")
    } else {
        format!("attachment; filename=\"{ascii}\"")
    }
}

fn is_safe_download_mime_type(mime: &str) -> bool {
    let trimmed = mime.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("text/html")
        || is_xml_mime_type(trimmed)
    {
        return false;
    }
    let Some((top, sub)) = trimmed.split_once('/') else {
        return false;
    };
    !top.is_empty()
        && !sub.is_empty()
        && !top.contains(char::is_whitespace)
        && !sub.contains(char::is_whitespace)
}

fn is_xml_mime_type(mime: &str) -> bool {
    let lower = mime.trim().to_ascii_lowercase();
    lower.ends_with("+xml") || lower.contains("/xml")
}

fn inline_asset_mime_type(file_path: &Path, claimed: Option<&str>) -> String {
    if let Some(c) = claimed.and_then(|s| s.split(';').next()).map(str::trim) {
        let lower = c.to_ascii_lowercase();
        if is_safe_download_mime_type(&lower) || lower == "text/html" || lower == "image/svg+xml" {
            return lower;
        }
    }
    host_preview_mime_from_path(&file_path.to_string_lossy())
        .unwrap_or("application/octet-stream")
        .to_string()
}

fn inline_preview_mime_for_extension(ext: &str) -> Option<&'static str> {
    match ext.to_ascii_lowercase().as_str() {
        "svg" => Some("image/svg+xml"),
        "pdf" => Some("application/pdf"),
        "html" | "htm" => Some("text/html"),
        other => host_preview_mime_from_path(&format!("file.{other}")),
    }
}

fn host_preview_mime_from_path(path: &str) -> Option<&'static str> {
    let ext = Path::new(path)
        .extension()
        .and_then(|s| s.to_str())?
        .to_ascii_lowercase();
    match ext.as_str() {
        "png" => Some("image/png"),
        "jpg" | "jpeg" => Some("image/jpeg"),
        "gif" => Some("image/gif"),
        "webp" => Some("image/webp"),
        "avif" => Some("image/avif"),
        "bmp" => Some("image/bmp"),
        "ico" => Some("image/x-icon"),
        "svg" => Some("image/svg+xml"),
        "heic" => Some("image/heic"),
        "heif" => Some("image/heif"),
        "tiff" | "tif" => Some("image/tiff"),
        "mp4" | "m4v" => Some("video/mp4"),
        "webm" => Some("video/webm"),
        "ogv" => Some("video/ogg"),
        "mov" => Some("video/quicktime"),
        "mp3" => Some("audio/mpeg"),
        "wav" => Some("audio/wav"),
        "ogg" | "oga" => Some("audio/ogg"),
        "flac" => Some("audio/flac"),
        "aac" => Some("audio/aac"),
        "m4a" => Some("audio/mp4"),
        "opus" => Some("audio/opus"),
        "pdf" => Some("application/pdf"),
        "html" | "htm" => Some("text/html"),
        "css" => Some("text/css"),
        "js" | "mjs" => Some("application/javascript"),
        "json" => Some("application/json"),
        "woff" => Some("font/woff"),
        "woff2" => Some("font/woff2"),
        "ttf" => Some("font/ttf"),
        "otf" => Some("font/otf"),
        "md" | "markdown" | "txt" | "log" | "csv" => Some("text/plain; charset=utf-8"),
        _ => None,
    }
}

fn is_audio_ext(path: &str) -> bool {
    matches!(
        Path::new(path)
            .extension()
            .and_then(|s| s.to_str())
            .map(str::to_ascii_lowercase)
            .as_deref(),
        Some("mp3" | "wav" | "ogg" | "oga" | "flac" | "aac" | "m4a" | "opus")
    )
}

fn is_video_ext(path: &str) -> bool {
    matches!(
        Path::new(path)
            .extension()
            .and_then(|s| s.to_str())
            .map(str::to_ascii_lowercase)
            .as_deref(),
        Some("mp4" | "m4v" | "webm" | "ogv" | "mov")
    )
}

fn is_html_path(path: &str) -> bool {
    matches!(
        Path::new(path)
            .extension()
            .and_then(|s| s.to_str())
            .map(str::to_ascii_lowercase)
            .as_deref(),
        Some("html" | "htm")
    )
}

fn is_preview_entry_path(path: &str) -> bool {
    is_html_path(path) || host_preview_mime_from_path(path).is_some()
}

fn is_project_favicon_path(path: &str) -> bool {
    matches!(
        Path::new(path)
            .extension()
            .and_then(|s| s.to_str())
            .map(str::to_ascii_lowercase)
            .as_deref(),
        Some("ico" | "png" | "svg" | "jpg" | "jpeg" | "webp" | "icns")
    )
}

fn discover_favicon_in_dir(root: &Path) -> Option<String> {
    for rel in [
        "favicon.ico",
        "favicon.svg",
        "favicon.png",
        "public/favicon.ico",
        "public/favicon.svg",
        "public/favicon.png",
        "app/favicon.ico",
        "app/icon.svg",
        "app/icon.png",
    ] {
        if root.join(rel).is_file() {
            return Some(rel.to_string());
        }
    }
    None
}

fn matches_if_none_match(if_none_match: Option<&str>, etag: Option<&str>) -> bool {
    let (Some(header), Some(tag)) = (if_none_match, etag) else {
        return false;
    };
    let clean = tag.strip_prefix("W/").unwrap_or(tag);
    header.split(',').map(str::trim).any(|cand| {
        cand == "*" || cand == tag || cand.strip_prefix("W/") == Some(clean)
    })
}

fn format_http_date(t: SystemTime) -> String {
    let secs = t
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    chrono::DateTime::from_timestamp(secs, 0)
        .map(|dt| dt.format("%a, %d %b %Y %H:%M:%S GMT").to_string())
        .unwrap_or_else(|| "Thu, 01 Jan 1970 00:00:00 GMT".to_string())
}

fn insert_hdr(headers: &mut HeaderMap, name: header::HeaderName, value: &str) {
    if let Ok(hv) = HeaderValue::from_str(value) {
        headers.insert(name, hv);
    }
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            c => out.push(c),
        }
    }
    out
}

fn normalize_relative_subpath(raw: &str) -> Option<PathBuf> {
    let normalized = raw.replace('\\', "/");
    let mut out = PathBuf::new();
    for seg in normalized.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." || seg.contains('\0') {
            return None;
        }
        out.push(seg);
    }
    if out.as_os_str().is_empty() {
        None
    } else {
        Some(out)
    }
}

fn path_relative_to(root: &Path, target: &Path) -> Option<PathBuf> {
    let norm_t = lexical_normalize(target);
    let norm_r = lexical_normalize(root);
    let rel = norm_t.strip_prefix(&norm_r).ok()?;
    if rel.as_os_str().is_empty() {
        return None;
    }
    normalize_relative_subpath(&rel.to_string_lossy())
}

fn expand_home(raw: &str) -> String {
    if raw == "~" || raw.starts_with("~/") || raw.starts_with("~\\") {
        let home = std::env::var("HOME")
            .or_else(|_| std::env::var("USERPROFILE"))
            .unwrap_or_default();
        if !home.is_empty() {
            return if raw.len() == 1 {
                home
            } else {
                format!("{}{}", home.trim_end_matches(['/', '\\']), &raw[1..])
            };
        }
    }
    raw.to_string()
}

fn metadata_revision(meta: &std::fs::Metadata) -> String {
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{}:{}", meta.len(), mtime)
}

fn read_image_dimensions_from_path(path: &Path) -> Option<(u32, u32)> {
    let mut f = std::fs::File::open(path).ok()?;
    let mut buf = vec![0u8; 256 * 1024];
    let n = std::io::Read::read(&mut f, &mut buf).ok()?;
    buf.truncate(n);
    read_image_dimensions_from_bytes(&buf)
}

fn read_image_dimensions_from_bytes(bytes: &[u8]) -> Option<(u32, u32)> {
    // PNG
    if bytes.len() >= 24 && bytes[0..4] == [0x89, 0x50, 0x4E, 0x47] && bytes[12..16] == *b"IHDR" {
        let w = u32::from_be_bytes(bytes[16..20].try_into().ok()?);
        let h = u32::from_be_bytes(bytes[20..24].try_into().ok()?);
        if w > 0 && h > 0 {
            return Some((w, h));
        }
    }
    // GIF
    if bytes.len() >= 10 && &bytes[0..4] == b"GIF8" {
        let w = u16::from_le_bytes(bytes[6..8].try_into().ok()?) as u32;
        let h = u16::from_le_bytes(bytes[8..10].try_into().ok()?) as u32;
        if w > 0 && h > 0 {
            return Some((w, h));
        }
    }
    // WEBP
    if bytes.len() >= 30 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        match &bytes[12..16] {
            b"VP8 " => {
                let w = (u16::from_le_bytes(bytes[26..28].try_into().ok()?) & 0x3FFF) as u32;
                let h = (u16::from_le_bytes(bytes[28..30].try_into().ok()?) & 0x3FFF) as u32;
                if w > 0 && h > 0 {
                    return Some((w, h));
                }
            }
            b"VP8L" => {
                let packed = u32::from_le_bytes(bytes[21..25].try_into().ok()?);
                return Some(((packed & 0x3FFF) + 1, ((packed >> 14) & 0x3FFF) + 1));
            }
            b"VP8X" => {
                let w = (bytes[24] as u32 | ((bytes[25] as u32) << 8) | ((bytes[26] as u32) << 16)) + 1;
                let h = (bytes[27] as u32 | ((bytes[28] as u32) << 8) | ((bytes[29] as u32) << 16)) + 1;
                return Some((w, h));
            }
            _ => {}
        }
    }
    // JPEG SOF
    if bytes.len() >= 4 && bytes[0] == 0xFF && bytes[1] == 0xD8 {
        let mut off = 2;
        while off + 9 <= bytes.len() {
            if bytes[off] != 0xFF {
                break;
            }
            let marker = bytes[off + 1];
            if marker == 0xFF {
                off += 1;
                continue;
            }
            if marker == 0x00 || (0xD0..=0xD9).contains(&marker) {
                off += 2;
                continue;
            }
            let seg_len = u16::from_be_bytes(bytes[off + 2..off + 4].try_into().ok()?) as usize;
            if matches!(marker, 0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF) {
                if off + 9 <= bytes.len() {
                    let h = u16::from_be_bytes(bytes[off + 5..off + 7].try_into().ok()?) as u32;
                    let w = u16::from_be_bytes(bytes[off + 7..off + 9].try_into().ok()?) as u32;
                    if w > 0 && h > 0 {
                        return Some((w, h));
                    }
                }
            }
            if seg_len < 2 {
                break;
            }
            off += 2 + seg_len;
        }
    }
    None
}

fn collect_inline_images(val: &Value, out: &mut Vec<(String, String)>) {
    match val {
        Value::Object(map) => {
            if let (Some(Value::String(mime)), Some(Value::String(data))) =
                (map.get("mimeType"), map.get("data"))
            {
                if mime.to_ascii_lowercase().starts_with("image/") && !data.is_empty() {
                    out.push((mime.clone(), data.clone()));
                }
            }
            for v in map.values() {
                collect_inline_images(v, out);
            }
        }
        Value::Array(arr) => {
            for v in arr {
                collect_inline_images(v, out);
            }
        }
        _ => {}
    }
}

fn parse_base64_data_url(data_url: &str) -> Option<(String, String)> {
    let trimmed = data_url.trim();
    if trimmed.len() < 5 || !trimmed[..5].eq_ignore_ascii_case("data:") {
        return None;
    }
    let (header, payload) = trimmed[5..].split_once(',')?;
    let parts: Vec<&str> = header
        .split(';')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .collect();
    if parts.len() < 2 || !parts.last()?.eq_ignore_ascii_case("base64") {
        return None;
    }
    let mime = parts[0].to_ascii_lowercase();
    let compact: String = payload.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.is_empty() {
        return None;
    }
    Some((mime, compact))
}

fn infer_image_extension(mime: &str, file_name: &str) -> &'static str {
    match mime.trim().to_ascii_lowercase().as_str() {
        "image/avif" => ".avif",
        "image/bmp" => ".bmp",
        "image/gif" => ".gif",
        "image/heic" => ".heic",
        "image/heif" => ".heif",
        "image/jpeg" | "image/jpg" => ".jpg",
        "image/png" => ".png",
        "image/svg+xml" => ".svg",
        "image/tiff" => ".tiff",
        "image/webp" => ".webp",
        _ => {
            let lower = file_name.to_ascii_lowercase();
            if lower.ends_with(".png") {
                ".png"
            } else if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
                ".jpg"
            } else if lower.ends_with(".webp") {
                ".webp"
            } else if lower.ends_with(".gif") {
                ".gif"
            } else {
                ".png"
            }
        }
    }
}

pub fn attachment_file_extension(file_name: &str) -> String {
    if let Some(ext) = Path::new(file_name).extension().and_then(|s| s.to_str()) {
        let lower = ext.to_ascii_lowercase();
        if lower != "part" && !lower.is_empty() && lower.len() <= 10 && lower.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return format!(".{lower}");
        }
    }
    ".bin".to_string()
}

pub fn to_safe_thread_attachment_segment(thread_id: &str) -> Option<String> {
    let mut segment = String::new();
    let mut prev_dash = false;
    for ch in thread_id.trim().to_ascii_lowercase().chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            segment.push(ch);
            prev_dash = false;
        } else if !prev_dash && !segment.is_empty() {
            segment.push('-');
            prev_dash = true;
        }
    }
    let trimmed = segment.trim_matches(['-', '_']).chars().take(80).collect::<String>();
    let trimmed = trimmed.trim_end_matches(['-', '_']).to_string();
    if trimmed.is_empty() {
        return None;
    }
    Some(if trimmed == PENDING_SEGMENT {
        "_pending".to_string()
    } else {
        trimmed
    })
}

fn create_deterministic_attachment_id(
    thread_id: &str,
    message_id: &str,
    index: usize,
    bytes: &[u8],
) -> Option<String> {
    let seg = to_safe_thread_attachment_segment(thread_id)?;
    let bytes_hex = hex::encode_sha256(bytes);
    let stable_key = format!("{message_id}:{index}:{bytes_hex}");
    let seed = serde_json::to_string(&json!([thread_id, stable_key])).ok()?;
    let hash = hex::encode_sha256(seed.as_bytes());
    let h = &hash[..32];
    Some(format!(
        "{seg}-{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    ))
}

fn create_pending_attachment_id(extension: Option<&str>) -> String {
    let suffix = match extension {
        Some(ext) => {
            let clean = ext.trim_start_matches('.').to_ascii_lowercase();
            if !clean.is_empty() && clean.len() <= 10 && clean.bytes().all(|b| b.is_ascii_alphanumeric()) {
                format!("-{clean}")
            } else {
                "-bin".to_string()
            }
        }
        None => String::new(),
    };
    format!("{PENDING_SEGMENT}-{}{suffix}", Uuid::new_v4())
}

fn parse_attachment_parts(id: &str) -> Option<(String, String, Option<String>)> {
    if id.is_empty() || id.contains('/') || id.contains('\\') || id.contains('.') || id.contains('\0') {
        return None;
    }
    // <seg>-<uuid>( -<ext> )? where uuid is 8-4-4-4-12 = 36 chars
    let lower = id.to_ascii_lowercase();
    let chars = lower.as_str();
    let dash_positions: Vec<usize> = chars.match_indices('-').map(|(i, _)| i).collect();
    for &pos in &dash_positions {
        let after = &chars[pos + 1..];
        if after.len() >= 36 && is_uuid_prefix(&after[..36]) {
            let seg = &chars[..pos];
            if seg.is_empty() {
                continue;
            }
            let uuid = after[..36].to_string();
            let rest = &after[36..];
            if rest.is_empty() {
                return Some((seg.to_string(), uuid, None));
            }
            if let Some(ext) = rest.strip_prefix('-') {
                if !ext.is_empty() && ext.len() <= 10 && ext.bytes().all(|b| b.is_ascii_alphanumeric()) {
                    return Some((seg.to_string(), uuid, Some(ext.to_string())));
                }
            }
        }
    }
    None
}

fn is_uuid_prefix(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (i, &b) in bytes.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if b != b'-' {
                return false;
            }
        } else if !b.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

pub fn parse_thread_segment_from_attachment_id(id: &str) -> Option<String> {
    parse_attachment_parts(id).map(|(seg, _, _)| seg)
}

pub fn parse_attachment_file_extension(id: &str) -> Option<String> {
    parse_attachment_parts(id).and_then(|(_, _, ext)| ext)
}

pub fn resolve_attachment_relative_path(attachments_dir: &Path, relative_path: &str) -> Option<PathBuf> {
    let sub = normalize_relative_subpath(relative_path)?;
    let root = lexical_normalize(attachments_dir);
    let candidate = lexical_normalize(&root.join(sub));
    if candidate.starts_with(&root) {
        Some(candidate)
    } else {
        None
    }
}

pub fn resolve_attachment_path_by_id(attachments_dir: &Path, id: &str) -> Option<PathBuf> {
    let _ = parse_attachment_parts(id)?;
    if let Some(ext) = parse_attachment_file_extension(id) {
        let p = resolve_attachment_relative_path(attachments_dir, &format!("{id}.{ext}"))?;
        return p.exists().then_some(p);
    }
    for ext in [
        ".avif", ".bmp", ".gif", ".heic", ".heif", ".ico", ".jpeg", ".jpg", ".png", ".svg",
        ".tiff", ".webp", ".bin",
    ] {
        if let Some(p) = resolve_attachment_relative_path(attachments_dir, &format!("{id}{ext}")) {
            if p.exists() {
                return Some(p);
            }
        }
    }
    None
}

fn encode_uri_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')') {
            out.push(*b as char);
        } else {
            use std::fmt::Write;
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
}

fn percent_decode_str(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = (bytes[i + 1] as char).to_digit(16)? as u8;
            let lo = (bytes[i + 2] as char).to_digit(16)? as u8;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

mod hex {
    use sha2::{Digest, Sha256};

    pub fn encode_sha256(data: &[u8]) -> String {
        let digest = Sha256::digest(data);
        let mut out = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write;
            let _ = write!(&mut out, "{b:02x}");
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    #[tokio::test]
    async fn signed_assets_ranges_etag_upload_idempotency_and_guards() {
        let dir = std::env::temp_dir().join(format!("t3code-rs-assets-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let workspace = dir.join("repo");
        std::fs::create_dir_all(&workspace).unwrap();
        // Minimal 1x1 valid PNG bytes
        let png_bytes: &[u8] = &[
            0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
            0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
            0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
            0x08, 0x02, 0x00, 0x00, 0x00, 0x90, 0x77, 0x53,
        ];
        std::fs::write(workspace.join("preview.png"), png_bytes).unwrap();
        std::fs::write(workspace.join("page.html"), b"<html><body>Hi</body></html>").unwrap();

        let cfg = Arc::new(ServerConfig::for_test(&dir));
        let db = Arc::new(Db::open_at(&cfg.db_path).expect("db"));
        let state = crate::http::AppState::new(db, cfg.clone()).expect("state");
        let app = crate::http::router(state.clone());

        // 1) persistChatAttachments -> createUrl -> GET -> ETag 304 -> Range 206 -> Range 416
        let b64 = BASE64_STD.encode(png_bytes);
        let persisted = state
            .assets
            .persist_chat_attachments(&json!({
                "threadId": "thread-1",
                "messageId": "msg-1",
                "attachments": [{
                    "type": "image",
                    "name": "dot.png",
                    "mimeType": "image/png",
                    "sizeBytes": png_bytes.len(),
                    "dataUrl": format!("data:image/png;base64,{b64}"),
                }],
            }))
            .expect("persist");
        let att_id = persisted["attachments"][0]["id"].as_str().unwrap().to_string();

        let url_res = state
            .assets
            .create_url(&json!({
                "resource": { "_tag": "attachment", "attachmentId": att_id },
            }))
            .expect("createUrl");
        assert_eq!(url_res["imageDimensions"], json!({ "width": 1, "height": 1 }));
        let rel_url = url_res["relativeUrl"].as_str().unwrap();

        // GET + ETag
        let res = app
            .clone()
            .oneshot(Request::builder().uri(rel_url).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let etag = res.headers().get(header::ETAG).unwrap().to_str().unwrap().to_string();

        // HEAD + 304 Not Modified
        let res_304 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(rel_url)
                    .header(header::IF_NONE_MATCH, etag)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res_304.status(), StatusCode::NOT_MODIFIED);

        // Range 206 + 416
        let res_206 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(rel_url)
                    .header(header::RANGE, "bytes=0-3")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res_206.status(), StatusCode::PARTIAL_CONTENT);
        let body_206 = axum::body::to_bytes(res_206.into_body(), 1024).await.unwrap();
        assert_eq!(&body_206[..], &png_bytes[0..4]);

        let res_416 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(rel_url)
                    .header(header::RANGE, "bytes=9999-10000")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res_416.status(), StatusCode::RANGE_NOT_SATISFIABLE);

        // 2) attachments.createUploadUrl -> POST 204 -> idempotent retry 204 -> different bytes 409 -> delete
        let upload_res = state
            .assets
            .create_upload_url(&json!({
                "type": "file",
                "name": "notes.txt",
                "mimeType": "text/plain",
                "sizeBytes": 5,
            }))
            .expect("upload url");
        let upload_uri = upload_res["relativeUrl"].as_str().unwrap().to_string();
        let up_id = upload_res["attachmentId"].as_str().unwrap().to_string();

        let r1 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(&upload_uri)
                    .header(header::CONTENT_LENGTH, "5")
                    .body(Body::from("hello"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r1.status(), StatusCode::NO_CONTENT);

        // Idempotent retry
        let r2 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(&upload_uri)
                    .body(Body::from("hello"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r2.status(), StatusCode::NO_CONTENT);

        // Different bytes -> 409 Conflict
        let r3 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(&upload_uri)
                    .body(Body::from("world"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r3.status(), StatusCode::CONFLICT);

        // Delete pending upload
        assert!(resolve_attachment_path_by_id(&cfg.attachments_dir, &up_id).is_some());
        state.assets.delete_attachment(&json!({ "attachmentId": up_id }));
        assert!(resolve_attachment_path_by_id(&cfg.attachments_dir, &up_id).is_none());

        // 3) Traversal + server-internal path guard
        let trav = state.assets.create_url(&json!({
            "resource": {
                "_tag": "draft-workspace-file",
                "cwd": workspace.to_string_lossy(),
                "path": "../userdata/statev2.sqlite",
            }
        }));
        assert!(trav.is_err());

        let db_secret_err = state.assets.create_url(&json!({
            "resource": {
                "_tag": "media-file",
                "threadId": "t1",
                "path": cfg.db_path.to_string_lossy(),
                "disposition": "attachment",
            }
        }));
        assert!(db_secret_err.is_err());

        // 4) draft HTML preview appends scroll & escape scripts with CSP sandbox
        let html_url = state
            .assets
            .create_url(&json!({
                "resource": {
                    "_tag": "draft-workspace-file",
                    "cwd": workspace.to_string_lossy(),
                    "path": "page.html",
                }
            }))
            .expect("html url");
        let h_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("{}?{HTML_RENDER_FULLSCREEN_PARAM}=1", html_url["relativeUrl"].as_str().unwrap()))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(h_res.status(), StatusCode::OK);
        assert!(h_res.headers().contains_key(header::CONTENT_SECURITY_POLICY));
        let h_body = String::from_utf8_lossy(
            &axum::body::to_bytes(h_res.into_body(), 65536).await.unwrap(),
        )
        .to_string();
        assert!(h_body.contains("file-preview-scroll"));
        assert!(h_body.contains("Escape"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
