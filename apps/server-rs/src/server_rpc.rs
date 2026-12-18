//! Server RPC handlers matching `apps/server/src/ws.ts`, `NpmRelease.ts`,
//! `OtlpEndpointCheck.ts`, `HostResources.ts`, `UsageService.ts`, and lean-disabled
//! diagnostics/telemetry/cloud endpoints.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};
use sysinfo::{Disks, Pid, ProcessRefreshKind, ProcessesToUpdate, RefreshKind, System};
use tokio::sync::Mutex;

use crate::auth::AuthManager;
use crate::config::ServerConfig;
use crate::db::{now_iso, now_ms};
use crate::editor::EditorManager;
use crate::keybindings::{
    compact_keybindings_result, extract_keybinding_overrides, keybindings_defaults_digest,
    KeybindingsManager,
};
use crate::settings::{
    canonical_json_digest, diff_server_settings_wire, encode_sparse_server_settings,
    server_settings_defaults_digest, SettingsManager,
};
use crate::storage::StorageManager;
use crate::ws::{RpcDispatchError, StreamSender};

#[derive(Clone)]
struct CachedRelease {
    fetched_at: Instant,
    value: Option<Value>,
}

pub struct ServerRpcState {
    config: Arc<ServerConfig>,
    auth: Arc<AuthManager>,
    settings: Arc<SettingsManager>,
    keybindings: Arc<KeybindingsManager>,
    storage: Arc<StorageManager>,
    editors: Arc<EditorManager>,
    http_client: reqwest::Client,
    npm_cache: Mutex<HashMap<String, CachedRelease>>,
    client_activity: Mutex<HashMap<String, Value>>,
}

impl ServerRpcState {
    pub fn new(
        config: Arc<ServerConfig>,
        auth: Arc<AuthManager>,
        settings: Arc<SettingsManager>,
        keybindings: Arc<KeybindingsManager>,
        storage: Arc<StorageManager>,
        editors: Arc<EditorManager>,
    ) -> Arc<Self> {
        let http_client = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Arc::new(Self {
            config,
            auth,
            settings,
            keybindings,
            storage,
            editors,
            http_client,
            npm_cache: Mutex::new(HashMap::new()),
            client_activity: Mutex::new(HashMap::new()),
        })
    }

    pub fn build_server_config(
        &self,
        omit_keybindings: bool,
        available_editors: Vec<Value>,
        file_manager_kind: Option<&str>,
    ) -> Value {
        let name_override = self.settings.environment_name_override();
        let environment = self.config.environment_descriptor(name_override.as_deref());
        let auth = self.auth.auth_descriptor();
        let kb_state = if omit_keybindings {
            None
        } else {
            Some(self.keybindings.snapshot())
        };
        let redacted_settings = self.settings.get_redacted_settings(true);

        let hostname = resolve_hostname();
        let home_dir = resolve_home_directory();
        let scratch_root = self.config.base_dir.join("scratch");
        let new_projects_root = self.config.base_dir.join("projects");

        let mut cfg = Map::new();
        cfg.insert("environment".into(), environment);
        cfg.insert("auth".into(), auth);
        cfg.insert("cwd".into(), json!(self.config.cwd.to_string_lossy()));
        cfg.insert("hostname".into(), json!(hostname));
        cfg.insert("homeDirectory".into(), json!(home_dir.to_string_lossy()));
        cfg.insert(
            "keybindingsConfigPath".into(),
            json!(self.config.keybindings_config_path.to_string_lossy()),
        );
        if let Some(kb) = kb_state {
            cfg.insert("keybindings".into(), Value::Array(kb.keybindings));
            cfg.insert("issues".into(), Value::Array(kb.issues));
        } else {
            cfg.insert("keybindings".into(), json!([]));
            cfg.insert("issues".into(), json!([]));
        }
        cfg.insert("providers".into(), json!([]));
        cfg.insert("availableEditors".into(), Value::Array(available_editors));
        cfg.insert("remoteOpenTargets".into(), json!([]));
        cfg.insert("directEndpoints".into(), json!([]));
        cfg.insert(
            "observability".into(),
            json!({
                "logsDirectoryPath": self.config.logs_dir.to_string_lossy(),
                "localTracingEnabled": false,
                "otlpTracesEnabled": false,
                "otlpMetricsEnabled": false,
                "otlpLogsEnabled": false,
            }),
        );
        cfg.insert("settings".into(), redacted_settings);
        cfg.insert("shellResumeCompletionMarker".into(), json!(true));
        cfg.insert("shellThreadFamilies".into(), json!(true));
        cfg.insert("threadLinkMetadata".into(), json!(true));
        cfg.insert("shellOlderSettled".into(), json!(true));
        cfg.insert("shellRevealInFileManager".into(), json!(true));
        if let Some(kind) = file_manager_kind {
            cfg.insert("shellRevealInFileManagerKind".into(), json!(kind));
        }
        cfg.insert("threadResumeCompletionMarker".into(), json!(true));
        cfg.insert("threadSnapshotPagination".into(), json!(true));
        cfg.insert("threadFind".into(), json!(true));
        cfg.insert("threadFindProgressive".into(), json!(true));
        cfg.insert("threadFindServerSkills".into(), json!(true));
        cfg.insert(
            "featureFlags".into(),
            json!({ "secretProviders": false }),
        );
        cfg.insert("secretProviderSettings".into(), json!(true));
        cfg.insert("secretReferences".into(), json!(true));
        cfg.insert("secretRequestReferences".into(), json!(true));
        cfg.insert(
            "scratchWorkspaceRoot".into(),
            json!(scratch_root.to_string_lossy()),
        );
        cfg.insert(
            "newProjectsRoot".into(),
            json!(new_projects_root.to_string_lossy()),
        );
        cfg.insert("serverTime".into(), json!(now_iso()));
        Value::Object(cfg)
    }

    pub async fn handle_unary(
        &self,
        method: &str,
        payload: &Value,
        client_id: &str,
    ) -> Result<Option<Value>, RpcDispatchError> {
        match method {
            "server.probe" => Ok(Some(json!({ "serverTime": now_iso() }))),
            "server.reportClientActivity" => {
                let mut guard = self.client_activity.lock().await;
                guard.insert(client_id.to_string(), payload.clone());
                Ok(None)
            }
            "server.getConfig" => Ok(Some(self.build_server_config(
                false,
                self.editors.detect_available_editors(),
                self.editors.file_manager_reveal_kind(),
            ))),
            "server.getSettings" => Ok(Some(self.settings.get_redacted_settings(true))),
            "server.updateSettings" => {
                let patch = payload.get("patch").unwrap_or(&Value::Null);
                let mutation = payload.get("providerInstanceMutation");
                let updated = self
                    .settings
                    .update_settings(patch, mutation)
                    .await
                    .map_err(|msg| {
                        RpcDispatchError::Fail(json!({
                            "_tag": "ServerSettingsError",
                            "settingsPath": self.settings.path().to_string_lossy(),
                            "operation": "update",
                            "message": msg,
                        }))
                    })?;
                let redacted = crate::settings::redact_server_settings_for_client(&updated, true);
                let sparse_req = payload
                    .get("sparseResult")
                    .and_then(Value::as_bool)
                    == Some(true)
                    && payload
                        .get("settingsDefaultsDigest")
                        .and_then(Value::as_str)
                        == Some(server_settings_defaults_digest());
                if sparse_req {
                    Ok(Some(json!({
                        "_tag": "SparseServerSettings",
                        "settings": encode_sparse_server_settings(&redacted),
                    })))
                } else {
                    Ok(Some(redacted))
                }
            }
            "server.upsertKeybinding" => {
                let next = self.keybindings.upsert_rule(payload).await.map_err(|detail| {
                    RpcDispatchError::Fail(json!({
                        "_tag": "KeybindingsConfigParseError",
                        "configPath": self.config.keybindings_config_path.to_string_lossy(),
                        "detail": detail,
                    }))
                })?;
                let overrides_only = payload
                    .get("overridesOnly")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let digest = payload
                    .get("keybindingsDefaultsDigest")
                    .and_then(Value::as_str);
                Ok(Some(compact_keybindings_result(&next, overrides_only, digest)))
            }
            "server.removeKeybinding" => {
                let next = self.keybindings.remove_rule(payload).await.map_err(|detail| {
                    RpcDispatchError::Fail(json!({
                        "_tag": "KeybindingsConfigParseError",
                        "configPath": self.config.keybindings_config_path.to_string_lossy(),
                        "detail": detail,
                    }))
                })?;
                let overrides_only = payload
                    .get("overridesOnly")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let digest = payload
                    .get("keybindingsDefaultsDigest")
                    .and_then(Value::as_str);
                Ok(Some(compact_keybindings_result(&next, overrides_only, digest)))
            }
            "server.reclaimDatabaseSpace" => {
                self.storage.reclaim_database_space().map_err(|reason| {
                    RpcDispatchError::Fail(json!({
                        "_tag": "DatabaseReclaimError",
                        "reason": reason,
                    }))
                })?;
                Ok(None)
            }
            "server.runStorageCleanup" => Ok(Some(self.storage.run_cleanup_now().await)),
            "server.getHostResources" => Ok(Some(read_host_resources(&self.config))),
            "server.getUsageSummary" => read_usage_summary(payload),
            "server.refreshUsageRates" => Ok(None),
            "server.getNpmRelease" => self.get_npm_release(payload).await.map(Some),
            "server.checkOtlpEndpoint" => Ok(Some(self.check_otlp_endpoint(payload).await)),
            "server.getTraceDiagnostics" => Ok(Some(read_trace_diagnostics(&self.config))),
            "server.getProcessDiagnostics" => Ok(Some(read_process_diagnostics())),
            "server.signalProcess" => Ok(Some(signal_descendant_process(payload))),
            "server.getProcessResourceHistory" => {
                Ok(Some(empty_process_resource_history(payload)))
            }
            "server.getResourceTelemetryHistory" => {
                Ok(Some(empty_resource_telemetry_history(payload)))
            }
            "server.retryResourceTelemetry" => Ok(Some(json!({
                "accepted": false,
                "snapshot": unavailable_resource_telemetry_snapshot(),
            }))),
            "cloud.getRelayClientStatus" => Ok(Some(json!({
                "status": "missing",
                "version": env!("CARGO_PKG_VERSION"),
            }))),
            _ => Err(RpcDispatchError::Fail(json!({
                "_tag": "EnvironmentInternalError",
                "message": format!("Method {method} is not implemented in Milestone 1."),
            }))),
        }
    }

    pub async fn handle_stream(
        &self,
        method: &str,
        payload: &Value,
        sender: Arc<StreamSender>,
    ) -> Result<(), RpcDispatchError> {
        match method {
            "subscribeServerConfig" => self.stream_server_config(payload, sender).await,
            "subscribeServerLifecycle" => self.stream_server_lifecycle(sender).await,
            "server.getDatabaseStorage" => self.stream_database_storage(sender).await,
            "server.getStorageCleanupReport" => self.stream_cleanup_report(sender).await,
            "subscribeResourceTelemetry" => {
                let _ = sender
                    .send_chunk(unavailable_resource_telemetry_snapshot())
                    .await;
                std::future::pending::<()>().await;
                Ok(())
            }
            "cloud.installRelayClient" => Err(RpcDispatchError::Fail(json!({
                "_tag": "RelayClientInstallFailedError",
                "reason": "managed_by_policy",
                "message": "Cloud relay client management is disabled in lean server mode.",
            }))),
            _ => Err(RpcDispatchError::Fail(json!({
                "_tag": "EnvironmentInternalError",
                "message": format!("Stream {method} is not implemented in Milestone 1."),
            }))),
        }
    }

    async fn stream_server_config(
        &self,
        input: &Value,
        sender: Arc<StreamSender>,
    ) -> Result<(), RpcDispatchError> {
        let omit_keybindings = input
            .get("omitKeybindings")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let kb_overrides_only = !omit_keybindings
            && input
                .get("keybindingsOverridesOnly")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            && input
                .get("keybindingsDefaultsDigest")
                .and_then(Value::as_str)
                == Some(keybindings_defaults_digest());
        let sparse_settings = input
            .get("sparseSettings")
            .and_then(Value::as_bool)
            .unwrap_or(false)
            && input
                .get("settingsDefaultsDigest")
                .and_then(Value::as_str)
                == Some(server_settings_defaults_digest());
        let want_themes = input
            .get("environmentThemes")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let mut settings_rx = self.settings.changes_tx.subscribe();
        let mut kb_rx = self.keybindings.changes_tx.subscribe();

        let initial_full = self.build_server_config(
            omit_keybindings,
            self.editors.detect_available_editors(),
            self.editors.file_manager_reveal_kind(),
        );
        let mut last_sent_settings = initial_full
            .get("settings")
            .cloned()
            .unwrap_or_else(|| json!({}));

        let initial_event = if sparse_settings || kb_overrides_only {
            let mut compact = initial_full
                .as_object()
                .cloned()
                .unwrap_or_default();
            if kb_overrides_only {
                if let Some(kb_arr) = compact.get("keybindings").and_then(Value::as_array) {
                    let (extracted, compacted) = extract_keybinding_overrides(kb_arr);
                    if compacted {
                        compact.insert("keybindings".into(), Value::Array(extracted));
                        compact.insert("keybindingsOverridesOnly".into(), json!(true));
                    }
                }
            }
            if sparse_settings {
                compact.remove("settings");
                compact.insert(
                    "sparseSettings".into(),
                    encode_sparse_server_settings(&last_sent_settings),
                );
            }
            json!({
                "version": 1,
                "type": "compactSnapshot",
                "config": Value::Object(compact),
            })
        } else {
            json!({
                "version": 1,
                "type": "snapshot",
                "config": initial_full,
            })
        };

        if sender.send_chunk(initial_event).await.is_err() {
            return Ok(());
        }

        if want_themes {
            let themes = read_environment_themes(&self.config.environment_themes_dir);
            if !themes.is_empty()
                && sender
                    .send_chunk(json!({
                        "version": 1,
                        "type": "environmentThemesUpdated",
                        "payload": { "themes": themes },
                    }))
                    .await
                    .is_err()
            {
                return Ok(());
            }
        }

        loop {
            tokio::select! {
                res = settings_rx.recv() => {
                    let next_settings = match res {
                        Ok(s) => s,
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                            self.settings.get_redacted_settings(true)
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    };
                    let event = if sparse_settings {
                        let patch = diff_server_settings_wire(&last_sent_settings, &next_settings);
                        json!({
                            "version": 1,
                            "type": "settingsPatched",
                            "payload": patch,
                        })
                    } else {
                        json!({
                            "version": 1,
                            "type": "settingsUpdated",
                            "payload": { "settings": next_settings },
                        })
                    };
                    last_sent_settings = next_settings;
                    if sender.send_chunk(event).await.is_err() {
                        break;
                    }
                }
                res = kb_rx.recv(), if !omit_keybindings => {
                    let kb_state = match res {
                        Ok(k) => k,
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                            self.keybindings.snapshot()
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    };
                    let payload = compact_keybindings_result(
                        &kb_state,
                        kb_overrides_only,
                        kb_overrides_only.then_some(keybindings_defaults_digest()),
                    );
                    let event = json!({
                        "version": 1,
                        "type": "keybindingsUpdated",
                        "payload": payload,
                    });
                    if sender.send_chunk(event).await.is_err() {
                        break;
                    }
                }
            }
        }
        Ok(())
    }

    async fn stream_server_lifecycle(
        &self,
        sender: Arc<StreamSender>,
    ) -> Result<(), RpcDispatchError> {
        let name_override = self.settings.environment_name_override();
        let env = self.config.environment_descriptor(name_override.as_deref());
        let project_name = self
            .config
            .cwd
            .file_name()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("workspace");
        let events = vec![
            json!({
                "version": 1,
                "sequence": 1,
                "type": "welcome",
                "payload": {
                    "environment": env,
                    "cwd": self.config.cwd.to_string_lossy(),
                    "projectName": project_name,
                    "bootstrapStatus": "complete",
                },
            }),
            json!({
                "version": 1,
                "sequence": 2,
                "type": "ready",
                "payload": {
                    "at": now_iso(),
                    "environment": self.config.environment_descriptor(name_override.as_deref()),
                },
            }),
        ];
        if sender.send_values(events).await.is_err() {
            return Ok(());
        }
        std::future::pending::<()>().await;
        Ok(())
    }

    async fn stream_database_storage(
        &self,
        sender: Arc<StreamSender>,
    ) -> Result<(), RpcDispatchError> {
        let mut rx = self.storage.db_status_tx.subscribe();
        let initial = self.storage.read_database_storage().ok();
        if sender.send_chunk(json!(initial)).await.is_err() {
            return Ok(());
        }
        loop {
            match rx.recv().await {
                Ok(val) => {
                    if sender.send_chunk(json!(val)).await.is_err() {
                        break;
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                    let val = self.storage.read_database_storage().ok();
                    if sender.send_chunk(json!(val)).await.is_err() {
                        break;
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            }
        }
        Ok(())
    }

    async fn stream_cleanup_report(
        &self,
        sender: Arc<StreamSender>,
    ) -> Result<(), RpcDispatchError> {
        let mut rx = self.storage.cleanup_report_tx.subscribe();
        let initial = self.storage.latest_cleanup_report();
        if sender.send_chunk(json!(initial)).await.is_err() {
            return Ok(());
        }
        loop {
            match rx.recv().await {
                Ok(val) => {
                    if sender.send_chunk(json!(val)).await.is_err() {
                        break;
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                    let val = self.storage.latest_cleanup_report();
                    if sender.send_chunk(json!(val)).await.is_err() {
                        break;
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            }
        }
        Ok(())
    }

    async fn get_npm_release(&self, input: &Value) -> Result<Value, RpcDispatchError> {
        let spec = input
            .get("spec")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        if !is_valid_npm_spec(spec) {
            return Err(RpcDispatchError::Fail(json!({
                "_tag": "ServerNpmReleaseError",
                "reason": "Invalid release version or track.",
            })));
        }

        {
            let cache = self.npm_cache.lock().await;
            if let Some(entry) = cache.get(spec) {
                if entry.fetched_at.elapsed() < Duration::from_secs(60) {
                    return Ok(entry.value.clone().unwrap_or(Value::Null));
                }
            }
        }

        let url = format!("https://registry.npmjs.org/t3/{spec}");
        let resp = self
            .http_client
            .get(url)
            .send()
            .await
            .map_err(|_| {
                RpcDispatchError::Fail(json!({
                    "_tag": "ServerNpmReleaseError",
                    "reason": "Could not reach the public npm registry.",
                }))
            })?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            let mut cache = self.npm_cache.lock().await;
            cache.insert(
                spec.to_string(),
                CachedRelease {
                    fetched_at: Instant::now(),
                    value: None,
                },
            );
            return Ok(Value::Null);
        }
        if !resp.status().is_success() {
            return Err(RpcDispatchError::Fail(json!({
                "_tag": "ServerNpmReleaseError",
                "reason": "npm registry returned an error status.",
            })));
        }
        let body: Value = resp.json().await.map_err(|_| {
            RpcDispatchError::Fail(json!({
                "_tag": "ServerNpmReleaseError",
                "reason": "npm returned invalid release metadata.",
            }))
        })?;
        let version = body
            .get("version")
            .and_then(Value::as_str)
            .filter(|v| spec == "latest" || spec == "nightly" || *v == spec)
            .ok_or_else(|| {
                RpcDispatchError::Fail(json!({
                    "_tag": "ServerNpmReleaseError",
                    "reason": "npm returned invalid release metadata.",
                }))
            })?;
        let db_mig = body
            .pointer("/t3code/databaseMigration")
            .and_then(Value::as_i64);
        let mut out = Map::new();
        out.insert("version".into(), json!(version));
        if let Some(m) = db_mig {
            out.insert("databaseMigration".into(), json!(m));
        }
        let release = Value::Object(out);
        let mut cache = self.npm_cache.lock().await;
        cache.insert(
            spec.to_string(),
            CachedRelease {
                fetched_at: Instant::now(),
                value: Some(release.clone()),
            },
        );
        Ok(release)
    }

    async fn check_otlp_endpoint(&self, input: &Value) -> Value {
        let url = input
            .get("url")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        if !(url.starts_with("http://") || url.starts_with("https://")) {
            return json!({ "_tag": "Unreachable", "timedOut": false });
        }
        let signal = input
            .get("signal")
            .and_then(Value::as_str)
            .unwrap_or("traces");
        let payload = match signal {
            "metrics" => json!({ "resourceMetrics": [] }),
            "logs" => json!({ "resourceLogs": [] }),
            _ => json!({ "resourceSpans": [] }),
        };
        let started = Instant::now();
        let req = self
            .http_client
            .post(url)
            .timeout(Duration::from_secs(5))
            .json(&payload)
            .send()
            .await;
        match req {
            Ok(resp) => {
                let code = resp.status().as_u16();
                if (200..300).contains(&code) {
                    json!({
                        "_tag": "Accepted",
                        "latencyMs": started.elapsed().as_millis() as u64,
                    })
                } else {
                    json!({
                        "_tag": "Rejected",
                        "status": code,
                    })
                }
            }
            Err(err) => {
                json!({
                    "_tag": "Unreachable",
                    "timedOut": err.is_timeout(),
                })
            }
        }
    }
}

fn is_valid_npm_spec(spec: &str) -> bool {
    if spec.is_empty() || spec.len() > 64 {
        return false;
    }
    if matches!(spec, "latest" | "nightly") {
        return true;
    }
    let core_and_pre = match spec.split_once('-') {
        Some((core, pre)) => {
            if pre.is_empty()
                || !pre
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
            {
                return false;
            }
            core
        }
        None => spec,
    };
    let mut parts = core_and_pre.split('.');
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(a), Some(b), Some(c), None) => {
            [a, b, c]
                .iter()
                .all(|p| !p.is_empty() && p.bytes().all(|x| x.is_ascii_digit()))
        }
        _ => false,
    }
}

fn resolve_hostname() -> String {
    std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            std::fs::read_to_string("/etc/hostname")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| "localhost".to_string())
}

fn resolve_home_directory() -> PathBuf {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

fn read_environment_themes(themes_dir: &Path) -> Vec<Value> {
    let Ok(entries) = std::fs::read_dir(themes_dir) else {
        return Vec::new();
    };
    let mut themes = Vec::new();
    for entry in entries.flatten() {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let Some(stem) = p.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if matches!(stem, "system" | "light" | "dark") {
            continue;
        }
        if let Ok(raw) = std::fs::read_to_string(&p) {
            if let Ok(Value::Object(mut obj)) = serde_json::from_str::<Value>(&raw) {
                obj.insert("id".into(), Value::String(stem.to_string()));
                themes.push(Value::Object(obj));
            }
        }
        if themes.len() >= 32 {
            break;
        }
    }
    themes
}

pub fn read_host_resources(config: &ServerConfig) -> Value {
    let mut sys = System::new_with_specifics(
        RefreshKind::nothing()
            .with_memory(sysinfo::MemoryRefreshKind::everything())
            .with_cpu(sysinfo::CpuRefreshKind::everything()),
    );
    sys.refresh_cpu_usage();
    let cpus = sys.cpus();
    let cpu_count = cpus.len();
    let cpu_util = if cpu_count > 0 {
        let sum: f32 = cpus.iter().map(|c| c.cpu_usage()).sum();
        let ratio = f64::from(sum) / (100.0 * (cpu_count as f64));
        Some(ratio.clamp(0.0, 1.0))
    } else {
        None
    };

    let total_mem = sys.total_memory();
    let avail_mem = sys.available_memory().min(total_mem);

    let disks_list = Disks::new_with_refreshed_list();
    let base_canon = std::fs::canonicalize(&config.base_dir).unwrap_or_else(|_| config.base_dir.clone());
    let worktrees_canon =
        std::fs::canonicalize(&config.worktrees_dir).unwrap_or_else(|_| config.worktrees_dir.clone());

    let mut seen_mounts = HashSet::new();
    let mut disks = Vec::new();
    let mut t3_disk_free: Option<u64> = None;
    let mut t3_disk_total: Option<u64> = None;
    let mut best_mount_len = 0usize;

    for d in disks_list.list() {
        let mount = d.mount_point().to_string_lossy().to_string();
        if mount.is_empty() || !seen_mounts.insert(mount.clone()) {
            continue;
        }
        let free = d.available_space();
        let total = d.total_space();
        let mp = d.mount_point();
        let is_t3 = base_canon.starts_with(mp) || worktrees_canon.starts_with(mp);
        if is_t3 && mount.len() >= best_mount_len {
            best_mount_len = mount.len();
            t3_disk_free = Some(free);
            t3_disk_total = Some(total);
        }
        let label = d.name().to_string_lossy().trim().to_string();
        let mut disk_obj = Map::new();
        disk_obj.insert("mount".into(), json!(mount));
        if !label.is_empty() && label != mount {
            disk_obj.insert("label".into(), json!(label));
        }
        disk_obj.insert("freeBytes".into(), json!(free));
        disk_obj.insert("totalBytes".into(), json!(total));
        if is_t3 {
            disk_obj.insert("isT3Storage".into(), json!(true));
        }
        disks.push(Value::Object(disk_obj));
    }

    if t3_disk_free.is_none() {
        if let Some(first) = disks.first() {
            t3_disk_free = first.get("freeBytes").and_then(Value::as_u64);
            t3_disk_total = first.get("totalBytes").and_then(Value::as_u64);
        }
    }

    json!({
        "sampledAt": now_ms(),
        "cpuUtilization": cpu_util,
        "cpuCount": cpu_count,
        "availableMemoryBytes": avail_mem,
        "totalMemoryBytes": total_mem,
        "diskFreeBytes": t3_disk_free,
        "diskTotalBytes": t3_disk_total,
        "disks": disks,
    })
}

fn read_usage_summary(input: &Value) -> Result<Option<Value>, RpcDispatchError> {
    let since_day = input
        .get("sinceDay")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            RpcDispatchError::Fail(json!({
                "_tag": "UsageReadError",
                "reason": "invalidWindow",
                "detail": "Missing sinceDay",
            }))
        })?;
    let until_day = input
        .get("untilDay")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            RpcDispatchError::Fail(json!({
                "_tag": "UsageReadError",
                "reason": "invalidWindow",
                "detail": "Missing untilDay",
            }))
        })?;
    let time_zone = input
        .get("timeZone")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("UTC");
    if since_day > until_day {
        return Err(RpcDispatchError::Fail(json!({
            "_tag": "UsageReadError",
            "reason": "invalidWindow",
            "detail": "sinceDay must not exceed untilDay",
        })));
    }

    let revision = canonical_json_digest(&json!({
        "input": input,
        "buckets": [],
    }));
    let if_revision = input.get("ifRevision").and_then(Value::as_str);
    let mut out = Map::new();
    out.insert("contractVersion".into(), json!(1));
    out.insert("readAt".into(), json!(now_iso()));
    out.insert("timeZone".into(), json!(time_zone));
    out.insert("sinceDay".into(), json!(since_day));
    out.insert("untilDay".into(), json!(until_day));
    out.insert("buckets".into(), json!([]));
    out.insert("sources".into(), json!([]));
    out.insert(
        "pricing".into(),
        json!({
            "status": "unavailable",
            "source": "built-in",
            "fetchedAt": null,
            "knownModels": 0,
        }),
    );
    out.insert("scanDurationMs".into(), json!(0));
    out.insert("revision".into(), json!(revision));
    if if_revision == Some(out["revision"].as_str().unwrap_or("")) {
        out.insert("notModified".into(), json!(true));
    }
    Ok(Some(Value::Object(out)))
}

fn read_trace_diagnostics(config: &ServerConfig) -> Value {
    json!({
        "traceFilePath": config.server_trace_path.to_string_lossy(),
        "scannedFilePaths": [],
        "readAt": now_iso(),
        "recordCount": 0,
        "parseErrorCount": 0,
        "firstSpanAt": { "_tag": "None" },
        "lastSpanAt": { "_tag": "None" },
        "failureCount": 0,
        "interruptionCount": 0,
        "slowSpanThresholdMs": 250,
        "slowSpanCount": 0,
        "logLevelCounts": {},
        "topSpansByCount": [],
        "slowestSpans": [],
        "commonFailures": [],
        "latestFailures": [],
        "latestWarningAndErrorLogs": [],
        "partialFailure": { "_tag": "None" },
        "error": {
            "_tag": "Some",
            "value": {
                "kind": "trace-file-not-found",
                "message": "Tracing is disabled in lean server mode.",
            }
        }
    })
}

fn collect_descendant_tree(sys: &System, root_pid: u32) -> (Vec<(u32, u32)>, HashMap<u32, Vec<u32>>) {
    let mut children: HashMap<u32, Vec<u32>> = HashMap::new();
    for (pid, proc_info) in sys.processes() {
        if let Some(ppid) = proc_info.parent() {
            children
                .entry(ppid.as_u32())
                .or_default()
                .push(pid.as_u32());
        }
    }
    for list in children.values_mut() {
        list.sort_unstable();
    }

    let mut ordered = Vec::new();
    let mut queue = VecDeque::new();
    let mut visited = HashSet::new();
    queue.push_back((root_pid, 0u32));
    visited.insert(root_pid);

    while let Some((pid, depth)) = queue.pop_front() {
        ordered.push((pid, depth));
        if let Some(kids) = children.get(&pid) {
            for &kid in kids {
                if visited.insert(kid) {
                    queue.push_back((kid, depth + 1));
                }
            }
        }
    }
    (ordered, children)
}

fn read_process_diagnostics() -> Value {
    let mut sys = System::new();
    sys.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::nothing().with_memory().with_cpu().with_cmd(sysinfo::UpdateKind::OnlyIfNotSet),
    );
    let server_pid = std::process::id();
    let (tree, children) = collect_descendant_tree(&sys, server_pid);
    let now_s = (now_ms() / 1000).max(0) as u64;

    let mut total_rss: u64 = 0;
    let mut total_cpu: f64 = 0.0;
    let mut entries = Vec::new();

    for (pid_u32, depth) in tree {
        let Some(p) = sys.process(Pid::from_u32(pid_u32)) else {
            continue;
        };
        let rss = p.memory();
        let cpu = f64::from(p.cpu_usage());
        total_rss = total_rss.saturating_add(rss);
        total_cpu += cpu;

        let start_ms = p.start_time().saturating_mul(1000);
        let run_s = now_s.saturating_sub(p.start_time());
        let elapsed = format!("{}s", run_s);
        let cmd_parts: Vec<String> = p
            .cmd()
            .iter()
            .map(|s| s.to_string_lossy().to_string())
            .collect();
        let command = if cmd_parts.is_empty() {
            p.name().to_string_lossy().to_string()
        } else {
            cmd_parts.join(" ")
        };
        let ppid = p.parent().map(Pid::as_u32).unwrap_or(0);
        let child_pids = children.get(&pid_u32).cloned().unwrap_or_default();

        entries.push(json!({
            "pid": pid_u32,
            "startTimeMs": start_ms,
            "ppid": ppid,
            "pgid": { "_tag": "None" },
            "status": format!("{:?}", p.status()),
            "cpuPercent": cpu,
            "rssBytes": rss,
            "elapsed": elapsed,
            "command": command,
            "depth": depth,
            "childPids": child_pids,
        }));
    }

    json!({
        "serverPid": server_pid,
        "readAt": now_iso(),
        "processCount": entries.len(),
        "totalRssBytes": total_rss,
        "totalCpuPercent": total_cpu,
        "processes": entries,
        "error": { "_tag": "None" },
    })
}

fn signal_descendant_process(input: &Value) -> Value {
    let pid = input.get("pid").and_then(Value::as_u64).unwrap_or(0) as u32;
    let start_time_ms = input
        .get("startTimeMs")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let signal_str = input
        .get("signal")
        .and_then(Value::as_str)
        .unwrap_or("SIGINT");

    let server_pid = std::process::id();
    if pid == 0 || pid == server_pid {
        return json!({
            "pid": pid.max(1),
            "signal": signal_str,
            "signaled": false,
            "message": { "_tag": "Some", "value": "Cannot signal the server root process." },
        });
    }

    let mut sys = System::new();
    sys.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::nothing(),
    );
    let (tree, _) = collect_descendant_tree(&sys, server_pid);
    let is_descendant = tree.iter().any(|(p, depth)| *p == pid && *depth > 0);
    if !is_descendant {
        return json!({
            "pid": pid,
            "signal": signal_str,
            "signaled": false,
            "message": { "_tag": "Some", "value": "Target process is not a server descendant." },
        });
    }
    if let Some(proc_info) = sys.process(Pid::from_u32(pid)) {
        let actual_start = proc_info.start_time().saturating_mul(1000);
        if start_time_ms > 0 && actual_start.abs_diff(start_time_ms) > 2_000 {
            return json!({
                "pid": pid,
                "signal": signal_str,
                "signaled": false,
                "message": { "_tag": "Some", "value": "Process start time mismatch." },
            });
        }
        let sys_sig = match signal_str {
            "SIGKILL" => sysinfo::Signal::Kill,
            _ => sysinfo::Signal::Interrupt,
        };
        let ok = proc_info.kill_with(sys_sig).unwrap_or(false);
        return json!({
            "pid": pid,
            "signal": signal_str,
            "signaled": ok,
            "message": if ok { json!({ "_tag": "None" }) } else { json!({ "_tag": "Some", "value": "Failed to deliver signal." }) },
        });
    }

    json!({
        "pid": pid,
        "signal": signal_str,
        "signaled": false,
        "message": { "_tag": "Some", "value": "Process no longer exists." },
    })
}

fn empty_process_resource_history(input: &Value) -> Value {
    let window_ms = input.get("windowMs").and_then(Value::as_u64).unwrap_or(60_000);
    let bucket_ms = input.get("bucketMs").and_then(Value::as_u64).unwrap_or(5_000);
    let since_ts = input.get("sinceTimestamp").and_then(Value::as_u64);
    let mut obj = Map::new();
    obj.insert("readAt".into(), json!(now_iso()));
    obj.insert("windowMs".into(), json!(window_ms));
    obj.insert("bucketMs".into(), json!(bucket_ms));
    obj.insert("sampleIntervalMs".into(), json!(1_000));
    obj.insert("retainedSampleCount".into(), json!(0));
    obj.insert("totalCpuSecondsApprox".into(), json!(0));
    obj.insert("buckets".into(), json!([]));
    obj.insert("topProcesses".into(), json!([]));
    obj.insert("error".into(), json!({ "_tag": "None" }));
    if since_ts.is_some() {
        obj.insert("incremental".into(), json!(true));
    }
    Value::Object(obj)
}

fn unavailable_telemetry_health() -> Value {
    let source = json!({
        "status": "unavailable",
        "lastSampleAt": { "_tag": "None" },
        "lastError": { "_tag": "Some", "value": "Resource telemetry is disabled in lean server mode." },
    });
    json!({
        "native": source.clone(),
        "desktop": source,
        "sidecarVersion": { "_tag": "None" },
        "sidecarPid": { "_tag": "None" },
        "restartCount": 0,
        "collectionDurationMicros": 0,
        "scannedProcessCount": 0,
        "retainedProcessCount": 0,
        "inaccessibleProcessCount": 0,
    })
}

fn unavailable_resource_telemetry_snapshot() -> Value {
    let empty_agg = json!({
        "processCount": 0,
        "currentCpuPercent": 0,
        "cpuTimeMs": 0,
        "currentRssBytes": 0,
        "peakRssBytes": 0,
        "ioReadBytes": 0,
        "ioWriteBytes": 0,
        "ioReadBytesPerSecond": 0,
        "ioWriteBytesPerSecond": 0,
        "processStarts": 0,
        "processExits": 0,
    });
    json!({
        "readAt": now_iso(),
        "sampleIntervalMs": 2_000,
        "processes": [],
        "groups": {
            "backend": empty_agg.clone(),
            "electron": empty_agg.clone(),
            "monitor": empty_agg.clone(),
            "allT3": empty_agg,
        },
        "power": {
            "source": "unknown",
            "idle": "unknown",
            "idleSeconds": null,
            "locked": "unknown",
            "suspended": false,
            "onBattery": "unknown",
            "lowPowerMode": "unknown",
            "thermalState": "unknown",
            "stale": true,
            "updatedAt": now_iso(),
        },
        "speedLimitPercent": { "_tag": "None" },
        "attribution": {
            "readAt": now_iso(),
            "entries": [],
        },
        "health": unavailable_telemetry_health(),
    })
}

fn empty_resource_telemetry_history(input: &Value) -> Value {
    let window_ms = input.get("windowMs").and_then(Value::as_u64).unwrap_or(60_000);
    let bucket_ms = input.get("bucketMs").and_then(Value::as_u64).unwrap_or(5_000);
    let since_ts = input.get("sinceTimestamp").and_then(Value::as_u64);
    let mut obj = Map::new();
    obj.insert("readAt".into(), json!(now_iso()));
    obj.insert("windowMs".into(), json!(window_ms));
    obj.insert("bucketMs".into(), json!(bucket_ms));
    obj.insert("sampleIntervalMs".into(), json!(2_000));
    obj.insert("retainedSampleCount".into(), json!(0));
    obj.insert("buckets".into(), json!([]));
    obj.insert("topProcesses".into(), json!([]));
    obj.insert("health".into(), unavailable_telemetry_health());
    if since_ts.is_some() {
        obj.insert("incremental".into(), json!(true));
    }
    Value::Object(obj)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Db;
    use futures_util::{SinkExt, StreamExt};
    use tokio::net::TcpListener;
    use tokio_tungstenite::{connect_async, tungstenite::Message};

    #[tokio::test]
    async fn server_rpcs_and_streams_return_exact_contract_shapes() {
        let dir = std::env::temp_dir().join(format!("t3code-rs-srpc-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let config = Arc::new(ServerConfig::for_test(&dir));
        let db = Arc::new(Db::open_at(&config.db_path).expect("db"));
        let app_state = crate::http::AppState::new(db, config).expect("app_state");
        let auth = app_state.auth.clone();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let router = crate::http::router(app_state.clone());
        let srv = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await;
        });

        // Mint owner session and WS ticket
        let meta = crate::auth::ClientRequestMeta {
            label: None,
            ip_address: None,
            user_agent: None,
            device_type: "desktop".into(),
            os: None,
            browser: None,
        };
        let scopes: Vec<String> = crate::auth::ALL_GRANT_SCOPES
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        let (sess, _) = auth
            .issue_session("owner", scopes, "bearer-access-token", &meta)
            .unwrap();
        let (ticket, _) = auth.mint_websocket_ticket(&sess, Some("rpc")).unwrap();

        let url = format!("ws://127.0.0.1:{port}/ws?orchestrationProtocol=2&wsTicket={ticket}");
        let (mut ws, _) = connect_async(url).await.expect("ws connect");

        // 1) subscribeServerConfig with sparseSettings + keybindingsOverridesOnly
        ws.send(Message::Text(
            json!({
                "_tag": "Request",
                "id": "1",
                "tag": "subscribeServerConfig",
                "payload": {
                    "sparseSettings": true,
                    "settingsDefaultsDigest": server_settings_defaults_digest(),
                    "keybindingsOverridesOnly": true,
                    "keybindingsDefaultsDigest": keybindings_defaults_digest(),
                },
                "headers": [],
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();

        let snap_msg: Value = loop {
            match ws.next().await {
                Some(Ok(Message::Text(t))) => {
                    let v: Value = serde_json::from_str(&t).unwrap();
                    if v["_tag"] == "Chunk" && v["requestId"] == "1" {
                        break v["values"][0].clone();
                    }
                    if v["_tag"] == "Exit" && v["exit"]["_tag"] == "Failure" {
                        panic!("unexpected WS failure waiting for config snapshot: {v}");
                    }
                }
                other => panic!("unexpected WS message: {other:?}"),
            }
        };
        assert_eq!(snap_msg["type"], json!("compactSnapshot"));
        assert_eq!(snap_msg["config"]["keybindingsOverridesOnly"], json!(true));
        assert!(snap_msg["config"]["sparseSettings"].is_object());
        ws.send(Message::Text(
            json!({ "_tag": "Ack", "requestId": "1" })
                .to_string()
                .into(),
        ))
        .await
        .unwrap();

        // 2) server.updateSettings -> emits settingsPatched on subscribeServerConfig
        ws.send(Message::Text(
            json!({
                "_tag": "Request",
                "id": "2",
                "tag": "server.updateSettings",
                "payload": {
                    "patch": { "environmentName": "Renamed Box" },
                    "sparseResult": true,
                    "settingsDefaultsDigest": server_settings_defaults_digest(),
                },
                "headers": [],
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();

        let mut got_update_reply = false;
        let mut got_patch_event = false;
        while !(got_update_reply && got_patch_event) {
            match ws.next().await {
                Some(Ok(Message::Text(t))) => {
                    let v: Value = serde_json::from_str(&t).unwrap();
                    if v["_tag"] == "Exit" && v["exit"]["_tag"] == "Failure" {
                        panic!("unexpected WS failure waiting for settings update: {v}");
                    }
                    if v["_tag"] == "Exit" && v["requestId"] == "2" {
                        assert_eq!(v["exit"]["_tag"], json!("Success"));
                        assert_eq!(v["exit"]["value"]["_tag"], json!("SparseServerSettings"));
                        assert_eq!(
                            v["exit"]["value"]["settings"]["environmentName"],
                            json!("Renamed Box")
                        );
                        got_update_reply = true;
                    } else if v["_tag"] == "Chunk" && v["requestId"] == "1" {
                        let ev = &v["values"][0];
                        if ev["type"] == "settingsPatched" {
                            assert_eq!(
                                ev["payload"]["set"]["environmentName"],
                                json!("Renamed Box")
                            );
                            got_patch_event = true;
                        }
                    }
                }
                other => panic!("unexpected WS message: {other:?}"),
            }
        }

        // 3) HTTP /.well-known/t3/environment reflects renamed environment
        let env_json: Value = reqwest::get(format!("http://127.0.0.1:{port}/.well-known/t3/environment"))
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(env_json["label"], json!("Renamed Box"));

        // 4) server.getHostResources + lean diagnostics + subscribeServerLifecycle
        ws.send(Message::Text(
            json!([
                { "_tag": "Request", "id": "3", "tag": "server.getHostResources", "payload": {}, "headers": [] },
                { "_tag": "Request", "id": "4", "tag": "server.getTraceDiagnostics", "payload": {}, "headers": [] },
                { "_tag": "Request", "id": "5", "tag": "subscribeServerLifecycle", "payload": {}, "headers": [] },
                { "_tag": "Request", "id": "6", "tag": "server.getDatabaseStorage", "payload": {}, "headers": [] },
            ])
            .to_string()
            .into(),
        ))
        .await
        .unwrap();

        let mut got_host = false;
        let mut got_trace = false;
        let mut got_lifecycle = false;
        let mut got_db_stat = false;
        while !(got_host && got_trace && got_lifecycle && got_db_stat) {
            match ws.next().await {
                Some(Ok(Message::Text(t))) => {
                    let v: Value = serde_json::from_str(&t).unwrap();
                    if v["_tag"] == "Exit" && v["exit"]["_tag"] == "Failure" {
                        panic!("unexpected WS failure waiting for batch replies: {v}");
                    }
                    if v["_tag"] == "Exit" && v["requestId"] == "3" {
                        let res = &v["exit"]["value"];
                        assert!(res["totalMemoryBytes"].as_u64().unwrap() > 0);
                        assert!(res["cpuCount"].as_u64().unwrap() >= 1);
                        got_host = true;
                    } else if v["_tag"] == "Exit" && v["requestId"] == "4" {
                        let res = &v["exit"]["value"];
                        assert_eq!(res["firstSpanAt"]["_tag"], json!("None"));
                        assert_eq!(res["error"]["_tag"], json!("Some"));
                        got_trace = true;
                    } else if v["_tag"] == "Chunk" && v["requestId"] == "5" {
                        let vals = v["values"].as_array().unwrap();
                        if vals.len() >= 2 {
                            assert_eq!(vals[0]["type"], json!("welcome"));
                            assert_eq!(vals[1]["type"], json!("ready"));
                            got_lifecycle = true;
                        }
                    } else if v["_tag"] == "Chunk" && v["requestId"] == "6" {
                        let stat = &v["values"][0];
                        assert_eq!(stat["incrementalVacuumEnabled"], json!(true));
                        got_db_stat = true;
                    }
                }
                other => panic!("unexpected WS message: {other:?}"),
            }
        }

        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
