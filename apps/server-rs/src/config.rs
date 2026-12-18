use std::io::BufRead;
use std::path::{Path, PathBuf};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

pub const DEFAULT_PORT: u16 = 3773;
pub const PROVIDER_SEND_TURN_MAX_IMAGE_BYTES: u64 = 10 * 1024 * 1024;
pub const PROVIDER_SEND_TURN_MAX_FILE_BYTES: usize = 50 * 1024 * 1024;
pub const PROVIDER_SEND_TURN_MAX_DIRECT_FILE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
pub const ORCHESTRATION_PROTOCOL_VERSION: i64 = 2;
pub const MAX_SOCKET_ACK_WINDOW: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeMode {
    Web,
    Desktop,
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct BootstrapEnvelope {
    mode: Option<String>,
    port: Option<u16>,
    host: Option<String>,
    t3_home: Option<String>,
    desktop_bootstrap_token: Option<String>,
    desktop_readiness_secret: Option<String>,
    no_browser: Option<bool>,
}

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub mode: RuntimeMode,
    pub host: String,
    pub port: u16,
    #[allow(dead_code)]
    pub no_browser: bool,
    pub cwd: PathBuf,
    pub base_dir: PathBuf,
    pub state_dir: PathBuf,
    pub db_path: PathBuf,
    pub settings_path: PathBuf,
    pub keybindings_config_path: PathBuf,
    pub environment_themes_dir: PathBuf,
    #[allow(dead_code)]
    pub provider_status_cache_dir: PathBuf,
    pub worktrees_dir: PathBuf,
    pub workflows_dir: PathBuf,
    #[allow(dead_code)]
    pub worktree_checkout_cache_dir: PathBuf,
    pub attachments_dir: PathBuf,
    pub browser_artifacts_dir: PathBuf,
    pub logs_dir: PathBuf,
    pub server_trace_path: PathBuf,
    #[allow(dead_code)]
    pub provider_logs_dir: PathBuf,
    #[allow(dead_code)]
    pub provider_event_log_path: PathBuf,
    pub terminal_logs_dir: PathBuf,
    #[allow(dead_code)]
    pub anonymous_id_path: PathBuf,
    #[allow(dead_code)]
    pub environment_id_path: PathBuf,
    #[allow(dead_code)]
    pub server_runtime_state_path: PathBuf,
    pub secrets_dir: PathBuf,
    pub client_dir: PathBuf,
    pub environment_id: String,
    pub default_label: String,
    pub desktop_bootstrap_token: Option<String>,
    pub desktop_readiness_secret: Option<String>,
    pub dev_auth_token: Option<String>,
    pub debug: bool,
}

#[derive(Debug, Default)]
struct ParsedCli {
    host: Option<String>,
    port: Option<u16>,
    base_dir: Option<PathBuf>,
    mode: Option<RuntimeMode>,
    no_browser: bool,
    static_dir: Option<PathBuf>,
}

fn parse_cli(args: &[String]) -> ParsedCli {
    let mut out = ParsedCli::default();
    let mut iter = args.iter().peekable();
    if let Some(first) = iter.peek() {
        if first.as_str() == "serve" {
            iter.next();
        }
    }
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--host" => {
                if let Some(v) = iter.next() {
                    out.host = Some(v.clone());
                }
            }
            "--port" => {
                if let Some(v) = iter.next() {
                    out.port = v.parse().ok();
                }
            }
            "--base-dir" | "--home" => {
                if let Some(v) = iter.next() {
                    out.base_dir = Some(PathBuf::from(v));
                }
            }
            "--mode" => {
                if let Some(v) = iter.next() {
                    out.mode = match v.as_str() {
                        "desktop" => Some(RuntimeMode::Desktop),
                        "web" => Some(RuntimeMode::Web),
                        _ => out.mode,
                    };
                }
            }
            "--no-browser" => out.no_browser = true,
            "--static-dir" | "--client-dir" => {
                if let Some(v) = iter.next() {
                    out.static_dir = Some(PathBuf::from(v));
                }
            }
            _ => {}
        }
    }
    out
}

fn read_bootstrap_envelope() -> Option<BootstrapEnvelope> {
    let fd = std::env::var("T3CODE_BOOTSTRAP_FD").ok()?;
    if fd != "0" {
        return None;
    }
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line).ok()?;
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    serde_json::from_str::<BootstrapEnvelope>(trimmed).ok()
}

fn default_home_dir() -> PathBuf {
    if let Ok(home) = std::env::var("HOME") {
        if !home.trim().is_empty() {
            return PathBuf::from(home).join(".t3");
        }
    }
    #[cfg(windows)]
    if let Ok(profile) = std::env::var("USERPROFILE") {
        if !profile.trim().is_empty() {
            return PathBuf::from(profile).join(".t3");
        }
    }
    std::env::temp_dir().join("t3code-home")
}

fn default_client_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("T3CODE_CLIENT_DIR") {
        if !dir.trim().is_empty() {
            return PathBuf::from(dir);
        }
    }
    let server_dist = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../apps/server/dist/client");
    if server_dist.join("index.html").is_file() {
        return server_dist;
    }
    let web_dist = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../apps/web/dist");
    if web_dist.join("index.html").is_file() {
        return web_dist;
    }
    server_dist
}

pub fn ensure_dir_restricted(path: &Path) -> Result<(), String> {
    std::fs::create_dir_all(path).map_err(|e| format!("mkdir {}: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

fn load_or_create_environment_id(path: &Path) -> Result<String, String> {
    if let Ok(existing) = std::fs::read_to_string(path) {
        let trimmed = existing.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_string());
        }
    }
    let generated = Uuid::new_v4().to_string();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, format!("{generated}\n")).map_err(|e| e.to_string())?;
    if std::fs::rename(&tmp, path).is_err() {
        let _ = std::fs::remove_file(&tmp);
        if let Ok(existing) = std::fs::read_to_string(path) {
            let trimmed = existing.trim();
            if !trimmed.is_empty() {
                return Ok(trimmed.to_string());
            }
        }
        std::fs::write(path, format!("{generated}\n")).map_err(|e| e.to_string())?;
    }
    Ok(generated)
}

fn resolve_default_label(cwd: &Path) -> String {
    if let Ok(name) = std::env::var("HOSTNAME").or_else(|_| std::env::var("COMPUTERNAME")) {
        let trimmed = name.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if let Ok(content) = std::fs::read_to_string("/etc/hostname") {
        let trimmed = content.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    cwd.file_name()
        .and_then(|s| s.to_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("T3 Code")
        .to_string()
}

pub fn platform_os() -> &'static str {
    match std::env::consts::OS {
        "macos" => "darwin",
        "linux" => "linux",
        "windows" => "windows",
        _ => "unknown",
    }
}

pub fn platform_arch() -> &'static str {
    match std::env::consts::ARCH {
        "aarch64" => "arm64",
        "x86_64" => "x64",
        _ => "other",
    }
}

impl ServerConfig {
    pub fn from_process(args: &[String]) -> Result<Self, String> {
        let cli = parse_cli(args);
        let env_envelope = read_bootstrap_envelope();

        let mode = cli
            .mode
            .or_else(|| {
                env_envelope
                    .as_ref()
                    .and_then(|e| e.mode.as_deref())
                    .and_then(|m| match m {
                        "desktop" => Some(RuntimeMode::Desktop),
                        "web" => Some(RuntimeMode::Web),
                        _ => None,
                    })
            })
            .or_else(|| {
                if std::env::var("T3CODE_DESKTOP_BOOTSTRAP_TOKEN")
                    .ok()
                    .filter(|s| !s.is_empty())
                    .is_some()
                    || env_envelope
                        .as_ref()
                        .and_then(|e| e.desktop_bootstrap_token.as_ref())
                        .is_some()
                {
                    Some(RuntimeMode::Desktop)
                } else {
                    None
                }
            })
            .unwrap_or(RuntimeMode::Web);

        let host = cli
            .host
            .or_else(|| std::env::var("T3CODE_HOST").ok().filter(|s| !s.is_empty()))
            .or_else(|| env_envelope.as_ref().and_then(|e| e.host.clone()))
            .unwrap_or_else(|| "127.0.0.1".to_string());

        let port = cli
            .port
            .or_else(|| {
                std::env::var("T3CODE_PORT")
                    .ok()
                    .and_then(|p| p.parse().ok())
            })
            .or_else(|| env_envelope.as_ref().and_then(|e| e.port))
            .unwrap_or(DEFAULT_PORT);

        let no_browser = cli.no_browser
            || env_envelope
                .as_ref()
                .and_then(|e| e.no_browser)
                .unwrap_or(false);

        let base_dir = cli
            .base_dir
            .or_else(|| {
                std::env::var("T3CODE_HOME")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
                    .map(PathBuf::from)
            })
            .or_else(|| {
                env_envelope
                    .as_ref()
                    .and_then(|e| e.t3_home.as_ref())
                    .filter(|s| !s.trim().is_empty())
                    .map(PathBuf::from)
            })
            .unwrap_or_else(default_home_dir);

        let desktop_bootstrap_token = std::env::var("T3CODE_DESKTOP_BOOTSTRAP_TOKEN")
            .ok()
            .filter(|s| !s.is_empty())
            .or_else(|| {
                env_envelope
                    .as_ref()
                    .and_then(|e| e.desktop_bootstrap_token.clone())
                    .filter(|s| !s.is_empty())
            });

        let desktop_readiness_secret = std::env::var("T3CODE_DESKTOP_READINESS_SECRET")
            .ok()
            .filter(|s| !s.is_empty())
            .or_else(|| {
                env_envelope
                    .as_ref()
                    .and_then(|e| e.desktop_readiness_secret.clone())
                    .filter(|s| !s.is_empty())
            });

        let dev_auth_token = std::env::var("T3CODE_DEV_AUTH_TOKEN")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let client_dir = cli.static_dir.unwrap_or_else(default_client_dir);
        let cwd = std::env::current_dir().unwrap_or_else(|_| base_dir.clone());
        Self::from_base_dir(
            base_dir,
            cwd,
            client_dir,
            mode,
            host,
            port,
            no_browser,
            desktop_bootstrap_token,
            desktop_readiness_secret,
            dev_auth_token,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn from_base_dir(
        base_dir: PathBuf,
        cwd: PathBuf,
        client_dir: PathBuf,
        mode: RuntimeMode,
        host: String,
        port: u16,
        no_browser: bool,
        desktop_bootstrap_token: Option<String>,
        desktop_readiness_secret: Option<String>,
        dev_auth_token: Option<String>,
    ) -> Result<Self, String> {
        let state_dir = base_dir.join("userdata");
        let db_path = state_dir.join("statev2.sqlite");
        let settings_path = state_dir.join("settings.json");
        let keybindings_config_path = state_dir.join("keybindings.json");
        let environment_themes_dir = state_dir.join("themes");
        let provider_status_cache_dir = base_dir.join("caches");
        let worktrees_dir = base_dir.join("worktrees");
        let workflows_dir = base_dir.join("workflows");
        let worktree_checkout_cache_dir = provider_status_cache_dir.join("worktree-checkouts");
        let attachments_dir = state_dir.join("attachments");
        let browser_artifacts_dir = state_dir.join("browser-artifacts");
        let logs_dir = state_dir.join("logs");
        let server_trace_path = logs_dir.join("server.trace.ndjson");
        let provider_logs_dir = logs_dir.join("provider");
        let provider_event_log_path = provider_logs_dir.join("events.log");
        let terminal_logs_dir = logs_dir.join("terminals");
        let anonymous_id_path = state_dir.join("anonymous-id");
        let environment_id_path = state_dir.join("environment-id");
        let server_runtime_state_path = state_dir.join("server-runtime.json");
        let secrets_dir = state_dir.join("secrets");

        ensure_dir_restricted(&state_dir)?;
        ensure_dir_restricted(&secrets_dir)?;
        for dir in [
            &logs_dir,
            &provider_logs_dir,
            &terminal_logs_dir,
            &attachments_dir,
            &browser_artifacts_dir,
            &worktrees_dir,
            &provider_status_cache_dir,
        ] {
            std::fs::create_dir_all(dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
        }

        let environment_id = load_or_create_environment_id(&environment_id_path)?;
        let default_label = resolve_default_label(&cwd);
        let debug = std::env::var("T3CODE_LEAN_DEBUG").is_ok();

        Ok(Self {
            mode,
            host,
            port,
            no_browser,
            cwd,
            base_dir,
            state_dir,
            db_path,
            settings_path,
            keybindings_config_path,
            environment_themes_dir,
            provider_status_cache_dir,
            worktrees_dir,
            workflows_dir,
            worktree_checkout_cache_dir,
            attachments_dir,
            browser_artifacts_dir,
            logs_dir,
            server_trace_path,
            provider_logs_dir,
            provider_event_log_path,
            terminal_logs_dir,
            anonymous_id_path,
            environment_id_path,
            server_runtime_state_path,
            secrets_dir,
            client_dir,
            environment_id,
            default_label,
            desktop_bootstrap_token,
            desktop_readiness_secret,
            dev_auth_token,
            debug,
        })
    }

    pub fn is_loopback_host(&self) -> bool {
        let trimmed = self
            .host
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_ascii_lowercase();
        matches!(trimmed.as_str(), "127.0.0.1" | "::1" | "localhost")
    }

    pub fn environment_descriptor(&self, label_override: Option<&str>) -> Value {
        let label = label_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(self.default_label.as_str());
        let os = platform_os();
        let mut cap_map = serde_json::Map::new();
        for key in [
            "repositoryIdentity",
            "connectionProbe",
            "attachmentUploads",
            "accessTokenRenewal",
            "sideChats",
            "vcsBranchStatus",
            "inlineMessageContext",
            "requiredWorktreeBootstrap",
            "worktreeLaunchWithoutBaseRef",
            "threadSettlement",
            "threadAutoSettlement",
            "storageCleanup",
            "storageCleanupRun",
            "databaseStorage",
            "otlpEndpointCheck",
            "projectWorktreeCleanup",
            "settledWorktreeCleanup",
            "worktreesDirectory",
            "threadAutoSettlementScope",
            "threadSnooze",
            "threadForceStop",
            "threadPinning",
            "threadPinReorder",
            "threadActiveReorder",
            "threadAutoSettleOptOut",
            "threadProjectFromScratch",
            "threadTitleRegeneration",
            "commandOutputStreaming",
            "threadVisitedTracking",
            "threadStop",
            "threadWorkspaceMoves",
            "environmentIcon",
            "environmentName",
            "projectCloneTracking",
            "projectOrganization",
            "ignoredFileListing",
            "ignoredFileSearch",
            "npmReleaseLookup",
            "threadGroups",
            "shellThreadFamilies",
            "shellOlderSettled",
        ] {
            cap_map.insert(key.to_string(), Value::Bool(true));
        }
        cap_map.insert(
            "fileAttachments".to_string(),
            json!({ "maxUploadBytes": PROVIDER_SEND_TURN_MAX_FILE_BYTES }),
        );
        cap_map.insert(
            "wsAckWindow".to_string(),
            json!(MAX_SOCKET_ACK_WINDOW),
        );
        if os == "darwin" {
            cap_map.insert("fastWorktreeCheckout".to_string(), Value::Bool(true));
        }
        if os == "windows" {
            cap_map.insert("windowsDrivePaths".to_string(), Value::Bool(true));
        }
        let capabilities = Value::Object(cap_map);
        json!({
            "environmentId": self.environment_id,
            "label": label,
            "platform": {
                "os": os,
                "arch": platform_arch(),
            },
            "serverVersion": env!("CARGO_PKG_VERSION"),
            "orchestrationProtocolVersion": ORCHESTRATION_PROTOCOL_VERSION,
            "databaseMigration": crate::migration_manifest::BUILD_MIGRATION_HEAD,
            "capabilities": capabilities,
        })
    }

    #[cfg(test)]
    pub fn for_test(dir: &Path) -> Self {
        Self::from_base_dir(
            dir.to_path_buf(),
            dir.to_path_buf(),
            dir.join("client"),
            RuntimeMode::Desktop,
            "127.0.0.1".into(),
            0,
            true,
            Some("test-boot".into()),
            Some("test-ready-secret".into()),
            None,
        )
        .expect("ServerConfig::for_test")
    }
}
