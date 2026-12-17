// T3 Code lean desktop shell: webview window over a local T3 server, tray menu,
// and the server as a child process. No Electron, no bundled Node runtime in the
// shell itself — the sidecar command is configurable so the same exe can drive
// the Node bundle today and the Rust service tomorrow.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::Duration;

use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager};
use tauri_plugin_opener::OpenerExt;

struct Sidecar {
    child: Mutex<Option<Child>>,
    port: u16,
    token: String,
    bearer: Mutex<Option<String>>,
}

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
struct Branding {
    base_name: String,
    display_name: String,
    stage_label: Option<String>,
}

fn repo_root() -> PathBuf {
    if let Ok(dir) = std::env::var("T3CODE_TAUARI_REPO") {
        return PathBuf::from(dir);
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

fn free_port() -> std::io::Result<u16> {
    TcpListener::bind("127.0.0.1:0").and_then(|listener| listener.local_addr().map(|a| a.port()))
}

/// Raw GET against the server; a hung init can stall the stream, so the port
/// being open is not enough — the first response line must be a 200.
fn probe(port: u16) -> bool {
    let Ok(mut stream) = TcpStream::connect(("127.0.0.1", port)) else {
        return false;
    };
    if stream
        .write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .is_err()
    {
        return false;
    }
    let mut head = [0_u8; 32];
    match stream.read(&mut head) {
        Ok(count) => {
            let line = String::from_utf8_lossy(&head[..count]);
            line.starts_with("HTTP/1.1 200") || line.starts_with("HTTP/1.0 200")
        }
        Err(_) => false,
    }
}

fn stop_sidecar(app: &AppHandle) {
    let state = app.state::<Sidecar>();
    let mut guard = state.child.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(mut child) = guard.take() {
        let _ = child.kill();
        let _ = child.wait();
    }
}

/// Static desktop bootstrap token. The server seeds an unbounded admin grant for
/// it from the bootstrap envelope, so the webview's bearer is this exact string.
fn launch_token() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u128::from(d.as_nanos()))
        .unwrap_or(0);
    format!("{:032x}", nanos ^ ((u128::from(std::process::id())) << 64))
}

async fn start_sidecar(app: AppHandle, port: u16, token: String) {
    let root = repo_root();
    let home = app
        .path()
        .app_data_dir()
        .unwrap_or_else(|_| root.clone())
        .join("home");
    if std::fs::create_dir_all(&home).is_err() {
        eprintln!("[sidecar] home dir: {}", home.display());
        return;
    }

    // T3CODE_TAUARI_SERVER swaps the Node bundle for the Rust service; both speak
    // the same serve CLI and bootstrap envelope.
    let mut command = match std::env::var("T3CODE_TAUARI_SERVER") {
        Ok(server) => Command::new(server),
        Err(_) => {
            let node = std::env::var("T3CODE_TAUARI_NODE").unwrap_or_else(|_| "node".into());
            let mut command = Command::new(node);
            command.arg(root.join("apps/server/dist/bin.mjs"));
            command
        }
    };
    let mut child = command
        .arg("serve")
        .arg("--host")
        .arg("127.0.0.1")
        .arg("--port")
        .arg(port.to_string())
        .arg("--no-browser")
        .current_dir(root.join("apps/server"))
        .env("T3CODE_HOME", &home)
        .env("T3CODE_TELEMETRY_ENABLED", "false")
        // The bootstrap envelope rides stdin (fd 0); win32 reads the fd directly.
        .env("T3CODE_BOOTSTRAP_FD", "0")
        .stdin(Stdio::piped())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn();

    let envelope = format!(
        "{{\"mode\":\"desktop\",\"noBrowser\":true,\"port\":{port},\"host\":\"127.0.0.1\",\
     \"desktopBootstrapToken\":\"{token}\",\"tailscaleServeEnabled\":false,\
     \"tailscaleServePort\":{port}}}\n"
    );
    if let Ok(Some(mut stdin)) = child.as_mut().map(|c| c.stdin.take()) {
        let _ = stdin.write_all(envelope.as_bytes());
    }

    *app.state::<Sidecar>()
        .child
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = match child {
        Ok(child) => Some(child),
        Err(error) => {
            eprintln!("[sidecar] spawn: {error}");
            return;
        }
    };

    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while !probe(port) {
        if std::time::Instant::now() >= deadline {
            eprintln!("[sidecar] server not ready in 30s");
            return;
        }
        tauri::async_runtime::spawn_blocking(|| std::thread::sleep(Duration::from_millis(250)))
            .await;
    }

    if let Some(window) = app.get_webview_window("main") {
        let Ok(url) = tauri::Url::parse(&format!("http://127.0.0.1:{port}")) else {
            return;
        };
        let _ = window.navigate(url);
    }
}

#[tauri::command]
fn open_external(app: AppHandle, url: String) -> Result<(), String> {
    app.opener()
        .open_url(url, None::<&str>)
        .map_err(|error| error.to_string())
}

/// Exchanges the desktop bootstrap token for a session access token, the way the
/// Electron backend does, and caches it for the webview's bearer.
#[tauri::command]
fn local_environment_bearer_token(state: tauri::State<'_, Sidecar>) -> Result<String, String> {
    if let Some(cached) = state
        .bearer
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
    {
        return Ok(cached);
    }
    let body = format!(
        "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange\
     &subject_token={token}\
     &subject_token_type=urn%3At3%3Aparams%3Aoauth%3Atoken-type%3Aenvironment-bootstrap\
     &requested_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Aaccess_token\
     &client_label=T3%20Code%20%28Lean%29&client_device_type=desktop",
        token = state.token
    );
    let request = format!(
        "POST /oauth/token HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\
     Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {len}\r\n\
     Connection: close\r\n\r\n{body}",
        port = state.port,
        len = body.len(),
    );
    let mut stream = TcpStream::connect(("127.0.0.1", state.port)).map_err(|e| e.to_string())?;
    stream
        .write_all(request.as_bytes())
        .map_err(|e| e.to_string())?;
    let mut response = String::new();
    stream
        .read_to_string(&mut response)
        .map_err(|e| e.to_string())?;
    let marker = "\"access_token\":\"";
    let start = response
        .find(marker)
        .map(|i| i + marker.len())
        .ok_or_else(|| format!("no access_token in response: {response}"))?;
    let end = response[start..]
        .find('"')
        .map(|i| start + i)
        .ok_or_else(|| "truncated access_token".to_string())?;
    let token = response[start..end].to_string();
    *state.bearer.lock().unwrap_or_else(|e| e.into_inner()) = Some(token.clone());
    Ok(token)
}

#[tauri::command]
fn app_branding() -> Branding {
    Branding {
        base_name: "T3 Code (Lean)".into(),
        display_name: "T3 Code (Lean)".into(),
        stage_label: None,
    }
}

#[tauri::command]
fn quit_app(app: AppHandle) {
    app.exit(0);
}

#[tauri::command]
fn web_log(line: String) {
    eprintln!("[web] {line}");
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .setup(|app| {
            let icon = tauri::image::Image::from_bytes(include_bytes!("../icons/icon.png"))?;
            let open_item = tauri::menu::MenuItemBuilder::new("Open")
                .id("open")
                .build(app)?;
            let sidebar_item = tauri::menu::MenuItemBuilder::new("Toggle sidebar")
                .id("sidebar.toggle")
                .build(app)?;
            let quit_item = tauri::menu::MenuItemBuilder::new("Quit")
                .id("quit")
                .build(app)?;
            let menu = tauri::menu::MenuBuilder::new(app)
                .item(&open_item)
                .item(&sidebar_item)
                .separator()
                .item(&quit_item)
                .build()?;
            tauri::tray::TrayIconBuilder::new()
                .icon(icon)
                .menu(&menu)
                .on_menu_event(|app, event| match event.id().as_ref() {
                    "open" => {
                        if let Some(window) = app.get_webview_window("main") {
                            let _ = window.show();
                            let _ = window.unminimize();
                            let _ = window.set_focus();
                        }
                    }
                    "sidebar.toggle" => {
                        if let Some(window) = app.get_webview_window("main") {
                            let _ = window.emit("menu-action", "sidebar.toggle");
                        }
                    }
                    "quit" => app.exit(0),
                    _ => {}
                })
                .build(app)?;

            let token = launch_token();
            let port = free_port().map_err(|e| e.to_string())?;
            app.manage(Sidecar {
                child: Mutex::new(None),
                port,
                token: token.clone(),
                bearer: Mutex::new(None),
            });
            let debug = std::env::var("T3CODE_LEAN_DEBUG").is_ok();
            let init_script = format!(
                "{}\nwindow.__T3_LEAN_TOKEN = \"{token}\";\nwindow.__T3_LEAN_DEBUG = {debug};",
                include_str!("../bridge.js")
            );
            tauri::WebviewWindowBuilder::new(
                app,
                "main",
                tauri::WebviewUrl::App("index.html".into()),
            )
            .title("T3 Code (Lean)")
            .inner_size(1280.0, 800.0)
            .min_inner_size(640.0, 480.0)
            .initialization_script(&init_script)
            .devtools(std::env::var("T3CODE_TAUARI_DEVTOOLS").is_ok())
            .build()?;

            let handle = app.handle().clone();
            tauri::async_runtime::spawn(start_sidecar(handle, port, token));
            Ok(())
        })
        .on_window_event(|window, event| {
            if matches!(event, tauri::WindowEvent::Destroyed) {
                stop_sidecar(window.app_handle());
            }
        })
        .invoke_handler(tauri::generate_handler![
            open_external,
            app_branding,
            quit_app,
            local_environment_bearer_token,
            web_log
        ])
        .run(tauri::generate_context!())
        .expect("t3 code lean shell");
}
