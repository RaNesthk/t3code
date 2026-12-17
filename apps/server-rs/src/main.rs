//! T3 Code lean service: same wire surface the web client and the desktop shell
//! speak, in Rust. Static client, descriptor, desktop bootstrap auth exchange,
//! session state, projects snapshot, and an append-only event log in SQLite.

mod auth;
mod db;
mod http;
mod ws;

use std::io::BufRead;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use db::Db;
use http::AppState;

#[derive(Debug)]
struct Args {
  host: String,
  port: u16,
}

fn parse_args(args: &[String]) -> Args {
  let mut host = "127.0.0.1".to_string();
  let mut port = 37_777_u16;
  let mut iter = args.iter();
  while let Some(arg) = iter.next() {
    match arg.as_str() {
      "--host" => host = iter.next().cloned().unwrap_or(host),
      "--port" => port = iter.next().and_then(|p| p.parse().ok()).unwrap_or(port),
      _ => {}
    }
  }
  Args { host, port }
}

/// The desktop bootstrap token, either from the inherited envelope fd (fd 0 is
/// stdin) or a plain environment override.
fn bootstrap_token() -> Option<String> {
  if let Ok(value) = std::env::var("T3CODE_DESKTOP_BOOTSTRAP_TOKEN") {
    if !value.is_empty() {
      return Some(value);
    }
  }
  let fd = std::env::var("T3CODE_BOOTSTRAP_FD").ok()?;
  if fd != "0" {
    return None;
  }
  let mut line = String::new();
  std::io::stdin().lock().read_line(&mut line).ok()?;
  let parsed: serde_json::Value = serde_json::from_str(line.trim()).ok()?;
  parsed
    .get("desktopBootstrapToken")
    .and_then(serde_json::Value::as_str)
    .filter(|t| !t.is_empty())
    .map(str::to_string)
}

fn client_dir() -> PathBuf {
  if let Ok(dir) = std::env::var("T3CODE_CLIENT_DIR") {
    return PathBuf::from(dir);
  }
  PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../apps/server/dist/client")
}

fn main() {
  let args = parse_args(&std::env::args().skip(1).collect::<Vec<String>>());
  let home = std::env::var("T3CODE_HOME")
    .map(PathBuf::from)
    .unwrap_or_else(|_| std::env::temp_dir().join("t3code-server-rs-home"));
  let db = Arc::new(Db::open(&home).unwrap_or_else(|error| {
    eprintln!("[server-rs] home {home:?}: {error}");
    std::process::exit(1);
  }));
  let token = bootstrap_token();
  eprintln!("[server-rs] bootstrap token: {}", if token.is_some() { "present" } else { "absent" });
  let state = Arc::new(AppState {
    db,
    client_dir: client_dir(),
    bootstrap_token: Mutex::new(token),
  });

  let runtime = tokio::runtime::Runtime::new().expect("tokio runtime");
  runtime.block_on(async move {
    let listener = tokio::net::TcpListener::bind((args.host.as_str(), args.port))
      .await
      .unwrap_or_else(|error| {
        eprintln!("[server-rs] bind {args:?}: {error}");
        std::process::exit(1);
      });
    println!("T3 Code server is ready.");
    println!("Connection string: http://{}:{}", args.host, args.port);
    if let Some(token) = state.bootstrap_token.lock().unwrap_or_else(|e| e.into_inner()).clone() {
      println!("Bootstrap token: {token}");
      println!("Pairing URL: http://{}:{}/pair#token={token}", args.host, args.port);
    }
    axum::serve(listener, http::router(state)).await.expect("serve");
  });
}