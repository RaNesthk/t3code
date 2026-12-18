//! T3 Code lean Rust service: compatible with `statev2.sqlite` and the
//! Node server's HTTP + Effect-RPC WebSocket contracts.

mod assets;
mod auth;
mod checkpoints;
mod config;
mod db;
mod editor;
mod home_widgets;
mod http;
mod keybindings;
mod migration_manifest;
mod orchestration;
mod orchestration_http;
mod project_clone;
mod projects;
mod review;
mod rpc_auth;
mod server_rpc;
mod settings;
mod storage;
mod terminal;
mod vcs;
mod workspace;
mod ws;

use std::sync::Arc;

use config::ServerConfig;
use db::Db;
use http::AppState;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cfg = ServerConfig::from_process(&args).unwrap_or_else(|error| {
        eprintln!("[server-rs] config: {error}");
        std::process::exit(1);
    });
    let cfg = Arc::new(cfg);
    let db = Arc::new(Db::open_at(&cfg.db_path).unwrap_or_else(|error| {
        eprintln!("[server-rs] db {}: {error}", cfg.db_path.display());
        std::process::exit(1);
    }));
    if cfg.debug {
        eprintln!(
            "[server-rs] state_dir={} bootstrap_token={}",
            cfg.state_dir.display(),
            if cfg.desktop_bootstrap_token.is_some() {
                "present"
            } else {
                "absent"
            }
        );
    }

    let host = cfg.host.clone();
    let port = cfg.port;
    let token_banner = cfg.desktop_bootstrap_token.clone();

    let runtime = tokio::runtime::Runtime::new().expect("tokio runtime");
    runtime.block_on(async move {
        let state = AppState::new(db, cfg).unwrap_or_else(|error| {
            eprintln!("[server-rs] init: {error}");
            std::process::exit(1);
        });
        let listener = tokio::net::TcpListener::bind((host.as_str(), port))
            .await
            .unwrap_or_else(|error| {
                eprintln!("[server-rs] bind {host}:{port}: {error}");
                std::process::exit(1);
            });
        println!("T3 Code server is ready.");
        println!("Connection string: http://{host}:{port}");
        if let Some(token) = token_banner {
            println!("Bootstrap token: {token}");
            println!("Pairing URL: http://{host}:{port}/pair#token={token}");
        }
        axum::serve(listener, http::router(state))
            .await
            .expect("serve");
    });
}