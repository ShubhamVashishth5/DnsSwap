//! `pocketdns.exe [--config <PATH>]`: load the config, start the server,
//! run until Ctrl+C.

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::Parser;
use pocketdns::config::{self, LoadOutcome};
use pocketdns::{web_url, Server};
use tracing::info;
use tracing_subscriber::EnvFilter;

/// A tiny DNS server: answers hostnames you map to IPs and forwards
/// everything else. Settings live in the config file and the web UI.
#[derive(Parser)]
#[command(version, about)]
struct Cli {
    /// Config file to use (default: pocketdns.toml next to the exe).
    #[arg(long, value_name = "PATH")]
    config: Option<PathBuf>,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Error: {e:#}");
            pause_if_windows();
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> anyhow::Result<()> {
    let path = match cli.config {
        Some(p) => p,
        None => config::default_path()?,
    };
    let (config, outcome) = config::load_or_create(&path)?;
    init_logging(&config.log.level);
    match outcome {
        LoadOutcome::Created => info!("Created a default config at {}", path.display()),
        LoadOutcome::Resaved => info!("Assigned missing record ids and saved {}", path.display()),
        LoadOutcome::Loaded => {}
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    rt.block_on(async {
        let server = Server::start(config, path.clone()).await?;
        let dns: Vec<String> = server.dns_udp.iter().map(|a| a.to_string()).collect();
        println!();
        println!("PocketDNS {}", env!("CARGO_PKG_VERSION"));
        println!("Config:  {}", path.display());
        println!("DNS:     {} (UDP and TCP)", dns.join(", "));
        println!("Web UI:  {}", web_url(server.web));
        if !server.web.ip().is_loopback() {
            println!("         (reachable from other machines; password required)");
        }
        println!("Press Ctrl+C to stop.");
        println!();
        tokio::signal::ctrl_c().await?;
        info!("Shutting down");
        server.shutdown().await;
        anyhow::Ok(())
    })?;
    rt.shutdown_timeout(Duration::from_millis(200));
    Ok(())
}

fn init_logging(level: &str) {
    // Our own crate at the configured level; dependencies stay quieter.
    let others = if level == "error" { "error" } else { "warn" };
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(format!("{others},pocketdns={level}")));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .init();
}

/// A double-clicked exe gets its own console window, which would close
/// before the user can read a startup error. Keep it open for a while.
fn pause_if_windows() {
    if cfg!(windows) {
        eprintln!("\nPress Enter to close this window (it closes by itself in 60 s).");
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut s = String::new();
            let _ = std::io::stdin().read_line(&mut s);
            let _ = tx.send(());
        });
        let _ = rx.recv_timeout(Duration::from_secs(60));
    }
}
