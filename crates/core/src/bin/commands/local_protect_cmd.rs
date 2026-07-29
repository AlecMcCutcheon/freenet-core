//! CLI for local contract pin (admin-token gated).
//!
//! Talks to the running node's HTTP API on loopback. Does not require a human
//! permission prompt — use `grant-app` in tests / automation.
//!
//! Pin budget is configured on the **node** (`--protect-pct` /
//! `PROTECT_PCT`, optional `--protect-budget` / `PROTECT_BUDGET`), not via this
//! CLI. Status/features JSON expose used/budget bytes. Subcommands keep the
//! `local-protect` path prefix for wire compatibility.

use anyhow::{Context, Result, bail};
use clap::{Args, Subcommand};
use freenet::local_protect::{self, ADMIN_TOKEN_HEADER, APP_CONTRACT_HEADER};
use serde_json::Value;
use std::path::PathBuf;

const DEFAULT_HTTP: &str = "http://127.0.0.1:7509";

#[derive(Args, Debug, Clone)]
pub struct LocalProtectCli {
    /// Base HTTP URL of the local node API
    #[arg(long, default_value = DEFAULT_HTTP, env = "FREENET_HTTP")]
    pub http: String,

    /// Admin token (default: read from node features path / data dir / env)
    #[arg(long, env = "FREENET_LOCAL_PROTECT_TOKEN")]
    pub token: Option<String>,

    #[command(subcommand)]
    pub command: LocalProtectCommand,
}

#[derive(Subcommand, Debug, Clone)]
pub enum LocalProtectCommand {
    /// Show `/v1/features` (no auth)
    Features,
    /// Show pin status (requires admin or granted app)
    Status {
        /// Optional app contract to auth as (instead of admin token)
        #[arg(long)]
        app: Option<String>,
    },
    /// Pin a contract key on this node
    Protect {
        key: String,
        #[arg(long)]
        app: Option<String>,
    },
    /// Remove pin from a contract key
    Unprotect {
        key: String,
        #[arg(long)]
        app: Option<String>,
    },
    /// Grant a website/app contract permission to pin/unpin
    GrantApp { app_contract: String },
    /// Revoke an app grant
    RevokeApp { app_contract: String },
    /// Print the admin token path / value (local operator only)
    ShowToken,
}

pub async fn exec(cli: LocalProtectCli) -> Result<()> {
    match cli.command {
        LocalProtectCommand::Features => {
            let url = format!("{}/v1/features", cli.http.trim_end_matches('/'));
            let body = http_get(&url).await?;
            println!("{body}");
            Ok(())
        }
        LocalProtectCommand::ShowToken => {
            let (path, token) = load_admin_token(&cli.http, &cli.token).await?;
            eprintln!("token file: {}", path.display());
            println!("{token}");
            Ok(())
        }
        LocalProtectCommand::Status { app } => {
            let (token, app_hdr) = auth_pair(&cli.http, &cli.token, app.as_deref()).await?;
            let url = format!(
                "{}/v1/local-protect/status",
                cli.http.trim_end_matches('/')
            );
            let body = http_json("GET", &url, None, token.as_deref(), app_hdr).await?;
            println!("{body}");
            Ok(())
        }
        LocalProtectCommand::Protect { key, app } => {
            let (token, app_hdr) = auth_pair(&cli.http, &cli.token, app.as_deref()).await?;
            let url = format!(
                "{}/v1/local-protect/protect",
                cli.http.trim_end_matches('/')
            );
            let payload = serde_json::json!({ "key": key });
            let body = http_json("POST", &url, Some(payload), token.as_deref(), app_hdr).await?;
            println!("{body}");
            Ok(())
        }
        LocalProtectCommand::Unprotect { key, app } => {
            let (token, app_hdr) = auth_pair(&cli.http, &cli.token, app.as_deref()).await?;
            let url = format!(
                "{}/v1/local-protect/unprotect",
                cli.http.trim_end_matches('/')
            );
            let payload = serde_json::json!({ "key": key });
            let body = http_json("POST", &url, Some(payload), token.as_deref(), app_hdr).await?;
            println!("{body}");
            Ok(())
        }
        LocalProtectCommand::GrantApp { app_contract } => {
            let (_path, token) = load_admin_token(&cli.http, &cli.token).await?;
            let url = format!(
                "{}/v1/local-protect/grant-app",
                cli.http.trim_end_matches('/')
            );
            let payload = serde_json::json!({ "app_contract": app_contract });
            let body = http_json("POST", &url, Some(payload), Some(&token), None).await?;
            println!("{body}");
            Ok(())
        }
        LocalProtectCommand::RevokeApp { app_contract } => {
            let (_path, token) = load_admin_token(&cli.http, &cli.token).await?;
            let url = format!(
                "{}/v1/local-protect/revoke-app",
                cli.http.trim_end_matches('/')
            );
            let payload = serde_json::json!({ "app_contract": app_contract });
            let body = http_json("POST", &url, Some(payload), Some(&token), None).await?;
            println!("{body}");
            Ok(())
        }
    }
}

async fn auth_pair<'a>(
    http: &str,
    cli_token: &Option<String>,
    app: Option<&'a str>,
) -> Result<(Option<String>, Option<&'a str>)> {
    if let Some(a) = app.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok((None, Some(a)));
    }
    let (_path, token) = load_admin_token(http, cli_token).await?;
    Ok((Some(token), None))
}

async fn load_admin_token(http: &str, cli_token: &Option<String>) -> Result<(PathBuf, String)> {
    if let Some(t) = cli_token.as_ref().map(|s| s.trim()).filter(|s| !s.is_empty()) {
        return Ok((PathBuf::from("<cli --token>"), t.to_string()));
    }
    if let Some(path) = discover_token_path(http).await {
        if let Ok(s) = std::fs::read_to_string(&path) {
            let t = s.trim().to_string();
            if !t.is_empty() {
                return Ok((path, t));
            }
        }
    }
    let data_dir = default_cli_data_dir();
    local_protect::init(data_dir);
    let path = local_protect::admin_token_file_path();
    let token = local_protect::read_admin_token_for_cli()?;
    Ok((path, token))
}

fn default_cli_data_dir() -> PathBuf {
    std::env::var("FREENET_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            directories::ProjectDirs::from("", "The Freenet Project Inc", "Freenet")
                .map(|p| p.data_dir().to_path_buf())
                .unwrap_or_else(|| {
                    dirs::data_dir()
                        .unwrap_or_else(|| PathBuf::from("."))
                        .join("freenet")
                })
        })
}

async fn discover_token_path(http: &str) -> Option<PathBuf> {
    let url = format!("{}/v1/features", http.trim_end_matches('/'));
    let client = reqwest::Client::new();
    let res = client.get(&url).send().await.ok()?;
    if !res.status().is_success() {
        return None;
    }
    let v: Value = res.json().await.ok()?;
    v.pointer("/local_contract_protect/admin_token_path")
        .and_then(|x| x.as_str())
        .map(PathBuf::from)
}

async fn http_get(url: &str) -> Result<String> {
    let client = reqwest::Client::new();
    let res = client
        .get(url)
        .send()
        .await
        .with_context(|| format!("GET {url}"))?;
    let status = res.status();
    let text = res.text().await.unwrap_or_default();
    if !status.is_success() {
        bail!("GET {url} -> {status}: {text}");
    }
    if let Ok(v) = serde_json::from_str::<Value>(&text) {
        return Ok(serde_json::to_string_pretty(&v)?);
    }
    Ok(text)
}

async fn http_json(
    method: &str,
    url: &str,
    body: Option<Value>,
    admin_token: Option<&str>,
    app: Option<&str>,
) -> Result<String> {
    let client = reqwest::Client::new();
    let mut req = match method {
        "GET" => client.get(url),
        "POST" => client.post(url),
        _ => bail!("unsupported method {method}"),
    };
    if let Some(t) = admin_token {
        req = req.header(ADMIN_TOKEN_HEADER, t);
    }
    if let Some(a) = app {
        req = req.header(APP_CONTRACT_HEADER, a);
    }
    if let Some(b) = body {
        req = req.json(&b);
    }
    let res = req.send().await.with_context(|| format!("{method} {url}"))?;
    let status = res.status();
    let text = res.text().await.unwrap_or_default();
    if !status.is_success() {
        bail!("{method} {url} -> {status}: {text}");
    }
    if let Ok(v) = serde_json::from_str::<Value>(&text) {
        return Ok(serde_json::to_string_pretty(&v)?);
    }
    Ok(text)
}
