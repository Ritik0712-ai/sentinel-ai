use keyring::Entry;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use tauri::{
    menu::{Menu, MenuItem},
    tray::TrayIconBuilder,
    Manager,
};
use url::Url;

const KEYRING_SERVICE: &str = "org.sentinelai.desktop";
const KEYRING_USER: &str = "device-ingest-token";
const ALLOWLISTED_AGENT_SUBCOMMANDS: &[&str] = &["status", "once", "pause", "resume", "summary"];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionMode {
    Hosted,
    Local,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionConfig {
    pub mode: ConnectionMode,
    pub api_url: String,
    pub dashboard_url: String,
    pub telemetry_consent: bool,
}

#[derive(Debug, Serialize)]
pub struct BridgeResult {
    pub ok: bool,
    pub stdout: String,
    pub stderr: String,
    pub note: String,
}

fn config_path() -> Result<PathBuf, String> {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .ok_or_else(|| "Unable to resolve user home directory".to_string())?;
    let dir = PathBuf::from(home).join(".sentinel-desktop");
    fs::create_dir_all(&dir).map_err(|e| format!("Failed creating config dir: {e}"))?;
    Ok(dir.join("connection.json"))
}

fn validate_endpoint_url(raw: &str, mode: &ConnectionMode) -> Result<String, String> {
    let parsed = Url::parse(raw).map_err(|_| "Invalid URL format".to_string())?;
    let host = parsed.host_str().unwrap_or_default();
    match mode {
        ConnectionMode::Local => {
            if parsed.scheme() != "http" && parsed.scheme() != "https" {
                return Err("Local mode requires http or https loopback URL.".into());
            }
            if host != "127.0.0.1" && host != "localhost" && host != "::1" {
                return Err("Local mode only permits loopback hosts (127.0.0.1 / localhost).".into());
            }
        }
        ConnectionMode::Hosted => {
            if parsed.scheme() != "https" {
                return Err("Hosted mode strictly requires HTTPS.".into());
            }
        }
    }
    Ok(parsed.to_string())
}

fn run_allowlisted_agent(subcommand: &str) -> Result<BridgeResult, String> {
    if !ALLOWLISTED_AGENT_SUBCOMMANDS.contains(&subcommand) {
        return Err(format!("Blocked non-allowlisted agent subcommand: {subcommand}"));
    }
    let script = std::env::var("SENTINEL_AGENT_PATH")
        .unwrap_or_else(|_| "agents/sentinel-agent/sentinel_agent.py".to_string());
    let out = Command::new("python3")
        .arg(&script)
        .arg(subcommand)
        .output()
        .map_err(|e| format!("Failed invoking Python agent: {e}"))?;
    Ok(BridgeResult {
        ok: out.status.success(),
        stdout: String::from_utf8_lossy(&out.stdout).chars().take(16_384).collect(),
        stderr: String::from_utf8_lossy(&out.stderr).chars().take(4_096).collect(),
        note: "Executed via allowlisted desktop bridge (no shell).".into(),
    })
}

#[tauri::command]
fn agent_status() -> Result<BridgeResult, String> {
    run_allowlisted_agent("status")
}

#[tauri::command]
fn agent_run_once() -> Result<BridgeResult, String> {
    run_allowlisted_agent("once")
}

#[tauri::command]
fn agent_pause() -> Result<BridgeResult, String> {
    run_allowlisted_agent("pause")
}

#[tauri::command]
fn agent_resume() -> Result<BridgeResult, String> {
    run_allowlisted_agent("resume")
}

#[tauri::command]
fn doctor_local_check() -> Result<BridgeResult, String> {
    run_allowlisted_agent("summary")
}

#[tauri::command]
fn save_connection_mode(config: ConnectionConfig) -> Result<ConnectionConfig, String> {
    let api_url = validate_endpoint_url(&config.api_url, &config.mode)?;
    let dashboard_url = validate_endpoint_url(&config.dashboard_url, &config.mode)?;
    if matches!(config.mode, ConnectionMode::Hosted) && !config.telemetry_consent {
        return Err("Explicit telemetry disclosure consent is required before enabling Hosted mode.".into());
    }
    let normalized = ConnectionConfig {
        mode: config.mode,
        api_url,
        dashboard_url,
        telemetry_consent: config.telemetry_consent,
    };
    let path = config_path()?;
    let json = serde_json::to_string_pretty(&normalized).map_err(|e| e.to_string())?;
    fs::write(&path, json).map_err(|e| format!("Failed saving config: {e}"))?;
    Ok(normalized)
}

#[tauri::command]
fn read_connection_mode() -> Result<ConnectionConfig, String> {
    let path = config_path()?;
    if !path.exists() {
        return Ok(ConnectionConfig {
            mode: ConnectionMode::Local,
            api_url: "http://127.0.0.1:4000/api/v1/endpoint/ingest".into(),
            dashboard_url: "http://127.0.0.1:3000".into(),
            telemetry_consent: true,
        });
    }
    let raw = fs::read_to_string(&path).map_err(|e| e.to_string())?;
    serde_json::from_str(&raw).map_err(|e| e.to_string())
}

#[tauri::command]
fn store_device_token_os_keychain(token: String) -> Result<String, String> {
    if !token.starts_with("snt_dev_") || token.len() < 24 {
        return Err("Invalid Sentinel device token format (expected snt_dev_*).".into());
    }
    let entry = Entry::new(KEYRING_SERVICE, KEYRING_USER).map_err(|e| e.to_string())?;
    entry.set_password(&token).map_err(|e| e.to_string())?;
    Ok("stored_in_os_keychain".into())
}

#[tauri::command]
fn open_full_dashboard(url: String) -> Result<String, String> {
    let parsed = Url::parse(&url).map_err(|_| "Invalid dashboard URL".to_string())?;
    let host = parsed.host_str().unwrap_or_default();
    let allowed = (parsed.scheme() == "https" && host.ends_with("vercel.app"))
        || ((parsed.scheme() == "http" || parsed.scheme() == "https")
            && (host == "127.0.0.1" || host == "localhost"));
    if !allowed {
        return Err("Refused to open untrusted external URL.".into());
    }
    Ok(parsed.to_string())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .setup(|app| {
            let open_item = MenuItem::with_id(app, "open", "Open Sentinel AI", true, None::<&str>)?;
            let quit_item = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&open_item, &quit_item])?;
            let _tray = TrayIconBuilder::new()
                .menu(&menu)
                .on_menu_event(|app, ev| match ev.id().as_ref() {
                    "open" => {
                        if let Some(win) = app.get_webview_window("main") {
                            let _ = win.show();
                            let _ = win.set_focus();
                        }
                    }
                    "quit" => app.exit(0),
                    _ => {}
                })
                .build(app)?;
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            agent_status,
            agent_run_once,
            agent_pause,
            agent_resume,
            doctor_local_check,
            save_connection_mode,
            read_connection_mode,
            store_device_token_os_keychain,
            open_full_dashboard
        ])
        .run(tauri::generate_context!())
        .expect("error while running Sentinel AI desktop app");
}
