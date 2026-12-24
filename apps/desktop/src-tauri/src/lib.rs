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
const ALLOWLISTED_AGENT_SUBCOMMANDS: &[&str] = &[
    "status",
    "once",
    "start",
    "stop",
    "restart",
    "pause",
    "resume",
    "summary",
    "uninstall",
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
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

pub fn validate_endpoint_url(raw: &str, mode: &ConnectionMode) -> Result<String, String> {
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

pub fn validate_device_token(token: &str) -> Result<(), String> {
    if !token.starts_with("snt_dev_") || token.len() < 24 {
        return Err("Invalid Sentinel device token format (expected snt_dev_*).".into());
    }
    Ok(())
}

fn agent_script_path() -> String {
    std::env::var("SENTINEL_AGENT_PATH")
        .unwrap_or_else(|_| "agents/sentinel-agent/sentinel_agent.py".to_string())
}

fn run_allowlisted_agent(subcommand: &str, extra_args: &[String]) -> Result<BridgeResult, String> {
    if !ALLOWLISTED_AGENT_SUBCOMMANDS.contains(&subcommand) {
        return Err(format!("Blocked non-allowlisted agent subcommand: {subcommand}"));
    }
    let script = agent_script_path();
    let mut cmd = Command::new("python3");
    cmd.arg(&script);
    if let Ok(state_dir) = std::env::var("SENTINEL_AGENT_STATE_DIR") {
        if !state_dir.is_empty() {
            cmd.arg("--state-dir").arg(state_dir);
        }
    }
    cmd.arg(subcommand);
    for arg in extra_args {
        cmd.arg(arg);
    }
    let out = cmd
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
    run_allowlisted_agent("status", &[])
}

#[tauri::command]
fn agent_run_once() -> Result<BridgeResult, String> {
    run_allowlisted_agent("once", &[])
}

#[tauri::command]
fn agent_start() -> Result<BridgeResult, String> {
    run_allowlisted_agent("start", &[])
}

#[tauri::command]
fn agent_stop() -> Result<BridgeResult, String> {
    run_allowlisted_agent("stop", &[])
}

#[tauri::command]
fn agent_restart() -> Result<BridgeResult, String> {
    run_allowlisted_agent("restart", &[])
}

#[tauri::command]
fn agent_pause() -> Result<BridgeResult, String> {
    run_allowlisted_agent("pause", &[])
}

#[tauri::command]
fn agent_resume() -> Result<BridgeResult, String> {
    run_allowlisted_agent("resume", &[])
}

#[tauri::command]
fn agent_uninstall(confirm: bool) -> Result<BridgeResult, String> {
    if !confirm {
        return Err("Explicit confirmation is required to uninstall local agent state.".into());
    }
    run_allowlisted_agent("uninstall", &["--yes".into()])
}

#[tauri::command]
fn agent_enroll(api_url: String, device_id: String, token: String, mode: ConnectionMode) -> Result<BridgeResult, String> {
    let valid_url = validate_endpoint_url(&api_url, &mode)?;
    validate_device_token(&token)?;
    if device_id.len() < 8 || device_id.len() > 64 || !device_id.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
        return Err("Invalid device_id format.".into());
    }
    let script = agent_script_path();
    let mut cmd = Command::new("python3");
    cmd.arg(&script);
    if let Ok(state_dir) = std::env::var("SENTINEL_AGENT_STATE_DIR") {
        if !state_dir.is_empty() {
            cmd.arg("--state-dir").arg(state_dir);
        }
    }
    cmd.arg("enroll")
        .arg("--api-url")
        .arg(valid_url)
        .arg("--device-id")
        .arg(device_id)
        .arg("--token")
        .arg(token);
    let out = cmd
        .output()
        .map_err(|e| format!("Failed invoking agent enroll: {e}"))?;
    Ok(BridgeResult {
        ok: out.status.success(),
        stdout: String::from_utf8_lossy(&out.stdout).chars().take(4_096).collect(),
        stderr: String::from_utf8_lossy(&out.stderr).chars().take(4_096).collect(),
        note: "Device enrolled via allowlisted bridge (no shell).".into(),
    })
}

#[tauri::command]
fn doctor_local_check() -> Result<BridgeResult, String> {
    run_allowlisted_agent("summary", &[])
}

#[tauri::command]
fn send_local_notification(title: String, message: String) -> Result<String, String> {
    let safe_title: String = title.chars().filter(|c| *c != '"' && *c != '\\').take(80).collect();
    let safe_msg: String = message.chars().filter(|c| *c != '"' && *c != '\\').take(200).collect();
    #[cfg(target_os = "macos")]
    {
        let script = format!("display notification \"{safe_msg}\" with title \"{safe_title}\"");
        let st = Command::new("osascript")
            .arg("-e")
            .arg(script)
            .status()
            .map_err(|e| e.to_string())?;
        return Ok(if st.success() { "sent" } else { "failed" }.into());
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (safe_title, safe_msg);
        Ok("unsupported_os".into())
    }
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
    validate_device_token(&token)?;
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
            agent_start,
            agent_stop,
            agent_restart,
            agent_pause,
            agent_resume,
            agent_enroll,
            agent_uninstall,
            doctor_local_check,
            send_local_notification,
            save_connection_mode,
            read_connection_mode,
            store_device_token_os_keychain,
            open_full_dashboard
        ])
        .run(tauri::generate_context!())
        .expect("error while running Sentinel AI desktop app");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_mode_enforces_loopback() {
        assert!(validate_endpoint_url("http://127.0.0.1:4000/api/v1/endpoint/ingest", &ConnectionMode::Local).is_ok());
        assert!(validate_endpoint_url("https://example.com/ingest", &ConnectionMode::Local).is_err());
    }

    #[test]
    fn hosted_mode_enforces_https() {
        assert!(validate_endpoint_url("https://sentinel-ai-api-13do.onrender.com/api/v1/endpoint/ingest", &ConnectionMode::Hosted).is_ok());
        assert!(validate_endpoint_url("http://sentinel-ai-api-13do.onrender.com/api/v1/endpoint/ingest", &ConnectionMode::Hosted).is_err());
    }

    #[test]
    fn token_validation_requires_device_prefix() {
        assert!(validate_device_token("snt_dev_1234567890abcdef1234").is_ok());
        assert!(validate_device_token("snt_live_1234567890abcdef1234").is_err());
        assert!(validate_device_token("short").is_err());
    }

    #[test]
    fn blocks_non_allowlisted_subcommands() {
        let res = run_allowlisted_agent("rm-rf", &[]);
        assert!(res.is_err());
    }
}
