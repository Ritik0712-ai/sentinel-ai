use keyring::Entry;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use tauri::{
    menu::{Menu, MenuItem},
    tray::TrayIconBuilder,
    AppHandle, Emitter, Manager,
};
use url::Url;

const KEYRING_SERVICE: &str = "org.sentinelai.desktop";
const DEFAULT_HOSTED_API: &str = "https://sentinel-ai-api-13do.onrender.com/api/v1/endpoint/ingest";
const DEFAULT_HOSTED_DASHBOARD: &str = "https://sentinel-ai-beta-wheat.vercel.app";
const DEFAULT_LOCAL_API: &str = "http://127.0.0.1:4000/api/v1/endpoint/ingest";
const DEFAULT_LOCAL_DASHBOARD: &str = "http://127.0.0.1:3000";

const ALLOWLISTED_AGENT_SUBCOMMANDS: &[&str] = &[
    "status",
    "once",
    "start",
    "stop",
    "restart",
    "pause",
    "resume",
    "summary",
    "doctor",
    "snapshot",
    "uninstall",
];

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionMode {
    Hosted,
    Local,
}

impl ConnectionMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            ConnectionMode::Hosted => "hosted",
            ConnectionMode::Local => "local",
        }
    }

    pub fn keychain_account(&self) -> &'static str {
        match self {
            ConnectionMode::Hosted => "device-ingest-token-hosted",
            ConnectionMode::Local => "device-ingest-token-local",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModeProfile {
    pub api_url: String,
    pub dashboard_url: String,
    pub telemetry_consent: bool,
    #[serde(default)]
    pub device_id: Option<String>,
    #[serde(default)]
    pub enrolled_at: Option<String>,
}

impl ModeProfile {
    fn default_hosted() -> Self {
        Self {
            api_url: DEFAULT_HOSTED_API.into(),
            dashboard_url: DEFAULT_HOSTED_DASHBOARD.into(),
            telemetry_consent: false,
            device_id: None,
            enrolled_at: None,
        }
    }

    fn default_local() -> Self {
        Self {
            api_url: DEFAULT_LOCAL_API.into(),
            dashboard_url: DEFAULT_LOCAL_DASHBOARD.into(),
            telemetry_consent: true,
            device_id: None,
            enrolled_at: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DesktopConfig {
    pub active_mode: ConnectionMode,
    #[serde(default)]
    pub onboarding_completed: bool,
    #[serde(default = "default_theme")]
    pub theme: String,
    pub hosted: ModeProfile,
    pub local: ModeProfile,
}

fn default_theme() -> String {
    "system".into()
}

impl Default for DesktopConfig {
    fn default() -> Self {
        Self {
            active_mode: ConnectionMode::Hosted,
            onboarding_completed: false,
            theme: default_theme(),
            hosted: ModeProfile::default_hosted(),
            local: ModeProfile::default_local(),
        }
    }
}

impl DesktopConfig {
    pub fn profile(&self, mode: ConnectionMode) -> &ModeProfile {
        match mode {
            ConnectionMode::Hosted => &self.hosted,
            ConnectionMode::Local => &self.local,
        }
    }

    pub fn profile_mut(&mut self, mode: ConnectionMode) -> &mut ModeProfile {
        match mode {
            ConnectionMode::Hosted => &mut self.hosted,
            ConnectionMode::Local => &mut self.local,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LegacyConnectionConfig {
    mode: ConnectionMode,
    api_url: String,
    dashboard_url: String,
    telemetry_consent: bool,
}

#[derive(Debug, Serialize)]
pub struct BridgeResult {
    pub ok: bool,
    pub stdout: String,
    pub stderr: String,
    pub note: String,
}

#[derive(Debug, Serialize)]
pub struct PreflightInfo {
    pub python_available: bool,
    pub python_path: Option<String>,
    pub python_version: Option<String>,
    pub agent_available: bool,
    pub agent_path: Option<String>,
    pub agent_source: String,
    pub os_name: String,
}

#[derive(Debug, Serialize)]
pub struct ReachabilityResult {
    pub reachable: bool,
    pub status_code: Option<u16>,
    pub health_url: String,
    pub detail: String,
}

#[derive(Debug, Serialize)]
pub struct BootstrapState {
    pub config: DesktopConfig,
    pub preflight: PreflightInfo,
    pub keychain_present_hosted: bool,
    pub keychain_present_local: bool,
    pub state_dir: String,
    pub agent_status: Option<serde_json::Value>,
    pub doctor_latest: Option<serde_json::Value>,
    pub snapshot_latest: Option<serde_json::Value>,
    pub recovery_note: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct EnrollmentResult {
    pub ok: bool,
    pub status: String,
    pub collected: u64,
    pub sent: u64,
    pub device_id: String,
    pub endpoint: String,
    pub keychain_stored: bool,
    pub message: String,
    pub detail: Option<String>,
}

fn desktop_home() -> Result<PathBuf, String> {
    if let Ok(custom) = std::env::var("SENTINEL_DESKTOP_HOME") {
        if !custom.trim().is_empty() {
            let p = PathBuf::from(custom.trim());
            fs::create_dir_all(&p).map_err(|e| format!("Failed creating desktop home: {e}"))?;
            return Ok(p);
        }
    }
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .ok_or_else(|| "Unable to resolve user home directory".to_string())?;
    let p = PathBuf::from(home).join(".sentinel-desktop");
    fs::create_dir_all(&p).map_err(|e| format!("Failed creating config dir: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o700));
    }
    Ok(p)
}

fn config_path() -> Result<PathBuf, String> {
    Ok(desktop_home()?.join("connection.json"))
}

pub fn state_dir_for_mode(base: &Path, mode: ConnectionMode) -> PathBuf {
    base.join("state").join(mode.as_str())
}

fn resolved_state_dir(mode: ConnectionMode) -> Result<PathBuf, String> {
    if let Ok(override_dir) = std::env::var("SENTINEL_AGENT_STATE_DIR") {
        if !override_dir.trim().is_empty() {
            let p = PathBuf::from(override_dir.trim());
            fs::create_dir_all(&p).map_err(|e| format!("Failed creating agent state dir: {e}"))?;
            return Ok(p);
        }
    }
    let p = state_dir_for_mode(&desktop_home()?, mode);
    fs::create_dir_all(&p).map_err(|e| format!("Failed creating mode state dir: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o700));
    }
    Ok(p)
}

fn safe_path_env() -> String {
    let mut parts: Vec<String> = vec![
        "/opt/homebrew/bin".into(),
        "/usr/local/bin".into(),
        "/usr/bin".into(),
        "/bin".into(),
        "/usr/sbin".into(),
        "/sbin".into(),
    ];
    if let Ok(home) = std::env::var("HOME") {
        if !home.is_empty() {
            parts.insert(0, format!("{home}/.local/bin"));
        }
    }
    if let Ok(existing) = std::env::var("PATH") {
        if !existing.is_empty() {
            parts.push(existing);
        }
    }
    parts.join(":")
}

pub fn validate_endpoint_url(raw: &str, mode: ConnectionMode) -> Result<String, String> {
    let parsed = Url::parse(raw.trim()).map_err(|_| "Invalid URL format.".to_string())?;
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
            if host.is_empty() {
                return Err("Hosted mode URL must include a valid domain host.".into());
            }
        }
    }
    Ok(parsed.to_string().trim_end_matches('/').to_string())
}

pub fn validate_device_token(token: &str) -> Result<(), String> {
    let t = token.trim();
    if !t.starts_with("snt_dev_") || t.len() < 24 {
        return Err("Invalid Sentinel device token format (expected snt_dev_*).".into());
    }
    if t.chars().any(|c| c.is_whitespace()) {
        return Err("Device token must not contain whitespace.".into());
    }
    Ok(())
}

pub fn validate_device_id(device_id: &str) -> Result<String, String> {
    let id = device_id.trim();
    if id.len() < 8 || id.len() > 64 || !id.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
        return Err("Invalid Device ID format (expected UUID from Endpoints & Devices).".into());
    }
    Ok(id.to_string())
}

pub fn is_dashboard_url_allowed(raw: &str, config: &DesktopConfig) -> Result<String, String> {
    let parsed = Url::parse(raw.trim()).map_err(|_| "Invalid dashboard URL.".to_string())?;
    let host = parsed.host_str().unwrap_or_default().to_ascii_lowercase();
    let is_loopback = (parsed.scheme() == "http" || parsed.scheme() == "https")
        && (host == "127.0.0.1" || host == "localhost" || host == "::1");
    let is_vercel = parsed.scheme() == "https" && (host == "vercel.app" || host.ends_with(".vercel.app"));
    let saved_hosted_origin = Url::parse(&config.hosted.dashboard_url)
        .ok()
        .map(|u| u.origin().ascii_serialization());
    let matches_saved = parsed.scheme() == "https"
        && saved_hosted_origin
            .as_deref()
            .is_some_and(|orig| orig == parsed.origin().ascii_serialization());
    if is_loopback || is_vercel || matches_saved {
        return Ok(parsed.to_string());
    }
    Err("Refused to open untrusted external URL outside configured Sentinel origins.".into())
}

fn resolve_python_binary() -> Option<(String, Option<String>)> {
    let mut candidates: Vec<String> = Vec::new();
    if let Ok(env_py) = std::env::var("SENTINEL_PYTHON_PATH") {
        if !env_py.trim().is_empty() {
            candidates.push(env_py.trim().to_string());
        }
    }
    candidates.extend([
        "/opt/homebrew/bin/python3".to_string(),
        "/Library/Frameworks/Python.framework/Versions/Current/bin/python3".to_string(),
        "/Library/Frameworks/Python.framework/Versions/3.14/bin/python3".to_string(),
        "/Library/Frameworks/Python.framework/Versions/3.13/bin/python3".to_string(),
        "/Library/Frameworks/Python.framework/Versions/3.12/bin/python3".to_string(),
        "/usr/local/bin/python3".to_string(),
        "/usr/bin/python3".to_string(),
        "python3".to_string(),
    ]);
    for cand in candidates {
        if cand != "python3" && !Path::new(&cand).is_file() {
            continue;
        }
        let out = Command::new(&cand)
            .env("PATH", safe_path_env())
            .arg("--version")
            .output();
        if let Ok(o) = out {
            if o.status.success() {
                let ver = String::from_utf8_lossy(&o.stdout)
                    .trim()
                    .to_string();
                let ver = if ver.is_empty() {
                    String::from_utf8_lossy(&o.stderr).trim().to_string()
                } else {
                    ver
                };
                return Some((cand, if ver.is_empty() { None } else { Some(ver) }));
            }
        }
    }
    None
}

fn resolve_agent_script(app: Option<&AppHandle>) -> (Option<PathBuf>, String) {
    if let Ok(env_path) = std::env::var("SENTINEL_AGENT_PATH") {
        let p = PathBuf::from(env_path.trim());
        if p.is_file() {
            return (Some(p), "env_override".into());
        }
    }
    if let Some(handle) = app {
        if let Ok(res_dir) = handle.path().resource_dir() {
            let bundled = res_dir.join("sentinel-agent").join("sentinel_agent.py");
            if bundled.is_file() {
                return (Some(bundled), "bundled".into());
            }
        }
    }
    // Check sibling Resources path when running binary directly outside Tauri resource_dir
    if let Ok(exe) = std::env::current_exe() {
        if let Some(macos_dir) = exe.parent() {
            let bundle_res = macos_dir
                .join("..")
                .join("Resources")
                .join("sentinel-agent")
                .join("sentinel_agent.py");
            if bundle_res.is_file() {
                return (Some(bundle_res), "bundled".into());
            }
        }
    }
    // Dev repo fallback
    for rel in [
        "agents/sentinel-agent/sentinel_agent.py",
        "../../agents/sentinel-agent/sentinel_agent.py",
    ] {
        let p = PathBuf::from(rel);
        if p.is_file() {
            return (Some(p), "workspace_dev".into());
        }
    }
    (None, "missing".into())
}

fn build_preflight(app: Option<&AppHandle>) -> PreflightInfo {
    let py = resolve_python_binary();
    let (agent, source) = resolve_agent_script(app);
    PreflightInfo {
        python_available: py.is_some(),
        python_path: py.as_ref().map(|(p, _)| p.clone()),
        python_version: py.and_then(|(_, v)| v),
        agent_available: agent.is_some(),
        agent_path: agent.map(|p| p.to_string_lossy().to_string()),
        agent_source: source,
        os_name: std::env::consts::OS.into(),
    }
}

fn load_config_internal() -> Result<DesktopConfig, String> {
    let path = config_path()?;
    if !path.exists() {
        return Ok(DesktopConfig::default());
    }
    let raw = fs::read_to_string(&path).map_err(|e| format!("Failed reading config: {e}"))?;
    if let Ok(cfg) = serde_json::from_str::<DesktopConfig>(&raw) {
        return Ok(cfg);
    }
    // Auto-migrate legacy single-mode config schema cleanly
    if let Ok(legacy) = serde_json::from_str::<LegacyConnectionConfig>(&raw) {
        let mut cfg = DesktopConfig::default();
        cfg.active_mode = legacy.mode;
        let prof = ModeProfile {
            api_url: legacy.api_url,
            dashboard_url: legacy.dashboard_url,
            telemetry_consent: legacy.telemetry_consent,
            device_id: None,
            enrolled_at: None,
        };
        *cfg.profile_mut(legacy.mode) = prof;
        save_config_internal(&cfg)?;
        return Ok(cfg);
    }
    Ok(DesktopConfig::default())
}

fn save_config_internal(cfg: &DesktopConfig) -> Result<(), String> {
    let path = config_path()?;
    let json = serde_json::to_string_pretty(cfg).map_err(|e| e.to_string())?;
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, json).map_err(|e| format!("Failed writing config: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, &path).map_err(|e| format!("Failed saving config: {e}"))?;
    Ok(())
}

fn keychain_entry(mode: ConnectionMode) -> Result<Entry, String> {
    Entry::new(KEYRING_SERVICE, mode.keychain_account()).map_err(|e| e.to_string())
}

fn store_keychain_token(mode: ConnectionMode, token: &str) -> Result<(), String> {
    validate_device_token(token)?;
    let entry = keychain_entry(mode)?;
    entry
        .set_password(token.trim())
        .map_err(|e| format!("OS Keychain error: {e}"))
}

fn read_keychain_token(mode: ConnectionMode) -> Option<String> {
    let entry = keychain_entry(mode).ok()?;
    let val = entry.get_password().ok()?;
    if validate_device_token(&val).is_ok() {
        Some(val)
    } else {
        None
    }
}

fn delete_keychain_token(mode: ConnectionMode) -> Result<(), String> {
    if let Ok(entry) = keychain_entry(mode) {
        let _ = entry.delete_credential();
    }
    Ok(())
}

fn read_json_file(path: &Path) -> Option<serde_json::Value> {
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

fn run_agent_raw(
    app: Option<&AppHandle>,
    mode: ConnectionMode,
    subcommand: &str,
    extra_args: &[String],
    env_token: Option<&str>,
) -> Result<BridgeResult, String> {
    if subcommand != "enroll"
        && subcommand != "rotate-token"
        && !ALLOWLISTED_AGENT_SUBCOMMANDS.contains(&subcommand)
    {
        return Err(format!("Blocked non-allowlisted agent subcommand: {subcommand}"));
    }
    let (py_path, _) = resolve_python_binary().ok_or_else(|| {
        "Python 3 was not found on this machine. Install Python 3 to run the local endpoint agent.".to_string()
    })?;
    let (script_opt, _) = resolve_agent_script(app);
    let script = script_opt.ok_or_else(|| {
        "Bundled Sentinel endpoint agent was not found inside the application bundle.".to_string()
    })?;
    let state_dir = resolved_state_dir(mode)?;

    let mut cmd = Command::new(&py_path);
    cmd.env("PATH", safe_path_env());
    if let Some(tok) = env_token {
        cmd.env("SENTINEL_ENROLL_TOKEN", tok);
    }
    cmd.arg(&script)
        .arg("--state-dir")
        .arg(&state_dir)
        .arg(subcommand);
    for arg in extra_args {
        cmd.arg(arg);
    }
    let out = cmd
        .output()
        .map_err(|e| format!("Failed invoking Python agent: {e}"))?;
    Ok(BridgeResult {
        ok: out.status.success(),
        stdout: String::from_utf8_lossy(&out.stdout).chars().take(131_072).collect(),
        stderr: String::from_utf8_lossy(&out.stderr).chars().take(8_192).collect(),
        note: "Executed via allowlisted desktop bridge (no shell).".into(),
    })
}

fn run_allowlisted_agent(subcommand: &str, extra_args: &[String]) -> Result<BridgeResult, String> {
    if !ALLOWLISTED_AGENT_SUBCOMMANDS.contains(&subcommand) {
        return Err(format!("Blocked non-allowlisted agent subcommand: {subcommand}"));
    }
    let cfg = load_config_internal()?;
    run_agent_raw(None, cfg.active_mode, subcommand, extra_args, None)
}

fn ensure_mode_credentials_synced(app: Option<&AppHandle>, cfg: &DesktopConfig, mode: ConnectionMode) -> Option<String> {
    let sd = resolved_state_dir(mode).ok()?;
    let creds_file = sd.join("credentials.json");
    if creds_file.is_file() {
        return None;
    }
    let prof = cfg.profile(mode);
    let device_id = prof.device_id.as_deref()?;
    let tok = read_keychain_token(mode)?;
    let valid_url = validate_endpoint_url(&prof.api_url, mode).ok()?;
    let valid_id = validate_device_id(device_id).ok()?;
    let args = vec![
        "--api-url".to_string(),
        valid_url,
        "--device-id".to_string(),
        valid_id,
        "--json".to_string(),
    ];
    match run_agent_raw(app, mode, "enroll", &args, Some(&tok)) {
        Ok(res) if res.ok => Some(format!(
            "Recovered {} mode device credentials securely from OS Keychain.",
            mode.as_str()
        )),
        _ => Some("Could not auto-recover device credentials from OS Keychain.".into()),
    }
}

fn check_healthz_via_python(api_url: &str, mode: ConnectionMode) -> Result<ReachabilityResult, String> {
    let valid_api = validate_endpoint_url(api_url, mode)?;
    let parsed = Url::parse(&valid_api).map_err(|_| "Invalid URL format.".to_string())?;
    let health_url = format!("{}/healthz", parsed.origin().ascii_serialization());
    let (py_path, _) = resolve_python_binary().ok_or_else(|| {
        "Python 3 was not found on this machine.".to_string()
    })?;
    let probe_code = r#"
import json, os, ssl, sys, urllib.error, urllib.request
url = sys.argv[1]
ctx = None
if url.startswith("https://"):
    try:
        import certifi
        ctx = ssl.create_default_context(cafile=certifi.where())
    except Exception:
        for ca in ("/etc/ssl/cert.pem", "/etc/ssl/certs/ca-certificates.crt"):
            if os.path.exists(ca):
                ctx = ssl.create_default_context(cafile=ca)
                break
        if ctx is None:
            ctx = ssl.create_default_context()
req = urllib.request.Request(url, headers={"User-Agent": "SentinelDesktop/3.4.0"}, method="GET")
try:
    with urllib.request.urlopen(req, timeout=8, context=ctx) as resp:
        body = resp.read(256).decode("utf-8", errors="ignore")
        print(json.dumps({"reachable": 200 <= resp.status < 300, "status_code": resp.status, "detail": body[:180] or "OK"}))
except urllib.error.HTTPError as e:
    print(json.dumps({"reachable": False, "status_code": e.code, "detail": f"Backend responded HTTP {e.code}"}))
except ssl.SSLError as e:
    print(json.dumps({"reachable": False, "status_code": None, "detail": f"TLS verification failed: {e}"}))
except Exception as e:
    print(json.dumps({"reachable": False, "status_code": None, "detail": str(e)[:180]}))
"#;
    let out = Command::new(&py_path)
        .env("PATH", safe_path_env())
        .arg("-c")
        .arg(probe_code)
        .arg(&health_url)
        .output()
        .map_err(|e| format!("Failed testing backend reachability: {e}"))?;
    let text = String::from_utf8_lossy(&out.stdout);
    let parsed_json: serde_json::Value = serde_json::from_str(text.trim()).unwrap_or_else(|_| {
        serde_json::json!({
            "reachable": false,
            "status_code": null,
            "detail": String::from_utf8_lossy(&out.stderr).trim().to_string()
        })
    });
    Ok(ReachabilityResult {
        reachable: parsed_json.get("reachable").and_then(|v| v.as_bool()).unwrap_or(false),
        status_code: parsed_json.get("status_code").and_then(|v| v.as_u64()).map(|n| n as u16),
        health_url,
        detail: parsed_json
            .get("detail")
            .and_then(|v| v.as_str())
            .unwrap_or("Unknown error")
            .to_string(),
    })
}

fn open_system_browser(url: &str) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        let st = Command::new("/usr/bin/open")
            .arg(url)
            .status()
            .map_err(|e| format!("Failed launching browser: {e}"))?;
        if !st.success() {
            return Err("macOS open command returned non-zero status.".into());
        }
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    {
        let st = Command::new("xdg-open")
            .arg(url)
            .status()
            .map_err(|e| format!("Failed launching browser: {e}"))?;
        if !st.success() {
            return Err("xdg-open returned non-zero status.".into());
        }
        return Ok(());
    }
    #[cfg(target_os = "windows")]
    {
        let st = Command::new("cmd")
            .args(["/C", "start", "", url])
            .status()
            .map_err(|e| format!("Failed launching browser: {e}"))?;
        if !st.success() {
            return Err("Windows browser launch returned non-zero status.".into());
        }
        return Ok(());
    }
}

#[tauri::command]
async fn get_bootstrap_state(app: AppHandle) -> Result<BootstrapState, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let cfg = load_config_internal()?;
        let preflight = build_preflight(Some(&app));
        let recovery_note = ensure_mode_credentials_synced(Some(&app), &cfg, cfg.active_mode);
        let sd = resolved_state_dir(cfg.active_mode)?;
        let agent_status = if preflight.python_available && preflight.agent_available {
            run_agent_raw(Some(&app), cfg.active_mode, "status", &[], None)
                .ok()
                .and_then(|r| serde_json::from_str::<serde_json::Value>(&r.stdout).ok())
        } else {
            None
        };
        let doctor_latest = read_json_file(&sd.join("doctor_latest.json"));
        let snapshot_latest = read_json_file(&sd.join("snapshot_latest.json"));
        Ok(BootstrapState {
            keychain_present_hosted: read_keychain_token(ConnectionMode::Hosted).is_some(),
            keychain_present_local: read_keychain_token(ConnectionMode::Local).is_some(),
            state_dir: sd.to_string_lossy().to_string(),
            config: cfg,
            preflight,
            agent_status,
            doctor_latest,
            snapshot_latest,
            recovery_note,
        })
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn save_desktop_config(
    active_mode: ConnectionMode,
    api_url: String,
    dashboard_url: String,
    telemetry_consent: bool,
    theme: Option<String>,
    onboarding_completed: Option<bool>,
) -> Result<DesktopConfig, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let mut cfg = load_config_internal()?;
        let valid_api = validate_endpoint_url(&api_url, active_mode)?;
        let valid_dash = validate_endpoint_url(&dashboard_url, active_mode)?;
        if matches!(active_mode, ConnectionMode::Hosted) && !telemetry_consent {
            return Err("Explicit telemetry disclosure consent is required before enabling Hosted mode.".into());
        }
        cfg.active_mode = active_mode;
        if let Some(t) = theme {
            if matches!(t.as_str(), "dark" | "light" | "system") {
                cfg.theme = t;
            }
        }
        if let Some(done) = onboarding_completed {
            cfg.onboarding_completed = done;
        }
        let existing_dev = cfg.profile(active_mode).device_id.clone();
        let existing_at = cfg.profile(active_mode).enrolled_at.clone();
        *cfg.profile_mut(active_mode) = ModeProfile {
            api_url: valid_api,
            dashboard_url: valid_dash,
            telemetry_consent,
            device_id: existing_dev,
            enrolled_at: existing_at,
        };
        save_config_internal(&cfg)?;
        Ok(cfg)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn check_backend_reachability(
    mode: ConnectionMode,
    api_url: String,
) -> Result<ReachabilityResult, String> {
    tauri::async_runtime::spawn_blocking(move || check_healthz_via_python(&api_url, mode))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn complete_guided_enrollment(
    app: AppHandle,
    mode: ConnectionMode,
    api_url: String,
    dashboard_url: String,
    device_id: String,
    token: String,
    telemetry_consent: bool,
) -> Result<EnrollmentResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let valid_api = validate_endpoint_url(&api_url, mode)?;
        let valid_dash = validate_endpoint_url(&dashboard_url, mode)?;
        let valid_id = validate_device_id(&device_id)?;
        validate_device_token(&token)?;
        if matches!(mode, ConnectionMode::Hosted) && !telemetry_consent {
            return Err("Please confirm telemetry disclosure consent before enrolling Hosted mode.".into());
        }

        // 1. Store token securely in mode-isolated OS Keychain
        store_keychain_token(mode, &token)?;

        // 2. Enroll Python agent using env var (never argv)
        let enroll_args = vec![
            "--api-url".to_string(),
            valid_api.clone(),
            "--device-id".to_string(),
            valid_id.clone(),
            "--json".to_string(),
        ];
        let enroll_res = run_agent_raw(Some(&app), mode, "enroll", &enroll_args, Some(&token))?;
        if !enroll_res.ok {
            return Ok(EnrollmentResult {
                ok: false,
                status: "enroll_failed".into(),
                collected: 0,
                sent: 0,
                device_id: valid_id,
                endpoint: valid_api,
                keychain_stored: true,
                message: "Could not save agent enrollment state.".into(),
                detail: Some(enroll_res.stderr.trim().to_string()),
            });
        }

        // 3. Immediately run one real collection + authenticated delivery cycle to verify!
        let once_res = run_agent_raw(Some(&app), mode, "once", &[], None)?;
        let once_json: serde_json::Value =
            serde_json::from_str(&once_res.stdout).unwrap_or_default();
        let status = once_json
            .get("status")
            .and_then(|v| v.as_str())
            .unwrap_or(if once_res.ok { "ok" } else { "error" })
            .to_string();
        let collected = once_json.get("collected").and_then(|v| v.as_u64()).unwrap_or(0);
        let sent = once_json.get("sent").and_then(|v| v.as_u64()).unwrap_or(0);
        let verified = once_res.ok && status == "ok" && sent > 0;

        // 4. Persist updated profile (mark onboarding completed only on verified sync)
        let mut cfg = load_config_internal()?;
        cfg.active_mode = mode;
        *cfg.profile_mut(mode) = ModeProfile {
            api_url: valid_api.clone(),
            dashboard_url: valid_dash,
            telemetry_consent,
            device_id: Some(valid_id.clone()),
            enrolled_at: if verified {
                Some(chrono_like_now())
            } else {
                cfg.profile(mode).enrolled_at.clone()
            },
        };
        if verified {
            cfg.onboarding_completed = true;
        }
        save_config_internal(&cfg)?;

        let message = if verified {
            format!("Connected and verified! Sent {sent} real telemetry event(s) to Sentinel AI.")
        } else if status.starts_with("auth_rejected") {
            "Backend rejected the device credential (401/403). Verify you copied the full snt_dev_* token and matching Device ID.".into()
        } else if status == "tls_verification_failed" {
            "TLS certificate verification failed. Check system clock and network proxy settings.".into()
        } else if status == "offline_buffered" {
            "Could not reach backend right now. Events were buffered locally; check URL and internet connection.".into()
        } else {
            format!("Enrollment saved, but initial telemetry sync returned '{status}'.")
        };

        Ok(EnrollmentResult {
            ok: verified,
            status,
            collected,
            sent,
            device_id: valid_id,
            endpoint: valid_api,
            keychain_stored: true,
            message,
            detail: if once_res.stderr.trim().is_empty() {
                None
            } else {
                Some(once_res.stderr.trim().to_string())
            },
        })
    })
    .await
    .map_err(|e| e.to_string())?
}

fn chrono_like_now() -> String {
    let dur = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    format!("unix:{}", dur.as_secs())
}

#[tauri::command]
async fn agent_status(app: AppHandle) -> Result<BridgeResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let cfg = load_config_internal()?;
        let _ = ensure_mode_credentials_synced(Some(&app), &cfg, cfg.active_mode);
        run_agent_raw(Some(&app), cfg.active_mode, "status", &[], None)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn agent_run_once(app: AppHandle) -> Result<BridgeResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let cfg = load_config_internal()?;
        let _ = ensure_mode_credentials_synced(Some(&app), &cfg, cfg.active_mode);
        run_agent_raw(Some(&app), cfg.active_mode, "once", &[], None)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn agent_start(app: AppHandle) -> Result<BridgeResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let cfg = load_config_internal()?;
        let _ = ensure_mode_credentials_synced(Some(&app), &cfg, cfg.active_mode);
        run_agent_raw(Some(&app), cfg.active_mode, "start", &[], None)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn agent_stop(app: AppHandle) -> Result<BridgeResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let cfg = load_config_internal()?;
        run_agent_raw(Some(&app), cfg.active_mode, "stop", &[], None)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn agent_restart(app: AppHandle) -> Result<BridgeResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let cfg = load_config_internal()?;
        let _ = ensure_mode_credentials_synced(Some(&app), &cfg, cfg.active_mode);
        run_agent_raw(Some(&app), cfg.active_mode, "restart", &[], None)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn agent_pause(app: AppHandle) -> Result<BridgeResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let cfg = load_config_internal()?;
        run_agent_raw(Some(&app), cfg.active_mode, "pause", &[], None)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn agent_resume(app: AppHandle) -> Result<BridgeResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let cfg = load_config_internal()?;
        run_agent_raw(Some(&app), cfg.active_mode, "resume", &[], None)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn agent_uninstall(app: AppHandle, confirm: bool, clear_keychain: Option<bool>) -> Result<BridgeResult, String> {
    if !confirm {
        return Err("Explicit confirmation is required to uninstall local agent state.".into());
    }
    tauri::async_runtime::spawn_blocking(move || {
        let mut cfg = load_config_internal()?;
        let mode = cfg.active_mode;
        let res = run_agent_raw(Some(&app), mode, "uninstall", &["--yes".into()], None)?;
        if clear_keychain.unwrap_or(true) {
            let _ = delete_keychain_token(mode);
            cfg.profile_mut(mode).device_id = None;
            cfg.profile_mut(mode).enrolled_at = None;
            let _ = save_config_internal(&cfg);
        }
        Ok(res)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn run_security_doctor(app: AppHandle) -> Result<BridgeResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let cfg = load_config_internal()?;
        run_agent_raw(Some(&app), cfg.active_mode, "doctor", &[], None)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn doctor_local_check(app: AppHandle) -> Result<BridgeResult, String> {
    run_security_doctor(app).await
}

#[tauri::command]
async fn collect_device_snapshot(app: AppHandle) -> Result<BridgeResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let cfg = load_config_internal()?;
        run_agent_raw(Some(&app), cfg.active_mode, "snapshot", &[], None)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn send_local_notification(title: String, message: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let safe_title: String = title
            .chars()
            .filter(|c| *c != '"' && *c != '\\' && *c != '\n' && *c != '\r')
            .take(80)
            .collect();
        let safe_msg: String = message
            .chars()
            .filter(|c| *c != '"' && *c != '\\' && *c != '\n' && *c != '\r')
            .take(200)
            .collect();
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
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
fn save_connection_mode(config: LegacyConnectionConfig) -> Result<DesktopConfig, String> {
    let valid_api = validate_endpoint_url(&config.api_url, config.mode)?;
    let valid_dash = validate_endpoint_url(&config.dashboard_url, config.mode)?;
    if matches!(config.mode, ConnectionMode::Hosted) && !config.telemetry_consent {
        return Err("Explicit telemetry disclosure consent is required before enabling Hosted mode.".into());
    }
    let mut cfg = load_config_internal()?;
    cfg.active_mode = config.mode;
    let existing_dev = cfg.profile(config.mode).device_id.clone();
    let existing_at = cfg.profile(config.mode).enrolled_at.clone();
    *cfg.profile_mut(config.mode) = ModeProfile {
        api_url: valid_api,
        dashboard_url: valid_dash,
        telemetry_consent: config.telemetry_consent,
        device_id: existing_dev,
        enrolled_at: existing_at,
    };
    save_config_internal(&cfg)?;
    Ok(cfg)
}

#[tauri::command]
fn read_connection_mode() -> Result<DesktopConfig, String> {
    load_config_internal()
}

#[tauri::command]
fn store_device_token_os_keychain(token: String, mode: Option<ConnectionMode>) -> Result<String, String> {
    let cfg = load_config_internal()?;
    let target_mode = mode.unwrap_or(cfg.active_mode);
    store_keychain_token(target_mode, &token)?;
    Ok(format!("stored_in_os_keychain_{}", target_mode.as_str()))
}

#[tauri::command]
fn open_full_dashboard(url: String) -> Result<String, String> {
    let cfg = load_config_internal()?;
    let validated = is_dashboard_url_allowed(&url, &cfg)?;
    open_system_browser(&validated)?;
    Ok(validated)
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .setup(|app| {
            let open_item = MenuItem::with_id(app, "open", "Open Sentinel AI", true, None::<&str>)?;
            let check_item = MenuItem::with_id(app, "doctor", "Run Security Check", true, None::<&str>)?;
            let dash_item = MenuItem::with_id(app, "dashboard", "Open Web Dashboard", true, None::<&str>)?;
            let quit_item = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&open_item, &check_item, &dash_item, &quit_item])?;
            let _tray = TrayIconBuilder::new()
                .menu(&menu)
                .on_menu_event(|app, ev| match ev.id().as_ref() {
                    "open" => {
                        if let Some(win) = app.get_webview_window("main") {
                            let _ = win.show();
                            let _ = win.set_focus();
                        }
                    }
                    "doctor" => {
                        if let Some(win) = app.get_webview_window("main") {
                            let _ = win.show();
                            let _ = win.set_focus();
                        }
                        let _ = app.emit("sentinel://run-doctor", ());
                    }
                    "dashboard" => {
                        if let Ok(cfg) = load_config_internal() {
                            let url = cfg.profile(cfg.active_mode).dashboard_url.clone();
                            if let Ok(valid) = is_dashboard_url_allowed(&url, &cfg) {
                                let _ = open_system_browser(&valid);
                            }
                        }
                    }
                    "quit" => app.exit(0),
                    _ => {}
                })
                .build(app)?;
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_bootstrap_state,
            save_desktop_config,
            check_backend_reachability,
            complete_guided_enrollment,
            agent_status,
            agent_run_once,
            agent_start,
            agent_stop,
            agent_restart,
            agent_pause,
            agent_resume,
            agent_uninstall,
            run_security_doctor,
            doctor_local_check,
            collect_device_snapshot,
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
        assert!(validate_endpoint_url("http://127.0.0.1:4000/api/v1/endpoint/ingest", ConnectionMode::Local).is_ok());
        assert!(validate_endpoint_url("https://example.com/ingest", ConnectionMode::Local).is_err());
    }

    #[test]
    fn hosted_mode_enforces_https() {
        assert!(validate_endpoint_url("https://sentinel-ai-api-13do.onrender.com/api/v1/endpoint/ingest", ConnectionMode::Hosted).is_ok());
        assert!(validate_endpoint_url("http://sentinel-ai-api-13do.onrender.com/api/v1/endpoint/ingest", ConnectionMode::Hosted).is_err());
    }

    #[test]
    fn token_validation_requires_device_prefix() {
        assert!(validate_device_token("snt_dev_1234567890abcdef1234").is_ok());
        assert!(validate_device_token("snt_live_1234567890abcdef1234").is_err());
        assert!(validate_device_token("snt_dev_has space 1234567890").is_err());
        assert!(validate_device_token("short").is_err());
    }

    #[test]
    fn blocks_non_allowlisted_subcommands() {
        let res = run_allowlisted_agent("rm-rf", &[]);
        assert!(res.is_err());
    }

    #[test]
    fn isolates_mode_state_dirs_and_keychain_accounts() {
        let base = Path::new("/tmp/sentinel-desktop-test");
        assert_ne!(
            state_dir_for_mode(base, ConnectionMode::Hosted),
            state_dir_for_mode(base, ConnectionMode::Local)
        );
        assert_ne!(
            ConnectionMode::Hosted.keychain_account(),
            ConnectionMode::Local.keychain_account()
        );
    }

    #[test]
    fn dashboard_url_allowlist_blocks_untrusted_origins() {
        let cfg = DesktopConfig::default();
        assert!(is_dashboard_url_allowed("https://sentinel-ai-beta-wheat.vercel.app", &cfg).is_ok());
        assert!(is_dashboard_url_allowed("http://127.0.0.1:3000", &cfg).is_ok());
        assert!(is_dashboard_url_allowed("https://evil.example.com", &cfg).is_err());
        assert!(is_dashboard_url_allowed("file:///etc/passwd", &cfg).is_err());
    }
}
