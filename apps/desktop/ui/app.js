const invoke = window.__TAURI__?.core?.invoke;
let selectedMode = "local";

const out = document.getElementById("bridge-output");
const modePill = document.getElementById("mode-pill");
const btnLocal = document.getElementById("btn-mode-local");
const btnHosted = document.getElementById("btn-mode-hosted");
const consent = document.getElementById("telemetry-consent");

function setOutput(text) {
  out.textContent = text;
}

function updateModeUi(mode) {
  selectedMode = mode;
  btnLocal.classList.toggle("active", mode === "local");
  btnHosted.classList.toggle("active", mode === "hosted");
  modePill.textContent = mode === "hosted" ? "Mode A: Hosted HTTPS" : "Mode B: Local";
}

async function callBridge(cmd, args) {
  if (!invoke) {
    setOutput(`Preview mode (Tauri runtime not attached). Would invoke allowlisted command: ${cmd}`);
    return;
  }
  try {
    const res = await invoke(cmd, args);
    setOutput(typeof res === "string" ? res : JSON.stringify(res, null, 2));
  } catch (err) {
    setOutput(`Error: ${String(err)}`);
  }
}

btnLocal.addEventListener("click", () => updateModeUi("local"));
btnHosted.addEventListener("click", () => updateModeUi("hosted"));
document.getElementById("btn-save-mode").addEventListener("click", () => {
  const apiUrl = selectedMode === "hosted"
    ? "https://sentinel-ai-api-13do.onrender.com/api/v1/endpoint/ingest"
    : "http://127.0.0.1:4000/api/v1/endpoint/ingest";
  const dashboardUrl = selectedMode === "hosted"
    ? "https://sentinel-ai-beta-wheat.vercel.app"
    : "http://127.0.0.1:3000";
  void callBridge("save_connection_mode", {
    config: { mode: selectedMode, api_url: apiUrl, dashboard_url: dashboardUrl, telemetry_consent: consent.checked },
  });
});
document.getElementById("btn-open-dashboard").addEventListener("click", () => {
  const url = selectedMode === "hosted" ? "https://sentinel-ai-beta-wheat.vercel.app" : "http://127.0.0.1:3000";
  void callBridge("open_full_dashboard", { url });
});
document.getElementById("btn-status").addEventListener("click", () => void callBridge("agent_status"));
document.getElementById("btn-start").addEventListener("click", () => void callBridge("agent_start"));
document.getElementById("btn-stop").addEventListener("click", () => void callBridge("agent_stop"));
document.getElementById("btn-restart").addEventListener("click", () => void callBridge("agent_restart"));
document.getElementById("btn-once").addEventListener("click", () => void callBridge("agent_run_once"));
document.getElementById("btn-doctor").addEventListener("click", () => void callBridge("doctor_local_check"));
document.getElementById("btn-notify").addEventListener("click", () => void callBridge("send_local_notification", { title: "Sentinel AI", message: "Desktop local notification test OK." }));
document.getElementById("btn-pause").addEventListener("click", () => void callBridge("agent_pause"));
document.getElementById("btn-resume").addEventListener("click", () => void callBridge("agent_resume"));
document.getElementById("btn-uninstall").addEventListener("click", () => void callBridge("agent_uninstall", { confirm: true }));
document.getElementById("btn-store-token").addEventListener("click", () => {
  const input = document.getElementById("token-input");
  const token = input.value.trim();
  input.value = "";
  void callBridge("store_device_token_os_keychain", { token });
});
