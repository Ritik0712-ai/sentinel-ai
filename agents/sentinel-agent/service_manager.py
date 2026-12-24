"""
Opt-in OS user-session background service manager for Sentinel Endpoint Agent.
Explicitly distinguishes logged-in user services (launchd LaunchAgent, systemd --user,
Windows per-user LogonTrigger) from pre-login system daemons (NEVER installed automatically).
"""
from __future__ import annotations

import os
import platform
import subprocess
from typing import Any, Callable
from xml.sax.saxutils import escape as xml_escape

LAUNCHD_LABEL = "ai.sentinel.agent"
SYSTEMD_UNIT = "sentinel-agent.service"
WINDOWS_TASK_NAME = "SentinelAIEndpointAgent"


def detect_os(os_name: str | None = None) -> str:
    raw = (os_name or platform.system()).lower()
    if raw in ("darwin", "macos", "mac"):
        return "macos"
    if raw.startswith("linux"):
        return "linux"
    return "windows"


def get_service_file_path(os_name: str | None = None, home_dir: str | None = None) -> str:
    fam = detect_os(os_name)
    home = home_dir or os.path.expanduser("~")
    if fam == "macos":
        return os.path.join(home, "Library", "LaunchAgents", f"{LAUNCHD_LABEL}.plist")
    if fam == "linux":
        return os.path.join(home, ".config", "systemd", "user", SYSTEMD_UNIT)
    return os.path.join(home, ".sentinel-agent", f"{WINDOWS_TASK_NAME}.xml")


def render_macos_launchagent(python_exe: str, script_path: str, state_dir: str, interval: int = 60) -> str:
    log_dir = os.path.join(state_dir, "logs")
    out_log = xml_escape(os.path.join(log_dir, "agent.log"))
    err_log = xml_escape(os.path.join(log_dir, "agent.err.log"))
    py = xml_escape(python_exe)
    sc = xml_escape(script_path)
    sd = xml_escape(state_dir)
    iv = str(max(15, int(interval)))
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>{LAUNCHD_LABEL}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{py}</string>
    <string>{sc}</string>
    <string>--state-dir</string><string>{sd}</string>
    <string>run</string><string>--interval</string><string>{iv}</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key>
  <dict>
    <key>SuccessfulExit</key><false/>
  </dict>
  <key>ThrottleInterval</key><integer>30</integer>
  <key>ProcessType</key><string>Background</string>
  <key>Nice</key><integer>10</integer>
  <key>StandardOutPath</key><string>{out_log}</string>
  <key>StandardErrorPath</key><string>{err_log}</string>
</dict>
</plist>
"""


def render_linux_systemd_user(python_exe: str, script_path: str, state_dir: str, interval: int = 60) -> str:
    iv = max(15, int(interval))
    return f"""[Unit]
Description=Sentinel AI Local Endpoint Agent (User Login Session)
After=network-online.target

[Service]
Type=simple
ExecStart="{python_exe}" "{script_path}" --state-dir "{state_dir}" run --interval {iv}
Restart=on-failure
RestartSec=30s
StartLimitIntervalSec=300
StartLimitBurst=5
Nice=10
NoNewPrivileges=true

[Install]
WantedBy=default.target
"""


def render_windows_task_xml(python_exe: str, script_path: str, state_dir: str, interval: int = 60) -> str:
    iv = max(15, int(interval))
    py = xml_escape(python_exe)
    args = xml_escape(f'"{script_path}" --state-dir "{state_dir}" run --interval {iv}')
    return f"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>Sentinel AI Local Endpoint Agent (Per-User Login Session, Least Privilege)</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <RestartOnFailure>
      <Interval>PT1M</Interval>
      <Count>5</Count>
    </RestartOnFailure>
    <Enabled>true</Enabled>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{py}</Command>
      <Arguments>{args}</Arguments>
    </Exec>
  </Actions>
</Task>
"""


def render_service_template(
    python_exe: str,
    script_path: str,
    state_dir: str,
    interval: int = 60,
    os_name: str | None = None,
) -> str:
    fam = detect_os(os_name)
    if fam == "macos":
        return render_macos_launchagent(python_exe, script_path, state_dir, interval)
    if fam == "linux":
        return render_linux_systemd_user(python_exe, script_path, state_dir, interval)
    return render_windows_task_xml(python_exe, script_path, state_dir, interval)


def _default_run_cmd(cmd: list[str]) -> tuple[int, str]:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=10, check=False)
        return r.returncode, (r.stdout + r.stderr).strip()
    except Exception as e:
        return 1, str(e)


def read_pid(state_dir: str) -> int | None:
    pid_path = os.path.join(state_dir, "agent.pid")
    if not os.path.exists(pid_path):
        return None
    try:
        with open(pid_path, "r", encoding="utf-8") as f:
            val = int(f.read().strip())
            return val if val > 0 else None
    except Exception:
        return None


def is_pid_running(pid: int | None) -> bool:
    if not pid or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def install_user_service(
    python_exe: str,
    script_path: str,
    state_dir: str,
    interval: int = 60,
    *,
    authorize: bool = False,
    os_name: str | None = None,
    home_dir: str | None = None,
    run_cmd: Callable[[list[str]], tuple[int, str]] | None = None,
) -> dict[str, Any]:
    if not authorize:
        raise PermissionError(
            "Explicit user authorization (authorize=True / --authorize) is required to install a persistent background service."
        )
    fam = detect_os(os_name)
    runner = run_cmd or _default_run_cmd
    service_file = get_service_file_path(fam, home_dir)
    os.makedirs(os.path.dirname(service_file), mode=0o700, exist_ok=True)
    os.makedirs(os.path.join(state_dir, "logs"), mode=0o700, exist_ok=True)

    content = render_service_template(python_exe, script_path, state_dir, interval, os_name=fam)
    with open(service_file, "w", encoding="utf-8") as f:
        f.write(content)
    os.chmod(service_file, 0o600)

    if fam == "macos":
        uid = os.getuid() if hasattr(os, "getuid") else 0
        code, out = runner(["launchctl", "bootstrap", f"gui/{uid}", service_file])
        if code != 0:
            code, out = runner(["launchctl", "load", "-w", service_file])
    elif fam == "linux":
        runner(["systemctl", "--user", "daemon-reload"])
        code, out = runner(["systemctl", "--user", "enable", "--now", SYSTEMD_UNIT])
    else:
        code, out = runner(["schtasks", "/Create", "/TN", WINDOWS_TASK_NAME, "/XML", service_file, "/F"])

    return {
        "os_family": fam,
        "service_mode": "user_login_session",
        "pre_login_monitoring": False,
        "service_file": service_file,
        "registered": code == 0,
        "command_output": out,
        "note": "Runs only while your user account is logged in; pre-login system daemon monitoring is not installed.",
    }


def uninstall_user_service(
    state_dir: str,
    *,
    os_name: str | None = None,
    home_dir: str | None = None,
    run_cmd: Callable[[list[str]], tuple[int, str]] | None = None,
) -> dict[str, Any]:
    fam = detect_os(os_name)
    runner = run_cmd or _default_run_cmd
    service_file = get_service_file_path(fam, home_dir)
    existed = os.path.exists(service_file)

    if fam == "macos" and existed:
        uid = os.getuid() if hasattr(os, "getuid") else 0
        code, _ = runner(["launchctl", "bootout", f"gui/{uid}/{LAUNCHD_LABEL}"])
        if code != 0:
            runner(["launchctl", "unload", "-w", service_file])
    elif fam == "linux" and existed:
        runner(["systemctl", "--user", "disable", "--now", SYSTEMD_UNIT])
        runner(["systemctl", "--user", "daemon-reload"])
    elif fam == "windows":
        runner(["schtasks", "/Delete", "/TN", WINDOWS_TASK_NAME, "/F"])

    if existed:
        os.remove(service_file)

    return {
        "os_family": fam,
        "service_file": service_file,
        "removed": existed,
    }


def get_service_status(
    state_dir: str,
    *,
    os_name: str | None = None,
    home_dir: str | None = None,
) -> dict[str, Any]:
    fam = detect_os(os_name)
    service_file = get_service_file_path(fam, home_dir)
    pid = read_pid(state_dir)
    running = is_pid_running(pid)
    return {
        "os_family": fam,
        "service_mode": "user_login_session",
        "pre_login_monitoring": False,
        "installed": os.path.exists(service_file),
        "service_file": service_file,
        "pid": pid if running else None,
        "running": running,
    }
