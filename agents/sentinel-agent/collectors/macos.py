"""
Native macOS endpoint security collectors (non-root by default).
Tested on Apple Silicon (M2) macOS. Never collects passwords, tokens, cookies,
private file contents, keystrokes, browser histories, or raw process command lines/env vars.
"""
from __future__ import annotations

import os
import platform
import re
import subprocess
from typing import Any

try:
    import psutil  # type: ignore
except ImportError:
    psutil = None


def _run(cmd: list[str], timeout: float = 5.0) -> tuple[int, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
        return p.returncode, (p.stdout or "").strip()
    except Exception:
        return -1, ""


def sanitize_path(path: str | None) -> str:
    if not path:
        return "unknown"
    home = os.path.expanduser("~")
    cleaned = path.replace(home, "~") if home and path.startswith(home) else path
    return cleaned[:260]


def classify_bind_scope(addr: str) -> str:
    a = addr.strip().lower().strip("[]")
    if a in ("127.0.0.1", "::1", "localhost"):
        return "loopback"
    if a in ("*", "0.0.0.0", "::", ""):
        return "all_interfaces"
    return "specific_interface"


def collect_host_info() -> dict[str, Any]:
    _, prod_ver = _run(["sw_vers", "-productVersion"])
    _, build_ver = _run(["sw_vers", "-buildVersion"])
    _, hw_model = _run(["sysctl", "-n", "hw.model"])
    _, mem_bytes = _run(["sysctl", "-n", "hw.memsize"])
    return {
        "os_family": "macos",
        "os_version": f"macOS {prod_ver} ({build_ver})".strip() if prod_ver else platform.platform(),
        "kernel_version": platform.release(),
        "architecture": platform.machine(),
        "hardware_model": hw_model or platform.machine(),
        "memory_gb": round(int(mem_bytes) / (1024**3), 1) if mem_bytes.isdigit() else None,
        "running_as_root": os.geteuid() == 0,
        "psutil_available": psutil is not None,
    }


def collect_listening_ports() -> tuple[list[dict[str, Any]], list[str]]:
    ports: list[dict[str, Any]] = []
    blind_spots: list[str] = []
    seen: set[tuple[str, int, str]] = set()

    if psutil is not None:
        try:
            for c in psutil.net_connections(kind="inet"):
                if c.status == "LISTEN" and c.laddr:
                    proto = "tcp"
                    scope = classify_bind_scope(c.laddr.ip)
                    proc_name = "unknown"
                    if c.pid:
                        try:
                            proc_name = psutil.Process(c.pid).name()
                        except Exception:
                            proc_name = f"pid:{c.pid}"
                    key = (proto, c.laddr.port, scope)
                    if key not in seen:
                        seen.add(key)
                        ports.append({
                            "protocol": proto,
                            "port": c.laddr.port,
                            "bind_address": c.laddr.ip,
                            "bind_scope": scope,
                            "reachability": "loopback_only" if scope == "loopback" else "unknown_external_reachability",
                            "pid": c.pid,
                            "process_name": proc_name,
                        })
            return ports, blind_spots
        except Exception:
            blind_spots.append("psutil.net_connections requires elevated privileges for system-owned processes; falling back to lsof.")

    # Non-root lsof fallback (lists current user's listening sockets safely)
    rc, out = _run(["lsof", "-nP", "-iTCP", "-sTCP:LISTEN"], timeout=6.0)
    if rc != 0:
        blind_spots.append("Non-root lsof only observes current user processes; root-owned system daemons are not visible without elevation.")
    else:
        if os.geteuid() != 0:
            blind_spots.append("Running non-root: listening sockets owned by other users/root may not be visible.")
        for line in out.splitlines()[1:]:
            parts = line.split()
            if len(parts) < 9:
                continue
            proc_name, pid_str = parts[0], parts[1]
            addr_field = parts[8]
            m = re.match(r"^(.+):(\d+)$", addr_field)
            if not m:
                continue
            bind_ip, port_num = m.group(1), int(m.group(2))
            scope = classify_bind_scope(bind_ip)
            key = ("tcp", port_num, scope)
            if key not in seen:
                seen.add(key)
                ports.append({
                    "protocol": "tcp",
                    "port": port_num,
                    "bind_address": bind_ip,
                    "bind_scope": scope,
                    "reachability": "loopback_only" if scope == "loopback" else "unknown_external_reachability",
                    "pid": int(pid_str) if pid_str.isdigit() else None,
                    "process_name": proc_name,
                })
    return ports, blind_spots


def collect_network_connections(limit: int = 80) -> tuple[list[dict[str, Any]], list[str]]:
    """Collect active ESTABLISHED TCP connections for the current user (non-root safe)."""
    conns: list[dict[str, Any]] = []
    blind_spots: list[str] = []
    seen: set[tuple[str, str, str]] = set()

    rc, out = _run(["lsof", "-nP", "-iTCP", "-sTCP:ESTABLISHED"], timeout=6.0)
    if rc != 0:
        blind_spots.append("Active network connection snapshot unavailable via lsof.")
        return conns, blind_spots

    for line in out.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 9:
            continue
        proc_name, pid_str = parts[0], parts[1]
        conn_field = parts[8]
        if "->" not in conn_field:
            continue
        local_ep, remote_ep = conn_field.split("->", 1)
        key = (proc_name, local_ep, remote_ep)
        if key in seen:
            continue
        seen.add(key)
        conns.append({
            "protocol": "tcp",
            "state": "ESTABLISHED",
            "local_endpoint": local_ep[:120],
            "remote_endpoint": remote_ep[:120],
            "is_loopback": remote_ep.startswith("127.0.0.1:") or remote_ep.startswith("[::1]:"),
            "pid": int(pid_str) if pid_str.isdigit() else None,
            "process_name": proc_name[:80],
        })
        if len(conns) >= limit:
            break
    return conns, blind_spots


def collect_process_snapshot(limit: int = 80) -> tuple[list[dict[str, Any]], list[str]]:
    """
    Periodic process snapshot (explicitly NOT real-time kernel execve tracing).
    Never collects unsanitized command lines or environment variables.
    """
    procs: list[dict[str, Any]] = []
    blind_spots = [
        "Periodic process snapshot only (not kernel-level EndpointSecurity execve streaming); short-lived processes between intervals may not be observed."
    ]
    rc, out = _run(["ps", "-axo", "pid=,ppid=,uid=,pcpu=,pmem=,comm="], timeout=5.0)
    if rc != 0:
        blind_spots.append("ps snapshot failed.")
        return procs, blind_spots

    for line in out.splitlines():
        parts = line.strip().split(None, 5)
        if len(parts) < 6:
            continue
        pid_s, ppid_s, uid_s, cpu_s, mem_s, comm = parts
        exe_path = sanitize_path(comm)
        name = os.path.basename(comm)
        try:
            procs.append({
                "collection_method": "periodic_snapshot",
                "pid": int(pid_s),
                "ppid": int(ppid_s),
                "privilege": "root" if int(uid_s) == 0 else "user",
                "cpu_percent": float(cpu_s),
                "mem_percent": float(mem_s),
                "name": name[:120],
                "executable_path": exe_path,
            })
        except ValueError:
            continue

    procs.sort(key=lambda x: (x["cpu_percent"], x["mem_percent"]), reverse=True)
    return procs[:limit], blind_spots


def collect_security_config() -> tuple[list[dict[str, Any]], list[str]]:
    findings: list[dict[str, Any]] = []
    blind_spots: list[str] = []

    # 1. macOS Application Firewall (readable without root via defaults)
    rc, fw = _run(["defaults", "read", "/Library/Preferences/com.apple.alf", "globalstate"])
    if rc == 0 and fw in ("0", "1", "2"):
        enabled = fw in ("1", "2")
        findings.append({
            "check_code": "MACOS_FIREWALL_STATUS",
            "title": "macOS Application Firewall is disabled" if not enabled else "macOS Application Firewall is enabled",
            "status": "open" if not enabled else "resolved",
            "severity": "medium" if not enabled else "info",
            "evidence": {"globalstate": int(fw), "enabled": enabled},
            "remediation": "Enable macOS Application Firewall in System Settings -> Network -> Firewall.",
        })
    else:
        blind_spots.append("Could not read macOS firewall globalstate without elevation.")

    # 2. FileVault Disk Encryption
    rc, fv = _run(["fdesetup", "status"])
    if rc == 0 and fv:
        fv_on = "FileVault is On" in fv
        findings.append({
            "check_code": "MACOS_FILEVAULT_STATUS",
            "title": "FileVault disk encryption is off" if not fv_on else "FileVault disk encryption is enabled",
            "status": "open" if not fv_on else "resolved",
            "severity": "high" if not fv_on else "info",
            "evidence": {"raw_status": fv[:120], "enabled": fv_on},
            "remediation": "Enable FileVault full-disk encryption in System Settings -> Privacy & Security -> FileVault.",
        })
    else:
        blind_spots.append("fdesetup status unavailable.")

    # 3. Gatekeeper Assessment
    rc, gk = _run(["spctl", "--status"])
    if rc == 0 and gk:
        gk_on = "assessments enabled" in gk.lower()
        findings.append({
            "check_code": "MACOS_GATEKEEPER_STATUS",
            "title": "macOS Gatekeeper is disabled" if not gk_on else "macOS Gatekeeper is enabled",
            "status": "open" if not gk_on else "resolved",
            "severity": "high" if not gk_on else "info",
            "evidence": {"raw_status": gk[:120], "enabled": gk_on},
            "remediation": "Re-enable Gatekeeper with 'sudo spctl --master-enable'.",
        })

    return findings, blind_spots


def collect_software_inventory(limit: int = 120) -> list[dict[str, str]]:
    packages: list[dict[str, str]] = []
    rc, out = _run(["brew", "list", "--versions"], timeout=8.0)
    if rc == 0 and out:
        for line in out.splitlines()[:limit]:
            parts = line.strip().split()
            if len(parts) >= 2:
                packages.append({"package_name": parts[0], "installed_version": parts[1], "ecosystem": "Homebrew"})
    return packages
