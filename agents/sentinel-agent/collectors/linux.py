"""
Linux (Ubuntu) endpoint security collectors (non-root by default).
NOTE: Structured for Ubuntu Linux; requires independent live verification on an Ubuntu host.
"""
from __future__ import annotations

import os
import platform
import re
import subprocess
from typing import Any

from .macos import classify_bind_scope, sanitize_path


def _run(cmd: list[str], timeout: float = 5.0) -> tuple[int, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
        return p.returncode, (p.stdout or "").strip()
    except Exception:
        return -1, ""


def collect_host_info() -> dict[str, Any]:
    os_name = platform.platform()
    if os.path.exists("/etc/os-release"):
        try:
            with open("/etc/os-release", "r", encoding="utf-8") as f:
                for line in f:
                    if line.startswith("PRETTY_NAME="):
                        os_name = line.split("=", 1)[1].strip().strip('"')
                        break
        except Exception:
            pass
    return {
        "os_family": "linux",
        "os_version": os_name,
        "kernel_version": platform.release(),
        "architecture": platform.machine(),
        "hardware_model": platform.machine(),
        "running_as_root": os.geteuid() == 0,
        "platform_verified": False,
    }


def collect_active_connections(limit: int = 80) -> tuple[list[dict[str, Any]], list[str]]:
    conns: list[dict[str, Any]] = []
    blind_spots = ["Linux active connection collector is unit-tested only; unverified on native Ubuntu host (B13)."]
    rc, out = _run(["ss", "-tunpH", "state", "established"])
    if rc != 0:
        blind_spots.append("ss utility unavailable or restricted.")
        return conns, blind_spots
    for line in out.splitlines()[:limit]:
        parts = line.split()
        if len(parts) < 5:
            continue
        conns.append({
            "protocol": "udp" if parts[0].startswith("udp") else "tcp",
            "local_address": parts[3],
            "remote_address": parts[4],
            "state": "ESTABLISHED",
        })
    return conns, blind_spots


def collect_listening_ports() -> tuple[list[dict[str, Any]], list[str]]:
    ports: list[dict[str, Any]] = []
    blind_spots = ["Non-root ss cannot inspect PIDs for processes owned by other users."]
    rc, out = _run(["ss", "-tulnH"])
    if rc != 0:
        blind_spots.append("ss utility unavailable.")
        return ports, blind_spots
    seen: set[tuple[str, int, str]] = set()
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 5:
            continue
        proto = "udp" if parts[0].startswith("udp") else "tcp"
        m = re.match(r"^(.+):(\d+)$", parts[4])
        if not m:
            continue
        ip, port_num = m.group(1), int(m.group(2))
        scope = classify_bind_scope(ip)
        key = (proto, port_num, scope)
        if key not in seen:
            seen.add(key)
            ports.append({
                "protocol": proto,
                "port": port_num,
                "bind_address": ip,
                "bind_scope": scope,
                "reachability": "loopback_only" if scope == "loopback" else "unknown_external_reachability",
                "pid": None,
                "process_name": "unknown",
            })
    return ports, blind_spots


def collect_process_snapshot(limit: int = 80) -> tuple[list[dict[str, Any]], list[str]]:
    procs: list[dict[str, Any]] = []
    blind_spots = ["Periodic process snapshot only (not eBPF/auditd execve tracing)."]
    rc, out = _run(["ps", "-eo", "pid=,ppid=,uid=,pcpu=,pmem=,comm="])
    if rc != 0:
        return procs, blind_spots
    for line in out.splitlines():
        parts = line.strip().split(None, 5)
        if len(parts) < 6:
            continue
        try:
            procs.append({
                "collection_method": "periodic_snapshot",
                "pid": int(parts[0]),
                "ppid": int(parts[1]),
                "privilege": "root" if int(parts[2]) == 0 else "user",
                "cpu_percent": float(parts[3]),
                "mem_percent": float(parts[4]),
                "name": parts[5][:120],
                "executable_path": sanitize_path(parts[5]),
            })
        except ValueError:
            continue
    procs.sort(key=lambda x: (x["cpu_percent"], x["mem_percent"]), reverse=True)
    return procs[:limit], blind_spots


def collect_security_config() -> tuple[list[dict[str, Any]], list[str]]:
    findings: list[dict[str, Any]] = []
    blind_spots: list[str] = []
    rc, out = _run(["ufw", "status"])
    if rc == 0 and out:
        active = "status: active" in out.lower()
        findings.append({
            "check_code": "LINUX_UFW_STATUS",
            "title": "UFW firewall is inactive" if not active else "UFW firewall is active",
            "status": "open" if not active else "resolved",
            "severity": "medium" if not active else "info",
            "evidence": {"enabled": active},
            "remediation": "Enable UFW with 'sudo ufw enable' after reviewing SSH rules.",
        })
    else:
        blind_spots.append("ufw status requires elevation or ufw is not installed.")
    return findings, blind_spots


def collect_software_inventory(limit: int = 120) -> list[dict[str, str]]:
    pkgs: list[dict[str, str]] = []
    rc, out = _run(["dpkg-query", "-W", "-f=${Package} ${Version}\n"], timeout=8.0)
    if rc == 0 and out:
        for line in out.splitlines()[:limit]:
            parts = line.strip().split(None, 1)
            if len(parts) == 2:
                pkgs.append({"package_name": parts[0], "installed_version": parts[1], "ecosystem": "Debian"})
    return pkgs
