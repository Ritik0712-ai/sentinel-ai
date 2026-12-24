"""
Windows endpoint security collectors (requires psutil on Windows).
NOTE: Untested on a live Windows host — explicitly reported in capabilities/platform support matrix.
"""
from __future__ import annotations

import platform
from typing import Any

from .macos import classify_bind_scope, sanitize_path

try:
    import psutil  # type: ignore
except ImportError:
    psutil = None


def collect_host_info() -> dict[str, Any]:
    return {
        "os_family": "windows",
        "os_version": platform.platform(),
        "kernel_version": platform.version(),
        "architecture": platform.machine(),
        "hardware_model": platform.machine(),
        "running_as_root": False,
        "psutil_available": psutil is not None,
        "platform_verified": False,
    }


def collect_listening_ports() -> tuple[list[dict[str, Any]], list[str]]:
    ports: list[dict[str, Any]] = []
    blind_spots = ["Windows collector is unverified on live Windows hardware."]
    if psutil is None:
        blind_spots.append("psutil is required on Windows for port discovery.")
        return ports, blind_spots
    try:
        for c in psutil.net_connections(kind="inet"):
            if c.status == "LISTEN" and c.laddr:
                scope = classify_bind_scope(c.laddr.ip)
                ports.append({
                    "protocol": "tcp",
                    "port": c.laddr.port,
                    "bind_address": c.laddr.ip,
                    "bind_scope": scope,
                    "reachability": "loopback_only" if scope == "loopback" else "unknown_external_reachability",
                    "pid": c.pid,
                    "process_name": "unknown",
                })
    except Exception:
        blind_spots.append("Elevated permissions may be required for system sockets on Windows.")
    return ports, blind_spots


def collect_process_snapshot(limit: int = 80) -> tuple[list[dict[str, Any]], list[str]]:
    procs: list[dict[str, Any]] = []
    blind_spots = ["Periodic process snapshot only; Windows collector unverified on live host."]
    if psutil is None:
        return procs, blind_spots
    for p in psutil.process_iter(["pid", "ppid", "name", "exe", "cpu_percent", "memory_percent"]):
        try:
            info = p.info
            procs.append({
                "collection_method": "periodic_snapshot",
                "pid": info["pid"],
                "ppid": info["ppid"],
                "privilege": "user",
                "cpu_percent": float(info.get("cpu_percent") or 0.0),
                "mem_percent": float(info.get("memory_percent") or 0.0),
                "name": str(info.get("name") or "unknown")[:120],
                "executable_path": sanitize_path(info.get("exe")),
            })
        except Exception:
            continue
    return procs[:limit], blind_spots


def collect_active_connections(limit: int = 80) -> tuple[list[dict[str, Any]], list[str]]:
    conns: list[dict[str, Any]] = []
    blind_spots = ["Windows active connection collector is unverified on live Windows hardware (B13)."]
    if psutil is None:
        blind_spots.append("psutil is required on Windows for active connection telemetry.")
        return conns, blind_spots
    try:
        for c in psutil.net_connections(kind="inet"):
            if c.status == "ESTABLISHED" and c.laddr and c.raddr:
                conns.append({
                    "protocol": "tcp",
                    "local_address": f"{c.laddr.ip}:{c.laddr.port}",
                    "remote_address": f"{c.raddr.ip}:{c.raddr.port}",
                    "state": "ESTABLISHED",
                })
                if len(conns) >= limit:
                    break
    except Exception:
        blind_spots.append("Elevated permissions may be required to enumerate connections on Windows.")
    return conns, blind_spots


def collect_security_config() -> tuple[list[dict[str, Any]], list[str]]:
    return [], ["Windows Defender / BitLocker checks require live Windows verification."]


def collect_software_inventory(limit: int = 120) -> list[dict[str, str]]:
    return []
