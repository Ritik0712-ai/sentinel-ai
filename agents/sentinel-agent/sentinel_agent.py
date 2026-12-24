#!/usr/bin/env python3
"""
Sentinel AI 3.2 — Native Local-First Persistent Endpoint Security Agent (Non-Root Default).

Commands:
  enroll            Store device enrollment credentials (0600) and verify loopback/HTTPS endpoint
  rotate-token      Atomically rotate the scoped device token while keeping queue/FIM/prefs intact
  config            View or set persistent collection & software inventory intervals
  once              Run one full collection cycle (heartbeat, ports, processes, config, FIM, software)
  run               Run persistent collection loop (SIGTERM/SIGINT graceful shutdown, backoff, sleep/wake)
  start / stop      Start or gracefully stop a detached user-session agent process
  restart           Gracefully stop and restart the detached user-session agent process
  status            Show local agent state, health, service mode, capabilities, notifications & queue
  pause / resume    Explicitly pause or resume collection
  fim-add <path>    Register an explicitly authorised directory/file for SHA-256 FIM monitoring
  service-template  Print native user-session launchd / systemd --user / Windows Task XML template
  service-install   Opt-in install of logged-in user background service (requires --authorize)
  service-uninstall Cleanly unregister and remove user background service file
  notify-config     Configure local desktop notifications, min severity, quiet hours, dedup cooldown
  notify-list       Show recent local notifications (optionally --unacked)
  notify-ack        Acknowledge a notification ID or --all
  summary           Print daily/weekly summary computed strictly from recorded local history
  uninstall         Stop agent, remove user background service, and delete local state directory
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone
from typing import Any

from collectors import fim as fim_mod
from collectors import linux as linux_col
from collectors import macos as macos_col
from collectors import windows as windows_col
from notify import NotificationManager
from queue_store import BoundedEventQueue
import service_manager as svc_mgr

AGENT_VERSION = "3.2.0"
DEFAULT_STATE_DIR = os.path.expanduser("~/.sentinel-agent")
MAX_HISTORY_LINES = 500


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def get_collector():
    sys_name = platform.system().lower()
    if sys_name == "darwin":
        return macos_col
    if sys_name == "linux":
        return linux_col
    return windows_col


def load_json(path: str, default: Any) -> Any:
    if not os.path.exists(path):
        return default
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def save_json_secure(path: str, data: Any) -> None:
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def read_history(state_dir: str) -> list[dict[str, Any]]:
    hp = os.path.join(state_dir, "history.jsonl")
    if not os.path.exists(hp):
        return []
    out: list[dict[str, Any]] = []
    with open(hp, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return out


def append_history(state_dir: str, entry: dict[str, Any]) -> None:
    hp = os.path.join(state_dir, "history.jsonl")
    os.makedirs(state_dir, mode=0o700, exist_ok=True)
    rows = read_history(state_dir)
    rows.append(entry)
    rows = rows[-MAX_HISTORY_LINES:]
    tmp = f"{hp}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, separators=(",", ":")) + "\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, hp)


def compute_retry_backoff(consecutive_failures: int, base: int = 15, cap: int = 300) -> int:
    if consecutive_failures <= 0:
        return base
    return min(cap, int(base * (2 ** min(consecutive_failures - 1, 6))))


def build_cycle_events(state_dir: str, include_inventory: bool = True) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    col = get_collector()
    host = col.collect_host_info()
    ports, port_blinds = col.collect_listening_ports()
    conns, conn_blinds = col.collect_network_connections(limit=80) if hasattr(col, "collect_network_connections") else ([], [])
    procs, proc_blinds = col.collect_process_snapshot(limit=60)
    configs, cfg_blinds = col.collect_security_config()
    blind_spots = list(dict.fromkeys(port_blinds + conn_blinds + proc_blinds + cfg_blinds))

    events: list[dict[str, Any]] = []
    now = utc_now()

    events.append({
        "external_event_id": f"hb-{uuid.uuid4().hex[:16]}",
        "schema_version": "1.0",
        "occurred_at": now,
        "event_type": "device.heartbeat",
        "severity": "info",
        "summary": f"Heartbeat from {socket.gethostname()} ({host.get('os_version')})",
        "payload": {
            "agent_version": AGENT_VERSION,
            "os_version": host.get("os_version"),
            "kernel_version": host.get("kernel_version"),
            "architecture": host.get("architecture"),
            "hardware_model": host.get("hardware_model"),
            "memory_gb": host.get("memory_gb"),
            "running_as_root": host.get("running_as_root"),
            "capabilities": {
                "ports": True,
                "network_connections": hasattr(col, "collect_network_connections"),
                "processes": "periodic_snapshot",
                "security_config": len(configs) > 0,
                "fim": True,
                "notifications": True,
                "real_time_kernel_tracing": False,
            },
            "blind_spots": blind_spots,
        },
    })

    events.append({
        "external_event_id": f"ports-{uuid.uuid4().hex[:16]}",
        "schema_version": "1.0",
        "occurred_at": now,
        "event_type": "network.ports_snapshot",
        "severity": "info",
        "summary": f"Observed {len(ports)} listening port(s)",
        "payload": {"ports": ports[:120]},
    })

    events.append({
        "external_event_id": f"conns-{uuid.uuid4().hex[:16]}",
        "schema_version": "1.0",
        "occurred_at": now,
        "event_type": "network.connections_snapshot",
        "severity": "info",
        "summary": f"Observed {len(conns)} active established TCP connection(s)",
        "payload": {"connections": conns[:80]},
    })

    norm_procs = [
        {
            "pid": pr.get("pid"),
            "ppid": pr.get("ppid"),
            "name": pr.get("name"),
            "executable_path": pr.get("executable_path"),
            "privilege_level": pr.get("privilege", "user"),
            "cpu_pct": pr.get("cpu_percent", 0.0),
            "mem_pct": pr.get("mem_percent", 0.0),
            "collection_method": "periodic_snapshot",
        }
        for pr in procs[:60]
    ]
    events.append({
        "external_event_id": f"procs-{uuid.uuid4().hex[:16]}",
        "schema_version": "1.0",
        "occurred_at": now,
        "event_type": "process.snapshot",
        "severity": "info",
        "summary": f"Periodic snapshot of {len(norm_procs)} active process(es)",
        "payload": {"collection_method": "periodic_snapshot", "processes": norm_procs},
    })

    if configs:
        cfg_payload: dict[str, Any] = {"checks": configs}
        for chk in configs:
            code = str(chk.get("check_code", "")).upper()
            ev = chk.get("evidence") or {}
            if "FIREWALL" in code and isinstance(ev.get("enabled"), bool):
                cfg_payload["firewall_enabled"] = ev["enabled"]
            elif ("FILEVAULT" in code or "ENCRYPT" in code) and isinstance(ev.get("enabled"), bool):
                cfg_payload["disk_encryption_enabled"] = ev["enabled"]
            elif "GATEKEEPER" in code and isinstance(ev.get("enabled"), bool):
                cfg_payload["gatekeeper_enabled"] = ev["enabled"]
        events.append({
            "external_event_id": f"cfg-{uuid.uuid4().hex[:16]}",
            "schema_version": "1.0",
            "occurred_at": now,
            "event_type": "config.security_snapshot",
            "severity": "info",
            "summary": f"Evaluated {len(configs)} OS security configuration check(s)",
            "payload": cfg_payload,
        })

    if include_inventory:
        sw = col.collect_software_inventory(limit=120)
        if sw:
            norm_sw = [
                {
                    "name": item.get("package_name") or item.get("name"),
                    "version": item.get("installed_version") or item.get("version"),
                    "ecosystem": item.get("ecosystem", "Homebrew"),
                }
                for item in sw
                if (item.get("package_name") or item.get("name")) and (item.get("installed_version") or item.get("version"))
            ]
            events.append({
                "external_event_id": f"sw-{uuid.uuid4().hex[:16]}",
                "schema_version": "1.0",
                "occurred_at": now,
                "event_type": "software.inventory_snapshot",
                "severity": "info",
                "summary": f"Collected {len(norm_sw)} installed software package(s)",
                "payload": {"packages": norm_sw},
            })

    # File Integrity Monitoring (ONLY explicitly authorised paths)
    cfg = load_json(os.path.join(state_dir, "config.json"), {})
    fim_paths = cfg.get("fim_paths", [])
    fim_changes_count = 0
    if fim_paths:
        fim_baseline_path = os.path.join(state_dir, "fim_baseline.json")
        prev_snap = load_json(fim_baseline_path, None)
        cur_snap = fim_mod.scan_monitored_paths(fim_paths)
        if prev_snap is None:
            save_json_secure(fim_baseline_path, cur_snap)
        else:
            changes = fim_mod.diff_fim_snapshots(prev_snap, cur_snap)
            fim_changes_count = len(changes)
            for ch in changes[:100]:
                events.append({
                    "external_event_id": f"fim-{uuid.uuid4().hex[:16]}",
                    "schema_version": "1.0",
                    "occurred_at": now,
                    "event_type": ch["event_type"],
                    "severity": "high" if ch["event_type"] in ("fim.modified", "fim.deleted") else "medium",
                    "summary": f"{ch['event_type']}: {ch['file_path']}",
                    "payload": ch,
                })
            if changes:
                save_json_secure(fim_baseline_path, cur_snap)

    return events, {
        "host": host,
        "ports_count": len(ports),
        "connections_count": len(conns),
        "processes_count": len(procs),
        "fim_changes_count": fim_changes_count,
        "blind_spots": blind_spots,
    }


def _build_ssl_context() -> ssl.SSLContext:
    """Build a strict TLS context using certifi or OS CA bundles (fixes macOS Python.org empty default CA store)."""
    try:
        import certifi  # type: ignore
        return ssl.create_default_context(cafile=certifi.where())
    except Exception:
        pass
    for cafile in ("/etc/ssl/cert.pem", "/etc/ssl/certs/ca-certificates.crt"):
        if os.path.exists(cafile):
            return ssl.create_default_context(cafile=cafile)
    return ssl.create_default_context()


def flush_queue(state_dir: str) -> tuple[int, str, list[dict[str, Any]]]:
    creds = load_json(os.path.join(state_dir, "credentials.json"), None)
    if not creds:
        return 0, "not_enrolled", []
    raw_ep = creds["endpoint"].rstrip("/")
    endpoint = raw_ep if raw_ep.endswith("/api/v1/endpoint/ingest") else f"{raw_ep}/api/v1/endpoint/ingest"
    token = creds["device_token"]
    q = BoundedEventQueue(os.path.join(state_dir, "queue.jsonl"))
    sent_total = 0
    alerts: list[dict[str, Any]] = []
    while True:
        batch = q.peek_batch(50)
        if not batch:
            break
        payload_obj: dict[str, Any] = {"agent_version": AGENT_VERSION, "events": batch}
        if creds.get("device_id"):
            payload_obj["device_id"] = creds["device_id"]
        body = json.dumps(payload_obj).encode("utf-8")
        req = urllib.request.Request(
            endpoint,
            data=body,
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
            method="POST",
        )
        ssl_ctx = _build_ssl_context() if endpoint.startswith("https://") else None
        try:
            with urllib.request.urlopen(req, timeout=30, context=ssl_ctx) as resp:
                raw_text = resp.read().decode("utf-8", errors="ignore")
                if 200 <= resp.status < 300:
                    q.ack_batch(len(batch))
                    sent_total += len(batch)
                    try:
                        parsed = json.loads(raw_text)
                        if isinstance(parsed.get("triggered_alerts"), list):
                            alerts.extend(parsed["triggered_alerts"][:20])
                    except Exception:
                        pass
                else:
                    return sent_total, f"http_{resp.status}", alerts
        except urllib.error.HTTPError as e:
            if e.code in (401, 403):
                return sent_total, f"auth_rejected_{e.code}", alerts
            return sent_total, f"http_{e.code}", alerts
        except ssl.SSLError:
            return sent_total, "tls_verification_failed", alerts
        except Exception:
            return sent_total, "offline_buffered", alerts
    return sent_total, "ok", alerts


def _alert_category(raw_cat: str, severity: str) -> str:
    c = raw_cat.lower()
    if c == "port":
        return "unexpected_listening_service"
    if c == "fim":
        return "fim_change"
    if c == "vulnerability":
        return "new_vulnerability"
    if severity.lower() in ("high", "critical"):
        return "high_severity_finding"
    return "high_severity_finding"


def run_once_cycle(
    state_dir: str,
    *,
    include_inventory: bool = True,
    notify_mgr: NotificationManager | None = None,
    sleep_wake_recovery: int = 0,
    running: bool = False,
) -> dict[str, Any]:
    t0 = time.monotonic()
    events, meta = build_cycle_events(state_dir, include_inventory=include_inventory)
    q = BoundedEventQueue(os.path.join(state_dir, "queue.jsonl"))
    q.enqueue(events)
    sent, status, triggered_alerts = flush_queue(state_dir)
    duration_ms = int((time.monotonic() - t0) * 1000)

    health_path = os.path.join(state_dir, "health.json")
    health = load_json(health_path, {
        "running": running,
        "cycles_total": 0,
        "consecutive_failures": 0,
        "sleep_wake_recoveries": 0,
        "last_heartbeat_ok_at": None,
        "last_error": None,
        "last_status": None,
    })
    health["agent_version"] = AGENT_VERSION
    health["running"] = running
    health["cycles_total"] = int(health.get("cycles_total", 0)) + 1
    health["last_cycle_at"] = utc_now()
    health["last_cycle_duration_ms"] = duration_ms
    health["last_status"] = status
    health["queued_events"] = len(q.read_all())
    health["sleep_wake_recoveries"] = int(health.get("sleep_wake_recoveries", 0)) + int(sleep_wake_recovery)

    if status == "ok":
        health["consecutive_failures"] = 0
        health["last_heartbeat_ok_at"] = health["last_cycle_at"]
        health["last_error"] = None
    else:
        health["consecutive_failures"] = int(health.get("consecutive_failures", 0)) + 1
        health["last_error"] = status
    save_json_secure(health_path, health)

    append_history(state_dir, {
        "at": health["last_cycle_at"],
        "collected": len(events),
        "sent": sent,
        "status": status,
        "duration_ms": duration_ms,
        "sleep_wake_recovery": int(sleep_wake_recovery),
    })

    nm = notify_mgr or NotificationManager(state_dir)
    # 1. Server-triggered alerts
    for al in triggered_alerts[:10]:
        if not isinstance(al, dict):
            continue
        sev = str(al.get("severity", "medium"))
        cat = _alert_category(str(al.get("category", "")), sev)
        title = str(al.get("title", "Sentinel security finding"))
        code = str(al.get("check_code", title[:40]))
        nm.notify(cat, sev, f"Sentinel AI: {cat.replace('_', ' ').title()}", title, dedup_key=f"{cat}:{code}")

    # 2. Local FIM events (works even when offline)
    for ev in events:
        if str(ev.get("event_type", "")).startswith("fim."):
            fp = str((ev.get("payload") or {}).get("file_path", "monitored file"))
            nm.notify(
                "fim_change",
                str(ev.get("severity", "high")),
                "Sentinel AI: File Integrity Change",
                str(ev.get("summary", fp)),
                dedup_key=f"fim:{ev.get('event_type')}:{fp}",
            )

    # 3. Persistent disconnection or auth rejection
    if status.startswith("auth_rejected"):
        nm.notify(
            "agent_disconnection",
            "high",
            "Sentinel AI: Device Credential Rejected",
            f"Server returned {status}. Rotate or re-enroll your scoped device token.",
            dedup_key=f"conn:{status}",
        )
    elif int(health.get("consecutive_failures", 0)) >= 3 and status != "not_enrolled":
        nm.notify(
            "agent_disconnection",
            "medium",
            "Sentinel AI: Agent Offline (Buffering)",
            f"{health['consecutive_failures']} consecutive delivery failures ({status}). Events buffered locally.",
            dedup_key="conn:offline_buffered",
        )

    return {
        "collected": len(events),
        "sent": sent,
        "status": status,
        "duration_ms": duration_ms,
        "triggered_alerts": len(triggered_alerts),
        "consecutive_failures": health["consecutive_failures"],
        "meta": meta,
    }


def _stop_pid(state_dir: str, timeout_s: float = 5.0) -> tuple[bool, str]:
    pid = svc_mgr.read_pid(state_dir)
    if not pid or not svc_mgr.is_pid_running(pid):
        pid_path = os.path.join(state_dir, "agent.pid")
        if os.path.exists(pid_path):
            os.remove(pid_path)
        return True, "not_running"
    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        return True, "not_running"
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if not svc_mgr.is_pid_running(pid):
            return True, f"stopped_pid_{pid}"
        time.sleep(0.1)
    try:
        os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    return True, f"force_stopped_pid_{pid}"


def _run_persistent_loop(state_dir: str, interval: int, inventory_interval: int, max_cycles: int = 0) -> int:
    os.makedirs(state_dir, mode=0o700, exist_ok=True)
    interval = max(15, int(interval))
    inventory_interval = max(60, int(inventory_interval))
    stop_event = threading.Event()

    def _handle_stop(_signum: int, _frame: Any) -> None:
        stop_event.set()

    signal.signal(signal.SIGTERM, _handle_stop)
    signal.signal(signal.SIGINT, _handle_stop)

    pid_path = os.path.join(state_dir, "agent.pid")
    with open(pid_path, "w", encoding="utf-8") as f:
        f.write(str(os.getpid()))
    os.chmod(pid_path, 0o600)

    print(
        f"Sentinel Endpoint Agent v{AGENT_VERSION} running (pid={os.getpid()}, interval={interval}s, "
        f"inventory_interval={inventory_interval}s, Ctrl+C/SIGTERM to stop)...",
        flush=True,
    )
    last_inv_at = 0.0
    cycles = 0
    sleep_wake_next = 0
    try:
        while not stop_event.is_set():
            cfg = load_json(os.path.join(state_dir, "config.json"), {})
            wait_s = interval
            if not cfg.get("paused"):
                now_mono = time.monotonic()
                include_inv = (last_inv_at == 0.0) or ((now_mono - last_inv_at) >= inventory_interval)
                res = run_once_cycle(
                    state_dir,
                    include_inventory=include_inv,
                    sleep_wake_recovery=sleep_wake_next,
                    running=True,
                )
                sleep_wake_next = 0
                if include_inv:
                    last_inv_at = now_mono
                cycles += 1
                print(
                    f"[{utc_now()}] collected={res['collected']} sent={res['sent']} "
                    f"status={res['status']} ms={res['duration_ms']} alerts={res['triggered_alerts']}",
                    flush=True,
                )
                if res["status"] != "ok" and res["status"] != "not_enrolled":
                    wait_s = compute_retry_backoff(res["consecutive_failures"], base=interval, cap=300)
            if max_cycles > 0 and cycles >= max_cycles:
                break
            wall_before = time.time()
            stop_event.wait(timeout=wait_s)
            if not stop_event.is_set():
                wall_delta = time.time() - wall_before
                if wall_delta > wait_s * 2 + 30:
                    sleep_wake_next = 1
    finally:
        if os.path.exists(pid_path):
            try:
                os.remove(pid_path)
            except OSError:
                pass
        health_path = os.path.join(state_dir, "health.json")
        health = load_json(health_path, {})
        health["running"] = False
        health["stopped_at"] = utc_now()
        save_json_secure(health_path, health)
        print("Sentinel Endpoint Agent stopped cleanly.", flush=True)
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Sentinel AI 3.2 Native Persistent Endpoint Agent")
    parser.add_argument("--state-dir", default=DEFAULT_STATE_DIR)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_enr = sub.add_parser("enroll", help="Store scoped device credential (0600)")
    p_enr.add_argument("--endpoint", "--api-url", dest="endpoint", default="http://127.0.0.1:4000")
    p_enr.add_argument("--device-token", "--token", dest="device_token", required=True)
    p_enr.add_argument("--device-id", dest="device_id", default=None)

    p_rot = sub.add_parser("rotate-token", help="Atomically replace stored device token (0600)")
    p_rot.add_argument("--device-token", "--token", dest="device_token", required=True)

    p_cfg = sub.add_parser("config", help="View or set collection intervals")
    p_cfg.add_argument("--interval", type=int, default=None)
    p_cfg.add_argument("--inventory-interval", type=int, default=None)

    sub.add_parser("once", help="Collect one cycle and flush to Sentinel")

    p_run = sub.add_parser("run", help="Run persistent foreground collection loop")
    p_run.add_argument("--interval", type=int, default=None)
    p_run.add_argument("--inventory-interval", type=int, default=None)
    p_run.add_argument("--max-cycles", type=int, default=0, help=argparse.SUPPRESS)

    p_start = sub.add_parser("start", help="Start detached user-session agent process")
    p_start.add_argument("--interval", type=int, default=None)
    sub.add_parser("stop", help="Gracefully stop detached agent process (SIGTERM)")
    p_restart = sub.add_parser("restart", help="Gracefully restart detached agent process")
    p_restart.add_argument("--interval", type=int, default=None)

    sub.add_parser("status", help="Show local agent state, health, service mode, and notifications")
    sub.add_parser("pause", help="Pause local collection")
    sub.add_parser("resume", help="Resume local collection")

    p_fim = sub.add_parser("fim-add", help="Add an explicitly authorised path to FIM")
    p_fim.add_argument("path")

    p_stpl = sub.add_parser("service-template", help="Print native user-session service template")
    p_stpl.add_argument("--os", dest="os_name", choices=["macos", "linux", "windows"], default=None)
    p_stpl.add_argument("--interval", type=int, default=60)

    p_sinst = sub.add_parser("service-install", help="Opt-in install of logged-in user background service")
    p_sinst.add_argument("--authorize", action="store_true", help="Explicit user consent to register startup service")
    p_sinst.add_argument("--interval", type=int, default=60)
    sub.add_parser("service-uninstall", help="Cleanly unregister and remove user background service")

    p_ncfg = sub.add_parser("notify-config", help="Configure local notifications, quiet hours, dedup cooldown")
    p_ncfg.add_argument("--enabled", choices=["true", "false"], default=None)
    p_ncfg.add_argument("--min-severity", choices=["info", "low", "medium", "high", "critical"], default=None)
    p_ncfg.add_argument("--dedup-seconds", type=int, default=None)
    p_ncfg.add_argument("--quiet-start", default=None)
    p_ncfg.add_argument("--quiet-end", default=None)
    p_ncfg.add_argument("--clear-quiet", action="store_true")

    p_nlist = sub.add_parser("notify-list", help="List recent local notifications")
    p_nlist.add_argument("--unacked", action="store_true")
    p_nlist.add_argument("--limit", type=int, default=25)

    p_nack = sub.add_parser("notify-ack", help="Acknowledge notification(s)")
    p_nack.add_argument("notification_id", nargs="?", default=None)
    p_nack.add_argument("--all", action="store_true")

    p_sum = sub.add_parser("summary", help="Print daily/weekly summary from recorded history")
    p_sum.add_argument("--period", choices=["daily", "weekly"], default="daily")
    p_sum.add_argument("--notify", action="store_true")

    sub.add_parser("uninstall", help="Stop agent, uninstall user service, and remove local state")

    args = parser.parse_args()
    sd = args.state_dir

    if args.cmd == "enroll":
        if not (args.endpoint.startswith("https://") or args.endpoint.startswith("http://127.0.0.1") or args.endpoint.startswith("http://localhost")):
            print("ERROR: Non-loopback endpoints must use HTTPS.", file=sys.stderr)
            return 1
        save_json_secure(os.path.join(sd, "credentials.json"), {
            "endpoint": args.endpoint.rstrip("/"),
            "device_token": args.device_token.strip(),
            "device_id": args.device_id.strip() if args.device_id else None,
            "enrolled_at": utc_now(),
        })
        print(f"Enrolled device credentials securely at {os.path.join(sd, 'credentials.json')} (mode 0600).")
        return 0

    if args.cmd == "rotate-token":
        cpath = os.path.join(sd, "credentials.json")
        creds = load_json(cpath, None)
        if not creds:
            print("ERROR: Agent is not enrolled yet. Run enroll first.", file=sys.stderr)
            return 1
        creds["device_token"] = args.device_token.strip()
        creds["rotated_at"] = utc_now()
        save_json_secure(cpath, creds)
        print(f"Rotated device credential securely at {cpath} (mode 0600).")
        return 0

    if args.cmd == "config":
        cpath = os.path.join(sd, "config.json")
        cfg = load_json(cpath, {})
        if args.interval is not None:
            cfg["interval_seconds"] = max(15, int(args.interval))
        if args.inventory_interval is not None:
            cfg["inventory_interval_seconds"] = max(60, int(args.inventory_interval))
        if args.interval is not None or args.inventory_interval is not None:
            save_json_secure(cpath, cfg)
        print(json.dumps({
            "interval_seconds": cfg.get("interval_seconds", 60),
            "inventory_interval_seconds": cfg.get("inventory_interval_seconds", 1800),
            "paused": bool(cfg.get("paused")),
            "fim_paths": cfg.get("fim_paths", []),
        }, indent=2))
        return 0

    if args.cmd == "pause":
        cfg = load_json(os.path.join(sd, "config.json"), {})
        cfg["paused"] = True
        save_json_secure(os.path.join(sd, "config.json"), cfg)
        print("Agent paused.")
        return 0

    if args.cmd == "resume":
        cfg = load_json(os.path.join(sd, "config.json"), {})
        cfg["paused"] = False
        save_json_secure(os.path.join(sd, "config.json"), cfg)
        print("Agent resumed.")
        return 0

    if args.cmd == "fim-add":
        target = os.path.abspath(os.path.expanduser(args.path))
        if not os.path.exists(target):
            print(f"ERROR: Path does not exist: {target}", file=sys.stderr)
            return 1
        cfg = load_json(os.path.join(sd, "config.json"), {})
        paths = list(dict.fromkeys(cfg.get("fim_paths", []) + [target]))
        cfg["fim_paths"] = paths
        save_json_secure(os.path.join(sd, "config.json"), cfg)
        snap = fim_mod.scan_monitored_paths(paths)
        save_json_secure(os.path.join(sd, "fim_baseline.json"), snap)
        print(f"Added {target} to FIM ({len(snap)} hashed file(s) in baseline).")
        return 0

    if args.cmd == "once":
        cfg = load_json(os.path.join(sd, "config.json"), {})
        if cfg.get("paused"):
            print("Agent is paused; skipping collection.")
            return 0
        res = run_once_cycle(sd)
        print(json.dumps(res, indent=2))
        return 0

    if args.cmd == "run":
        cfg = load_json(os.path.join(sd, "config.json"), {})
        iv = args.interval if args.interval is not None else int(cfg.get("interval_seconds", 60))
        inv_iv = args.inventory_interval if args.inventory_interval is not None else int(cfg.get("inventory_interval_seconds", 1800))
        return _run_persistent_loop(sd, iv, inv_iv, max_cycles=args.max_cycles)

    if args.cmd in ("start", "restart"):
        if args.cmd == "restart":
            _stop_pid(sd)
        existing = svc_mgr.read_pid(sd)
        if existing and svc_mgr.is_pid_running(existing):
            print(json.dumps({"status": "already_running", "pid": existing}))
            return 0
        cfg = load_json(os.path.join(sd, "config.json"), {})
        iv = args.interval if args.interval is not None else int(cfg.get("interval_seconds", 60))
        log_dir = os.path.join(sd, "logs")
        os.makedirs(log_dir, mode=0o700, exist_ok=True)
        out_f = open(os.path.join(log_dir, "agent.log"), "a", encoding="utf-8")
        err_f = open(os.path.join(log_dir, "agent.err.log"), "a", encoding="utf-8")
        proc = subprocess.Popen(
            [sys.executable, os.path.abspath(__file__), "--state-dir", sd, "run", "--interval", str(max(15, iv))],
            stdout=out_f,
            stderr=err_f,
            stdin=subprocess.DEVNULL,
            start_new_session=True,
        )
        time.sleep(0.3)
        print(json.dumps({"status": "started", "pid": proc.pid, "log": os.path.join(log_dir, "agent.log")}))
        return 0

    if args.cmd == "stop":
        _, detail = _stop_pid(sd)
        print(json.dumps({"status": detail}))
        return 0

    if args.cmd == "status":
        creds = load_json(os.path.join(sd, "credentials.json"), None)
        cfg = load_json(os.path.join(sd, "config.json"), {})
        health = load_json(os.path.join(sd, "health.json"), {})
        qpath = os.path.join(sd, "queue.jsonl")
        q = BoundedEventQueue(qpath)
        nm = NotificationManager(sd)
        print(json.dumps({
            "agent_version": AGENT_VERSION,
            "enrolled": bool(creds),
            "endpoint": creds.get("endpoint") if creds else None,
            "paused": bool(cfg.get("paused")),
            "interval_seconds": cfg.get("interval_seconds", 60),
            "inventory_interval_seconds": cfg.get("inventory_interval_seconds", 1800),
            "fim_paths": cfg.get("fim_paths", []),
            "queued_events": len(q.read_all()),
            "queue_bytes": os.path.getsize(qpath) if os.path.exists(qpath) else 0,
            "health": health,
            "service": svc_mgr.get_service_status(sd),
            "notification_prefs": nm.get_prefs(),
            "unacked_notifications": len(nm.list_notifications(unacked_only=True, limit=200)),
            "host": get_collector().collect_host_info(),
        }, indent=2))
        return 0

    if args.cmd == "service-template":
        print(svc_mgr.render_service_template(sys.executable, os.path.abspath(__file__), sd, args.interval, os_name=args.os_name))
        return 0

    if args.cmd == "service-install":
        if not args.authorize:
            print("ERROR: Pass --authorize to confirm explicit consent for user-login background startup.", file=sys.stderr)
            return 1
        res = svc_mgr.install_user_service(sys.executable, os.path.abspath(__file__), sd, args.interval, authorize=True)
        print(json.dumps(res, indent=2))
        return 0 if res.get("registered") else 1

    if args.cmd == "service-uninstall":
        res = svc_mgr.uninstall_user_service(sd)
        print(json.dumps(res, indent=2))
        return 0

    if args.cmd == "notify-config":
        nm = NotificationManager(sd)
        prefs = nm.update_prefs(
            enabled=(args.enabled == "true") if args.enabled is not None else None,
            min_severity=args.min_severity,
            dedup_window_seconds=args.dedup_seconds,
            quiet_hours_start=args.quiet_start,
            quiet_hours_end=args.quiet_end,
            clear_quiet_hours=args.clear_quiet,
        )
        print(json.dumps(prefs, indent=2))
        return 0

    if args.cmd == "notify-list":
        nm = NotificationManager(sd)
        print(json.dumps({"notifications": nm.list_notifications(unacked_only=args.unacked, limit=args.limit)}, indent=2))
        return 0

    if args.cmd == "notify-ack":
        nm = NotificationManager(sd)
        count = nm.acknowledge(notification_id=args.notification_id, all_items=args.all)
        print(json.dumps({"acknowledged": count}))
        return 0

    if args.cmd == "summary":
        nm = NotificationManager(sd)
        s = nm.build_summary(read_history(sd), period=args.period)
        if args.notify:
            nm.notify(
                "security_summary",
                "info",
                f"Sentinel AI {s['period'].title()} Summary",
                f"Cycles: {s['cycles_recorded']}, Events sent: {s['events_sent']}, Unacked alerts: {s['notifications_unacknowledged']}",
                dedup_key=f"summary:{s['period']}:{s['window_end'][:10]}",
            )
        print(json.dumps(s, indent=2))
        return 0

    if args.cmd == "uninstall":
        _stop_pid(sd)
        svc_res = svc_mgr.uninstall_user_service(sd)
        removed_state = False
        if os.path.exists(sd):
            shutil.rmtree(sd)
            removed_state = True
        print(json.dumps({"removed_state": removed_state, "service": svc_res}, indent=2))
        return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
