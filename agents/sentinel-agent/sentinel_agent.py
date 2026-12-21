#!/usr/bin/env python3
"""
Sentinel AI 3.0 — Native Local-First Endpoint Security Agent (Non-Root Default).

Commands:
  enroll          Store device enrollment credentials (0600) and verify loopback/HTTPS endpoint
  once            Run one full collection cycle (heartbeat, ports, processes, config, FIM, software)
  run             Run continuous collection loop with configurable interval & offline buffering
  status          Show local agent state, capabilities, blind spots, and queued events
  pause / resume  Explicitly pause or resume collection
  fim-add <path>  Register an explicitly authorised directory/file for SHA-256 FIM monitoring
  service-template Print a non-root launchd (macOS) or systemd user unit (Linux) without installing
  uninstall       Remove local agent state/credentials (never touches Sentinel DB)
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import socket
import ssl
import sys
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
from queue_store import BoundedEventQueue

AGENT_VERSION = "3.0.0"
DEFAULT_STATE_DIR = os.path.expanduser("~/.sentinel-agent")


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
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def save_json_secure(path: str, data: Any) -> None:
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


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
    if fim_paths:
        fim_baseline_path = os.path.join(state_dir, "fim_baseline.json")
        prev_snap = load_json(fim_baseline_path, None)
        cur_snap = fim_mod.scan_monitored_paths(fim_paths)
        if prev_snap is None:
            save_json_secure(fim_baseline_path, cur_snap)
        else:
            changes = fim_mod.diff_fim_snapshots(prev_snap, cur_snap)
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

    return events, {"host": host, "ports_count": len(ports), "connections_count": len(conns), "processes_count": len(procs), "blind_spots": blind_spots}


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


def flush_queue(state_dir: str) -> tuple[int, str]:
    creds = load_json(os.path.join(state_dir, "credentials.json"), None)
    if not creds:
        return 0, "not_enrolled"
    raw_ep = creds["endpoint"].rstrip("/")
    endpoint = raw_ep if raw_ep.endswith("/api/v1/endpoint/ingest") else f"{raw_ep}/api/v1/endpoint/ingest"
    token = creds["device_token"]
    q = BoundedEventQueue(os.path.join(state_dir, "queue.jsonl"))
    sent_total = 0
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
                if 200 <= resp.status < 300:
                    q.ack_batch(len(batch))
                    sent_total += len(batch)
                else:
                    return sent_total, f"http_{resp.status}"
        except urllib.error.HTTPError as e:
            if e.code in (401, 403):
                return sent_total, f"auth_rejected_{e.code}"
            return sent_total, f"http_{e.code}"
        except ssl.SSLError:
            return sent_total, "tls_verification_failed"
        except Exception:
            return sent_total, "offline_buffered"
    return sent_total, "ok"


def main() -> int:
    parser = argparse.ArgumentParser(description="Sentinel AI 3.0 Native Endpoint Agent")
    parser.add_argument("--state-dir", default=DEFAULT_STATE_DIR)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_enr = sub.add_parser("enroll", help="Store scoped device credential (0600)")
    p_enr.add_argument("--endpoint", "--api-url", dest="endpoint", default="http://127.0.0.1:4000")
    p_enr.add_argument("--device-token", "--token", dest="device_token", required=True)
    p_enr.add_argument("--device-id", dest="device_id", default=None)

    sub.add_parser("once", help="Collect one cycle and flush to Sentinel")
    p_run = sub.add_parser("run", help="Run continuous collection loop")
    p_run.add_argument("--interval", type=int, default=60)

    sub.add_parser("status", help="Show local agent state and capabilities")
    sub.add_parser("pause", help="Pause local collection")
    sub.add_parser("resume", help="Resume local collection")

    p_fim = sub.add_parser("fim-add", help="Add an explicitly authorised path to FIM")
    p_fim.add_argument("path")

    sub.add_parser("service-template", help="Print native launchd / systemd user service template")
    sub.add_parser("uninstall", help="Remove local agent credentials and queue")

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
        events, meta = build_cycle_events(sd)
        q = BoundedEventQueue(os.path.join(sd, "queue.jsonl"))
        q.enqueue(events)
        sent, status = flush_queue(sd)
        print(json.dumps({"collected": len(events), "sent": sent, "status": status, "meta": meta}, indent=2))
        return 0

    if args.cmd == "run":
        interval = max(15, args.interval)
        print(f"Sentinel Endpoint Agent v{AGENT_VERSION} running (interval={interval}s, Ctrl+C to stop)...")
        try:
            while True:
                cfg = load_json(os.path.join(sd, "config.json"), {})
                if not cfg.get("paused"):
                    events, _ = build_cycle_events(sd)
                    q = BoundedEventQueue(os.path.join(sd, "queue.jsonl"))
                    q.enqueue(events)
                    sent, status = flush_queue(sd)
                    print(f"[{utc_now()}] collected={len(events)} sent={sent} status={status}", flush=True)
                time.sleep(interval)
        except KeyboardInterrupt:
            print("Stopped.")
            return 0

    if args.cmd == "status":
        creds = load_json(os.path.join(sd, "credentials.json"), None)
        cfg = load_json(os.path.join(sd, "config.json"), {})
        q = BoundedEventQueue(os.path.join(sd, "queue.jsonl"))
        print(json.dumps({
            "agent_version": AGENT_VERSION,
            "enrolled": bool(creds),
            "endpoint": creds.get("endpoint") if creds else None,
            "paused": bool(cfg.get("paused")),
            "fim_paths": cfg.get("fim_paths", []),
            "queued_events": len(q.read_all()),
            "host": get_collector().collect_host_info(),
        }, indent=2))
        return 0

    if args.cmd == "service-template":
        script_path = os.path.abspath(__file__)
        if platform.system().lower() == "darwin":
            print(f"""<!-- macOS User LaunchAgent (non-root) -> ~/Library/LaunchAgents/ai.sentinel.agent.plist -->
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>ai.sentinel.agent</string>
  <key>ProgramArguments</key><array>
    <string>{sys.executable}</string>
    <string>{script_path}</string>
    <string>run</string><string>--interval</string><string>60</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><false/>
</dict></plist>""")
        else:
            print(f"""# Linux systemd user unit (non-root) -> ~/.config/systemd/user/sentinel-agent.service
[Unit]
Description=Sentinel AI Local Endpoint Agent

[Service]
ExecStart={sys.executable} {script_path} run --interval 60
Restart=on-failure

[Install]
WantedBy=default.target""")
        return 0

    if args.cmd == "uninstall":
        if os.path.exists(sd):
            shutil.rmtree(sd)
            print(f"Removed local agent state directory {sd}.")
        else:
            print("No local agent state found.")
        return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
