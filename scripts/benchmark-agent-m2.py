#!/usr/bin/env python3
"""
Real MacBook Air M2 sustained monitoring benchmark for Sentinel Endpoint Agent v3.2.0.
Uses an isolated temporary state dir and loopback HTTP mock server (zero impact on user state
or ~/Library/LaunchAgents). Prints honest measured CPU, RSS memory, disk growth, offline
recovery, SIGTERM graceful shutdown latency, and restart recovery metrics.
"""
from __future__ import annotations

import json
import os
import resource
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

AGENT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "agents", "sentinel-agent"))
AGENT_SCRIPT = os.path.join(AGENT_DIR, "sentinel_agent.py")
sys.path.insert(0, AGENT_DIR)
import sentinel_agent as sa  # noqa: E402


class BenchHandler(BaseHTTPRequestHandler):
    online = True
    batches = 0
    events = 0

    def log_message(self, _fmt, *_args):
        return

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length)
        if not self.__class__.online:
            self.send_response(503)
            self.end_headers()
            return
        try:
            body = json.loads(raw.decode("utf-8"))
            self.__class__.events += len(body.get("events", []))
        except Exception:
            pass
        self.__class__.batches += 1
        resp = json.dumps({"accepted": 1, "deduplicated": 0, "findings_triggered": 0, "triggered_alerts": []}).encode("utf-8")
        self.send_response(202)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(resp)))
        self.end_headers()
        self.wfile.write(resp)


def dir_size_bytes(path: str) -> int:
    total = 0
    for root, _dirs, files in os.walk(path):
        for fn in files:
            fp = os.path.join(root, fn)
            if os.path.exists(fp):
                total += os.path.getsize(fp)
    return total


def main() -> int:
    srv = HTTPServer(("127.0.0.1", 0), BenchHandler)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()

    sd = tempfile.mkdtemp(prefix="sentinel-m2-bench-")
    try:
        sa.save_json_secure(os.path.join(sd, "credentials.json"), {
            "endpoint": f"http://127.0.0.1:{port}/api/v1/endpoint/ingest",
            "device_token": "snt_dev_bench",
            "device_id": "00000000-0000-0000-0000-000000000099",
        })

        # Measure 6 real macOS cycles (cycles 1 online + inv, 2-3 offline buffered, 4-6 online recovery)
        rusage_start = resource.getrusage(resource.RUSAGE_SELF)
        wall_start = time.monotonic()
        disk_before = dir_size_bytes(sd)
        cycle_ms: list[int] = []
        offline_queued = 0
        recovery_flushed = 0

        for i in range(1, 7):
            BenchHandler.online = i not in (2, 3)
            res = sa.run_once_cycle(sd, include_inventory=(i == 1))
            cycle_ms.append(res["duration_ms"])
            if i == 3:
                offline_queued = len(sa.BoundedEventQueue(os.path.join(sd, "queue.jsonl")).read_all())
            if i == 4:
                recovery_flushed = res["sent"]

        wall_elapsed = time.monotonic() - wall_start
        rusage_end = resource.getrusage(resource.RUSAGE_SELF)
        cpu_s = (rusage_end.ru_utime - rusage_start.ru_utime) + (rusage_end.ru_stime - rusage_start.ru_stime)
        cpu_pct_of_single_core = round((cpu_s / max(0.001, wall_elapsed)) * 100.0, 2)
        # On macOS ru_maxrss is in bytes; on Linux it's KB
        rss_mb = round(rusage_end.ru_maxrss / (1024 * 1024 if sys.platform == "darwin" else 1024), 2)
        disk_after = dir_size_bytes(sd)
        disk_growth_kb = round((disk_after - disk_before) / 1024.0, 2)

        # Verify SIGTERM graceful shutdown & restart recovery via real subprocess
        proc1 = subprocess.Popen(
            [sys.executable, AGENT_SCRIPT, "--state-dir", sd, "run", "--interval", "60"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        pid_path = os.path.join(sd, "agent.pid")
        for _ in range(80):
            if os.path.exists(pid_path):
                break
            time.sleep(0.1)
        t_sig = time.monotonic()
        proc1.send_signal(signal.SIGTERM)
        proc1.wait(timeout=5)
        sigterm_ms = int((time.monotonic() - t_sig) * 1000)

        # Restart recovery check (preserves history & cycles_total)
        cycles_before_restart = sa.load_json(os.path.join(sd, "health.json"), {}).get("cycles_total", 0)
        proc2 = subprocess.Popen(
            [sys.executable, AGENT_SCRIPT, "--state-dir", sd, "run", "--interval", "60", "--max-cycles", "1"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        proc2.wait(timeout=15)
        cycles_after_restart = sa.load_json(os.path.join(sd, "health.json"), {}).get("cycles_total", 0)

        report = {
            "agent_version": sa.AGENT_VERSION,
            "platform": sys.platform,
            "cycles_measured": 6,
            "cycle_durations_ms": cycle_ms,
            "avg_cycle_ms": round(sum(cycle_ms) / len(cycle_ms), 1),
            "total_wall_seconds": round(wall_elapsed, 2),
            "python_cpu_seconds": round(cpu_s, 3),
            "cpu_pct_single_core_burst": cpu_pct_of_single_core,
            "estimated_cpu_pct_at_60s_interval": round((cpu_s / (6 * 60.0)) * 100.0, 3),
            "peak_rss_mb": rss_mb,
            "disk_growth_kb_6_cycles": disk_growth_kb,
            "offline_events_buffered": offline_queued,
            "recovery_events_flushed": recovery_flushed,
            "sigterm_shutdown_ms": sigterm_ms,
            "sigterm_exit_code": proc1.returncode,
            "cycles_before_restart": cycles_before_restart,
            "cycles_after_restart": cycles_after_restart,
            "restart_recovery_ok": cycles_after_restart > cycles_before_restart and proc2.returncode == 0,
            "battery_impact_note": "Measured burst CPU only; continuous battery drain over hours not measured in this short run.",
        }
        print(json.dumps(report, indent=2))
        return 0 if report["restart_recovery_ok"] and proc1.returncode == 0 and offline_queued > 0 and recovery_flushed >= offline_queued else 1
    finally:
        srv.shutdown()
        srv.server_close()
        shutil.rmtree(sd, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
