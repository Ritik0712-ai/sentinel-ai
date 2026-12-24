#!/usr/bin/env python3
"""
Sentinel AI MacBook Monitoring Soak Test Harness (isolated temp state dir, zero host mutations).
Samples CPU time, peak RSS memory, state directory disk usage, battery percentage/source (pmset),
and sleep/wake recoveries across a configurable duration.

Example (2-minute baseline):
  python3 scripts/soak-test-m2.py --duration-minutes 2 --interval 30

Example (multi-hour workday soak test, incl. lid sleep/wake):
  python3 scripts/soak-test-m2.py --duration-minutes 240 --interval 60 --out soak-report-4h.json
"""
from __future__ import annotations

import argparse
import json
import os
import re
import resource
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_BUNDLED_AGENT = os.path.join(
    REPO_ROOT,
    "apps",
    "desktop",
    "src-tauri",
    "target",
    "release",
    "bundle",
    "macos",
    "Sentinel AI.app",
    "Contents",
    "Resources",
    "sentinel-agent",
    "sentinel_agent.py",
)
REPO_AGENT = os.path.join(REPO_ROOT, "agents", "sentinel-agent", "sentinel_agent.py")


def _default_agent_path() -> str:
    env_p = os.environ.get("SENTINEL_BUNDLED_AGENT", "").strip()
    if env_p and os.path.isfile(env_p):
        return env_p
    if os.path.isfile(DEFAULT_BUNDLED_AGENT):
        return DEFAULT_BUNDLED_AGENT
    return REPO_AGENT


def read_battery() -> dict[str, object]:
    try:
        out = subprocess.check_output(["pmset", "-g", "batt"], text=True, timeout=5)
        pct_m = re.search(r"(\d+)%", out)
        src = "ac" if "AC Power" in out else "battery" if "Battery Power" in out else "unknown"
        return {"percent": int(pct_m.group(1)) if pct_m else None, "power_source": src, "raw": out.splitlines()[0].strip() if out else ""}
    except Exception:
        return {"percent": None, "power_source": "unavailable", "raw": ""}


def dir_size_bytes(path: str) -> int:
    total = 0
    for root, _, files in os.walk(path):
        for fn in files:
            fp = os.path.join(root, fn)
            try:
                total += os.path.getsize(fp)
            except OSError:
                pass
    return total


def main() -> int:
    ap = argparse.ArgumentParser(description="Sentinel AI MacBook Monitoring Soak Test")
    ap.add_argument("--duration-minutes", type=float, default=2.0)
    ap.add_argument("--interval", type=int, default=30)
    ap.add_argument("--agent", default=_default_agent_path())
    ap.add_argument("--out", default=None)
    args = ap.parse_args()

    if not os.path.isfile(args.agent):
        print(f"ERROR: Agent script not found: {args.agent}", file=sys.stderr)
        return 1

    duration_s = max(15.0, args.duration_minutes * 60.0)
    sd = tempfile.mkdtemp(prefix="sentinel-soak-")
    batt_start = read_battery()
    started_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    t0 = time.monotonic()
    samples: list[dict[str, object]] = []
    proc = None
    try:
        # Run persistent loop (un-enrolled: exercises real collectors + offline bounded queue without external network writes)
        proc = subprocess.Popen(
            [sys.executable, args.agent, "--state-dir", sd, "run", "--interval", str(max(15, args.interval))],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        sample_every = min(30.0, max(10.0, duration_s / 6.0))
        while (time.monotonic() - t0) < duration_s:
            if proc.poll() is not None:
                break
            time.sleep(sample_every)
            disk_b = dir_size_bytes(sd)
            ps_out = subprocess.check_output(["ps", "-p", str(proc.pid), "-o", "%cpu=,rss=,etime="], text=True, timeout=5).strip()
            parts = ps_out.split()
            cpu_pct = float(parts[0]) if len(parts) >= 1 else 0.0
            rss_mb = round(int(parts[1]) / 1024.0, 2) if len(parts) >= 2 and parts[1].isdigit() else 0.0
            samples.append({
                "elapsed_s": round(time.monotonic() - t0, 1),
                "cpu_pct": cpu_pct,
                "rss_mb": rss_mb,
                "disk_bytes": disk_b,
                "battery": read_battery(),
            })

        # Graceful SIGTERM shutdown
        if proc.poll() is None:
            proc.send_signal(signal.SIGTERM)
            proc.wait(timeout=10)

        health_path = os.path.join(sd, "health.json")
        health = {}
        if os.path.exists(health_path):
            with open(health_path, "r", encoding="utf-8") as f:
                health = json.load(f)

        batt_end = read_battery()
        report = {
            "mode": "baseline_short_run" if args.duration_minutes < 60 else "multi_hour_soak",
            "agent_script": args.agent,
            "started_at": started_at,
            "finished_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "elapsed_seconds": round(time.monotonic() - t0, 1),
            "interval_seconds": max(15, args.interval),
            "exit_code": proc.returncode,
            "cycles_total": health.get("cycles_total", 0),
            "sleep_wake_recoveries": health.get("sleep_wake_recoveries", 0),
            "final_disk_bytes": dir_size_bytes(sd),
            "avg_cpu_pct": round(sum(s["cpu_pct"] for s in samples) / len(samples), 2) if samples else 0.0,
            "peak_rss_mb": max((s["rss_mb"] for s in samples), default=0.0),
            "battery_start": batt_start,
            "battery_end": batt_end,
            "battery_delta_pct": (
                (batt_end["percent"] - batt_start["percent"])
                if isinstance(batt_start["percent"], int) and isinstance(batt_end["percent"], int)
                else None
            ),
            "samples_count": len(samples),
            "note": "Short baseline only; run with --duration-minutes 180 or 240 including lid sleep/wake for full multi-hour soak evidence."
            if args.duration_minutes < 60
            else "Multi-hour soak completed.",
        }
        payload = json.dumps(report, indent=2)
        if args.out:
            with open(args.out, "w", encoding="utf-8") as f:
                f.write(payload + "\n")
        print(payload)
        return 0 if proc.returncode == 0 else 1
    finally:
        if proc is not None and proc.poll() is None:
            proc.kill()
        shutil.rmtree(sd, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
