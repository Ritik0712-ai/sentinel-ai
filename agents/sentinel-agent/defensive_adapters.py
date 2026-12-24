"""
Optional defensive scanner probes & on-demand runners (Milestone 4.2 / B16):
osqueryi, YARA, ClamAV (clamscan), and Trivy.
Strictly on-demand and metadata-only; never runs background daemons, never uploads
private file contents, and never collects raw container environment variable values.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from typing import Any

EXTRA_SEARCH_DIRS = (
    os.path.expanduser("~/.local/bin"),
    "/opt/homebrew/bin",
    "/usr/local/bin",
)

OPTIONAL_TOOLS = (
    ("osquery", "osqueryi"),
    ("yara", "yara"),
    ("clamav", "clamscan"),
    ("trivy", "trivy"),
)


def find_binary(binary: str) -> str | None:
    found = shutil.which(binary)
    if found:
        return found
    for d in EXTRA_SEARCH_DIRS:
        candidate = os.path.join(d, binary)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


def probe_optional_scanners() -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    for source, tool in OPTIONAL_TOOLS:
        path = find_binary(tool)
        results.append({
            "source": source,
            "binary": tool,
            "path": path,
            "status": "available" if path else "unavailable",
            "mode": "on_demand_only",
            "note": "Ready for authorized metadata-only runs." if path else "Optional binary not installed (B16); core monitoring unaffected.",
        })
    return results


def run_osquery_query(sql: str, timeout: float = 10.0) -> list[dict[str, Any]]:
    bin_path = find_binary("osqueryi")
    if not bin_path:
        return []
    if not sql.strip().lower().startswith("select "):
        raise ValueError("Only read-only SELECT queries are permitted.")
    p = subprocess.run([bin_path, "--json", sql], capture_output=True, text=True, timeout=timeout, check=False)
    if p.returncode != 0 or not p.stdout.strip():
        return []
    data = json.loads(p.stdout)
    return data if isinstance(data, list) else []


def run_yara_scan(rule_path: str, target_path: str, timeout: float = 15.0) -> list[str]:
    bin_path = find_binary("yara")
    if not bin_path:
        return []
    p = subprocess.run([bin_path, rule_path, target_path], capture_output=True, text=True, timeout=timeout, check=False)
    if p.returncode not in (0, 1):
        return []
    rules: list[str] = []
    for line in (p.stdout or "").splitlines():
        rule_name = line.strip().split(" ", 1)[0]
        if rule_name:
            rules.append(rule_name)
    return rules


def run_clamscan(db_dir: str, target_path: str, timeout: float = 30.0) -> dict[str, Any]:
    bin_path = find_binary("clamscan")
    if not bin_path:
        return {"available": False, "infected": False, "matches": []}
    p = subprocess.run(
        [bin_path, "--no-summary", f"--database={db_dir}", target_path],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    matches = []
    for line in (p.stdout or "").splitlines():
        if line.endswith("FOUND"):
            parts = line.rsplit(":", 1)
            if len(parts) == 2:
                matches.append(parts[1].replace("FOUND", "").strip())
    return {"available": True, "infected": p.returncode == 1, "matches": matches}


def run_trivy_fs(target_dir: str, timeout: float = 45.0) -> dict[str, Any]:
    bin_path = find_binary("trivy")
    if not bin_path:
        return {"available": False, "Results": []}
    p = subprocess.run(
        [bin_path, "fs", "--quiet", "--format", "json", target_dir],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    if p.returncode != 0 or not p.stdout.strip():
        return {"available": True, "Results": []}
    return json.loads(p.stdout)
