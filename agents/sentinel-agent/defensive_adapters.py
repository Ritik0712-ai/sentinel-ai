"""
Optional defensive scanner probes (Milestone 4.2): osquery, YARA, ClamAV.
Strictly optional and metadata-only; missing binaries return status="unavailable"
without interrupting core Sentinel endpoint monitoring (see BLOCKER B16).
"""
from __future__ import annotations

import shutil
from typing import Any


OPTIONAL_TOOLS = ("osqueryi", "yara", "clamscan")


def probe_optional_scanners() -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    for tool in OPTIONAL_TOOLS:
        path = shutil.which(tool)
        results.append({
            "source": "osquery" if tool == "osqueryi" else "clamav" if tool == "clamscan" else "yara",
            "binary": tool,
            "status": "available" if path else "unavailable",
            "note": "Ready for authorized metadata-only runs." if path else "Optional binary not installed (B16); core monitoring unaffected.",
        })
    return results
