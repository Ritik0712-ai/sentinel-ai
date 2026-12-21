"""
File Integrity Monitoring (FIM) for explicitly authorised directories only.
Never monitors personal directories by default, respects symlinks (followlinks=False),
size/file limits, and never reads or transmits file contents — only SHA-256 digests and metadata.
"""
from __future__ import annotations

import hashlib
import os
import stat
from typing import Any

MAX_FILES_PER_DIR = 500
MAX_FILE_BYTES = 50 * 1024 * 1024  # 50 MB cap


def sha256_file(path: str) -> str | None:
    try:
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_FILE_BYTES:
            return None
        h = hashlib.sha256()
        with open(path, "rb") as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return None


def scan_monitored_paths(paths: list[str]) -> dict[str, dict[str, Any]]:
    snapshot: dict[str, dict[str, Any]] = {}
    for root in paths:
        root_abs = os.path.abspath(os.path.expanduser(root))
        if not os.path.exists(root_abs):
            continue
        if os.path.isfile(root_abs) and not os.path.islink(root_abs):
            digest = sha256_file(root_abs)
            if digest:
                st = os.lstat(root_abs)
                snapshot[root_abs] = {"sha256": digest, "mode": oct(stat.S_IMODE(st.st_mode)), "size": st.st_size}
            continue
        count = 0
        for dirpath, _dirnames, filenames in os.walk(root_abs, followlinks=False):
            for fname in sorted(filenames):
                if count >= MAX_FILES_PER_DIR:
                    break
                full = os.path.join(dirpath, fname)
                if os.path.islink(full):
                    continue
                digest = sha256_file(full)
                if digest:
                    st = os.lstat(full)
                    snapshot[full] = {"sha256": digest, "mode": oct(stat.S_IMODE(st.st_mode)), "size": st.st_size}
                    count += 1
    return snapshot


def diff_fim_snapshots(
    baseline: dict[str, dict[str, Any]],
    current: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    changes: list[dict[str, Any]] = []
    for path, cur in current.items():
        if path not in baseline:
            changes.append({"event_type": "fim.created", "file_path": path, "new_sha256": cur["sha256"], "mode": cur["mode"]})
        else:
            prev = baseline[path]
            if prev.get("sha256") != cur["sha256"]:
                changes.append({
                    "event_type": "fim.modified",
                    "file_path": path,
                    "previous_sha256": prev.get("sha256"),
                    "new_sha256": cur["sha256"],
                    "mode": cur["mode"],
                })
            elif prev.get("mode") != cur["mode"]:
                changes.append({
                    "event_type": "fim.permission_changed",
                    "file_path": path,
                    "previous_mode": prev.get("mode"),
                    "new_mode": cur["mode"],
                    "sha256": cur["sha256"],
                })
    for path, prev in baseline.items():
        if path not in current:
            changes.append({"event_type": "fim.deleted", "file_path": path, "previous_sha256": prev.get("sha256")})
    return changes
