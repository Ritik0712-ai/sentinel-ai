"""Offline local desktop notifications (macOS osascript / Linux notify-send). Zero internet required."""
from __future__ import annotations

import platform
import subprocess


def send_local_notification(title: str, message: str) -> bool:
    safe_title = title.replace('"', "'")[:120]
    safe_msg = message.replace('"', "'")[:240]
    sys_name = platform.system().lower()
    try:
        if sys_name == "darwin":
            script = f'display notification "{safe_msg}" with title "{safe_title}"'
            r = subprocess.run(["osascript", "-e", script], capture_output=True, timeout=3, check=False)
            return r.returncode == 0
        if sys_name == "linux":
            r = subprocess.run(["notify-send", safe_title, safe_msg], capture_output=True, timeout=3, check=False)
            return r.returncode == 0
    except Exception:
        return False
    return False
