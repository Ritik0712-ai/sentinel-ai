"""
Native local security notifications engine (macOS osascript / Linux notify-send / Windows toast).
Supports preferences, duplicate suppression cooldown, quiet hours (including midnight wrap),
acknowledgement, and real daily/weekly summaries. Zero internet required.
"""
from __future__ import annotations

import json
import os
import platform
import subprocess
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

NOTIFICATION_CATEGORIES = (
    "high_severity_finding",
    "unexpected_listening_service",
    "fim_change",
    "agent_disconnection",
    "new_vulnerability",
    "security_summary",
)

SEVERITY_RANK = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

MAX_NOTIFICATIONS = 200


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_iso(val: str | None) -> datetime | None:
    if not val:
        return None
    try:
        return datetime.fromisoformat(val.replace("Z", "+00:00"))
    except ValueError:
        return None


def default_notification_prefs() -> dict[str, Any]:
    return {
        "enabled": True,
        "min_severity": "medium",
        "dedup_window_seconds": 3600,
        "quiet_hours_start": None,
        "quiet_hours_end": None,
        "categories": {cat: True for cat in NOTIFICATION_CATEGORIES},
    }


def _parse_hhmm(val: str | None) -> int | None:
    if not val or ":" not in val:
        return None
    parts = val.strip().split(":", 1)
    try:
        h, m = int(parts[0]), int(parts[1])
    except ValueError:
        return None
    if not (0 <= h <= 23 and 0 <= m <= 59):
        return None
    return h * 60 + m


def is_within_quiet_hours(now_dt: datetime, start_hhmm: str | None, end_hhmm: str | None) -> bool:
    start_m = _parse_hhmm(start_hhmm)
    end_m = _parse_hhmm(end_hhmm)
    if start_m is None or end_m is None or start_m == end_m:
        return False
    cur_m = now_dt.hour * 60 + now_dt.minute
    if start_m < end_m:
        return start_m <= cur_m < end_m
    # Midnight wrap (e.g. 22:00 -> 07:00)
    return cur_m >= start_m or cur_m < end_m


def send_local_notification(title: str, message: str) -> bool:
    safe_title = title.replace('"', "'").replace("\n", " ")[:120]
    safe_msg = message.replace('"', "'").replace("\n", " ")[:240]
    sys_name = platform.system().lower()
    try:
        if sys_name == "darwin":
            script = f'display notification "{safe_msg}" with title "{safe_title}"'
            r = subprocess.run(["osascript", "-e", script], capture_output=True, timeout=3, check=False)
            return r.returncode == 0
        if sys_name == "linux":
            r = subprocess.run(["notify-send", safe_title, safe_msg], capture_output=True, timeout=3, check=False)
            return r.returncode == 0
        if sys_name == "windows":
            # Pass title/message via environment variables to avoid PowerShell injection
            env = os.environ.copy()
            env["SNT_TITLE"] = safe_title
            env["SNT_MSG"] = safe_msg
            ps = (
                "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, "
                "ContentType = WindowsRuntime] > $null;"
                "$t = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent("
                "[Windows.UI.Notifications.ToastTemplateType]::ToastText02);"
                "$x = $t.GetElementsByTagName('text');"
                "$x.Item(0).AppendChild($t.CreateTextNode($env:SNT_TITLE)) > $null;"
                "$x.Item(1).AppendChild($t.CreateTextNode($env:SNT_MSG)) > $null;"
                "$n = [Windows.UI.Notifications.ToastNotification]::new($t);"
                "[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('Sentinel AI').Show($n);"
            )
            r = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps],
                capture_output=True,
                timeout=4,
                check=False,
                env=env,
            )
            return r.returncode == 0
    except Exception:
        return False
    return False


def _atomic_write_0600(path: str, data: dict[str, Any]) -> None:
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


class NotificationManager:
    def __init__(self, state_dir: str, dispatch_fn: Callable[[str, str], bool] | None = None):
        self.state_dir = state_dir
        self.path = os.path.join(state_dir, "notifications.json")
        self.dispatch_fn = dispatch_fn or send_local_notification

    def _load(self) -> dict[str, Any]:
        if not os.path.exists(self.path):
            return {"prefs": default_notification_prefs(), "items": []}
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                raw = json.load(f)
        except Exception:
            return {"prefs": default_notification_prefs(), "items": []}
        prefs = default_notification_prefs()
        raw_prefs = raw.get("prefs") or {}
        for k in ("enabled", "min_severity", "dedup_window_seconds", "quiet_hours_start", "quiet_hours_end"):
            if k in raw_prefs:
                prefs[k] = raw_prefs[k]
        if isinstance(raw_prefs.get("categories"), dict):
            for cat in NOTIFICATION_CATEGORIES:
                if cat in raw_prefs["categories"]:
                    prefs["categories"][cat] = bool(raw_prefs["categories"][cat])
        items = raw.get("items") if isinstance(raw.get("items"), list) else []
        return {"prefs": prefs, "items": items[-MAX_NOTIFICATIONS:]}

    def _save(self, store: dict[str, Any]) -> None:
        store["items"] = (store.get("items") or [])[-MAX_NOTIFICATIONS:]
        _atomic_write_0600(self.path, store)

    def get_prefs(self) -> dict[str, Any]:
        return self._load()["prefs"]

    def update_prefs(
        self,
        *,
        enabled: bool | None = None,
        min_severity: str | None = None,
        dedup_window_seconds: int | None = None,
        quiet_hours_start: str | None = None,
        quiet_hours_end: str | None = None,
        clear_quiet_hours: bool = False,
        category_toggles: dict[str, bool] | None = None,
    ) -> dict[str, Any]:
        store = self._load()
        prefs = store["prefs"]
        if enabled is not None:
            prefs["enabled"] = bool(enabled)
        if min_severity is not None and min_severity.lower() in SEVERITY_RANK:
            prefs["min_severity"] = min_severity.lower()
        if dedup_window_seconds is not None:
            prefs["dedup_window_seconds"] = max(0, min(86400 * 7, int(dedup_window_seconds)))
        if clear_quiet_hours:
            prefs["quiet_hours_start"] = None
            prefs["quiet_hours_end"] = None
        else:
            if quiet_hours_start is not None:
                if _parse_hhmm(quiet_hours_start) is None:
                    raise ValueError(f"Invalid quiet_hours_start: {quiet_hours_start} (expected HH:MM)")
                prefs["quiet_hours_start"] = quiet_hours_start.strip()
            if quiet_hours_end is not None:
                if _parse_hhmm(quiet_hours_end) is None:
                    raise ValueError(f"Invalid quiet_hours_end: {quiet_hours_end} (expected HH:MM)")
                prefs["quiet_hours_end"] = quiet_hours_end.strip()
        if category_toggles:
            for cat, val in category_toggles.items():
                if cat in NOTIFICATION_CATEGORIES:
                    prefs["categories"][cat] = bool(val)
        self._save(store)
        return prefs

    def notify(
        self,
        category: str,
        severity: str,
        title: str,
        message: str,
        dedup_key: str | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        now_dt = now or _utc_now()
        cat = category if category in NOTIFICATION_CATEGORIES else "high_severity_finding"
        sev = severity.lower() if severity.lower() in SEVERITY_RANK else "medium"
        dkey = dedup_key or f"{cat}:{title[:80]}"

        store = self._load()
        prefs = store["prefs"]
        items: list[dict[str, Any]] = store["items"]

        suppressed_reason: str | None = None
        if not prefs.get("enabled", True):
            suppressed_reason = "disabled"
        elif not prefs.get("categories", {}).get(cat, True):
            suppressed_reason = "category_disabled"
        elif cat != "security_summary" and SEVERITY_RANK[sev] < SEVERITY_RANK.get(prefs.get("min_severity", "medium"), 2):
            suppressed_reason = "below_min_severity"
        else:
            dedup_win = int(prefs.get("dedup_window_seconds", 3600))
            if dedup_win > 0:
                for prev in reversed(items):
                    if prev.get("dedup_key") == dkey:
                        prev_dt = _parse_iso(prev.get("created_at"))
                        if prev_dt and (now_dt - prev_dt).total_seconds() < dedup_win:
                            suppressed_reason = "duplicate_suppressed"
                            break
            if suppressed_reason is None and sev != "critical" and cat != "security_summary":
                if is_within_quiet_hours(now_dt, prefs.get("quiet_hours_start"), prefs.get("quiet_hours_end")):
                    suppressed_reason = "quiet_hours"

        delivered = False
        if suppressed_reason is None:
            delivered = bool(self.dispatch_fn(title, message))

        record = {
            "id": f"ntf-{uuid.uuid4().hex[:12]}",
            "created_at": _iso(now_dt),
            "category": cat,
            "severity": sev,
            "title": title[:140],
            "message": message[:320],
            "dedup_key": dkey,
            "delivered": delivered,
            "suppressed_reason": suppressed_reason,
            "acknowledged": False,
            "acknowledged_at": None,
        }
        items.append(record)
        self._save(store)
        return record

    def list_notifications(self, unacked_only: bool = False, limit: int = 50) -> list[dict[str, Any]]:
        items = list(reversed(self._load()["items"]))
        if unacked_only:
            items = [i for i in items if not i.get("acknowledged")]
        return items[:max(1, limit)]

    def acknowledge(self, notification_id: str | None = None, all_items: bool = False, now: datetime | None = None) -> int:
        now_str = _iso(now or _utc_now())
        store = self._load()
        changed = 0
        for item in store["items"]:
            if item.get("acknowledged"):
                continue
            if all_items or (notification_id and item.get("id") == notification_id):
                item["acknowledged"] = True
                item["acknowledged_at"] = now_str
                changed += 1
        if changed:
            self._save(store)
        return changed

    def build_summary(
        self,
        history_records: list[dict[str, Any]],
        period: str = "daily",
        now: datetime | None = None,
    ) -> dict[str, Any]:
        now_dt = now or _utc_now()
        window = timedelta(days=7 if period == "weekly" else 1)
        cutoff = now_dt - window

        cycles = 0
        events_sent = 0
        offline_cycles = 0
        sleep_wake_recoveries = 0
        for rec in history_records:
            ts = _parse_iso(rec.get("at"))
            if not ts or ts < cutoff:
                continue
            cycles += 1
            events_sent += int(rec.get("sent", 0))
            st = str(rec.get("status", ""))
            if st in ("offline_buffered",) or st.startswith("http_") or st.startswith("auth_rejected"):
                offline_cycles += 1
            sleep_wake_recoveries += int(rec.get("sleep_wake_recovery", 0))

        store = self._load()
        by_category: dict[str, int] = {}
        by_severity: dict[str, int] = {}
        unacked = 0
        total_ntfs = 0
        for item in store["items"]:
            ts = _parse_iso(item.get("created_at"))
            if not ts or ts < cutoff:
                continue
            total_ntfs += 1
            cat = str(item.get("category", "unknown"))
            sev = str(item.get("severity", "info"))
            by_category[cat] = by_category.get(cat, 0) + 1
            by_severity[sev] = by_severity.get(sev, 0) + 1
            if not item.get("acknowledged"):
                unacked += 1

        return {
            "period": "weekly" if period == "weekly" else "daily",
            "window_start": _iso(cutoff),
            "window_end": _iso(now_dt),
            "cycles_recorded": cycles,
            "events_sent": events_sent,
            "offline_or_failed_cycles": offline_cycles,
            "sleep_wake_recoveries": sleep_wake_recoveries,
            "notifications_total": total_ntfs,
            "notifications_unacknowledged": unacked,
            "notifications_by_category": by_category,
            "notifications_by_severity": by_severity,
            "note": "Computed strictly from recorded local agent history and notifications.",
        }
