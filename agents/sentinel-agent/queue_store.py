"""
Bounded local offline JSONL event queue for Sentinel Endpoint Agent.
Guarantees bounded disk usage (max 2000 events / 25 MB) and 0600 permissions.
"""
from __future__ import annotations

import json
import os
from typing import Any

MAX_EVENTS = 2000
MAX_BYTES = 25 * 1024 * 1024


class BoundedEventQueue:
    def __init__(self, path: str, max_events: int = MAX_EVENTS, max_bytes: int = MAX_BYTES):
        self.path = path
        self.max_events = max_events
        self.max_bytes = max_bytes
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)

    def read_all(self) -> list[dict[str, Any]]:
        if not os.path.exists(self.path):
            return []
        items: list[dict[str, Any]] = []
        with open(self.path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    items.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
        return items

    def _write_all(self, items: list[dict[str, Any]]) -> None:
        trimmed = items[-self.max_events:]
        raw = "\n".join(json.dumps(x, separators=(",", ":")) for x in trimmed)
        while len(raw.encode("utf-8")) > self.max_bytes and len(trimmed) > 1:
            trimmed = trimmed[len(trimmed) // 4:]
            raw = "\n".join(json.dumps(x, separators=(",", ":")) for x in trimmed)
        tmp = f"{self.path}.tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            if raw:
                f.write(raw + "\n")
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.path)

    def enqueue(self, events: list[dict[str, Any]]) -> int:
        if not events:
            return 0
        existing = self.read_all()
        seen_ids = {e.get("external_event_id") or e.get("event_id") for e in existing}
        added = 0
        for ev in events:
            eid = ev.get("external_event_id") or ev.get("event_id")
            if eid not in seen_ids:
                existing.append(ev)
                seen_ids.add(eid)
                added += 1
        self._write_all(existing)
        return added

    def peek_batch(self, limit: int = 50) -> list[dict[str, Any]]:
        return self.read_all()[:limit]

    def ack_batch(self, count: int) -> None:
        if count <= 0:
            return
        existing = self.read_all()
        self._write_all(existing[count:])
