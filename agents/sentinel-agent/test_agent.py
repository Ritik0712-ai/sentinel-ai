"""
Unit & live macOS collector tests for Sentinel AI 3.0 Native Endpoint Agent.
Verifies:
  - Real macOS host info, listening ports (including a harmless loopback test server),
    periodic process snapshot (without raw cmdlines/env vars), and OS security config.
  - File Integrity Monitoring (FIM) create/modify/delete detection on a temporary directory.
  - Bounded offline event queue and deduplication.
"""
from __future__ import annotations

import os
import socket
import tempfile
import unittest

from collectors import fim, macos
from queue_store import BoundedEventQueue
from sentinel_agent import build_cycle_events


class TestSentinelEndpointAgent(unittest.TestCase):
    def test_live_macos_collectors_and_loopback_listener(self):
        host = macos.collect_host_info()
        self.assertEqual(host["os_family"], "macos")
        self.assertTrue(host["architecture"])

        # Start a harmless ephemeral loopback-only TCP listener
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        test_port = srv.getsockname()[1]
        try:
            ports, _ = macos.collect_listening_ports()
            found = [p for p in ports if p["port"] == test_port]
            self.assertTrue(len(found) >= 1, f"Expected to discover loopback test port {test_port}")
            self.assertEqual(found[0]["bind_scope"], "loopback")
        finally:
            srv.close()

        procs, proc_blinds = macos.collect_process_snapshot(limit=25)
        self.assertTrue(len(procs) > 0)
        self.assertEqual(procs[0]["collection_method"], "periodic_snapshot")
        self.assertNotIn("cmdline", procs[0])
        self.assertTrue(any("periodic" in b.lower() for b in proc_blinds))

    def test_fim_create_modify_delete_detection(self):
        with tempfile.TemporaryDirectory() as tmp:
            f1 = os.path.join(tmp, "config.ini")
            with open(f1, "w", encoding="utf-8") as f:
                f.write("mode=safe\n")
            base = fim.scan_monitored_paths([tmp])
            self.assertIn(os.path.abspath(f1), base)

            # Modify file & create second file
            with open(f1, "w", encoding="utf-8") as f:
                f.write("mode=modified\n")
            f2 = os.path.join(tmp, "new.conf")
            with open(f2, "w", encoding="utf-8") as f:
                f.write("added=1\n")

            cur = fim.scan_monitored_paths([tmp])
            diffs = fim.diff_fim_snapshots(base, cur)
            types = {d["event_type"] for d in diffs}
            self.assertIn("fim.modified", types)
            self.assertIn("fim.created", types)

            # Delete file
            os.remove(f2)
            cur2 = fim.scan_monitored_paths([tmp])
            diffs2 = fim.diff_fim_snapshots(cur, cur2)
            self.assertEqual(diffs2[0]["event_type"], "fim.deleted")

    def test_bounded_queue_dedup_and_cap(self):
        with tempfile.TemporaryDirectory() as tmp:
            q = BoundedEventQueue(os.path.join(tmp, "q.jsonl"), max_events=5)
            q.enqueue([{"event_id": f"e{i}", "type": "x"} for i in range(8)])
            self.assertEqual(len(q.read_all()), 5)
            # Duplicate ignored
            added = q.enqueue([{"event_id": "e7", "type": "x"}])
            self.assertEqual(added, 0)

    def test_full_cycle_builds_valid_events(self):
        with tempfile.TemporaryDirectory() as sd:
            events, meta = build_cycle_events(sd, include_inventory=False)
            self.assertTrue(len(events) >= 3)
            self.assertIn("host", meta)


if __name__ == "__main__":
    unittest.main()
