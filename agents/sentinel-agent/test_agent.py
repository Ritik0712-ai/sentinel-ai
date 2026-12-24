"""
Unit & live macOS collector tests for Sentinel AI 3.2 Native Persistent Endpoint Agent.
Verifies:
  - Real macOS host info, listening ports (including a harmless loopback test server),
    periodic process snapshot (without raw cmdlines/env vars), and OS security config.
  - File Integrity Monitoring (FIM) create/modify/delete detection on a temporary directory.
  - Bounded offline event queue and deduplication.
  - Native notification engine: prefs, quiet hours (incl. midnight wrap), dedup cooldown,
    acknowledgement, and real daily/weekly summaries.
  - Opt-in OS background service manager: templates (macOS/Linux/Windows), authorize=False
    refusal, and isolated tempdir install/uninstall (NEVER touches ~/Library/LaunchAgents).
  - Backoff curve, rotate-token credential update, 401 notification, SIGTERM graceful shutdown,
    and clean uninstall.
"""
from __future__ import annotations

import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer

from collectors import fim, macos
from notify import NotificationManager, is_within_quiet_hours
from queue_store import BoundedEventQueue
import sentinel_agent as sa
import service_manager as svc_mgr


class _MockIngestHandler(BaseHTTPRequestHandler):
    expected_token = "snt_dev_good"
    reject_code = None
    received_batches = 0

    def log_message(self, _fmt, *_args):
        return

    def do_POST(self):
        auth = self.headers.get("Authorization", "")
        length = int(self.headers.get("Content-Length", "0"))
        _ = self.rfile.read(length)
        if self.__class__.reject_code:
            self.send_response(self.__class__.reject_code)
            self.end_headers()
            return
        if auth != f"Bearer {self.__class__.expected_token}":
            self.send_response(401)
            self.end_headers()
            return
        self.__class__.received_batches += 1
        body = json.dumps({
            "accepted": 1,
            "deduplicated": 0,
            "findings_triggered": 1,
            "triggered_alerts": [
                {
                    "category": "port",
                    "check_code": "unapproved_port_tcp_55555",
                    "severity": "high",
                    "title": "Unapproved TCP listener on port 55555",
                }
            ],
        }).encode("utf-8")
        self.send_response(202)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class TestSentinelEndpointAgent(unittest.TestCase):
    def test_live_macos_collectors_and_loopback_listener(self):
        host = macos.collect_host_info()
        self.assertEqual(host["os_family"], "macos")
        self.assertTrue(host["architecture"])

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

            os.remove(f2)
            cur2 = fim.scan_monitored_paths([tmp])
            diffs2 = fim.diff_fim_snapshots(cur, cur2)
            self.assertEqual(diffs2[0]["event_type"], "fim.deleted")

    def test_bounded_queue_dedup_and_cap(self):
        with tempfile.TemporaryDirectory() as tmp:
            q = BoundedEventQueue(os.path.join(tmp, "q.jsonl"), max_events=5)
            q.enqueue([{"event_id": f"e{i}", "type": "x"} for i in range(8)])
            self.assertEqual(len(q.read_all()), 5)
            added = q.enqueue([{"event_id": "e7", "type": "x"}])
            self.assertEqual(added, 0)

    def test_full_cycle_builds_valid_events(self):
        with tempfile.TemporaryDirectory() as sd:
            events, meta = sa.build_cycle_events(sd, include_inventory=False)
            self.assertTrue(len(events) >= 3)
            self.assertIn("host", meta)

    def test_backoff_curve(self):
        self.assertEqual(sa.compute_retry_backoff(0, base=15, cap=300), 15)
        self.assertEqual(sa.compute_retry_backoff(1, base=15, cap=300), 15)
        self.assertEqual(sa.compute_retry_backoff(2, base=15, cap=300), 30)
        self.assertEqual(sa.compute_retry_backoff(3, base=15, cap=300), 60)
        self.assertEqual(sa.compute_retry_backoff(10, base=15, cap=300), 300)

    def test_notification_engine_quiet_hours_dedup_ack_and_summary(self):
        self.assertTrue(is_within_quiet_hours(datetime(2026, 1, 1, 23, 30, tzinfo=timezone.utc), "22:00", "07:00"))
        self.assertTrue(is_within_quiet_hours(datetime(2026, 1, 2, 6, 15, tzinfo=timezone.utc), "22:00", "07:00"))
        self.assertFalse(is_within_quiet_hours(datetime(2026, 1, 2, 12, 0, tzinfo=timezone.utc), "22:00", "07:00"))

        sent_titles: list[str] = []
        with tempfile.TemporaryDirectory() as sd:
            nm = NotificationManager(sd, dispatch_fn=lambda t, _m: (sent_titles.append(t), True)[1])
            nm.update_prefs(min_severity="medium", dedup_window_seconds=3600, quiet_hours_start="22:00", quiet_hours_end="07:00")

            t_day = datetime(2026, 1, 2, 14, 0, tzinfo=timezone.utc)
            r1 = nm.notify("unexpected_listening_service", "high", "Port 55555", "Found listener", dedup_key="port:55555", now=t_day)
            self.assertTrue(r1["delivered"])
            self.assertIsNone(r1["suppressed_reason"])

            # Duplicate within cooldown suppressed
            r2 = nm.notify("unexpected_listening_service", "high", "Port 55555", "Found again", dedup_key="port:55555", now=t_day + timedelta(minutes=10))
            self.assertFalse(r2["delivered"])
            self.assertEqual(r2["suppressed_reason"], "duplicate_suppressed")

            # Quiet hours suppresses non-critical
            t_night = datetime(2026, 1, 2, 23, 0, tzinfo=timezone.utc)
            r3 = nm.notify("fim_change", "high", "FIM change", "File edited", dedup_key="fim:a", now=t_night)
            self.assertFalse(r3["delivered"])
            self.assertEqual(r3["suppressed_reason"], "quiet_hours")

            # Critical bypasses quiet hours
            r4 = nm.notify("high_severity_finding", "critical", "Critical finding", "Immediate review", dedup_key="crit:1", now=t_night)
            self.assertTrue(r4["delivered"])

            # Low severity suppressed by min_severity
            r5 = nm.notify("new_vulnerability", "low", "Low vuln", "Minor advisory", dedup_key="vuln:1", now=t_day)
            self.assertEqual(r5["suppressed_reason"], "below_min_severity")

            self.assertEqual(len(nm.list_notifications(unacked_only=True)), 5)
            acked = nm.acknowledge(notification_id=r1["id"], now=t_night)
            self.assertEqual(acked, 1)
            self.assertEqual(len(nm.list_notifications(unacked_only=True)), 4)

            history = [
                {"at": t_day.isoformat().replace("+00:00", "Z"), "sent": 4, "status": "ok", "sleep_wake_recovery": 1},
                {"at": t_night.isoformat().replace("+00:00", "Z"), "sent": 0, "status": "offline_buffered", "sleep_wake_recovery": 0},
            ]
            summary = nm.build_summary(history, period="daily", now=t_night + timedelta(minutes=5))
            self.assertEqual(summary["cycles_recorded"], 2)
            self.assertEqual(summary["events_sent"], 4)
            self.assertEqual(summary["offline_or_failed_cycles"], 1)
            self.assertEqual(summary["sleep_wake_recoveries"], 1)
            self.assertEqual(summary["notifications_unacknowledged"], 4)

    def test_service_manager_templates_and_opt_in_isolated(self):
        mac_tpl = svc_mgr.render_service_template("/usr/bin/python3", "/opt/agent.py", "/tmp/st", 60, os_name="macos")
        self.assertIn("ai.sentinel.agent", mac_tpl)
        self.assertIn("ThrottleInterval", mac_tpl)
        linux_tpl = svc_mgr.render_service_template("/usr/bin/python3", "/opt/agent.py", "/tmp/st", 60, os_name="linux")
        self.assertIn("Restart=on-failure", linux_tpl)
        self.assertIn("NoNewPrivileges=true", linux_tpl)
        win_tpl = svc_mgr.render_service_template("C:\\Python\\python.exe", "C:\\agent.py", "C:\\st", 60, os_name="windows")
        self.assertIn("LeastPrivilege", win_tpl)
        self.assertIn("LogonTrigger", win_tpl)

        with tempfile.TemporaryDirectory() as home, tempfile.TemporaryDirectory() as sd:
            # Must refuse without explicit authorization
            with self.assertRaises(PermissionError):
                svc_mgr.install_user_service(
                    sys.executable, __file__, sd, authorize=False, os_name="macos", home_dir=home,
                    run_cmd=lambda _cmd: (0, "ok"),
                )
            calls: list[list[str]] = []
            res = svc_mgr.install_user_service(
                sys.executable, __file__, sd, authorize=True, os_name="macos", home_dir=home,
                run_cmd=lambda cmd: (calls.append(cmd), (0, "mock_ok"))[1],
            )
            self.assertTrue(res["registered"])
            self.assertEqual(res["service_mode"], "user_login_session")
            self.assertFalse(res["pre_login_monitoring"])
            self.assertTrue(os.path.exists(res["service_file"]))
            self.assertTrue(calls and calls[0][0] == "launchctl")

            st = svc_mgr.get_service_status(sd, os_name="macos", home_dir=home)
            self.assertTrue(st["installed"])
            self.assertFalse(st["pre_login_monitoring"])

            un = svc_mgr.uninstall_user_service(
                sd, os_name="macos", home_dir=home,
                run_cmd=lambda cmd: (calls.append(cmd), (0, "mock_unloaded"))[1],
            )
            self.assertTrue(un["removed"])
            self.assertFalse(os.path.exists(res["service_file"]))

    def test_rotate_token_and_401_notification(self):
        srv = HTTPServer(("127.0.0.1", 0), _MockIngestHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            _MockIngestHandler.expected_token = "snt_dev_rotated"
            _MockIngestHandler.reject_code = None
            _MockIngestHandler.received_batches = 0

            with tempfile.TemporaryDirectory() as sd:
                sa.save_json_secure(os.path.join(sd, "credentials.json"), {
                    "endpoint": f"http://127.0.0.1:{port}/api/v1/endpoint/ingest",
                    "device_token": "snt_dev_stale",
                    "device_id": "00000000-0000-0000-0000-000000000001",
                })
                dispatched: list[str] = []
                nm = NotificationManager(sd, dispatch_fn=lambda title, _m: (dispatched.append(title), True)[1])
                r_bad = sa.run_once_cycle(sd, include_inventory=False, notify_mgr=nm)
                self.assertEqual(r_bad["status"], "auth_rejected_401")
                self.assertTrue(any("Rejected" in x for x in dispatched))

                # Rotate token via CLI
                rc = subprocess.run(
                    [sys.executable, os.path.join(os.path.dirname(__file__), "sentinel_agent.py"), "--state-dir", sd, "rotate-token", "--token", "snt_dev_rotated"],
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(rc.returncode, 0, rc.stderr)
                r_ok = sa.run_once_cycle(sd, include_inventory=False, notify_mgr=nm)
                self.assertEqual(r_ok["status"], "ok")
                self.assertEqual(r_ok["triggered_alerts"], 1)
                self.assertTrue(any("Unexpected Listening Service" in x for x in dispatched))
        finally:
            srv.shutdown()
            srv.server_close()

    def test_sigterm_graceful_shutdown_and_pid_cleanup(self):
        with tempfile.TemporaryDirectory() as sd:
            script = os.path.join(os.path.dirname(__file__), "sentinel_agent.py")
            proc = subprocess.Popen(
                [sys.executable, script, "--state-dir", sd, "run", "--interval", "30"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            pid_path = os.path.join(sd, "agent.pid")
            deadline = time.monotonic() + 8
            while time.monotonic() < deadline and not os.path.exists(pid_path):
                time.sleep(0.1)
            self.assertTrue(os.path.exists(pid_path), "PID file was not created")
            t0 = time.monotonic()
            proc.send_signal(signal.SIGTERM)
            proc.wait(timeout=5)
            elapsed = time.monotonic() - t0
            self.assertEqual(proc.returncode, 0)
            self.assertLess(elapsed, 3.0)
            self.assertFalse(os.path.exists(pid_path), "PID file should be cleaned up on SIGTERM")
            health = sa.load_json(os.path.join(sd, "health.json"), {})
            self.assertFalse(health.get("running", True))

            # Clean uninstall removes state dir cleanly (supports optional --yes)
            un = subprocess.run([sys.executable, script, "--state-dir", sd, "uninstall", "--yes"], capture_output=True, text=True, check=False)
            self.assertEqual(un.returncode, 0)
            self.assertFalse(os.path.exists(sd))

    def test_env_token_enroll_doctor_snapshot_and_live_status(self):
        with tempfile.TemporaryDirectory() as sd:
            script = os.path.join(os.path.dirname(__file__), "sentinel_agent.py")
            secret = "snt_dev_secret_env_test_1234567890"
            env = {**os.environ, "SENTINEL_ENROLL_TOKEN": secret}
            enr = subprocess.run(
                [sys.executable, script, "--state-dir", sd, "enroll", "--api-url", "https://example.test/api/v1/endpoint/ingest", "--device-id", "11111111-2222-3333-4444-555555555555", "--json"],
                env=env, capture_output=True, text=True, check=False,
            )
            self.assertEqual(enr.returncode, 0, enr.stderr)
            self.assertNotIn(secret, enr.stdout)
            enr_json = json.loads(enr.stdout)
            self.assertTrue(enr_json["enrolled"])
            self.assertEqual(enr_json["device_id"], "11111111-2222-3333-4444-555555555555")

            st = subprocess.run([sys.executable, script, "--state-dir", sd, "status"], capture_output=True, text=True, check=False)
            self.assertEqual(st.returncode, 0, st.stderr)
            st_json = json.loads(st.stdout)
            self.assertNotIn(secret, st.stdout)
            self.assertFalse(st_json["agent_running"])
            self.assertEqual(st_json["device_id"], "11111111-2222-3333-4444-555555555555")
            self.assertTrue(st_json["hostname"])

            doc = subprocess.run([sys.executable, script, "--state-dir", sd, "doctor"], capture_output=True, text=True, check=False)
            self.assertEqual(doc.returncode, 0, doc.stderr)
            doc_json = json.loads(doc.stdout)
            self.assertIn(doc_json["assessment_status"], ("unassessed", "partial", "complete"))
            self.assertEqual(len(doc_json["checks"]), 8)
            self.assertTrue(os.path.exists(os.path.join(sd, "doctor_latest.json")))

            snap = subprocess.run([sys.executable, script, "--state-dir", sd, "snapshot"], capture_output=True, text=True, check=False)
            self.assertEqual(snap.returncode, 0, snap.stderr)
            snap_json = json.loads(snap.stdout)
            self.assertIn("listening_ports", snap_json)
            self.assertIn("connections", snap_json)
            self.assertIn("processes", snap_json)
            self.assertIn("scanners", snap_json)
            self.assertTrue(os.path.exists(os.path.join(sd, "snapshot_latest.json")))


if __name__ == "__main__":
    unittest.main()
