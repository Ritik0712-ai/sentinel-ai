"""Cross-platform collector unit tests (Milestone 3.6) verifying graceful degraded modes."""
from __future__ import annotations

import unittest
from unittest.mock import patch

from collectors import linux, windows
from defensive_adapters import probe_optional_scanners


class TestCrossPlatformCollectors(unittest.TestCase):
    def test_linux_collectors_report_unverified_and_handle_missing_tools(self):
        info = linux.collect_host_info()
        self.assertEqual(info["os_family"], "linux")
        self.assertFalse(info["platform_verified"])

        with patch("collectors.linux._run", return_value=(-1, "")):
            ports, p_blinds = linux.collect_listening_ports()
            self.assertEqual(ports, [])
            self.assertTrue(any("ss" in b.lower() for b in p_blinds))

            conns, c_blinds = linux.collect_active_connections()
            self.assertEqual(conns, [])
            self.assertTrue(any("b13" in b.lower() for b in c_blinds))

            cfg, cfg_blinds = linux.collect_security_config()
            self.assertEqual(cfg, [])
            self.assertTrue(len(cfg_blinds) >= 1)

    def test_linux_parses_ss_and_ufw_output(self):
        def fake_run(cmd, timeout=5.0):
            if cmd[:2] == ["ss", "-tulnH"]:
                return 0, "tcp LISTEN 0 128 127.0.0.1:5432 0.0.0.0:*"
            if cmd[:2] == ["ss", "-tunpH"]:
                return 0, "tcp ESTAB 0 0 127.0.0.1:50000 127.0.0.1:5432"
            if cmd == ["ufw", "status"]:
                return 0, "Status: inactive"
            return 0, ""

        with patch("collectors.linux._run", side_effect=fake_run):
            ports, _ = linux.collect_listening_ports()
            self.assertEqual(len(ports), 1)
            self.assertEqual(ports[0]["port"], 5432)
            self.assertEqual(ports[0]["bind_scope"], "loopback")

            conns, _ = linux.collect_active_connections()
            self.assertEqual(len(conns), 1)
            self.assertEqual(conns[0]["state"], "ESTABLISHED")

            cfg, _ = linux.collect_security_config()
            self.assertEqual(cfg[0]["check_code"], "LINUX_UFW_STATUS")
            self.assertEqual(cfg[0]["status"], "open")

    def test_windows_collectors_degrade_safely_without_psutil(self):
        with patch.object(windows, "psutil", None):
            info = windows.collect_host_info()
            self.assertEqual(info["os_family"], "windows")
            self.assertFalse(info["platform_verified"])

            ports, p_blinds = windows.collect_listening_ports()
            self.assertEqual(ports, [])
            self.assertTrue(any("psutil" in b.lower() for b in p_blinds))

            conns, c_blinds = windows.collect_active_connections()
            self.assertEqual(conns, [])
            self.assertTrue(any("b13" in b.lower() for b in c_blinds))

            cfg, _ = windows.collect_security_config()
            self.assertEqual(cfg, [])

    def test_optional_defensive_adapters_probe_gracefully(self):
        with patch("defensive_adapters.shutil.which", return_value=None):
            res = probe_optional_scanners()
            self.assertEqual(len(res), 3)
            self.assertTrue(all(r["status"] == "unavailable" for r in res))


if __name__ == "__main__":
    unittest.main()
