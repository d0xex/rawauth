import argparse
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import main


class TestRecovery(unittest.TestCase):
    def test_recover_restores_mac_and_services_and_cleans_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            runtime = Path(tmp) / "rawauth"
            runtime.mkdir()
            (runtime / "lo.mac").write_text("aa:bb:cc:dd:ee:ff\n", encoding="utf-8")
            state = {
                "pid": 999999,
                "interface": "lo",
                "original_mac": "aa:bb:cc:dd:ee:ff",
                "stopped_services": ["NetworkManager", "wpa_supplicant"],
            }
            (runtime / "recovery.json").write_text(
                json.dumps(state), encoding="utf-8"
            )
            commands = []

            def fake_run(cmd, check=True, timeout=None):
                commands.append(list(cmd))
                return subprocess.CompletedProcess(cmd, 0, "", "")

            with mock.patch.object(main, "_RUNTIME_DIR", runtime), \
                    mock.patch.object(main, "run_command", side_effect=fake_run), \
                    mock.patch.object(main.shutil, "which", return_value="/usr/bin/ip"), \
                    mock.patch.object(
                        main, "start_network_services", return_value=True
                    ) as start:
                self.assertTrue(main.recover_runtime_state(explicit=True))

            self.assertFalse((runtime / "lo.mac").exists())
            self.assertFalse((runtime / "recovery.json").exists())
            self.assertIn(
                ["ip", "link", "set", "dev", "lo", "address", "aa:bb:cc:dd:ee:ff"],
                commands,
            )
            start.assert_called_once_with(["NetworkManager", "wpa_supplicant"])

    def test_recover_refuses_active_process(self):
        with tempfile.TemporaryDirectory() as tmp:
            runtime = Path(tmp) / "rawauth"
            runtime.mkdir()
            state = {
                "pid": os.getpid(),
                "interface": "lo",
                "original_mac": "aa:bb:cc:dd:ee:ff",
                "stopped_services": ["NetworkManager"],
            }
            state_path = runtime / "recovery.json"
            state_path.write_text(json.dumps(state), encoding="utf-8")
            with mock.patch.object(main, "_RUNTIME_DIR", runtime), \
                    mock.patch.object(main, "start_network_services") as start:
                self.assertFalse(main.recover_runtime_state(explicit=True))
                self.assertTrue(main.recover_runtime_state(explicit=False))
            start.assert_not_called()
            self.assertTrue(state_path.exists())

    def test_save_recovery_state_writes_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            runtime = Path(tmp) / "rawauth"
            with mock.patch.object(main, "_RUNTIME_DIR", runtime):
                main.save_recovery_state("wlan0", "aa:bb:cc:dd:ee:ff", ["NetworkManager"])
                path = runtime / "recovery.json"
                self.assertTrue(path.is_file())
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
                data = json.loads(path.read_text(encoding="utf-8"))
                self.assertEqual(data["interface"], "wlan0")
                self.assertEqual(data["stopped_services"], ["NetworkManager"])
                main.clear_recovery_state()
                self.assertFalse(path.exists())

    def test_start_services_retries_failed_start(self):
        calls = []

        def fake_start(service, has_systemctl, has_service):
            calls.append(service)
            if len(calls) < 3:
                return False, "temporary failure"
            return True, ""

        with mock.patch.object(main.shutil, "which", return_value="/bin/true"), \
                mock.patch.object(main, "_start_service_once", side_effect=fake_start), \
                mock.patch.object(main, "_is_service_active", return_value=True), \
                mock.patch.object(main.time, "sleep"):
            self.assertTrue(main.start_network_services(["NetworkManager"]))
        self.assertEqual(len(calls), 3)

    def test_start_services_reports_failure_after_retries(self):
        with mock.patch.object(main.shutil, "which", return_value="/bin/true"), \
                mock.patch.object(
                    main,
                    "_start_service_once",
                    return_value=(False, "still broken"),
                ), \
                mock.patch.object(main, "_is_service_active", return_value=False), \
                mock.patch.object(main.time, "sleep"):
            self.assertFalse(main.start_network_services(["NetworkManager"]))

    def test_auto_recovery_called_by_scan_and_info(self):
        with mock.patch.object(main, "recover_runtime_state") as recover, \
                mock.patch.object(main, "scan_networks", return_value=[]), \
                mock.patch.object(main, "get_wifi_interfaces", return_value=[]):
            self.assertEqual(main.cmd_scan(argparse.Namespace()), 0)
            recover.assert_called_once_with()
        with mock.patch.object(main, "recover_runtime_state") as recover, \
                mock.patch.object(main, "get_wifi_interfaces", return_value=[]):
            with self.assertRaises(main.AuditError):
                main.cmd_info(argparse.Namespace())
            recover.assert_called_once_with()

    def test_parser_has_recover_command(self):
        args = main.build_parser().parse_args(["recover"])
        self.assertEqual(args.command, "recover")
        self.assertIs(args.func, main.cmd_recover)


if __name__ == "__main__":
    unittest.main()
