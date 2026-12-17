import argparse
import io
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import main
from scripts import update_oui


class TestPackagingAndOuiUpdater(unittest.TestCase):
    def test_parse_manuf_skips_long_prefixes_and_comments(self):
        text = "\n".join(
            [
                "# comment",
                "",
                "00:00:01\tXerox\tXerox Corporation",
                "00:1B:C5:00:00/36\tLong\tLong Prefix Inc",
                "50:FF:20\tKeenetic\tKeenetic Limited",
            ]
        )
        entries = update_oui.parse_manuf(text)
        self.assertEqual(
            entries,
            [
                ("000001", "Xerox Corporation"),
                ("50FF20", "Keenetic Limited"),
            ],
        )

    def test_write_atomic_sets_readable_permissions(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "oui.csv"
            update_oui.write_atomic(path, [("000001", "Xerox Corporation")])
            self.assertEqual(path.stat().st_mode & 0o777, 0o644)
            self.assertEqual(path.read_text(encoding="utf-8"), "000001,Xerox Corporation\n")

    def test_updater_refuses_empty_download(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "oui.csv"

            class FakeResponse:
                def __enter__(self):
                    return self

                def __exit__(self, *_args):
                    return False

                def read(self):
                    return b"# only comments\n"

            with mock.patch.object(
                update_oui.urllib.request, "urlopen", return_value=FakeResponse()
            ), mock.patch.object(update_oui, "DEFAULT_OUTPUT", target):
                with self.assertRaises(SystemExit):
                    update_oui.main()
            self.assertFalse(target.exists())


class TestSymlinkProtection(unittest.TestCase):
    def test_private_dir_rejects_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            real = Path(tmp) / "real"
            real.mkdir()
            link = Path(tmp) / "link"
            link.symlink_to(real, target_is_directory=True)
            with self.assertRaises(main.AuditError):
                main._ensure_private_dir(link)

    def test_tee_rejects_symlink_log(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "target.log"
            target.write_text("original\n", encoding="utf-8")
            link = Path(tmp) / "capture.log"
            link.symlink_to(target)
            with self.assertRaises(main.AuditError):
                with main._tee_output_to_file(link):
                    pass
            self.assertEqual(target.read_text(encoding="utf-8"), "original\n")

    def test_session_capture_rejects_symlink_session_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            old_cwd = os.getcwd()
            os.chdir(tmp)
            try:
                sessions = Path(tmp) / "sessions"
                sessions.mkdir()
                real = Path(tmp) / "real-session"
                real.mkdir()
                day = main.datetime.now().strftime("%Y-%m-%d")
                session_dir = sessions / f"{day}_AP_AABBCCDDEEFF"
                session_dir.symlink_to(real, target_is_directory=True)
                args = argparse.Namespace(
                    session=True,
                    bssid="AA:BB:CC:DD:EE:FF",
                    channel=6,
                    output=None,
                    interface="wlan0",
                    duration=10,
                    dry_run=False,
                )
                with mock.patch.object(
                    main, "lookup_bssid_ssid", return_value="AP"
                ), mock.patch.object(main, "_cmd_capture_impl", return_value=0):
                    with self.assertRaises(main.AuditError):
                        main.cmd_capture(args)
                self.assertFalse((real / "metadata.json").exists())
            finally:
                os.chdir(old_cwd)

    def test_capture_rejects_dangling_output_symlink_before_tools(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "capture.pcapng"
            output.symlink_to(Path(tmp) / "missing-target.pcapng")
            args = argparse.Namespace(
                session=False,
                bssid=None,
                interface="wlan0",
                channel=None,
                output=str(output),
                duration=1,
                dry_run=False,
                random_mac=False,
                use_cached_channel=False,
            )
            with mock.patch.object(main, "pick_interface", return_value="wlan0"), \
                    mock.patch.object(main, "is_wireless_interface", return_value=True), \
                    mock.patch.object(main, "get_hcxdumptool_capabilities") as caps:
                with self.assertRaises(main.AuditError):
                    main.cmd_capture(args)
                caps.assert_not_called()

    def test_convert_rejects_dangling_output_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            input_path = Path(tmp) / "input.pcapng"
            input_path.write_bytes(b"data")
            output = Path(tmp) / "output.hc22000"
            output.symlink_to(Path(tmp) / "missing.hc22000")
            args = argparse.Namespace(
                input=str(input_path),
                output=str(output),
                authorized_only=False,
            )
            with mock.patch.object(main, "run_command") as run:
                with self.assertRaises(main.AuditError):
                    main.cmd_convert(args)
                run.assert_not_called()


class TestFallbacksAndAudit(unittest.TestCase):
    def test_lookup_bssid_details_without_nmcli(self):
        with mock.patch.object(
            main, "run_command", side_effect=main.AuditError("no nmcli")
        ):
            self.assertEqual(main.lookup_bssid_details("aa:bb:cc:dd:ee:ff"), (None, None))

    def test_get_nmcli_device_states_without_nmcli(self):
        with mock.patch.object(
            main, "run_command", side_effect=main.AuditError("no nmcli")
        ):
            self.assertEqual(main.get_nmcli_device_states(), {})

    def test_get_wifi_interfaces_falls_back_without_iw_and_nmcli(self):
        with mock.patch.object(
            main, "run_command", side_effect=main.AuditError("missing tool")
        ), mock.patch.object(main, "is_wireless_interface", return_value=False):
            self.assertEqual(main.get_wifi_interfaces(), [])

    def test_scan_falls_back_to_iw_without_nmcli(self):
        iw_output = (
            "BSS aa:bb:cc:dd:ee:ff (on wlan0)\n"
            "\tSSID: TestAP\n"
            "\tsignal: -50.00 dBm\n"
            "\tDS Parameter set: channel 6\n"
            "\tRSN:\n"
        )

        def fake_run(cmd, check=True, timeout=None):
            if cmd[:2] == ["iw", "dev"] and "scan" in cmd:
                return subprocess.CompletedProcess(cmd, 0, iw_output, "")
            if cmd[:2] == ["iw", "dev"]:
                return subprocess.CompletedProcess(cmd, 0, "", "")
            if cmd[0] == "nmcli":
                raise main.AuditError("no nmcli")
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with mock.patch.object(main, "run_command", side_effect=fake_run), \
                mock.patch.object(
                    main,
                    "get_wifi_interfaces",
                    return_value=[{"iface": "wlan0"}],
                ), mock.patch.object(main.shutil, "which", return_value=None):
            networks = main.scan_networks(rescan=False)
        self.assertEqual(len(networks), 1)
        self.assertEqual(networks[0]["ssid"], "TestAP")
        self.assertEqual(networks[0]["channel"], "6")

    def test_capture_failure_logs_capture_done(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "missing.pcapng"
            args = argparse.Namespace(
                session=False,
                bssid=None,
                interface="wlan0",
                channel=None,
                output=str(output),
                duration=1,
                dry_run=False,
                random_mac=False,
                use_cached_channel=False,
            )

            class FakeProcess:
                pid = 123
                returncode = 0

                def __init__(self, *_args, **_kwargs):
                    self.stdout = io.StringIO("")

                def poll(self):
                    return 0

            events = []

            def fake_audit(event, **fields):
                events.append((event, fields))

            with mock.patch.object(main, "pick_interface", return_value="wlan0"), \
                    mock.patch.object(main, "is_wireless_interface", return_value=True), \
                    mock.patch.object(main, "get_hcxdumptool_capabilities", return_value=(7, "--bpfc")), \
                    mock.patch.object(main.shutil, "which", return_value=None), \
                    mock.patch.object(main, "stop_network_services", return_value=[]), \
                    mock.patch.object(main, "start_network_services"), \
                    mock.patch.object(main, "audit_log", side_effect=fake_audit), \
                    mock.patch.dict(main.TOOL_PATHS, {"hcxdumptool": "/bin/true"}), \
                    mock.patch.object(main.subprocess, "Popen", FakeProcess):
                with self.assertRaises(main.AuditError):
                    main.cmd_capture(args)

            event_names = [event for event, _ in events]
            self.assertIn("capture_start", event_names)
            self.assertIn("capture_done", event_names)
            done_fields = [fields for event, fields in events if event == "capture_done"][0]
            self.assertEqual(done_fields["rc"], 1)

    def test_session_dry_run_does_not_create_artifacts(self):
        with tempfile.TemporaryDirectory() as tmp:
            old_cwd = os.getcwd()
            os.chdir(tmp)
            try:
                args = argparse.Namespace(
                    session=True,
                    bssid="AA:BB:CC:DD:EE:FF",
                    channel=6,
                    output=None,
                    interface="wlan0",
                    duration=10,
                    dry_run=True,
                )
                with mock.patch.object(
                    main, "lookup_bssid_ssid", return_value="AP"
                ), mock.patch.object(main, "_cmd_capture_impl", return_value=0):
                    self.assertEqual(main.cmd_capture(args), 0)
                self.assertFalse((Path(tmp) / "sessions").exists())
            finally:
                os.chdir(old_cwd)


if __name__ == "__main__":
    unittest.main()
