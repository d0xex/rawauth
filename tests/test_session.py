import argparse
import os
import sys
import tempfile
import unittest
from datetime import datetime
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import main


class TestSessionHelpers(unittest.TestCase):
    def test_session_directory_name_sanitizes_ssid(self):
        name = main.session_directory_name(
            "My WiFi/5G!",
            "AA:BB:CC:DD:EE:FF",
            datetime(2026, 12, 17),
        )
        self.assertEqual(name, "2026-12-17_My_WiFi_5G__AABBCCDDEEFF")

    def test_session_directory_name_truncates_and_falls_back(self):
        long_name = main.session_directory_name(
            "A" * 50, "aabbccddeeff", datetime(2026, 12, 17)
        )
        self.assertEqual(
            long_name, "2026-12-17_" + "A" * 32 + "_AABBCCDDEEFF"
        )
        fallback = main.session_directory_name(
            "", "aa:bb:cc:dd:ee:ff", datetime(2026, 12, 17)
        )
        self.assertEqual(
            fallback, "2026-12-17_unknown-ssid_AABBCCDDEEFF"
        )

    def test_write_and_read_metadata(self):
        with tempfile.TemporaryDirectory() as tmp:
            session_dir = Path(tmp) / "session"
            metadata = {
                "ssid": "Test",
                "bssid": "aa:bb:cc:dd:ee:ff",
                "capture_success": True,
                "error": None,
            }
            main.write_session_metadata(session_dir, metadata)
            self.assertEqual(
                main.read_session_metadata(session_dir), metadata
            )
            self.assertEqual(
                (session_dir / "metadata.json").stat().st_mode & 0o777,
                0o600,
            )
            self.assertEqual(session_dir.stat().st_mode & 0o777, 0o700)

    def test_update_metadata_preserves_fields(self):
        with tempfile.TemporaryDirectory() as tmp:
            session_dir = Path(tmp) / "session"
            main.write_session_metadata(session_dir, {"ssid": "AP"})
            main.update_session_metadata(
                session_dir,
                {
                    "converted": True,
                    "hashes_pmkid": 1,
                    "hashes_eapol": 2,
                    "converted_output": "capture.hc22000",
                },
            )
            data = main.read_session_metadata(session_dir)
            self.assertEqual(data["ssid"], "AP")
            self.assertTrue(data["converted"])
            self.assertEqual(data["hashes_eapol"], 2)

    def test_update_missing_metadata_does_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            session_dir = Path(tmp) / "session"
            session_dir.mkdir()
            main.update_session_metadata(session_dir, {"converted": True})
            self.assertFalse((session_dir / "metadata.json").exists())

    def test_find_session_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            old_cwd = os.getcwd()
            os.chdir(tmp)
            try:
                session_dir = Path("sessions") / "2026-12-17_AP_AABBCCDDEEFF"
                session_dir.mkdir(parents=True)
                pcap = session_dir / "capture.pcapng"
                pcap.write_bytes(b"x")
                found = main.find_session_dir(pcap)
                self.assertIsNotNone(found)
                self.assertEqual(found.name, session_dir.name)
                other = Path("other") / "capture.pcapng"
                other.parent.mkdir()
                other.write_bytes(b"x")
                self.assertIsNone(main.find_session_dir(other))
            finally:
                os.chdir(old_cwd)


class TestCaptureSessions(unittest.TestCase):
    def test_without_session_keeps_old_behavior(self):
        with tempfile.TemporaryDirectory() as tmp:
            old_cwd = os.getcwd()
            os.chdir(tmp)
            try:
                args = argparse.Namespace(session=False, output=None)
                with mock.patch.object(
                    main, "_cmd_capture_impl", return_value=0
                ) as impl:
                    result = main.cmd_capture(args)
                self.assertEqual(result, 0)
                self.assertEqual(args.output, "capture.pcapng")
                impl.assert_called_once_with(args)
                self.assertFalse((Path(tmp) / "sessions").exists())
            finally:
                os.chdir(old_cwd)

    def test_session_failure_creates_metadata_and_log(self):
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
                    dry_run=False,
                )
                def failing_capture(_args):
                    main.log_info("session log line")
                    raise main.AuditError("boom")

                with mock.patch.object(
                    main, "lookup_bssid_ssid", return_value="My WiFi"
                ), mock.patch.object(
                    main,
                    "_cmd_capture_impl",
                    side_effect=failing_capture,
                ):
                    with self.assertRaises(main.AuditError):
                        main.cmd_capture(args)

                day = datetime.now().strftime("%Y-%m-%d")
                session_dir = (
                    Path(tmp)
                    / "sessions"
                    / f"{day}_My_WiFi_AABBCCDDEEFF"
                )
                self.assertTrue(session_dir.is_dir())
                self.assertEqual(session_dir.stat().st_mode & 0o777, 0o700)
                metadata = main.read_session_metadata(session_dir)
                self.assertFalse(metadata["capture_success"])
                self.assertEqual(metadata["error"], "boom")
                self.assertEqual(metadata["ssid"], "My WiFi")
                self.assertEqual(metadata["bssid"], "aa:bb:cc:dd:ee:ff")
                self.assertEqual(metadata["vendor"], "randomized")
                self.assertEqual(
                    Path(metadata["output_file"]).resolve(),
                    (session_dir / "capture.pcapng").resolve(),
                )
                log_path = session_dir / "capture.log"
                self.assertTrue(log_path.is_file())
                self.assertEqual(log_path.stat().st_mode & 0o777, 0o600)
                self.assertIn(
                    "session log line", log_path.read_text(encoding="utf-8")
                )
            finally:
                os.chdir(old_cwd)

    def test_session_explicit_output_and_reuse(self):
        with tempfile.TemporaryDirectory() as tmp:
            old_cwd = os.getcwd()
            os.chdir(tmp)
            try:
                explicit = Path(tmp) / "elsewhere.pcapng"
                args = argparse.Namespace(
                    session=True,
                    bssid="AA:BB:CC:DD:EE:FF",
                    channel=6,
                    output=str(explicit),
                    interface="wlan0",
                    duration=10,
                    dry_run=False,
                )
                with mock.patch.object(
                    main, "lookup_bssid_ssid", return_value=""
                ), mock.patch.object(
                    main, "_cmd_capture_impl", return_value=0
                ):
                    self.assertEqual(main.cmd_capture(args), 0)
                    self.assertEqual(main.cmd_capture(args), 0)
                day = datetime.now().strftime("%Y-%m-%d")
                session_dir = (
                    Path(tmp)
                    / "sessions"
                    / f"{day}_unknown-ssid_AABBCCDDEEFF"
                )
                self.assertTrue(session_dir.is_dir())
                metadata = main.read_session_metadata(session_dir)
                self.assertTrue(metadata["capture_success"])
                self.assertIsNone(metadata["error"])
                self.assertEqual(metadata["output_file"], str(explicit))
                log_path = session_dir / "capture.log"
                self.assertTrue(log_path.is_file())
            finally:
                os.chdir(old_cwd)


if __name__ == "__main__":
    unittest.main()
