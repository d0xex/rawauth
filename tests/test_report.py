import argparse
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import main


def make_session(
    root,
    name,
    metadata=None,
    pcap=5,
    hashes_text=None,
):
    session_dir = Path(root) / name
    session_dir.mkdir(parents=True)
    if metadata is not None:
        main.write_session_metadata(session_dir, metadata)
    if pcap is not None:
        (session_dir / "capture.pcapng").write_bytes(b"x" * pcap)
    if hashes_text is not None:
        (session_dir / "capture.hc22000").write_text(
            hashes_text, encoding="utf-8"
        )
    return session_dir


class TestSessionReport(unittest.TestCase):
    def test_markdown_report_single_session(self):
        with tempfile.TemporaryDirectory() as tmp:
            session = make_session(
                tmp,
                "2026-12-18_My_AP_AABBCCDDEEFF",
                {
                    "timestamp_start": "2026-12-18T01:00:00+00:00",
                    "timestamp_end": "2026-12-18T01:01:00+00:00",
                    "ssid": "My AP",
                    "bssid": "aa:bb:cc:dd:ee:ff",
                    "channel": 6,
                    "vendor": "Example Vendor",
                    "interface": "wlan0",
                    "duration_requested": 60,
                    "output_file": "capture.pcapng",
                    "capture_success": True,
                    "error": None,
                    "converted": True,
                    "hashes_pmkid": 1,
                    "hashes_eapol": 2,
                    "converted_output": "capture.hc22000",
                },
                pcap=12,
                hashes_text="WPA*01*a\nWPA*02*b\nWPA*02*c\n",
            )
            args = argparse.Namespace(
                path=str(session), format="markdown", output=None
            )
            out = io.StringIO()
            with redirect_stdout(out):
                rc = main.cmd_report(args)
            text = out.getvalue()
            self.assertEqual(rc, 0)
            self.assertIn("# rawauth session report", text)
            self.assertIn("Audited points: 1", text)
            self.assertIn("My AP", text)
            self.assertIn("aa:bb:cc:dd:ee:ff", text)
            self.assertIn("Example Vendor", text)
            self.assertIn("Capture: OK", text)
            self.assertIn("PMKID=1", text)
            self.assertIn("EAPOL=2", text)
            self.assertIn("`capture.pcapng` (12 bytes)", text)
            self.assertIn("`capture.hc22000`", text)
            self.assertNotIn("Metadata: missing", text)

    def test_json_report_all_sessions_in_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "sessions"
            root.mkdir()
            make_session(
                root,
                "2026-12-17_First_112233445566",
                {
                    "timestamp_start": "2026-12-17T10:00:00+00:00",
                    "ssid": "First|AP",
                    "bssid": "11:22:33:44:55:66",
                    "capture_success": False,
                    "error": "timeout",
                    "converted": False,
                },
            )
            make_session(
                root,
                "2026-12-18_Second_AABBCCDDEEFF",
                {
                    "timestamp_start": "2026-12-18T10:00:00+00:00",
                    "ssid": "Second",
                    "bssid": "aa:bb:cc:dd:ee:ff",
                    "capture_success": True,
                    "error": None,
                    "converted": False,
                },
                hashes_text="WPA*01*x\nWPA*02*y\n",
            )
            args = argparse.Namespace(
                path=str(root), format="json", output=None
            )
            out = io.StringIO()
            with redirect_stdout(out):
                rc = main.cmd_report(args)
            self.assertEqual(rc, 0)
            data = json.loads(out.getvalue())
            self.assertEqual(data["total_points"], 2)
            self.assertEqual(data["capture_success"], 1)
            self.assertEqual(data["capture_failed"], 1)
            self.assertEqual(data["converted"], 1)
            self.assertEqual(data["total_hashes_pmkid"], 1)
            self.assertEqual(data["total_hashes_eapol"], 1)
            self.assertEqual(data["total_hashes"], 2)
            points = data["points"]
            self.assertEqual([p["ssid"] for p in points], ["First|AP", "Second"])
            self.assertFalse(points[0]["capture_success"])
            self.assertEqual(points[0]["error"], "timeout")
            self.assertTrue(points[1]["converted"])
            self.assertEqual(points[1]["hash_files"][0]["hashes_total"], 2)

    def test_markdown_escapes_table_pipeline(self):
        with tempfile.TemporaryDirectory() as tmp:
            session = make_session(
                tmp,
                "2026-12-18_AP_AABBCCDDEEFF",
                {
                    "ssid": "A|B",
                    "bssid": "aa:bb:cc:dd:ee:ff",
                    "capture_success": True,
                },
            )
            text = main.format_session_report_markdown(
                main.build_session_report(Path(tmp), [session])
            )
            self.assertIn("| A\\|B |", text)

    def test_missing_metadata_parses_directory_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            session = make_session(
                tmp,
                "2026-12-18_Fallback_AP_AABBCCDDEEFF",
                metadata=None,
                hashes_text="WPA*01*x\n",
            )
            args = argparse.Namespace(
                path=str(session), format="json", output=None
            )
            out = io.StringIO()
            with redirect_stdout(out):
                rc = main.cmd_report(args)
            self.assertEqual(rc, 0)
            data = json.loads(out.getvalue())
            point = data["points"][0]
            self.assertEqual(point["ssid"], "Fallback_AP")
            self.assertEqual(point["bssid"], "AA:BB:CC:DD:EE:FF")
            self.assertFalse(point["metadata_present"])
            self.assertEqual(point["hashes_pmkid"], 1)
            self.assertTrue(point["converted"])

    def test_output_file_is_private_and_contains_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            session = make_session(
                tmp,
                "2026-12-18_AP_AABBCCDDEEFF",
                {
                    "ssid": "AP",
                    "bssid": "aa:bb:cc:dd:ee:ff",
                    "capture_success": True,
                },
            )
            output = Path(tmp) / "report.md"
            args = argparse.Namespace(
                path=str(session), format="markdown", output=str(output)
            )
            out = io.StringIO()
            with redirect_stdout(out):
                rc = main.cmd_report(args)
            self.assertEqual(rc, 0)
            self.assertTrue(output.is_file())
            self.assertEqual(output.stat().st_mode & 0o777, 0o600)
            self.assertIn("# rawauth session report", output.read_text(encoding="utf-8"))
            self.assertIn("Report written", out.getvalue())

    def test_missing_path_raises_audit_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            args = argparse.Namespace(
                path=str(Path(tmp) / "does-not-exist"),
                format="markdown",
                output=None,
            )
            with self.assertRaises(main.AuditError):
                main.cmd_report(args)

    def test_report_main_skips_root_and_prerequisites(self):
        with tempfile.TemporaryDirectory() as tmp:
            session = make_session(
                tmp,
                "2026-12-18_AP_AABBCCDDEEFF",
                {
                    "ssid": "AP",
                    "bssid": "aa:bb:cc:dd:ee:ff",
                    "capture_success": True,
                },
            )
            out = io.StringIO()
            with mock.patch.object(main, "require_root") as root, \
                    mock.patch.object(main, "check_prerequisites") as prereq, \
                    redirect_stdout(out):
                rc = main.main(["report", str(session)])
            self.assertEqual(rc, 0)
            root.assert_not_called()
            prereq.assert_not_called()
            self.assertIn("# rawauth session report", out.getvalue())

    def test_parser_accepts_report_options(self):
        args = main.build_parser().parse_args(
            ["report", "sessions/demo", "--format", "json", "-o", "out.json"]
        )
        self.assertEqual(args.command, "report")
        self.assertEqual(args.path, "sessions/demo")
        self.assertEqual(args.format, "json")
        self.assertEqual(args.output, "out.json")
        self.assertIs(args.func, main.cmd_report)

    def test_unrelated_directory_in_sessions_root_is_ignored(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "sessions"
            root.mkdir()
            make_session(
                root,
                "2026-12-18_Real_AP_AABBCCDDEEFF",
                {
                    "ssid": "Real AP",
                    "bssid": "aa:bb:cc:dd:ee:ff",
                    "capture_success": True,
                },
            )
            junk = root / "2026-12-18_Not_A_Session"
            junk.mkdir()
            (junk / "random.txt").write_text("keep out", encoding="utf-8")

            args = argparse.Namespace(
                path=str(root), format="json", output=None
            )
            out = io.StringIO()
            with redirect_stdout(out):
                rc = main.cmd_report(args)
            self.assertEqual(rc, 0)
            data = json.loads(out.getvalue())
            self.assertEqual(data["total_points"], 1)
            self.assertEqual(
                [point["session"] for point in data["points"]],
                ["2026-12-18_Real_AP_AABBCCDDEEFF"],
            )
            self.assertNotIn("2026-12-18_Not_A_Session", out.getvalue())

    def test_fallback_target_with_hex_like_ssid(self):
        self.assertEqual(
            main._fallback_session_target(
                Path("2026-12-18_AP_112233_AABBCCDDEEFF")
            ),
            ("AP_112233", "AA:BB:CC:DD:EE:FF"),
        )
        self.assertEqual(
            main._fallback_session_target(
                Path("2026-12-18_AABBCCDDEEFF_AABBCCDDEEFF")
            ),
            ("AABBCCDDEEFF", "AA:BB:CC:DD:EE:FF"),
        )

    def test_output_in_missing_parent_raises_audit_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            session = make_session(
                tmp,
                "2026-12-18_AP_AABBCCDDEEFF",
                {
                    "ssid": "AP",
                    "bssid": "aa:bb:cc:dd:ee:ff",
                    "capture_success": True,
                },
            )
            output = Path(tmp) / "no-such-dir" / "report.md"
            args = argparse.Namespace(
                path=str(session), format="markdown", output=str(output)
            )
            with self.assertRaises(main.AuditError) as ctx:
                main.cmd_report(args)
            self.assertIn(str(output.parent), str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
