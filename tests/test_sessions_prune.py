import argparse
import io
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import main


class FakeStdin(io.StringIO):
    def __init__(self, text="", tty=False):
        super().__init__(text)
        self._tty = tty

    def isatty(self):
        return self._tty


def make_session(root, name, metadata=None, pcap=8, hashes_text=None):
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


def iso_days_ago(days):
    return (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()


def old_name(ssid="Old_AP", bssid="AABBCCDDEEFF", days=60):
    day = (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%d")
    return f"{day}_{ssid}_{bssid}"


def run_main(argv, stdin=None):
    out = io.StringIO()
    err = io.StringIO()
    patches = [
        mock.patch.object(main, "require_root"),
        mock.patch.object(main, "check_prerequisites"),
    ]
    if stdin is not None:
        patches.append(mock.patch.object(main.sys, "stdin", stdin))
    with patches[0], patches[1]:
        if len(patches) == 3:
            with patches[2], redirect_stdout(out), redirect_stderr(err):
                rc = main.main(argv)
        else:
            with redirect_stdout(out), redirect_stderr(err):
                rc = main.main(argv)
    return rc, out.getvalue(), err.getvalue()


class TestSessionsPrune(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name) / "sessions"
        self.root.mkdir()

    def test_prune_without_yes_non_interactive_fails_and_keeps_sessions(self):
        session = make_session(
            self.root,
            old_name(),
            {
                "ssid": "Old AP",
                "bssid": "aa:bb:cc:dd:ee:ff",
                "timestamp_start": iso_days_ago(60),
                "capture_success": True,
            },
        )
        with mock.patch.object(main, "audit_log") as audit:
            rc, out, err = run_main(
                ["sessions", "prune", "--older-than", "30d", str(self.root)],
                stdin=FakeStdin(tty=False),
            )
        self.assertNotEqual(rc, 0)
        self.assertIn(
            "use --yes for non-interactive confirmation", err
        )
        self.assertIn(session.name, out)
        self.assertTrue(session.is_dir())
        audit.assert_not_called()

    def test_prune_dry_run_lists_candidates_without_deleting(self):
        session = make_session(
            self.root,
            old_name(),
            {
                "ssid": "Old AP",
                "bssid": "aa:bb:cc:dd:ee:ff",
                "timestamp_start": iso_days_ago(60),
                "capture_success": True,
            },
        )
        with mock.patch.object(main, "audit_log") as audit:
            rc, out, err = run_main(
                [
                    "sessions",
                    "prune",
                    "--older-than",
                    "30d",
                    "--dry-run",
                    str(self.root),
                ],
                stdin=FakeStdin(tty=False),
            )
        self.assertEqual(rc, 0)
        self.assertIn(session.name, out)
        self.assertIn("Dry run", out)
        self.assertTrue(session.is_dir())
        audit.assert_not_called()

    def test_prune_yes_deletes_only_old_sessions(self):
        old = make_session(
            self.root,
            old_name(),
            {
                "ssid": "Old AP",
                "bssid": "aa:bb:cc:dd:ee:ff",
                "timestamp_start": iso_days_ago(60),
                "capture_success": True,
            },
        )
        fresh = make_session(
            self.root,
            old_name(ssid="Fresh_AP", bssid="112233445566", days=2),
            {
                "ssid": "Fresh AP",
                "bssid": "11:22:33:44:55:66",
                "timestamp_start": iso_days_ago(2),
                "capture_success": True,
            },
        )
        with mock.patch.object(main, "audit_log"):
            rc, out, err = run_main(
                [
                    "sessions",
                    "prune",
                    "--older-than",
                    "30d",
                    "--yes",
                    str(self.root),
                ],
                stdin=FakeStdin(tty=False),
            )
        self.assertEqual(rc, 0, err)
        self.assertFalse(old.exists())
        self.assertTrue(fresh.is_dir())

    def test_prune_never_deletes_junk_directory(self):
        junk = self.root / old_name(ssid="Junk_AP", bssid="DEADBEEF0000")
        junk.mkdir()
        (junk / "notes.txt").write_text("keep", encoding="utf-8")
        old = make_session(
            self.root,
            old_name(),
            {
                "ssid": "Old AP",
                "bssid": "aa:bb:cc:dd:ee:ff",
                "timestamp_start": iso_days_ago(60),
                "capture_success": True,
            },
        )
        with mock.patch.object(main, "audit_log") as audit:
            rc, out, err = run_main(
                [
                    "sessions",
                    "prune",
                    "--older-than",
                    "30d",
                    "--yes",
                    str(self.root),
                ],
                stdin=FakeStdin(tty=False),
            )
        self.assertEqual(rc, 0, err)
        self.assertTrue(junk.is_dir())
        self.assertFalse(old.exists())
        audit.assert_called_once()

    def test_prune_skips_path_that_became_symlink_before_rmtree(self):
        session = make_session(
            self.root,
            old_name(),
            {
                "ssid": "Old AP",
                "bssid": "aa:bb:cc:dd:ee:ff",
                "timestamp_start": iso_days_ago(60),
                "capture_success": True,
            },
        )
        original_is_symlink = Path.is_symlink

        def fake_is_symlink(path_self):
            if str(path_self) == str(session):
                return True
            return original_is_symlink(path_self)

        err = io.StringIO()
        with mock.patch.object(main.Path, "is_symlink", fake_is_symlink), \
                mock.patch.object(main.shutil, "rmtree") as rmtree, \
                mock.patch.object(main, "audit_log") as audit, \
                redirect_stderr(err):
            rc = main.cmd_sessions_prune(
                argparse.Namespace(
                    path=str(self.root),
                    older_than="30d",
                    dry_run=False,
                    yes=True,
                )
            )
        self.assertEqual(rc, 0)
        self.assertTrue(session.is_dir())
        rmtree.assert_not_called()
        audit.assert_not_called()
        self.assertIn("symlink", err.getvalue())

    def test_prune_skips_sessions_with_invalid_or_missing_date(self):
        weird = self.root / "not_a_dated_session"
        weird.mkdir()
        (weird / "capture.pcapng").write_bytes(b"x" * 4)
        (weird / "metadata.json").write_text(
            '{"ssid": "No Date"}', encoding="utf-8"
        )
        bad_date = self.root / "2026-13-99_Bad_Date_AABBCCDDEEFF"
        bad_date.mkdir()
        (bad_date / "capture.pcapng").write_bytes(b"y" * 4)
        (bad_date / "metadata.json").write_text(
            '{"ssid": "Bad", "timestamp_start": "not-a-date"}',
            encoding="utf-8",
        )
        out = io.StringIO()
        err = io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = main.cmd_sessions_prune(
                argparse.Namespace(
                    path=str(self.root),
                    older_than="1d",
                    dry_run=False,
                    yes=True,
                )
            )
        self.assertEqual(rc, 0)
        self.assertTrue(weird.is_dir())
        self.assertTrue(bad_date.is_dir())
        self.assertIn("unparseable or missing date", err.getvalue())

    def test_prune_falls_back_to_directory_name_date(self):
        old = make_session(
            self.root,
            old_name(ssid="NoMeta", bssid="AABBCCDDEEFF", days=90),
            metadata=None,
            pcap=5,
        )
        with mock.patch.object(main, "audit_log") as audit:
            rc = main.cmd_sessions_prune(
                argparse.Namespace(
                    path=str(self.root),
                    older_than="30d",
                    dry_run=False,
                    yes=True,
                )
            )
        self.assertEqual(rc, 0)
        self.assertFalse(old.exists())
        audit.assert_called_once()

    def test_prune_audit_log_fields(self):
        old = make_session(
            self.root,
            old_name(),
            {
                "ssid": "Old AP",
                "bssid": "aa:bb:cc:dd:ee:ff",
                "timestamp_start": iso_days_ago(60),
                "capture_success": True,
            },
        )
        with mock.patch.object(main, "audit_log") as audit:
            rc = main.cmd_sessions_prune(
                argparse.Namespace(
                    path=str(self.root),
                    older_than="30d",
                    dry_run=False,
                    yes=True,
                )
            )
        self.assertEqual(rc, 0)
        audit.assert_called_once()
        args, kwargs = audit.call_args
        self.assertEqual(args[0], "session_prune")
        self.assertEqual(kwargs["session"], old.name)
        self.assertEqual(kwargs["path"], str(old))
        self.assertEqual(kwargs["reason"], "prune")
        self.assertIsInstance(kwargs["age_days"], float)
        self.assertGreater(kwargs["age_days"], 30.0)

    def test_prune_without_yes_accepts_interactive_confirmation(self):
        old = make_session(
            self.root,
            old_name(),
            {
                "ssid": "Old AP",
                "bssid": "aa:bb:cc:dd:ee:ff",
                "timestamp_start": iso_days_ago(60),
                "capture_success": True,
            },
        )
        with mock.patch.object(main, "audit_log"), \
                mock.patch("builtins.input", return_value="yes"):
            rc, out, err = run_main(
                ["sessions", "prune", "--older-than", "30d", str(self.root)],
                stdin=FakeStdin(tty=True),
            )
        self.assertEqual(rc, 0, err)
        self.assertFalse(old.exists())

    def test_invalid_older_than_format_rejected(self):
        for value in ("30", "30h", "30w", "abc", "0d"):
            with self.assertRaises(argparse.ArgumentTypeError):
                main.parse_older_than(value)

    def test_sessions_command_skips_root_and_prerequisites(self):
        make_session(
            self.root,
            "2026-12-18_AP_AABBCCDDEEFF",
            {
                "ssid": "AP",
                "bssid": "aa:bb:cc:dd:ee:ff",
                "timestamp_start": iso_days_ago(1),
                "capture_success": True,
            },
        )
        out = io.StringIO()
        with mock.patch.object(main, "require_root") as root_mock, \
                mock.patch.object(main, "check_prerequisites") as prereq, \
                redirect_stdout(out):
            rc = main.main(["sessions", "list", str(self.root)])
        self.assertEqual(rc, 0)
        root_mock.assert_not_called()
        prereq.assert_not_called()
        self.assertIn("AP", out.getvalue())

    def test_sessions_list_shows_data_without_deleting(self):
        session = make_session(
            self.root,
            "2026-12-18_My_AP_AABBCCDDEEFF",
            {
                "ssid": "My AP",
                "bssid": "aa:bb:cc:dd:ee:ff",
                "timestamp_start": iso_days_ago(1),
                "capture_success": True,
            },
            pcap=16,
            hashes_text="WPA*01*a\n",
        )
        nested = session / "nested"
        nested.mkdir()
        (nested / "extra.bin").write_bytes(b"z" * 32)
        rc, out, err = run_main(
            ["sessions", "list", str(self.root)],
            stdin=FakeStdin(tty=False),
        )
        self.assertEqual(rc, 0, err)
        self.assertIn(session.name, out)
        self.assertIn("My AP", out)
        self.assertIn("aa:bb:cc:dd:ee:ff", out)
        self.assertIn("OK", out)
        self.assertIn("SIZE", out)
        self.assertIn("AGE(d)", out)
        self.assertTrue(session.is_dir())
        self.assertTrue(nested.is_dir())


if __name__ == "__main__":
    unittest.main()
