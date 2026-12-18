import argparse
import io
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import main


class TestAdapterCompatibilityCheck(unittest.TestCase):
    def test_known_good_driver_passes(self):
        info = {
            "iface": "wlan0",
            "model": "MediaTek MT7612U",
            "driver": "mt76x2u",
            "bus": "USB",
            "ids": "",
        }
        with mock.patch.object(main, "get_adapter_info", return_value=info), \
                mock.patch.object(main, "log_ok") as log_ok, \
                mock.patch.object(main, "log_warn") as log_warn:
            main.check_adapter_compatibility("wlan0")
        log_ok.assert_called_once()
        log_warn.assert_not_called()

    def test_known_bad_driver_raises_without_force(self):
        info = {
            "iface": "wlan0",
            "model": "Intel Wireless-AC 9560",
            "driver": "iwlwifi",
            "bus": "PCI",
            "ids": "",
        }
        with mock.patch.object(main, "get_adapter_info", return_value=info):
            with self.assertRaises(main.AuditError) as ctx:
                main.check_adapter_compatibility("wlan0")
        message = str(ctx.exception)
        self.assertIn("iwlwifi", message)
        self.assertIn("Intel Wireless-AC 9560", message)
        self.assertIn("README.md", message)

    def test_known_bad_driver_with_force_warns_and_continues(self):
        info = {
            "iface": "wlan0",
            "model": "Intel Wireless-AC 9560",
            "driver": "iwlwifi",
            "bus": "PCI",
            "ids": "",
        }
        args = argparse.Namespace(
            session=False,
            interface="wlan0",
            output="capture.pcapng",
            dry_run=False,
            force=True,
            skip_adapter_check=False,
        )
        with mock.patch.object(main, "get_adapter_info", return_value=info), \
                mock.patch.object(main, "log_warn") as log_warn, \
                mock.patch.object(main, "_cmd_capture_impl", return_value=0) as impl:
            rc = main.cmd_capture(args)
        self.assertEqual(rc, 0)
        impl.assert_called_once_with(args)
        warned = " ".join(str(call.args[0]) for call in log_warn.call_args_list)
        self.assertIn("proceeding despite incompatible adapter due to --force", warned)

    def test_unknown_driver_warns_but_does_not_raise(self):
        info = {
            "iface": "wlan0",
            "model": "Exotic USB Adapter",
            "driver": "rtw_8821cu_fake",
            "bus": "USB",
            "ids": "",
        }
        with mock.patch.object(main, "get_adapter_info", return_value=info), \
                mock.patch.object(main, "log_warn") as log_warn, \
                mock.patch.object(main, "log_ok") as log_ok:
            main.check_adapter_compatibility("wlan0")
        log_warn.assert_called_once()
        message = str(log_warn.call_args.args[0])
        self.assertIn("rtw_8821cu_fake", message)
        self.assertIn("not in the list of verified adapters", message)
        log_ok.assert_not_called()

    def test_skip_adapter_check_does_not_call_adapter_functions(self):
        args = argparse.Namespace(
            session=False,
            interface="wlan0",
            output="capture.pcapng",
            dry_run=False,
            force=False,
            skip_adapter_check=True,
        )
        with mock.patch.object(main, "get_adapter_info") as adapter_info, \
                mock.patch.object(
                    main, "check_adapter_compatibility"
                ) as check, \
                mock.patch.object(main, "_cmd_capture_impl", return_value=0):
            rc = main.cmd_capture(args)
        self.assertEqual(rc, 0)
        adapter_info.assert_not_called()
        check.assert_not_called()

    def test_capture_known_bad_driver_aborts_before_hcxdumptool(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "capture.pcapng"
            args = argparse.Namespace(
                session=False,
                interface="wlan0",
                bssid=None,
                channel=None,
                output=str(output),
                duration=1,
                dry_run=False,
                random_mac=False,
                use_cached_channel=False,
                force=False,
                skip_adapter_check=False,
            )
            info = {
                "iface": "wlan0",
                "model": "Intel Wireless-AC 9560",
                "driver": "iwlwifi",
                "bus": "PCI",
                "ids": "",
            }
            with mock.patch.object(main, "get_adapter_info", return_value=info), \
                    mock.patch.object(
                        main, "stop_network_services"
                    ) as stop_services, \
                    mock.patch.object(
                        main, "get_hcxdumptool_capabilities"
                    ) as caps, \
                    mock.patch.object(main.subprocess, "Popen") as popen:
                with self.assertRaises(main.AuditError) as ctx:
                    main.cmd_capture(args)
            self.assertIn("iwlwifi", str(ctx.exception))
            stop_services.assert_not_called()
            caps.assert_not_called()
            popen.assert_not_called()

    def test_dry_run_still_checks_and_raises_for_known_bad_driver(self):
        args = argparse.Namespace(
            session=False,
            interface="wlan0",
            output="capture.pcapng",
            dry_run=True,
            force=False,
            skip_adapter_check=False,
        )
        info = {
            "iface": "wlan0",
            "model": "Intel Wireless-AC 9560",
            "driver": "iwlwifi",
            "bus": "PCI",
            "ids": "",
        }
        with mock.patch.object(main, "get_adapter_info", return_value=info):
            with self.assertRaises(main.AuditError):
                main.cmd_capture(args)

    def test_impl_path_checks_auto_selected_interface(self):
        args = argparse.Namespace(
            session=False,
            interface=None,
            bssid=None,
            channel=None,
            output="capture.pcapng",
            duration=1,
            dry_run=True,
            random_mac=False,
            use_cached_channel=False,
            force=False,
            skip_adapter_check=False,
        )
        info = {
            "iface": "wlan0",
            "model": "MediaTek MT7612U",
            "driver": "mt76x2u",
            "bus": "USB",
            "ids": "",
        }
        out = io.StringIO()
        err = io.StringIO()
        with mock.patch.object(main, "pick_interface", return_value="wlan0"), \
                mock.patch.object(
                    main, "is_wireless_interface", return_value=True
                ), \
                mock.patch.object(main, "get_adapter_info", return_value=info), \
                mock.patch.object(main.shutil, "which", return_value=None), \
                mock.patch.object(
                    main, "get_hcxdumptool_capabilities", return_value=(7, "--bpf")
                ), \
                mock.patch.dict(main.TOOL_PATHS, {"hcxdumptool": "/bin/true"}), \
                redirect_stdout(out), redirect_stderr(err):
            rc = main._cmd_capture_impl(args)
        self.assertEqual(rc, 0)
        self.assertIn("verified compatibility list", out.getvalue())


if __name__ == "__main__":
    unittest.main()
