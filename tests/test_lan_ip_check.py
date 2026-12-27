from __future__ import annotations

import importlib.machinery
import importlib.util
import io
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

SCRIPT = Path(__file__).resolve().parents[1] / "bin" / "lan-ip-check"


def _load_module():
    loader = importlib.machinery.SourceFileLoader("lan_ip_check", str(SCRIPT))
    spec = importlib.util.spec_from_loader("lan_ip_check", loader)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    loader.exec_module(mod)
    return mod


lan = _load_module()


class LanIpCheckTimeoutTests(unittest.TestCase):
    def test_notify_catches_timeout_without_marking_pinged(self) -> None:
        state: dict = {"last_pinged": ""}
        err = io.StringIO()
        with (
            mock.patch.object(
                lan.subprocess,
                "run",
                side_effect=subprocess.TimeoutExpired(["hermes-ping", "msg"], 60),
            ),
            redirect_stderr(err),
        ):
            lan.notify(
                ["phone1: phone has 192.0.2.20, inventory says 192.0.2.10"],
                state,
                False,
            )

        self.assertEqual(state["last_pinged"], "")
        self.assertIn("hermes-ping failed", err.getvalue())

    def test_main_saves_state_when_notify_times_out(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            inv = tmp / "phones.yml"
            inv.write_text(
                "all:\n"
                "  hosts:\n"
                "    phone1:\n"
                "      ansible_host: 198.51.100.1\n"
                "      device_lan_ip: 192.0.2.10\n",
                encoding="utf-8",
            )
            state_path = tmp / "state.json"
            out = io.StringIO()
            err = io.StringIO()

            def fake_run(cmd, **_kwargs):
                if cmd[0] == "adb":
                    return mock.MagicMock(
                        returncode=0,
                        stdout=(
                            'mWifiInfo SSID: "test-wifi", BSSID: 02:00:00:00:00:ff, '
                            "MAC: 02:00:00:00:00:01, IP: /192.0.2.20\n"
                        ),
                    )
                if cmd[0] == "hermes-ping":
                    raise subprocess.TimeoutExpired(cmd, 60)
                raise AssertionError(f"unexpected command: {cmd}")

            with (
                mock.patch.object(lan, "STATE", str(state_path)),
                mock.patch.object(lan.subprocess, "run", side_effect=fake_run),
                redirect_stdout(out),
                redirect_stderr(err),
            ):
                rc = lan.main(["--inventory", str(inv), "--notify"])

            self.assertEqual(rc, 1)
            self.assertTrue(
                state_path.exists(), "state must still be saved after notify timeout"
            )
            saved = json.loads(state_path.read_text(encoding="utf-8"))
            self.assertEqual(saved["hosts"]["phone1"]["ip"], "192.0.2.20")
            self.assertEqual(saved["hosts"]["phone1"]["mac"], "02:00:00:00:00:01")
            self.assertEqual(saved.get("last_pinged", ""), "")
            self.assertIn("hermes-ping failed", err.getvalue())


if __name__ == "__main__":
    unittest.main()
