from __future__ import annotations

import argparse
import ctypes
import importlib.util
import io
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

SCRIPT = (
    Path(__file__).resolve().parents[1]
    / "macos"
    / "neofinder"
    / "neofinder-stub-export.py"
)


def _load_neofinder():
    spec = importlib.util.spec_from_file_location("neofinder_stub_export", SCRIPT)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    if sys.platform != "darwin":
        with mock.patch.object(ctypes, "CDLL", return_value=mock.MagicMock()):
            spec.loader.exec_module(mod)
    else:
        spec.loader.exec_module(mod)
    return mod


nfx = _load_neofinder()


class NeofinderRunningTimeoutTests(unittest.TestCase):
    def test_neofinder_running_timeout_fails_closed_and_logs(self) -> None:
        err = io.StringIO()
        with (
            mock.patch.object(
                nfx.subprocess,
                "run",
                side_effect=subprocess.TimeoutExpired(
                    ["pgrep", "-xq", "NeoFinder"], 10
                ),
            ),
            redirect_stderr(err),
        ):
            running = nfx.neofinder_running()

        self.assertFalse(running)
        self.assertIn("pgrep failed", err.getvalue())

    def test_cmd_stub_dates_does_not_abort_when_pgrep_times_out(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            out = io.StringIO()
            err = io.StringIO()
            args = argparse.Namespace(path=tmp_str, dry_run=False, deadline=None)
            with (
                mock.patch.object(
                    nfx.subprocess,
                    "run",
                    side_effect=subprocess.TimeoutExpired(
                        ["pgrep", "-xq", "NeoFinder"], 10
                    ),
                ),
                mock.patch.object(nfx, "osa") as osa,
                redirect_stdout(out),
                redirect_stderr(err),
            ):
                rc = nfx.cmd_stub_dates(args)

        self.assertEqual(rc, 0)
        osa.assert_not_called()
        self.assertIn("not running", out.getvalue())
        self.assertIn("pgrep failed", err.getvalue())


if __name__ == "__main__":
    unittest.main()
