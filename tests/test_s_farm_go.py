from __future__ import annotations

import importlib.util
import subprocess
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

SCRIPT = Path(__file__).resolve().parents[1] / "tools" / "s-farm" / "go.py"


def _load_go_module():
    """Load tools/s-farm/go.py, providing a minimal rapidfuzz stub if absent."""
    spec = importlib.util.spec_from_file_location("s_farm_go", SCRIPT)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    try:
        import rapidfuzz  # noqa: F401
    except ModuleNotFoundError:
        fake_rf = types.ModuleType("rapidfuzz")
        fake_rf.fuzz = types.SimpleNamespace(WRatio=object())
        fake_rf.process = types.SimpleNamespace(extract=lambda *a, **kw: [])
        fake_rf.utils = types.SimpleNamespace(default_process=lambda s: s)
        fake_dist = types.ModuleType("rapidfuzz.distance")
        fake_dist.DamerauLevenshtein = types.SimpleNamespace(distance=lambda a, b: 99)
        with mock.patch.dict(
            sys.modules,
            {
                "rapidfuzz": fake_rf,
                "rapidfuzz.distance": fake_dist,
                spec.name: mod,
            },
        ):
            spec.loader.exec_module(mod)
    else:
        sys.modules[spec.name] = mod
        spec.loader.exec_module(mod)
    return mod


go = _load_go_module()


class SFarmGoTimeoutTests(unittest.TestCase):
    def test_abbreviation_returns_empty_on_fzf_timeout(self) -> None:
        with (
            mock.patch.object(go.shutil, "which", return_value="/usr/bin/fzf"),
            mock.patch.object(
                go.subprocess,
                "run",
                side_effect=subprocess.TimeoutExpired(["fzf"], 15),
            ),
        ):
            self.assertEqual(go.abbreviation("abc", ["alpha-beta-charlie"]), [])

    def test_find_falls_through_to_typo_when_abbreviation_times_out(self) -> None:
        names = ["alpha-beta-charlie", "telegrum-bot"]
        with (
            mock.patch.object(go.shutil, "which", return_value="/usr/bin/fzf"),
            mock.patch.object(
                go.subprocess,
                "run",
                side_effect=subprocess.TimeoutExpired(["fzf"], 15),
            ),
            mock.patch.object(go, "near_miss", return_value=[]),
            mock.patch.object(go, "typo", return_value=["telegrum-bot"]) as typo_mock,
        ):
            result = go.find("tgrb", names)

        self.assertEqual(result, ["telegrum-bot"])
        typo_mock.assert_called_once_with("tgrb", names)


if __name__ == "__main__":
    unittest.main()
