"""Focused regression tests for bin/agent_stats.py (B023 closure fix & subprocess guards)."""

from __future__ import annotations

import importlib.util
import subprocess
from pathlib import Path
from types import SimpleNamespace

REPO = Path(__file__).resolve().parents[1]


def _load_agent_stats():
    spec = importlib.util.spec_from_file_location(
        "agent_stats", REPO / "bin" / "agent_stats.py"
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_read_cron_parses_multiple_blocks_independently(monkeypatch):
    mod = _load_agent_stats()
    sample_out = (
        "Scheduled jobs:\n"
        "  aaaa1111bbbb [enabled]\n"
        "    Name: alpha-check\n"
        "    Mode: no-agent\n"
        "    Model: \n"
        "    Schedule: 0 * * * *\n"
        "\n"
        "  cccc2222dddd [enabled]\n"
        "    Name: beta-digest\n"
        "    Mode: agent\n"
        "    Model: model-a\n"
        "    Schedule: 30 6 * * *\n"
        "\n"
        "  eeee3333ffff [enabled]\n"
        "    Mode: no-agent\n"
        "    Schedule: 0 0 * * *\n"
    )
    seen_kwargs: list[dict] = []

    def fake_run(cmd, **kwargs):
        seen_kwargs.append({"cmd": cmd, **kwargs})
        return SimpleNamespace(returncode=0, stdout=sample_out, stderr="")

    monkeypatch.setattr(mod.subprocess, "run", fake_run)
    rows = mod.read_cron()

    assert rows == [
        ("alpha-check", "no-agent", "default", "0 * * * *", 0),
        ("beta-digest", "agent", "model-a", "30 6 * * *", 1),
    ]
    assert len(seen_kwargs) == 1
    assert seen_kwargs[0]["check"] is False
    assert seen_kwargs[0]["timeout"] == 120


def test_read_cron_returns_empty_on_subprocess_error(monkeypatch):
    mod = _load_agent_stats()

    def fake_run(*_args, **_kwargs):
        raise subprocess.TimeoutExpired(cmd=["hermes", "cron", "list"], timeout=120)

    monkeypatch.setattr(mod.subprocess, "run", fake_run)
    assert mod.read_cron() == []
