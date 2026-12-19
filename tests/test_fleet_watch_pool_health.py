"""Regression coverage for fleet-watch pool health."""

import importlib.util
import json
import subprocess
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "check_pool_health",
    Path(__file__).resolve().parents[1] / "bin" / "check_pool_health.py",
)
assert spec is not None and spec.loader is not None
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)


def test_missing_account_remains_a_gap_until_it_returns():
    healthy = {
        "available": [
            {"provider": "clinepass", "account": "primary", "pool_id": "cline:pass"}
        ]
    }
    previous = check.survey(healthy)
    current = {}
    check.retain_missing(current, previous, [])
    assert check.degradations(current, previous) == [
        ("clinepass/primary/cline:pass", "missing from the aiuse report")
    ]
    still_missing = {}
    check.retain_missing(still_missing, current, [])
    assert check.degradations(still_missing, current) == []
    recovered = check.survey(healthy)
    check.retain_missing(recovered, still_missing, [])
    assert recovered == previous


def test_expected_account_can_be_missing_on_first_run_and_then_appear():
    current = {}
    check.retain_missing(current, {}, ["clinepass/primary"])
    assert check.degradations(current, {}) == [
        ("clinepass/primary", "missing from the aiuse report")
    ]
    recovered = check.survey(
        {
            "available": [
                {"provider": "clinepass", "account": "primary", "pool_id": "cline:pass"}
            ]
        }
    )
    check.retain_missing(recovered, current, ["clinepass/primary"])
    assert list(recovered) == ["clinepass/primary/cline:pass"]
    assert check.degradations(recovered, current) == []


def test_provider_gaps_cover_required_and_enabled_providers():
    rows = [
        {"provider": "cursor", "enabled": "Enabled", "status": "error"},
        {"provider": "claude", "enabled": "Enabled", "status": "available"},
        {"provider": "pi", "enabled": "Disabled", "status": "unavailable"},
        {"provider": "optional", "enabled": "Disabled", "status": "unavailable"},
    ]
    assert check.provider_gaps(rows, {"pi", "claude-mit"}) == {
        "cursor": "Paseo reports an error",
        "pi": "disabled in Paseo",
        "claude-mit": "missing from Paseo",
    }


def test_quota_reset_low_headroom_and_explicit_exclusion_are_not_setup_faults():
    report = {
        "available": [
            {"provider": "opencode-go", "headroom_percent": 17, "floor_percent": 20}
        ],
        "unavailable": [
            {
                "provider": "clinepass",
                "recovery": "reset",
                "available_at": "2026-12-19T18:51:55Z",
            }
        ],
        "excluded": [{"provider": "claude"}],
    }
    current = check.survey(report)
    assert {row["usable"] for row in current.values()} == {"low", "quota", "excluded"}
    assert check.degradations(current, {}) == []


def test_no_usable_pools_exit_preserves_account_readings(monkeypatch):
    report = {
        "available": [],
        "unavailable": [
            {"provider": "clinepass", "reason": "no_reading", "recovery": "unknown"}
        ],
    }
    monkeypatch.setattr(
        check.subprocess,
        "run",
        lambda *a, **k: subprocess.CompletedProcess(a, 3, json.dumps(report)),
    )
    assert check.read_aiuse() == report
    assert check.degradations(check.survey(report), {}) == [
        ("clinepass/None/None", "no verified quota reading")
    ]


def test_failed_notice_retries_without_losing_new_gaps(monkeypatch, tmp_path):
    monkeypatch.setattr(
        check, "read_aiuse", lambda: {"available": [], "unavailable": []}
    )
    monkeypatch.setattr(check, "read_paseo", lambda: [])
    state = tmp_path / "pool-state.json"
    alerts = []

    def notify(argv, **kwargs):
        alerts.append(argv[1])
        if len(alerts) == 1:
            raise subprocess.CalledProcessError(1, argv)

    monkeypatch.setattr(check.subprocess, "run", notify)
    args = ["--state", str(state), "--expect-provider", "pi"]
    assert check.main([*args, "--check-only"]) == 0
    assert not state.exists()
    assert alerts == []
    assert check.main(args) == 2
    assert not state.exists()
    assert check.main(args) == 0
    assert "paseo/pi: missing from Paseo" in alerts[-1]
    assert check.main(args) == 0
    assert len(alerts) == 2
