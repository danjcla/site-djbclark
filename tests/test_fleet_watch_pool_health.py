"""Regression coverage for fleet-watch pool health."""

import importlib.util
import json
import subprocess
from pathlib import Path

import pytest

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
        check, "read_aiuse", lambda _host: {"available": [], "unavailable": []}
    )
    monkeypatch.setattr(check, "read_paseo", lambda _host: [])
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


def test_ssh_check_uses_verified_transport_and_check_only_is_read_only(
    monkeypatch, tmp_path, capsys
):
    monkeypatch.setattr(check, "STATE_DEFAULT", str(tmp_path / "pool-health.json"))
    calls = []

    def run(argv, **kwargs):
        calls.append(argv)
        if argv[-1].endswith("exec aiuse --available --json"):
            data = {
                "available": [],
                "unavailable": [{"provider": "claude", "recovery": "unknown"}],
            }
            return subprocess.CompletedProcess(argv, 3, json.dumps(data))
        assert argv[-1].endswith("exec paseo provider ls --json")
        catalog = [
            {"provider": "claude", "enabled": "Enabled", "status": "unavailable"}
        ]
        return subprocess.CompletedProcess(argv, 0, json.dumps(catalog))

    monkeypatch.setattr(check.subprocess, "run", run)
    assert check.main(["--ssh-host", "remote-agent", "--check-only", "--json"]) == 0
    assert len(calls) == 2
    for argv in calls:
        assert argv[0] == "ssh"
        assert "BatchMode=yes" in argv
        assert "StrictHostKeyChecking=yes" in argv
        assert "ForwardAgent=no" in argv
        assert "ClearAllForwardings=yes" in argv
        assert argv[-3:-1] == ["--", "remote-agent"]
    body = json.loads(capsys.readouterr().out)
    assert body["ssh_host"] == "remote-agent"
    assert body["pool_gaps"] == {"claude/None/None": "unknown"}
    assert body["provider_gaps"] == {"claude": "Paseo reports unavailable"}
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("alias", ["-invalid", "a/b", "account@host"])
def test_ssh_target_must_be_an_alias(alias):
    with pytest.raises(SystemExit) as result:
        check.main([f"--ssh-host={alias}"])
    assert result.value.code == 2


def test_remote_source_failures_alert_once_per_target_and_rearm(monkeypatch, tmp_path):
    monkeypatch.setattr(check, "STATE_DEFAULT", str(tmp_path / "pool-health.json"))
    offline = {"remote-a", "remote-b"}
    alerts = []

    def run(argv, **kwargs):
        if argv[0] == "hermes-ping":
            alerts.append(argv[1])
            return subprocess.CompletedProcess(argv, 0)
        assert argv[0] == "ssh"
        host = argv[-2]
        if host in offline:
            if kwargs["check"]:
                raise subprocess.CalledProcessError(255, argv)
            return subprocess.CompletedProcess(argv, 255, "", "remote-only details")
        data = {"available": [], "unavailable": []} if "exec aiuse" in argv[-1] else []
        return subprocess.CompletedProcess(argv, 0, json.dumps(data))

    monkeypatch.setattr(check.subprocess, "run", run)
    first = ["--ssh-host", "remote-a"]
    second = ["--ssh-host", "remote-b"]
    assert check.main(first) == 2
    assert check.main(first) == 2
    assert check.main(second) == 2
    assert [a.split(":", 1)[0] for a in alerts] == [
        "pool-health on remote-a",
        "pool-health on remote-b",
    ]
    assert all(
        "source: SSH could not read aiuse" in a and "remote-only details" not in a
        for a in alerts
    )
    assert (tmp_path / "pool-health-ssh-remote-a.json").exists()
    assert (tmp_path / "pool-health-ssh-remote-b.json").exists()
    assert not (tmp_path / "pool-health.json").exists()

    offline.remove("remote-a")
    assert check.main(first) == 0
    offline.add("remote-a")
    assert check.main(first) == 2
    assert len(alerts) == 3


def test_stale_empty_remote_snapshot_preserves_last_good_pools(
    monkeypatch, tmp_path, capsys
):
    state = tmp_path / "pool-state.json"
    previous = check.survey(
        {
            "available": [
                {"provider": "claude", "account": "default", "pool_id": "claude"}
            ]
        }
    )
    state.write_text(json.dumps({"pools": previous}), encoding="utf-8")
    stale = {
        "available": [],
        "unavailable": [],
        "fresh": False,
        "age_seconds": 2084.3,
        "stale_pools": [],
    }
    monkeypatch.setattr(check, "read_aiuse", lambda _host: stale)
    monkeypatch.setattr(check, "read_paseo", lambda _host: [])
    monkeypatch.setattr(
        check.subprocess,
        "run",
        lambda argv, **_: subprocess.CompletedProcess(argv, 0),
    )

    assert (
        check.main(["--ssh-host", "remote-agent", "--state", str(state), "--json"]) == 2
    )
    body = json.loads(capsys.readouterr().out)
    assert body["errors"] == ["remote aiuse quota snapshot is stale"]
    assert body["aiuse_age_seconds"] == 2084.3
    assert body["summary"] == "quota readiness unknown"
    assert json.loads(state.read_text(encoding="utf-8"))["pools"] == previous
