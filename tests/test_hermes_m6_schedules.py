"""Offline checks for the stage-only M6 role and its runtime evidence."""

import ast
import hashlib
import importlib.util
import io
import json
import os
import plistlib
import signal
import sys
import types
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[1]
ROLE = REPO / "roles/site_agents"
TASK = yaml.safe_load((ROLE / "tasks/hermes-m6.yml").read_text())[0]
JOBS = TASK["vars"]["m6_all_jobs"]
BIGMAC = {
    "d57379d219a6": 21600,
    "32b6ee6385da": 3600,
    "55e1cc2744a4": 3600,
    "27f41da1b93a": {"Weekday": 6, "Hour": 3, "Minute": 14},
    "a5a1d18b8389": {"Hour": 9, "Minute": 0},
    "aba7fec8f5f8": {"Hour": 9, "Minute": 0},
    "686a1823ce6d": {"Hour": 5, "Minute": 0},
    "9af9aeff6a7f": 21600,
    "7815f71831f5": 600,
    "9d3c911fc0c5": 1800,
    "b75bca72f1cf": 3600,
    "39d3abfde579": 21600,
}
MAC = {"32b6ee6385da": 3600, "55e1cc2744a4": 3600, "7815f71831f5": 600}


def frozen_host_map():
    parity = ast.parse((REPO / "bin/hermes-migrate-parity").read_text())
    return next(
        ast.literal_eval(node.value)
        for node in parity.body
        if isinstance(node, ast.AnnAssign)
        and isinstance(node.target, ast.Name)
        and node.target.id == "CRON_JOB_CLASSIFICATIONS"
    )


def test_staging_only_default_off():
    defaults = yaml.safe_load((ROLE / "defaults/main.yml").read_text())
    main = yaml.safe_load((ROLE / "tasks/main.yml").read_text())
    entry = next(
        task for task in main
        if task.get("ansible.builtin.include_tasks", {}).get("file") == "hermes-m6.yml"
    )
    assert defaults["site_agents_hermes_m6_stage"] is False
    assert entry["when"] == "site_agents_hermes_m6_stage | bool"
    assert entry["tags"] == ["never", "hermes-m6-stage"]
    modules = {
        key for task in TASK["block"] for key in task if key.startswith("ansible.builtin.")
    }
    assert modules == {"ansible.builtin.assert", "ansible.builtin.file", "ansible.builtin.template"}
    for task in TASK["block"]:
        if "ansible.builtin.template" in task:
            assert task["ansible.builtin.template"]["dest"].startswith("{{ m6_root }}/staged/")


def test_frozen_host_and_exact_cadence():
    frozen = frozen_host_map()
    assert len(JOBS) == len({job["id"] for job in JOBS}) == 12
    for job in JOBS:
        assert job["hosts"] == [h for h in frozen[job["id"]]["execution_hosts"] if h != "vps-hub"]
        assert ("interval" in job) != ("calendar" in job)
        assert job["route"] in ("local", "ops", "reminders")
    for host, expected in (("bigmac", BIGMAC), ("mac", MAC), ("vps-hub", {}), ("dann", {})):
        found = {
            job["id"]: job.get("interval", job.get("calendar"))
            for job in JOBS if host in job["hosts"]
        }
        assert found == expected


@pytest.fixture
def render(tmp_path):
    jinja = pytest.importorskip("jinja2")
    env = jinja.Environment(
        loader=jinja.FileSystemLoader(ROLE / "templates"), undefined=jinja.StrictUndefined,
    )
    env.filters["to_json"] = json.dumps

    def template(name, *, host="bigmac", **extra):
        home = tmp_path / "home"
        vals = {
            "m6_host": host, "m6_host_uids": {"bigmac": os.getuid(), "mac": os.getuid()},
            "m6_home": str(home), "m6_root": str(home / "state"),
            "m6_lib": str(home / "lib"), "m6_site": str(home / "site"), "m6_python": sys.executable,
        }
        jobs = [
            {
                **job,
                "argv": [env.from_string(arg).render(**vals) for arg in job["argv"]],
            }
            for job in JOBS if host in job["hosts"]
        ]
        return env.get_template(name).render(**vals, m6_jobs=jobs, **extra)

    return template


@pytest.mark.parametrize("host", ["bigmac", "mac"])
def test_plists(render, host):
    for job in JOBS:
        if host not in job["hosts"]:
            continue
        data = plistlib.loads(render("hermes-m6-schedule.plist.j2", host=host, item=job).encode())
        assert data["Label"] == f"com.djbclark.hermes-m6.{job['id']}"
        assert data["ProgramArguments"][-2:] == ["--job", job["id"]]
        assert data["ProgramArguments"][1].endswith("/lib/runner.py")
        assert not data["RunAtLoad"] and not data["KeepAlive"]
        assert data["EnvironmentVariables"]["TZ"] == "America/New_York"
        if "interval" in job:
            assert data["StartInterval"] == job["interval"]
            assert "StartCalendarInterval" not in data
        else:
            assert data["StartCalendarInterval"] == job["calendar"]
            assert "StartInterval" not in data


@pytest.fixture
def runner(tmp_path, render):
    module = load_rendered(tmp_path / "m6_runner.py", render("hermes-m6-runner.py.j2"))
    module.LIB.mkdir(parents=True)
    module.ROOT.mkdir(mode=0o700)
    registry = module.HOME / ".hermes/cron/jobs.json"
    registry.parent.mkdir(parents=True)
    registry.write_text(json.dumps({"jobs": [{"id": job, "enabled": False} for job in module.JOBS]}))
    return module


def load_rendered(path, source):
    path.write_text(source)
    spec = importlib.util.spec_from_file_location(path.stem, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def fixture_job(runner, job, body, route="local"):
    script = runner.LIB / "test_job.py"
    script.write_text(body)
    runner.JOBS[job] = ([sys.executable, str(script)], route)
    return {
        "asset_sha256": {str(script): hashlib.sha256(script.read_bytes()).hexdigest()},
        "run_id": "fixture",
        "activated_at_utc": "2026-12-19T03:00:00Z",
    }


def last_record(runner, job):
    record, = (runner.ROOT / "runs" / job).glob("*/execution-record.json")
    return record.parent, json.loads(record.read_text())


@pytest.mark.parametrize("code", [0, 1, 2, 3, 10])
def test_native_exit_and_raw_stdout(runner, code):
    job = "686a1823ce6d"
    activation = fixture_job(runner, job, f"import sys; sys.stdout.buffer.write(b'a\\x00b\\n'); sys.exit({code})")
    assert runner.execute(job, activation) == code
    directory, record = last_record(runner, job)
    assert (directory / "stdout").read_bytes() == b"a\x00b\n"
    assert record["exit_code"] == code
    assert record["stdout_sha256"] == hashlib.sha256(b"a\x00b\n").hexdigest()
    assert record["trigger_evidence"] == "external_scheduler_record_required"


def test_timeout_and_missing_asset_are_not_success(runner):
    job = "686a1823ce6d"
    activation = fixture_job(runner, job, "import time; time.sleep(20)")
    runner.TIMEOUT = 0.1
    assert runner.execute(job, activation) == 125
    _, record = last_record(runner, job)
    assert record["execution_status"] == "timeout"
    assert record["exit_code"] is None and record["signal"] == signal.SIGKILL
    other = "7815f71831f5"
    activation = fixture_job(runner, other, "print('must not run')")
    activation["asset_sha256"].clear()
    assert runner.execute(other, activation) == 125
    _, record = last_record(runner, other)
    assert record["execution_status"] == "preflight_failed"
    assert record["stdout_sha256"] is None


def test_signal_is_recorded_separately(runner):
    job = "7815f71831f5"
    activation = fixture_job(runner, job, "import os, signal; os.kill(os.getpid(), signal.SIGTERM)")
    assert runner.execute(job, activation) == 125
    _, record = last_record(runner, job)
    assert record["signal"] == signal.SIGTERM and record["exit_code"] is None


def test_missing_activation_refuses_main(runner, monkeypatch):
    def refuse():
        raise FileNotFoundError

    monkeypatch.setattr(runner, "approved_activation", refuse)
    monkeypatch.setattr(sys, "argv", ["runner.py", "--job", "9d3c911fc0c5"])
    previous = signal.getsignal(signal.SIGTERM)
    mask = os.umask(0o077)
    try:
        assert runner.main() == 125
    finally:
        os.umask(mask)
        signal.signal(signal.SIGTERM, previous)
    assert not (runner.ROOT / "runs").exists()


def test_active_lock_refuses_second_stats_invocation(runner):
    job = "686a1823ce6d"
    activation = fixture_job(runner, job, "print('must not run')")
    locks = runner.ROOT / "locks"
    locks.mkdir()
    with (locks / "agent-stats").open("w") as lock:
        runner.fcntl.flock(lock, runner.fcntl.LOCK_EX)
        with pytest.raises(BlockingIOError):
            runner.execute(job, activation)
    assert not (runner.ROOT / "runs").exists()


def test_enabled_hermes_job_blocks_replacement(runner):
    job = "686a1823ce6d"
    activation = fixture_job(runner, job, "print('must not run')")
    registry = runner.HOME / ".hermes/cron/jobs.json"
    registry.write_text(json.dumps({"jobs": [{"id": job, "enabled": True}]}))
    assert runner.execute(job, activation) == 125
    directory, record = last_record(runner, job)
    assert not (directory / "stdout").exists()
    assert record["execution_status"] == "preflight_failed"


@pytest.mark.parametrize(("exit_code", "bridge"), [(0, False), (2, True), (3, False)])
def test_shortwave_preserves_collector_status(runner, monkeypatch, exit_code, bridge):
    activation = fixture_job(runner, runner.SHORTWAVE, f"raise SystemExit({exit_code})", "reminders")
    seen = []
    monkeypatch.setattr(runner, "send_alert", lambda *_: b"{}")

    def receive(actual):
        seen.append(actual["run_id"])
        return b'{"generation_id":"fixture"}'

    monkeypatch.setattr(runner, "deliver_shortwave", receive)
    assert runner.execute(runner.SHORTWAVE, activation) == exit_code
    directory, record = last_record(runner, runner.SHORTWAVE)
    assert record["exit_code"] == exit_code
    assert bool(seen) is bridge
    assert (directory / "shortwave-receiver-response.json").exists() is bridge
    assert record["alert_status"] == ("delivered" if exit_code == 2 else "quiet")


def test_shortwave_response_must_match_receiver_readback(runner, monkeypatch):
    package = {"manifest": {"bridge_generated_at_utc": "new", "payload_sha256": "snapshot"}}
    receipt = {
        "run_id": "fixture", "kind": "hermes-shortwave-bridge-delivery",
        "source_collection_status": "baseline_red", "producer": "hermes-shortwave-bridge-receiver",
        "source_host": "bigmac", "target_host": "vps-hub", "bridge_generated_at_utc": "new",
        "payload_sha256": "snapshot", "target_readback_sha256": "snapshot",
        "generation_id": "new-generation", "current_pointer_generation": "new-generation",
    }

    def response(value):
        if value is receipt:
            payload = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
            value = {**value, "receipt_sha256": hashlib.sha256(payload).hexdigest()}
        return types.SimpleNamespace(stdout=json.dumps(value).encode())

    def transport(argv, **kwargs):
        if argv[0] != "/usr/bin/ssh":
            return response(package)
        assert json.loads(kwargs["input"]) == package
        assert "StrictHostKeyChecking=yes" in argv
        return response(receipt)

    monkeypatch.setattr(runner, "verify_asset", lambda *_: None)
    monkeypatch.setattr(runner.subprocess, "run", transport)
    assert json.loads(runner.deliver_shortwave({"run_id": "fixture"}))["generation_id"] == "new-generation"
    receipt["target_readback_sha256"] = "old-snapshot"
    with pytest.raises(ValueError, match="does not match"):
        runner.deliver_shortwave({"run_id": "fixture"})


def test_tcc_permission_failure_cannot_pass(runner, monkeypatch):
    job = "32b6ee6385da"
    activation = fixture_job(runner, job, "print('unexpected')")

    def cannot_read(*_, **_kw):
        raise runner.sqlite3.OperationalError("denied")

    monkeypatch.setattr(runner.sqlite3, "connect", cannot_read)
    assert runner.execute(job, activation) == 125
    _, record = last_record(runner, job)
    assert record["execution_status"] == "preflight_failed"
    assert record["exit_code"] is None


def test_notifier_only_uses_the_selected_destination(render, monkeypatch, tmp_path):
    sender = load_rendered(tmp_path / "m6_notify.py", render("hermes-m6-notify.py.j2"))
    submissions = []

    class Transport:
        def open(self, request, *, timeout):
            data = json.loads(request.data)
            submissions.append(data)
            result = {"message_id": 7, "chat": {"id": 3}, "message_thread_id": 9}
            return io.BytesIO(json.dumps({"ok": True, "result": result}).encode())

    monkeypatch.setattr(sender.urllib.request, "build_opener", lambda *_: Transport())
    mapping = {
        "ops": {"chat_id": 1, "message_thread_id": 2},
        "reminders": {"chat_id": 3, "message_thread_id": 9},
    }
    assert sender.deliver({"route": "reminders", "text": "redacted text"}, mapping, "fixture") == [7]
    assert submissions == [{"chat_id": 3, "message_thread_id": 9, "text": "redacted text"}]
    with pytest.raises(ValueError, match="destination differs"):
        sender.deliver({"route": "ops", "text": "redacted text"}, mapping, "fixture")
    with pytest.raises(KeyError):
        sender.deliver({"route": "ops", "text": "redacted text"}, {}, "fixture")
