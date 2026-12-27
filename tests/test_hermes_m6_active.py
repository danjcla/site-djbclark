"""Offline tests for the active reboot-safe M6 schedules and hermes-mac-bridge."""

import ast
import fcntl
import hashlib
import importlib.machinery
import importlib.util
import json
import os
import plistlib
import signal
import subprocess
import sys
import time
from pathlib import Path

import jinja2
import yaml

REPO = Path(__file__).resolve().parents[1]
ROLE = REPO / "roles/site_agents"
TASK = yaml.safe_load((ROLE / "tasks/hermes-m6-active.yml").read_text())[0]
JOBS = TASK["vars"]["m6_active_all_jobs"]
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


def make_env():
    env = jinja2.Environment(
        loader=jinja2.FileSystemLoader(ROLE / "templates"),
        undefined=jinja2.StrictUndefined,
    )
    env.filters["to_json"] = json.dumps
    return env


def render_runner(tmp_path: Path, jobs: list[dict], module_name: str):
    env = make_env()
    tpl = env.get_template("hermes-m6-active-runner.py.j2")
    runner_src = tpl.render(
        m6_host="mac",
        m6_home=str(tmp_path / "home"),
        m6_active_root=str(tmp_path / "state"),
        m6_site=str(tmp_path / "site"),
        m6_python=sys.executable,
        m6_active_jobs=jobs,
    )
    runner_path = tmp_path / "runner.py"
    runner_path.write_text(runner_src, encoding="utf-8")
    (tmp_path / "home").mkdir(exist_ok=True)
    loader = importlib.machinery.SourceFileLoader(module_name, str(runner_path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return runner_src, runner_path, mod


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


def test_active_m6_host_filter_and_cadences():
    frozen = frozen_host_map()
    assert len(JOBS) == len({j["id"] for j in JOBS}) == 11
    assert "9d3c911fc0c5" not in {j["id"] for j in JOBS}
    assert "9d3c911fc0c5" in TASK["vars"]["m6_retired_jobs"]
    defaults_text = (ROLE / "defaults/main.yml").read_text(encoding="utf-8")
    assert "site_agents_hermes_m6_shortwave_run_id" not in defaults_text
    for job in JOBS:
        assert job["hosts"] == [h for h in frozen[job["id"]]["execution_hosts"] if h != "vps-hub"]
        assert ("interval" in job) != ("calendar" in job)
        assert "hermes-decl-36787e6b" not in json.dumps(job)
        assert "hermes-migration-rollout" not in json.dumps(job)
    for host, expected in (("bigmac", BIGMAC), ("mac", MAC), ("vps-hub", {})):
        found = {j["id"]: j.get("interval", j.get("calendar")) for j in JOBS if host in j["hosts"]}
        assert found == expected


def test_active_m6_plist_renders_valid_xml():
    env = make_env()
    tpl = env.get_template("hermes-m6-active-schedule.plist.j2")
    for job in JOBS:
        rendered = tpl.render(
            item=job,
            m6_python="/opt/homebrew/bin/python3",
            m6_active_runner="/Users/djbclark/.local/state/hermes-m6-active/runner.py",
            m6_active_root="/Users/djbclark/.local/state/hermes-m6-active",
            m6_home="/Users/djbclark",
        )
        pl = plistlib.loads(rendered.encode("utf-8"))
        assert pl["Label"] == f"com.djbclark.hermes-m6.{job['id']}"
        assert pl["ProgramArguments"] == [
            "/opt/homebrew/bin/python3",
            "/Users/djbclark/.local/state/hermes-m6-active/runner.py",
            "--job",
            job["id"],
        ]
        if "interval" in job:
            assert pl["StartInterval"] == job["interval"]
        else:
            assert pl["StartCalendarInterval"] == job["calendar"]


def test_active_m6_runner_writes_stdout_and_execution_record(tmp_path):
    job_id = "7815f71831f5"
    runner_src, _, mod = render_runner(
        tmp_path,
        [
            {
                "id": job_id,
                "route": "local",
                "argv": [sys.executable, "-c", "print('hello-m6')"],
            }
        ],
        "m6_active_runner_test",
    )
    assert "sysctl" not in runner_src
    assert "activation.json" not in runner_src
    assert "hermes-decl-36787e6b" not in runner_src
    assert "deliver_shortwave" not in runner_src
    assert "shortwave-vps-bridge" not in runner_src
    assert "SHORTWAVE_RUN_ID" not in runner_src
    rc = mod.execute_job(job_id)
    assert rc == 0
    latest = tmp_path / "state" / "runs" / job_id / "latest"
    assert latest.is_symlink()
    rec = json.loads((latest / "execution-record.json").read_text(encoding="utf-8"))
    out_bytes = (latest / "stdout").read_bytes()
    assert out_bytes == b"hello-m6\n"
    assert rec["exit_code"] == 0
    assert rec["host"] == "mac"
    assert rec["job_id"] == job_id
    assert rec["stdout_sha256"] == hashlib.sha256(out_bytes).hexdigest()
    assert rec["transport_error"] is False


def _write_pid_and_sleep_code(pid_file: Path) -> str:
    tmp_file = pid_file.with_suffix(".pid.tmp")
    return (
        f"import os, pathlib, time; "
        f"tmp = pathlib.Path({str(tmp_file)!r}); "
        f"tmp.write_text(str(os.getpid()), encoding='utf-8'); "
        f"tmp.replace({str(pid_file)!r}); "
        f"time.sleep(30)"
    )


def test_active_m6_runner_timeout_kills_child_and_records_timeout(tmp_path, monkeypatch):
    job_id = "7815f71831f5"
    pid_file = tmp_path / "child.pid"
    child_code = _write_pid_and_sleep_code(pid_file)
    _, _, mod = render_runner(
        tmp_path,
        [{"id": job_id, "route": "local", "argv": [sys.executable, "-c", child_code]}],
        "m6_active_runner_timeout_test",
    )
    monkeypatch.setattr(mod, "TIMEOUT", 0.2)

    rc = mod.execute_job(job_id)

    assert rc == 125
    latest = tmp_path / "state" / "runs" / job_id / "latest"
    rec = json.loads((latest / "execution-record.json").read_text(encoding="utf-8"))
    assert rec["execution_status"] == "timeout"
    assert rec["exit_code"] is None
    assert rec["signal"] == int(signal.SIGKILL)
    assert rec["transport_error"] is False
    if pid_file.is_file():
        assert not _pid_alive(int(pid_file.read_text(encoding="utf-8")))


def test_active_m6_runner_sigterm_stops_child_and_records_interrupted(tmp_path):
    job_id = "7815f71831f5"
    pid_file = tmp_path / "sigterm-child.pid"
    child_code = _write_pid_and_sleep_code(pid_file)
    _, runner_path, _ = render_runner(
        tmp_path,
        [{"id": job_id, "route": "local", "argv": [sys.executable, "-c", child_code]}],
        "m6_active_runner_sigterm_test",
    )

    proc = subprocess.Popen(
        [sys.executable, str(runner_path), "--job", job_id],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        deadline = time.monotonic() + 5.0
        while not pid_file.is_file() and time.monotonic() < deadline:
            assert proc.poll() is None
            time.sleep(0.02)
        assert pid_file.is_file(), "child process did not start before deadline"
        child_pid = int(pid_file.read_text(encoding="utf-8"))

        proc.send_signal(signal.SIGTERM)
        rc = proc.wait(timeout=5)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)

    assert rc == 125
    assert not _pid_alive(child_pid)
    latest = tmp_path / "state" / "runs" / job_id / "latest"
    rec = json.loads((latest / "execution-record.json").read_text(encoding="utf-8"))
    assert rec["execution_status"] == "interrupted"
    assert rec["exit_code"] is None
    assert rec["signal"] == int(signal.SIGKILL)
    assert rec["transport_error"] is False


def test_active_m6_runner_flock_blocking_io_skips_without_running(tmp_path, capsys):
    job_id = "7815f71831f5"
    stats_job_id = "686a1823ce6d"
    marker = tmp_path / "should-not-exist"
    child_code = f"import pathlib; pathlib.Path({str(marker)!r}).write_text('ran', encoding='utf-8')"
    _, _, mod = render_runner(
        tmp_path,
        [
            {"id": job_id, "route": "local", "argv": [sys.executable, "-c", child_code]},
            {"id": stats_job_id, "route": "local", "argv": [sys.executable, "-c", child_code]},
        ],
        "m6_active_runner_flock_test",
    )
    locks_dir = tmp_path / "state" / "locks"
    locks_dir.mkdir(parents=True, exist_ok=True)

    for target_job, lock_name in ((job_id, job_id), (stats_job_id, "agent-stats")):
        lock_path = locks_dir / lock_name
        with lock_path.open("w", encoding="utf-8") as held:
            fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
            try:
                rc = mod.execute_job(target_job)
            finally:
                fcntl.flock(held, fcntl.LOCK_UN)
        assert rc == 0
        captured = capsys.readouterr()
        assert f"hermes-m6-active: job {target_job} already running; skipped" in captured.err
        assert not (tmp_path / "state" / "runs" / target_job).exists()

    assert not marker.exists()


def test_hermes_mac_bridge_plist_renders_valid_xml():
    env = make_env()
    tpl = env.get_template("hermes-mac-bridge.plist.j2")
    rendered = tpl.render(
        site_agents_hermes_mac_bridge_label="com.djbclark.hermes-mac-bridge",
        site_agents_hermes_mac_bridge_port=6806,
        site_agents_hermes_mac_bridge_remote_host="vps-hub",
        site_agents_home="/Users/djbclark",
    )
    pl = plistlib.loads(rendered.encode("utf-8"))
    assert pl["Label"] == "com.djbclark.hermes-mac-bridge"
    assert pl["KeepAlive"] is True
    assert pl["RunAtLoad"] is True
    assert "127.0.0.1:6806:127.0.0.1:6806" in pl["ProgramArguments"]
    assert pl["ProgramArguments"][-1] == "vps-hub"


def test_active_m6_runner_update_does_not_kickstart_timers():
    load_task = next(
        t for t in TASK["block"] if t.get("name") == "Load active M6 LaunchAgents"
    )
    assert "_agent_script" not in load_task.get("vars", {})
