"""bin/bgrun's deadline records (2026-11-02): the run record exists only for a run that started, and both carry a --holder.

A gate-refused bg must leave no `bg-run-*` record (the sweep would otherwise announce "expired, recover" for work that never ran);
a started run registers `bg-run-PID-T` from its detached watcher with `--holder` = the watcher's pid, never bg's own. The real
`deadline` is replaced by a stand-in that appends its argv to a log; DEADLINE_STATE_DIR points at a temp dir so nothing can reach
the live ~/.local/state/deadlines. A throwaway HOME holds a stub load-watch (bg takes it from $HOME/src/djbclark-ade/bin) and a
BASH_ENV file makes `sleep` cost 0.2 s at most.
"""

import errno
import os
import select
import shlex
import shutil
import signal
import subprocess
import time
from pathlib import Path

import pytest

BG = Path(__file__).resolve().parent.parent / "bin" / "bgrun"

LOAD_WATCH = """#!/usr/bin/env bash
case "$1" in
  ci) printf 'local\\t\\t\\n' ;;
  admit) exit {admit_rc} ;;
esac
exit 0
"""

STAND_IN = """#!/usr/bin/env bash
{capabilities}
printf '%s\\n' "$*" >> {log}
exit 0
"""


def setup(tmp_path, admit_rc, *, supports_holder=True):
    home, work, state = tmp_path / "home", tmp_path / "work", tmp_path / "dlstate"
    lw = home / "src" / "djbclark-ade" / "bin" / "load-watch"
    for d in (lw.parent, work, state):
        d.mkdir(parents=True)
    lw.write_text(LOAD_WATCH.format(admit_rc=admit_rc))
    lw.chmod(0o755)
    log = tmp_path / "deadline.calls"
    standin = tmp_path / "deadline-standin"
    capabilities = "# Supports --holder." if supports_holder else "# Legacy deadline."
    standin.write_text(STAND_IN.format(log=shlex.quote(str(log)), capabilities=capabilities))
    standin.chmod(0o755)
    shim = tmp_path / "sleep-shim.sh"
    shim.write_text('sleep() { command sleep 0.2; }\n')
    env = {
        **os.environ,
        "HOME": str(home),
        "BASH_ENV": str(shim),
        "GIT_CEILING_DIRECTORIES": str(tmp_path),
        "BG_MAX_LOAD_PER_CORE": "1000",
        "BG_PING_CMD": shutil.which("true"),
        "BG_WATCH_POLL": "1",
        "BG_DEADLINE_CMD": str(standin),
        "DEADLINE_STATE_DIR": str(state),
    }
    for k in ("BG_LOAD_WAIT", "BG_NO_DEADLINE", "DEADLINE_NAME", "PASEO_AGENT_ID"):
        env.pop(k, None)
    return work, env, log


def calls(log):
    return log.read_text().splitlines() if log.exists() else []


def wait_for(pred, secs=20.0):
    end = time.monotonic() + secs
    while time.monotonic() < end:
        if pred():
            return True
        time.sleep(0.1)
    return pred()


def test_a_gate_refused_bg_registers_no_run_record_only_its_wait_record_with_a_holder(tmp_path):
    work, env, log = setup(tmp_path, admit_rc=75)
    env["BG_MAX_WAIT"] = "3"
    p = subprocess.Popen([str(BG), shutil.which("true")], cwd=work, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    out, err = p.communicate(timeout=60)
    assert p.returncode == 75, err
    time.sleep(1.0)   # a watcher forked anywhere on this path would have registered by now
    got = calls(log)
    assert not [c for c in got if "bg-run-" in c], got
    starts = [c for c in got if c.startswith("start bg-wait-")]
    assert len(starts) == 1 and f"--holder {p.pid}" in starts[0] and "--on-expire notify" in starts[0] and "--pid" not in starts[0]
    assert [c for c in got if c.startswith("done bg-wait-")], "the EXIT trap closes the wait record"
    assert not list((tmp_path / "home" / ".local" / "state" / "bg").glob("run-started.*"))


@pytest.mark.parametrize("supports_holder", [True, False])
def test_a_started_run_registers_and_closes_its_deadline(tmp_path, supports_holder):
    work, env, log = setup(tmp_path, admit_rc=0, supports_holder=supports_holder)
    p = subprocess.Popen([str(BG), shutil.which("sleep"), "2"], cwd=work, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    out, err = p.communicate(timeout=60)
    assert p.returncode == 0, err
    assert wait_for(lambda: any(c.startswith("done bg-run-") for c in calls(log))), calls(log)
    got = calls(log)
    starts = [c for c in got if c.startswith("start bg-run-")]
    assert len(starts) == 1 and not [c for c in got if "bg-wait-" in c], got   # no wait happened: no wait record
    words = starts[0].split()
    assert words[1].startswith(f"bg-run-{p.pid}-") and "--on-expire" in words and "--pid" not in words
    assert ("--holder" in words) is supports_holder
    if supports_holder:
        holder = int(words[words.index("--holder") + 1])
        assert holder != p.pid and holder > 1, "the watcher's own pid, not bg's (which is the command's pid after the exec)"
    assert starts[0] == got[0] and got[-1].startswith("done bg-run-"), got   # start first, done last
    assert not list((tmp_path / "home" / ".local" / "state" / "bg").glob("run-started.*")), "the marker is consumed"


def _holder_pid(log):
    for line in calls(log):
        if line.startswith("start bg-run-"):
            words = line.split()
            if "--holder" in words:
                return int(words[words.index("--holder") + 1])
    return None


def _pid_gone(pid):
    try:
        os.kill(pid, 0)
        return False
    except OSError as exc:
        return exc.errno == errno.ESRCH


def _history_rows(tmp_path):
    hist = tmp_path / "home" / ".local" / "state" / "bg" / "history.tsv"
    return hist.read_text().splitlines() if hist.exists() else []


def _prepend_failing_stubs(tmp_path, env, names):
    stub_dir = tmp_path / "stubs"
    stub_dir.mkdir(exist_ok=True)
    for name in names:
        stub = stub_dir / name
        stub.write_text("#!/usr/bin/env bash\nexit 1\n")
        stub.chmod(0o755)
    env["PATH"] = f"{stub_dir}:{env.get('PATH', '')}"


def _prepend_sleep_wrapper(tmp_path, env, sleeping):
    real_sleep = shlex.quote(shutil.which("sleep"))
    bin_dir = tmp_path / "sleep-bin"
    bin_dir.mkdir(exist_ok=True)
    wrapper = bin_dir / "sleep"
    wrapper.write_text(
        "#!/usr/bin/env bash\n"
        'if [ "$1" = "0.1" ]; then\n'
        f"  exec {real_sleep} 0.05\n"
        "else\n"
        f"  : > {shlex.quote(str(sleeping))}\n"
        f"  exec {real_sleep} 30\n"
        "fi\n"
    )
    wrapper.chmod(0o755)
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"


@pytest.mark.parametrize("detach_mode", ["default", "perl"])
@pytest.mark.parametrize("reap_sig", [signal.SIGTERM, signal.SIGKILL])
def test_detached_watcher_survives_caller_process_group_reap(tmp_path, detach_mode, reap_sig):
    work, env, log = setup(tmp_path, admit_rc=0)
    env.pop("BASH_ENV", None)
    env["BG_WATCH_POLL"] = "30"
    if detach_mode == "perl":
        _prepend_failing_stubs(tmp_path, env, ("setsid",))

    p = subprocess.Popen(
        [str(BG), shutil.which("sleep"), "1.5"],
        cwd=work,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    assert wait_for(lambda: _holder_pid(log) is not None, secs=10.0), calls(log)
    holder = _holder_pid(log)
    assert holder is not None and holder != p.pid
    # While the run is active, confirm the watcher is alive and in its own process group.
    assert p.poll() is None
    assert os.getpgid(holder) != p.pid

    out, err = p.communicate(timeout=60)
    assert p.returncode == 0, err
    try:
        os.killpg(p.pid, reap_sig)
    except ProcessLookupError:
        pass

    # Even with BG_WATCH_POLL=30 (no sleep shim), fast first-minute polling records done and history promptly.
    assert wait_for(
        lambda: any(c.startswith(f"done bg-run-{p.pid}-") for c in calls(log)) and bool(_history_rows(tmp_path)),
        secs=10.0,
    ), (calls(log), _history_rows(tmp_path))
    rows = _history_rows(tmp_path)
    assert len(rows) == 1
    fields = rows[0].split("\t")
    assert len(fields) == 4 and fields[2] == str(work) and fields[3] == "sleep 1.5", rows


def test_watcher_term_trap_flushes_done_and_history_when_watched_pid_gone(tmp_path):
    work, env, log = setup(tmp_path, admit_rc=0)
    sleeping = tmp_path / "watcher.sleeping"
    stop = tmp_path / "cmd.stop"
    env.pop("BASH_ENV", None)
    _prepend_sleep_wrapper(tmp_path, env, sleeping)
    env["BG_WATCH_POLL"] = "30"

    # Run a short Python waiter (absolute path) that exits on demand.
    waiter = tmp_path / "waiter.py"
    waiter.write_text(
        "import pathlib, sys, time\n"
        "p = pathlib.Path(sys.argv[1])\n"
        "while not p.exists():\n"
        "    time.sleep(0.05)\n"
    )
    p = subprocess.Popen(
        [str(BG), shutil.which("python3"), str(waiter), str(stop)],
        cwd=work,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert wait_for(lambda: _holder_pid(log) is not None and sleeping.exists(), secs=10.0), calls(log)
        holder = _holder_pid(log)
        assert holder is not None and holder != p.pid

        stop.write_text("go\n")
        out, err = p.communicate(timeout=60)
        assert p.returncode == 0, err
        time.sleep(0.2)
        assert not any(c.startswith("done bg-run-") for c in calls(log)), "watcher should still be sleeping before SIGTERM"

        os.kill(holder, signal.SIGTERM)
        assert wait_for(
            lambda: any(c.startswith(f"done bg-run-{p.pid}-") for c in calls(log)) and bool(_history_rows(tmp_path)),
            secs=8.0,
        ), (calls(log), _history_rows(tmp_path))
        assert wait_for(lambda: _pid_gone(holder), secs=5.0)
        rows = _history_rows(tmp_path)
        assert len(rows) == 1
        assert rows[0].split("\t")[2] == str(work)
    finally:
        stop.write_text("go\n")
        if p.poll() is None:
            p.terminate()
            p.wait(timeout=10)


def test_watcher_term_trap_exits_without_done_when_watched_pid_still_alive(tmp_path):
    work, env, log = setup(tmp_path, admit_rc=0)
    sleeping = tmp_path / "watcher.sleeping"
    env.pop("BASH_ENV", None)
    _prepend_sleep_wrapper(tmp_path, env, sleeping)
    env["BG_WATCH_POLL"] = "30"

    p = subprocess.Popen(
        [str(BG), shutil.which("sleep"), "30"],
        cwd=work,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert wait_for(lambda: _holder_pid(log) is not None and sleeping.exists(), secs=10.0), calls(log)
        holder = _holder_pid(log)
        assert holder is not None and holder != p.pid
        assert p.poll() is None

        os.kill(holder, signal.SIGTERM)
        assert wait_for(lambda: _pid_gone(holder), secs=8.0), "watcher should exit promptly on SIGTERM"
        assert not any(c.startswith("done bg-run-") for c in calls(log)), calls(log)
        assert not _history_rows(tmp_path), _history_rows(tmp_path)
    finally:
        p.terminate()
        try:
            p.wait(timeout=10)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait(timeout=10)


def test_slow_bash_env_does_not_delay_command_or_watcher(tmp_path):
    work, env, log = setup(tmp_path, admit_rc=0)
    seen_parent = tmp_path / "seen.parent"
    watcher_rc = tmp_path / "watcher.sourced.bashenv"
    slow_rc = tmp_path / "slow-bashenv.sh"
    real_sleep = shlex.quote(shutil.which("sleep"))
    slow_rc.write_text(
        'case "${0##*/}" in\n'
        '  bgrun)\n'
        f'    if [ -e {shlex.quote(str(seen_parent))} ]; then\n'
        f'      : > {shlex.quote(str(watcher_rc))}\n'
        f'      {real_sleep} 4\n'
        '    else\n'
        f'      : > {shlex.quote(str(seen_parent))}\n'
        '    fi\n'
        '    ;;\n'
        'esac\n'
    )
    env["BASH_ENV"] = str(slow_rc)
    env["BG_WATCH_POLL"] = "30"

    t0 = time.monotonic()
    p = subprocess.Popen(
        [str(BG), shutil.which("sleep"), "0.5"],
        cwd=work,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    out, err = p.communicate(timeout=60)
    elapsed = time.monotonic() - t0
    assert p.returncode == 0, err
    # Command must not be delayed by the 4 s BASH_ENV or the 2 s handshake timeout.
    assert elapsed < 3.5, f"command was delayed: {elapsed:.2f}s"
    assert not watcher_rc.exists(), "detached watcher must not source BASH_ENV"
    try:
        os.killpg(p.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass

    assert wait_for(
        lambda: any(c.startswith(f"done bg-run-{p.pid}-") for c in calls(log)) and bool(_history_rows(tmp_path)),
        secs=10.0,
    ), (calls(log), _history_rows(tmp_path))
    got = calls(log)
    starts = [c for c in got if c.startswith("start bg-run-")]
    assert len(starts) == 1, got
    assert len(_history_rows(tmp_path)) == 1


def test_slow_detach_helper_timeout_keeps_single_detached_watcher(tmp_path):
    real_setsid = shutil.which("setsid")
    if not real_setsid:
        pytest.skip("setsid binary not present")
    work, env, log = setup(tmp_path, admit_rc=0)
    env.pop("BASH_ENV", None)
    env["BG_WATCH_POLL"] = "30"

    # Delay setsid past the 2 s handshake timeout so read times out and the late ok write hits a closed pipe.
    stub_dir = tmp_path / "slow-setsid"
    stub_dir.mkdir()
    wrapper = stub_dir / "setsid"
    wrapper.write_text(
        "#!/usr/bin/env bash\n"
        f"{shlex.quote(shutil.which('sleep'))} 2.5\n"
        f'exec {shlex.quote(real_setsid)} "$@"\n'
    )
    wrapper.chmod(0o755)
    env["PATH"] = f"{stub_dir}:{env.get('PATH', '')}"

    p = subprocess.Popen(
        [str(BG), shutil.which("sleep"), "2.5"],
        cwd=work,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    try:
        # Watcher detaches at ~2.5 s (while sleep 2.5 is running from ~2.0 s to ~4.5 s) and becomes the sole holder.
        assert wait_for(lambda: _holder_pid(log) is not None, secs=10.0), calls(log)
        holder = _holder_pid(log)
        assert holder is not None and holder != p.pid
        assert p.poll() is None
        assert os.getpgid(holder) != p.pid

        out, err = p.communicate(timeout=60)
        assert p.returncode == 0, err
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass

        assert wait_for(
            lambda: any(c.startswith(f"done bg-run-{p.pid}-") for c in calls(log)) and bool(_history_rows(tmp_path)),
            secs=10.0,
        ), (calls(log), _history_rows(tmp_path))
        got = calls(log)
        starts = [c for c in got if c.startswith("start bg-run-")]
        assert len(starts) == 1, f"expected single detached watcher on timeout, got: {got}"
        assert len(_history_rows(tmp_path)) == 1
        dl_log = tmp_path / "home" / ".local" / "state" / "bg" / "deadline.log"
        assert dl_log.exists() and "setsid handshake timed out" in dl_log.read_text()
    finally:
        if p.poll() is None:
            p.kill()
            p.wait(timeout=10)


def test_detached_watcher_closes_inherited_extra_fds(tmp_path):
    work, env, log = setup(tmp_path, admit_rc=0)
    sleeping = tmp_path / "watcher.sleeping"
    env.pop("BASH_ENV", None)
    _prepend_sleep_wrapper(tmp_path, env, sleeping)
    env["BG_WATCH_POLL"] = "30"

    r_fd, w_fd = os.pipe()
    holder = None
    try:
        p = subprocess.Popen(
            [str(BG), shutil.which("sleep"), "0.5"],
            cwd=work,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            pass_fds=(w_fd,),
            text=True,
        )
        os.close(w_fd)
        w_fd = -1

        assert wait_for(lambda: _holder_pid(log) is not None and sleeping.exists(), secs=10.0), calls(log)
        holder = _holder_pid(log)
        out, err = p.communicate(timeout=60)
        assert p.returncode == 0, err

        # Watcher is still sleeping for 30 s, yet the caller's extra pipe fd must hit EOF immediately.
        ready, _, _ = select.select([r_fd], [], [], 5.0)
        assert ready == [r_fd], "detached watcher held caller's extra fd open after command exited"
        assert os.read(r_fd, 1) == b""
    finally:
        if w_fd >= 0:
            os.close(w_fd)
        os.close(r_fd)
        if holder is not None:
            try:
                os.kill(holder, signal.SIGTERM)
            except ProcessLookupError:
                pass


def test_slow_failing_launcher_falls_back_on_bash4(tmp_path):
    ver = subprocess.check_output([shutil.which("bash"), "-c", 'printf "%s" "${BASH_VERSINFO[0]}"'], text=True)
    if int(ver) < 4:
        pytest.skip("requires bash 4+ unambiguous read -t timeout exit status")
    work, env, log = setup(tmp_path, admit_rc=0)
    env.pop("BASH_ENV", None)
    stub_dir = tmp_path / "slow-fail-stubs"
    stub_dir.mkdir()
    # Sleep 1.6 s before failing with exit 1 (EOF): whole-second SECONDS can advance by 2,
    # yet bash 4+ must treat rc=1 as EOF (failed launcher), not timeout, and fall back.
    setsid_stub = stub_dir / "setsid"
    setsid_stub.write_text(f"#!/usr/bin/env bash\n{shlex.quote(shutil.which('sleep'))} 1.6\nexit 1\n")
    setsid_stub.chmod(0o755)
    perl_stub = stub_dir / "perl"
    perl_stub.write_text("#!/usr/bin/env bash\nexit 1\n")
    perl_stub.chmod(0o755)
    env["PATH"] = f"{stub_dir}:{env.get('PATH', '')}"

    p = subprocess.Popen(
        [str(BG), shutil.which("true")],
        cwd=work,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    out, err = p.communicate(timeout=60)
    assert p.returncode == 0, err
    assert wait_for(
        lambda: any(c.startswith(f"done bg-run-{p.pid}-") for c in calls(log)) and bool(_history_rows(tmp_path)),
        secs=10.0,
    ), (calls(log), _history_rows(tmp_path))
    dl_log = tmp_path / "home" / ".local" / "state" / "bg" / "deadline.log"
    assert dl_log.exists() and "falling back to in-group watcher" in dl_log.read_text()


def test_watcher_falls_back_cleanly_without_setsid_or_perl(tmp_path):
    work, env, log = setup(tmp_path, admit_rc=0)
    _prepend_failing_stubs(tmp_path, env, ("setsid", "perl"))

    p = subprocess.Popen(
        [str(BG), shutil.which("true")],
        cwd=work,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    out, err = p.communicate(timeout=60)
    assert p.returncode == 0, err
    assert wait_for(
        lambda: any(c.startswith(f"done bg-run-{p.pid}-") for c in calls(log)) and bool(_history_rows(tmp_path)),
        secs=10.0,
    ), (calls(log), _history_rows(tmp_path))
