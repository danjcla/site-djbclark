"""Unit and end-to-end tests for bin/bg-fleet-offload and its bgrun Step 2 hook."""
from __future__ import annotations

import json
import os
import stat
import subprocess
import time
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
BIN_DIR = REPO_ROOT / "bin"
BG_FLEET_OFFLOAD = BIN_DIR / "bg-fleet-offload"
BGRUN = BIN_DIR / "bgrun"
ADE_BIN = Path(os.environ.get("ADE_FLEET_ADE_BIN", Path.home() / "src" / "djbclark-ade" / "bin"))
ADE_FLEET_EXEC = ADE_BIN / "ade-fleet-exec"


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess:
    env = {
        **os.environ,
        "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": "core.hooksPath",
        "GIT_CONFIG_VALUE_0": "/dev/null",
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.com",
    }
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, env=env, check=True)


def _init_repo(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    _git(path, "init", "-q", "-b", "master")
    (path / "hello.py").write_text("VALUE = 1\n", encoding="utf-8")
    _git(path, "add", "hello.py")
    _git(path, "commit", "-q", "-m", "initial")
    return path


def _write_fleet_fixture(
    tmp_path: Path,
    *,
    enabled: bool = True,
    interactive_host: str = "bigmac",
    local_host: str = "bigmac",
    mac_admit: bool = True,
    mac_ac: bool = True,
    vps_admit: bool = True,
    local_admit: bool = True,
    build_os: str = "same",
    bigmac_memory_preferred: bool | None = None,
    bigmac_admit: bool | None = None,
) -> dict[str, str]:
    memory_preference = (
        "" if bigmac_memory_preferred is None else f"memory_preferred = {str(bigmac_memory_preferred).lower()}"
    )
    overlay = tmp_path / "fleet.toml"
    overlay.write_text(
        f"""schema_version = 1

[fleet]
enabled = {"true" if enabled else "false"}
default_interactive = "{interactive_host}"
default_build_os = "{build_os}"

[[fleet.host]]
name = "bigmac"
{memory_preference}
server_id = "srv_bigmac"
ssh_alias = "bigmac"
os = "macos"
arch = "arm64"
eligible_workers = true
eligible_builds = true
interactive_candidate = true
allow_private_repos = true
capabilities = ["macos", "xcode"]

[[fleet.host]]
name = "mac"
server_id = "srv_mac"
ssh_alias = "mac"
os = "macos"
arch = "arm64"
eligible_workers = true
eligible_builds = true
interactive_candidate = true
allow_private_repos = true
capabilities = ["macos", "xcode"]

[[fleet.host]]
name = "vps-hub"
server_id = "srv_vps"
ssh_alias = "vps-hub"
os = "linux"
arch = "x86_64"
eligible_workers = true
eligible_builds = true
interactive_candidate = false
allow_private_repos = true
capabilities = ["linux", "gradle"]
""",
        encoding="utf-8",
    )
    os.chmod(overlay, 0o600)

    fstate = tmp_path / "fleet_state"
    fstate.mkdir(parents=True, exist_ok=True)
    now = time.time()
    (fstate / "interactive-host.json").write_text(
        json.dumps({"interactive_host": interactive_host, "hlc_ms": int(now * 1000), "nats_seq": 1, "writer_host": local_host}),
        encoding="utf-8",
    )

    cstate = tmp_path / "coord_state"
    cstate.mkdir(parents=True, exist_ok=True)
    ccfg = tmp_path / "coord_config.json"
    ccfg.write_text(json.dumps({"state_dir": str(cstate)}), encoding="utf-8")

    beacons = {
        "beacons": {
            "bigmac": {
                "host": "bigmac",
                "ts_epoch": now,
                "profile": "interactive" if interactive_host == "bigmac" else "headless",
                "admit_builds_ok": local_admit if bigmac_admit is None else bigmac_admit,
                "on_ac_power": True,
                "battery_pct": 100,
                "cores": 10,
                "load1": 2.0,
                "mem_free_mb": 32000,
                "mem_avail_mb": 32000,
                "mem_total_mb": 65536,
            },
            "mac": {
                "host": "mac",
                "ts_epoch": now,
                "profile": "interactive" if interactive_host == "mac" else "headless",
                "admit_builds_ok": mac_admit,
                "on_ac_power": mac_ac,
                "battery_pct": 95,
                "cores": 10,
                "load1": 1.0,
                "mem_free_mb": 8000,
                "mem_avail_mb": 8000,
                "mem_total_mb": 16384,
            },
            "vps-hub": {
                "host": "vps-hub",
                "ts_epoch": now,
                "profile": "headless",
                "admit_builds_ok": vps_admit,
                "cores": 8,
                "load1": 0.5,
                "mem_free_mb": 20000,
                "mem_avail_mb": 20000,
                "mem_total_mb": 32768,
            },
        }
    }
    (cstate / "fleet_beacons.json").write_text(json.dumps(beacons), encoding="utf-8")

    env = dict(os.environ)
    env["ADE_FLEET_OVERLAY"] = str(overlay)
    env["ADE_FLEET_STATE_DIR"] = str(fstate)
    env["ADE_COORD_CONFIG"] = str(ccfg)
    env["ADE_FLEET_LOCAL_HOST"] = local_host
    env["ADE_FLEET_ADE_BIN"] = str(ADE_BIN)
    env["ADE_FLEET_ENABLED"] = "1" if enabled else "0"
    env["BG_FLEET_LOCAL_OS"] = "macos" if local_host in ("bigmac", "mac") else "linux"
    env["BG_FLEET_ALLOW_TTY"] = "1"
    env.pop("BG_LOCAL_ONLY", None)
    env.pop("BG_FLEET_OFFLOAD", None)
    env.pop("ADE_FLEET_NO_RECURSION", None)
    env.pop("BG_FLEET_HOST", None)
    env.pop("BG_BUILD_OS", None)
    return env


def _write_fake_ssh(tmp_path: Path, exit_code: int = 0, stdout_text: str = "REMOTE_OK\n") -> tuple[Path, Path]:
    log_path = tmp_path / "ssh_capture.json"
    script = tmp_path / "fake_ssh.py"
    script.write_text(
        f"""#!/usr/bin/env python3
import json, sys
host = sys.argv[1] if len(sys.argv) > 1 else ""
first = sys.stdin.readline()
rec = {{"host": host, "req": json.loads(first) if first else None}}
with open({str(log_path)!r}, "w", encoding="utf-8") as fh:
    json.dump(rec, fh)
sys.stdout.write({stdout_text!r})
sys.stdout.flush()
sys.exit({exit_code})
""",
        encoding="utf-8",
    )
    os.chmod(script, 0o755)
    return script, log_path


def test_disabled_or_local_only_returns_69(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path / "repo")
    ssh, log = _write_fake_ssh(tmp_path)
    env = _write_fleet_fixture(tmp_path, enabled=False)
    env["BG_FLEET_SSH_CMD"] = str(ssh)
    r = subprocess.run([str(BG_FLEET_OFFLOAD), "--", "pytest", "-q"], cwd=repo, env=env, capture_output=True, text=True, check=False)
    assert r.returncode == 69
    assert not log.exists()

    env2 = _write_fleet_fixture(tmp_path, enabled=True)
    env2["BG_FLEET_SSH_CMD"] = str(ssh)
    env2["BG_LOCAL_ONLY"] = "1"
    r2 = subprocess.run([str(BG_FLEET_OFFLOAD), "--", "pytest", "-q"], cwd=repo, env=env2, capture_output=True, text=True, check=False)
    assert r2.returncode == 69
    assert not log.exists()


def test_host_bound_and_foreign_target_return_69(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path / "repo")
    outside = tmp_path / "outside.txt"
    outside.write_text("hi", encoding="utf-8")
    ssh, log = _write_fake_ssh(tmp_path)
    env = _write_fleet_fixture(tmp_path)
    env["BG_FLEET_SSH_CMD"] = str(ssh)

    for cmd in (
        ["adb", "devices"],
        ["container", "ls"],
        ["paseo", "ls"],
        ["pytest", str(outside)],
        ["bash", "-c", "pytest"],
        ["python3", "-c", "print(1)"],
        ["make", "-C", str(tmp_path)],
    ):
        r = subprocess.run([str(BG_FLEET_OFFLOAD), "--", *cmd], cwd=repo, env=env, capture_output=True, text=True, check=False)
        assert r.returncode == 69, f"expected 69 for {cmd}, got {r.returncode}"
    assert not log.exists()


def test_same_os_default_and_portable_allowlist(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path / "repo")
    ssh, log = _write_fake_ssh(tmp_path, exit_code=0)

    # Default build_os="same" from bigmac (macos) -> chooses mac, NOT vps-hub
    env = _write_fleet_fixture(tmp_path, mac_admit=True, vps_admit=True)
    env["BG_FLEET_SSH_CMD"] = str(ssh)
    r = subprocess.run([str(BG_FLEET_OFFLOAD), "--", "pytest", "-q"], cwd=repo, env=env, capture_output=True, text=True, check=False)
    assert r.returncode == 0
    cap = json.loads(log.read_text(encoding="utf-8"))
    assert cap["host"] == "mac"

    # When mac is ineligible and default build_os="same", pytest stays local (69) instead of silently running on Linux!
    log.unlink()
    env_no_mac = _write_fleet_fixture(tmp_path, mac_admit=False, vps_admit=True)
    env_no_mac["BG_FLEET_SSH_CMD"] = str(ssh)
    r2 = subprocess.run([str(BG_FLEET_OFFLOAD), "--", "pytest", "-q"], cwd=repo, env=env_no_mac, capture_output=True, text=True, check=False)
    assert r2.returncode == 69
    assert not log.exists()

    # Portable allowlist (`ruff`, `gradlew`) CAN offload to vps-hub when mac is unavailable!
    r3 = subprocess.run([str(BG_FLEET_OFFLOAD), "--", "ruff", "check", "."], cwd=repo, env=env_no_mac, capture_output=True, text=True, check=False)
    assert r3.returncode == 0
    cap3 = json.loads(log.read_text(encoding="utf-8"))
    assert cap3["host"] == "vps-hub"


def test_non_interactive_cool_host_stays_local(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path / "repo")
    ssh, log = _write_fake_ssh(tmp_path)
    # Local host is `mac`, interactive is `bigmac`, `mac` is cool (admit=True) -> run locally (69)
    env = _write_fleet_fixture(tmp_path, interactive_host="bigmac", local_host="mac", mac_admit=True)
    env["BG_FLEET_SSH_CMD"] = str(ssh)
    r = subprocess.run([str(BG_FLEET_OFFLOAD), "--", "pytest", "-q"], cwd=repo, env=env, capture_output=True, text=True, check=False)
    assert r.returncode == 69
    assert not log.exists()


@pytest.mark.parametrize(
    ("command", "repo_config", "expected_host"),
    [
        (["gradle", "assemble"], None, "bigmac"),
        (["ruff", "check"], 'heavy_commands = ["ruff check"]', "bigmac"),
        (["ruff", "check"], 'memory_class = "heavy"', "bigmac"),
        (["ruff", "check"], None, None),
        (["tart", "run", "fixture"], None, None),
    ],
)
def test_memory_routing_from_cool_headless_host(tmp_path, command, repo_config, expected_host) -> None:
    repo = _init_repo(tmp_path / "repo")
    if repo_config is not None:
        (repo / ".ade").mkdir()
        (repo / ".ade/fleet.toml").write_text(f"schema = 1\n{repo_config}\n", encoding="utf-8")
    env = _write_fleet_fixture(tmp_path, local_host="vps-hub", build_os="any", bigmac_memory_preferred=True)
    ssh, log = _write_fake_ssh(tmp_path)
    env["BG_FLEET_SSH_CMD"] = str(ssh)

    r = subprocess.run([str(BG_FLEET_OFFLOAD), "--", *command], cwd=repo, env=env, capture_output=True, text=True)

    if expected_host is None:
        assert r.returncode == 69, r.stderr
        assert not log.exists()
    else:
        assert r.returncode == 0, r.stderr
        assert json.loads(log.read_text())["host"] == expected_host


@pytest.mark.parametrize(
    ("preferred", "admitted", "stale", "expected_host"),
    [
        (True, True, False, "bigmac"),
        (False, True, False, "mac"),
        (True, False, False, "mac"),
        (True, True, True, "mac"),
    ],
)
def test_heavy_build_ranks_only_admitted_fresh_hosts(tmp_path, preferred, admitted, stale, expected_host) -> None:
    repo = _init_repo(tmp_path / "repo")
    env = _write_fleet_fixture(tmp_path, local_host="vps-hub", vps_admit=False,
                               bigmac_memory_preferred=preferred, bigmac_admit=admitted)
    coord = json.loads(Path(env["ADE_COORD_CONFIG"]).read_text())
    beacons_path = Path(coord["state_dir"]) / "fleet_beacons.json"
    beacons = json.loads(beacons_path.read_text())
    bigmac = beacons["beacons"]["bigmac"]
    bigmac.update(slice_mem_max_mb=4096, slice_non_reclaimable_mb=3072)
    if stale:
        bigmac["ts_epoch"] = 0
    beacons_path.write_text(json.dumps(beacons), encoding="utf-8")
    ssh, log = _write_fake_ssh(tmp_path)
    env["BG_FLEET_SSH_CMD"] = str(ssh)

    r = subprocess.run([str(BG_FLEET_OFFLOAD), "--", "gradle", "assemble"], cwd=repo, env=env,
                       capture_output=True, text=True)

    assert r.returncode == 0, r.stderr
    assert json.loads(log.read_text())["host"] == expected_host


def test_heavy_build_stays_on_preferred_local_host(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path / "repo")
    env = _write_fleet_fixture(tmp_path, bigmac_memory_preferred=True)
    ssh, log = _write_fake_ssh(tmp_path)
    env["BG_FLEET_SSH_CMD"] = str(ssh)

    r = subprocess.run([str(BG_FLEET_OFFLOAD), "--", "gradle", "assemble"], cwd=repo, env=env,
                       capture_output=True, text=True)

    assert r.returncode == 69, r.stderr
    assert not log.exists()


def test_heavy_build_tries_preferred_remote_then_ranked_local(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path / "repo")
    env = _write_fleet_fixture(tmp_path, local_host="vps-hub", bigmac_memory_preferred=True)
    ssh, log = _write_fake_ssh(tmp_path, exit_code=75)
    env["BG_FLEET_SSH_CMD"] = str(ssh)

    r = subprocess.run([str(BG_FLEET_OFFLOAD), "--", "gradle", "assemble"], cwd=repo, env=env,
                       capture_output=True, text=True)

    assert r.returncode == 69, r.stderr
    assert json.loads(log.read_text())["host"] == "bigmac"


def test_secret_and_escaping_symlink_refused_before_ssh(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path / "repo")
    ssh, log = _write_fake_ssh(tmp_path)
    env = _write_fleet_fixture(tmp_path)
    env["BG_FLEET_SSH_CMD"] = str(ssh)

    # 1. Untracked .env secret -> refused with 69, zero SSH
    env_file = repo / ".env"
    env_file.write_text("SECRET_KEY=topsecret\n", encoding="utf-8")
    r = subprocess.run([str(BG_FLEET_OFFLOAD), "--", "pytest", "-q"], cwd=repo, env=env, capture_output=True, text=True, check=False)
    assert r.returncode == 69
    assert "sync refused" in r.stderr
    assert not log.exists()
    env_file.unlink()

    # 2. Escaping symlink -> refused with 69, zero SSH
    (repo / "escape_link").symlink_to("/etc/passwd")
    r2 = subprocess.run([str(BG_FLEET_OFFLOAD), "--", "pytest", "-q"], cwd=repo, env=env, capture_output=True, text=True, check=False)
    assert r2.returncode == 69
    assert "sync refused" in r2.stderr
    assert not log.exists()


def test_cross_os_all_skipped_pytest_falls_back_69(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path / "repo")
    ssh, log = _write_fake_ssh(tmp_path, exit_code=0, stdout_text="=== 4 skipped in 0.12s ===\n")
    env = _write_fleet_fixture(tmp_path, mac_admit=False, vps_admit=True, build_os="any")
    env["BG_FLEET_SSH_CMD"] = str(ssh)
    r = subprocess.run([str(BG_FLEET_OFFLOAD), "--", "pytest", "-q"], cwd=repo, env=env, capture_output=True, text=True, check=False)
    assert r.returncode == 69
    assert "skipped all tests" in r.stderr
    assert log.exists()


@pytest.mark.skipif(not ADE_FLEET_EXEC.is_file(), reason="ade-fleet-exec not found")
def test_e2e_real_ade_fleet_exec_index_faithful_and_exit_code(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path / "repo")
    # Create staged change, unstaged change, and untracked regular file
    (repo / "hello.py").write_text("VALUE = 2\n", encoding="utf-8")
    _git(repo, "add", "hello.py")
    (repo / "hello.py").write_text("VALUE = 3\n", encoding="utf-8")
    (repo / "extra.txt").write_text("untracked-ok\n", encoding="utf-8")

    # Wrapper invoking real ade-fleet-exec directly (use_bgrun=False via shadow env test)
    cache_dir = tmp_path / "shadow_cache"
    wrapper = tmp_path / "exec_wrapper.py"
    wrapper.write_text(
        f"""#!/usr/bin/env python3
import os, subprocess, sys
env = dict(os.environ)
env["ADE_FLEET_BUILD_CACHE"] = {str(cache_dir)!r}
# Run real ade-fleet-exec with stdin/stdout/stderr wired directly
p = subprocess.run([sys.executable, {str(ADE_FLEET_EXEC)!r}], env=env)
sys.exit(p.returncode)
""",
        encoding="utf-8",
    )
    os.chmod(wrapper, 0o755)

    # Probe script inside repo that verifies staged index, working tree, untracked file, anti-recursion env, and exit code
    probe = repo / "check_state.py"
    probe.write_text(
        """import os, subprocess, sys
staged = subprocess.check_output(["git", "show", ":hello.py"], text=True).strip()
wt = open("hello.py", encoding="utf-8").read().strip()
extra = open("extra.txt", encoding="utf-8").read().strip()
assert staged == "VALUE = 2", f"staged mismatch: {staged!r}"
assert wt == "VALUE = 3", f"wt mismatch: {wt!r}"
assert extra == "untracked-ok", f"extra mismatch: {extra!r}"
assert os.environ.get("BG_FLEET_OFFLOAD") == "0"
assert os.environ.get("ADE_FLEET_NO_RECURSION") == "1"
print("INDEX_AND_ENV_OK")
sys.exit(int(sys.argv[1]))
""",
        encoding="utf-8",
    )
    os.chmod(probe, stat.S_IRWXU)

    env = _write_fleet_fixture(tmp_path)
    env["BG_FLEET_SSH_CMD"] = str(wrapper)
    # Note: ade-fleet-exec invokes ~/.local/bin/bgrun if present; run with BG_LOAD_WAIT=0 inside a throwaway HOME?
    # Better: ensure wrapper clears HOME to tmp_path so ade-fleet-exec runs argv directly without touching real ~/.local/bin/bgrun.
    wrapper.write_text(
        f"""#!/usr/bin/env python3
import os, subprocess, sys
env = dict(os.environ)
env["HOME"] = {str(tmp_path / "fake_home")!r}
os.makedirs(env["HOME"], exist_ok=True)
env["ADE_FLEET_BUILD_CACHE"] = {str(cache_dir)!r}
p = subprocess.run([sys.executable, {str(ADE_FLEET_EXEC)!r}], env=env)
sys.exit(p.returncode)
""",
        encoding="utf-8",
    )

    r_ok = subprocess.run(
        [str(BG_FLEET_OFFLOAD), "--", "python3", "check_state.py", "0"],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_ok.returncode == 0, f"stderr={r_ok.stderr}\nstdout={r_ok.stdout}"
    assert "INDEX_AND_ENV_OK" in r_ok.stdout

    r_42 = subprocess.run(
        [str(BG_FLEET_OFFLOAD), "--", "python3", "check_state.py", "42"],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_42.returncode == 42, f"stderr={r_42.stderr}\nstdout={r_42.stdout}"


def test_bgrun_step2_hooks_bg_fleet_offload(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path / "repo")
    ssh, log = _write_fake_ssh(tmp_path, exit_code=0, stdout_text="FROM_FLEET_HOST\n")
    env = _write_fleet_fixture(tmp_path)
    env["BG_FLEET_SSH_CMD"] = str(ssh)
    env["BG_ALLOW_LOCAL_CI_ONLY"] = "1"
    env["BG_LOAD_WAIT"] = "0"

    r = subprocess.run([str(BGRUN), "pytest", "-q"], cwd=repo, env=env, capture_output=True, text=True, check=False)
    assert r.returncode == 0, f"stderr={r.stderr}\nstdout={r.stdout}"
    assert "FROM_FLEET_HOST" in r.stdout
    assert log.exists()
