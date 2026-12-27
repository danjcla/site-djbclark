"""Tests for skills/ovhcloud-api/scripts/ovh-store.py."""

from __future__ import annotations

import ast
import importlib.util
import io
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import textwrap
import time
from collections.abc import Callable
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import ModuleType
from typing import Any
from unittest import mock

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = REPO_ROOT / "skills" / "ovhcloud-api" / "scripts" / "ovh-store.py"
TEST_PATH = Path(__file__).resolve()


def _join(*parts: str) -> str:
    return "".join(parts)


def _load_module() -> ModuleType:
    spec = importlib.util.spec_from_file_location("ovh_store_under_test", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


MOD = _load_module()


def _synth_ak() -> str:
    return _join("aaaa", "1111", "bbbb", "2222")


def _synth_as() -> str:
    return _join("aaaa", "1111", "bbbb", "2222", "cccc", "3333", "dddd", "4444")


def _synth_ck() -> str:
    return _join("eeee", "1111", "ffff", "2222", "gggg", "3333", "hhhh", "4444")


def _make_fake_secretspec(bin_dir: Path, body: str) -> Path:
    bin_dir.mkdir(parents=True, exist_ok=True)
    target = bin_dir / "sudo-secretspec"
    target.write_text("#!/bin/sh\n" + textwrap.dedent(body), encoding="utf-8")
    os.chmod(target, 0o755)
    return target


def _clean_base_env(tmp_path: Path, bin_dir: Path) -> dict[str, str]:
    sys_path = os.environ.get("PATH", "/usr/bin:/bin")
    return {
        "HOME": str(tmp_path),
        "PATH": os.pathsep.join([str(bin_dir), sys_path]),
        "TERM": "xterm-256color",
    }


def _run_main(
    argv: list[str],
    *,
    stdin: Any,
    env: dict[str, str],
    timeout: float = 10.0,
) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = MOD.main(argv, stdin=stdin, env=env, timeout=timeout)
    return rc, out.getvalue(), err.getvalue()


class _StrSub(str):
    pass


class _IntSub(int):
    pass


class _FloatSub(float):
    pass


# --- Syntax, executable mode, and hygiene ---


def test_python39_syntax_no_prod_asserts_and_hygiene() -> None:
    mode = os.stat(SCRIPT_PATH).st_mode
    assert stat.S_ISREG(mode)
    assert (mode & 0o111) != 0

    src = SCRIPT_PATH.read_text(encoding="utf-8")
    tree = ast.parse(src, filename=str(SCRIPT_PATH), feature_version=(3, 9))
    for node in ast.walk(tree):
        assert not isinstance(node, ast.Assert), (
            "production code must not contain assert"
        )

    test_src = TEST_PATH.read_text(encoding="utf-8")
    ast.parse(test_src, filename=str(TEST_PATH), feature_version=(3, 9))

    forbidden_markers = (
        _join("# type", ": ignore"),
        _join("# no", "sec"),
        _join("adversary", "-verdict"),
        _join("/ho", "me/"),
        _join("/Us", "ers/"),
        _join("monkeypatch", ".setenv"),
        _join('filter="', 'data"'),
    )
    batch_re = re.compile(r"\b[pb][0-9]+-")
    for label, text in (("script", src), ("tests", test_src)):
        assert "\r" not in text, f"{label} must use LF only"
        assert text.endswith("\n") and not text.endswith("\n\n"), (
            f"{label} must end with single LF"
        )
        for marker in forbidden_markers:
            assert marker not in text, f"{label} contains forbidden marker {marker!r}"
        assert batch_re.search(text) is None, f"{label} contains batch identifier"


# --- CLI contract, exit codes, and end-to-end execution ---


def test_cli_usage_and_invalid_names(tmp_path: Path) -> None:
    env = _clean_base_env(tmp_path, tmp_path / "bin")
    for bad_argv in (
        ["ovh-store.py"],
        ["ovh-store.py", "OVH_ENDPOINT", "extra"],
        ["ovh-store.py", "UNKNOWN_NAME"],
        ["ovh-store.py", ""],
        ["ovh-store.py", "OVH_ENDPOINT\n"],
        ["ovh-store.py", _StrSub("OVH_ENDPOINT")],
    ):
        rc, out, err = _run_main(bad_argv, stdin=io.StringIO("ovh-us"), env=env)
        assert rc == 2
        assert out == ""
        assert "usage: pbpaste | ovh-store.py NAME" in err
        assert (
            "known names: OVH_APPLICATION_KEY, OVH_APPLICATION_SECRET, "
            "OVH_CONSUMER_KEY, OVH_ENDPOINT"
        ) in err

    # ANSI in argv[0] is stripped from usage output.
    rc, _out, err = _run_main(
        ["\x1b[31movh-store.py\x1b[0m"], stdin=io.StringIO(""), env=env
    )
    assert rc == 2
    assert "\x1b" not in err
    assert "usage: pbpaste | ovh-store.py NAME" in err


def test_empty_and_bad_shape_refusals_never_echo_value(tmp_path: Path) -> None:
    env = _clean_base_env(tmp_path, tmp_path / "bin")
    for empty_in in ("", "   \t\r\n  "):
        rc, out, err = _run_main(
            ["ovh-store.py", "OVH_APPLICATION_KEY"],
            stdin=io.StringIO(empty_in),
            env=env,
        )
        assert rc == 1
        assert out == ""
        assert (
            err.strip()
            == "REFUSED OVH_APPLICATION_KEY: nothing on stdin (is the clipboard empty?)"
        )

    masked = "abc123••••••xyz9"
    rc, out, err = _run_main(
        ["ovh-store.py", "OVH_APPLICATION_KEY"],
        stdin=io.StringIO(masked),
        env=env,
    )
    assert rc == 1
    assert out == ""
    assert masked not in err
    assert (
        "REFUSED OVH_APPLICATION_KEY: value is not the expected shape (16 alphanumeric). "
        "len=16 longest-alnum-run=6. Re-copy from OVH and try again."
    ) in err

    # Multiline clipboard mistake keeps exact shape refusal format.
    rc, out, err = _run_main(
        ["ovh-store.py", "OVH_ENDPOINT"],
        stdin=io.StringIO("line1\nline2"),
        env=env,
    )
    assert rc == 1
    assert out == ""
    assert "line1" not in err
    assert "line2" not in err
    assert "len=11 longest-alnum-run=5." in err


@pytest.mark.parametrize(
    ("name", "value", "expected_shape"),
    [
        ("OVH_APPLICATION_KEY", _synth_ak(), "16 alphanumeric"),
        ("OVH_APPLICATION_SECRET", _synth_as(), "32 alphanumeric"),
        ("OVH_CONSUMER_KEY", _synth_ck(), "32 alphanumeric"),
        ("OVH_ENDPOINT", "ovh-us", "ovh-us|ovh-eu|ovh-ca"),
        ("OVH_ENDPOINT", "ovh-eu", "ovh-us|ovh-eu|ovh-ca"),
        ("OVH_ENDPOINT", "ovh-ca", "ovh-us|ovh-eu|ovh-ca"),
    ],
)
def test_happy_path_all_shapes_and_env_allowlist(
    tmp_path: Path, name: str, value: str, expected_shape: str
) -> None:
    capture = tmp_path / "captured.txt"
    bin_dir = tmp_path / "bin"
    _make_fake_secretspec(
        bin_dir,
        f"""
        {{
            printf 'ARGV:'
            for a in "$@"; do printf '|%s' "$a"; done
            printf '\\nSTDIN:'
            cat
            printf '\\nENV_LEAK:%s\\n' "${{LD_PRELOAD:-}}${{PYTHONPATH:-}}${{SUDO_ASKPASS:-}}${{LEAKED_SECRET:-}}"
            printf 'ENV_HOME:%s\\n' "${{HOME:-}}"
        }} > "{capture}"
        exit 0
        """,
    )
    env = _clean_base_env(tmp_path, bin_dir)
    env["LD_PRELOAD"] = "/tmp/evil.so"
    env["PYTHONPATH"] = "/tmp/evilpy"
    env["SUDO_ASKPASS"] = "/tmp/askpass"
    env["LEAKED_SECRET"] = _join("aaaa", "1111", "bbbb", "2222")

    rc, out, err = _run_main(
        ["ovh-store.py", name],
        stdin=io.StringIO(f"  \t{value}\r\n"),
        env=env,
    )
    assert rc == 0
    assert err == ""
    assert out.strip() == f"OK {name}: stored, len={len(value)}, shape={expected_shape}"
    if name != "OVH_ENDPOINT":
        assert value not in out

    recorded = capture.read_text(encoding="utf-8")
    assert f"ARGV:|set|{name}|--reason|{MOD.DEFAULT_REASON}\n" in recorded
    assert f"STDIN:{value}\n" in recorded
    assert "ENV_LEAK:\n" in recorded
    assert f"ENV_HOME:{tmp_path}\n" in recorded


def test_cli_end_to_end_via_subprocess(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    out_file = tmp_path / "stored.txt"
    _make_fake_secretspec(
        bin_dir,
        f"""
        cat > "{out_file}"
        exit 0
        """,
    )
    ak = _synth_ak()
    env = _clean_base_env(tmp_path, bin_dir)
    proc = subprocess.run(
        [sys.executable, str(SCRIPT_PATH), "OVH_APPLICATION_KEY"],
        input=f"{ak}\n",
        text=True,
        capture_output=True,
        env=env,
        timeout=15,
        check=False,
    )
    assert proc.returncode == 0
    assert proc.stderr == ""
    assert (
        proc.stdout.strip()
        == "OK OVH_APPLICATION_KEY: stored, len=16, shape=16 alphanumeric"
    )
    assert ak not in proc.stdout
    assert out_file.read_text(encoding="utf-8") == ak


# --- Bounded stdin I/O & raw stdin controls ---


def test_stdin_bounds_utf8_and_regular_file_fast_reject(tmp_path: Path) -> None:
    env = _clean_base_env(tmp_path, tmp_path / "bin")

    # Regular file > MAX_STDIN_BYTES rejected cleanly via fstat before reading.
    big_file = tmp_path / "big.txt"
    big_file.write_bytes(b"A" * (MOD.MAX_STDIN_BYTES + 1024))
    with big_file.open("r", encoding="utf-8") as fh:
        rc, out, err = _run_main(
            ["ovh-store.py", "OVH_APPLICATION_KEY"], stdin=fh, env=env
        )
    assert rc == 1
    assert out == ""
    assert "exceeds maximum allowed size" in err

    # Binary pipe > MAX_STDIN_BYTES rejected cleanly.
    big_buf = io.TextIOWrapper(
        io.BytesIO(b"A" * (MOD.MAX_STDIN_BYTES + 1)), encoding="utf-8"
    )
    rc, _out, err = _run_main(
        ["ovh-store.py", "OVH_APPLICATION_KEY"], stdin=big_buf, env=env
    )
    assert rc == 1
    assert "exceeds maximum allowed size" in err

    # Invalid UTF-8 bytes on binary stdin rejected cleanly (no unhandled traceback).
    bad_utf8 = io.TextIOWrapper(io.BytesIO(b"\xff\xfe\xfd"), encoding="utf-8")
    rc, _out, err = _run_main(
        ["ovh-store.py", "OVH_APPLICATION_KEY"], stdin=bad_utf8, env=env
    )
    assert rc == 1
    assert "not valid UTF-8" in err

    # Text stream (StringIO) oversize by bytes (multi-byte UTF-8) and lone surrogate.
    wide = io.StringIO("\u00e9" * (MOD.MAX_STDIN_BYTES // 2 + 10))
    rc, _out, err = _run_main(
        ["ovh-store.py", "OVH_APPLICATION_KEY"], stdin=wide, env=env
    )
    assert rc == 1
    assert "exceeds maximum allowed size" in err

    surr = io.StringIO(_synth_ak() + "\ud800")
    rc, _out, err = _run_main(
        ["ovh-store.py", "OVH_APPLICATION_KEY"], stdin=surr, env=env
    )
    assert rc == 1
    assert "lone UTF-16 surrogates" in err

    # Unavailable stdin.
    with pytest.raises(ValueError, match="unavailable"):
        MOD._read_stdin_bounded(None)


@pytest.mark.parametrize(
    "bad_raw",
    [
        "\x00" + _synth_ak(),
        _synth_ak() + "\x00",
        "\x1b[31m" + _synth_ak() + "\x1b[0m",
        "\x9b31m" + _synth_ak(),
        "\x85" + _synth_ak(),
        "\x1c" + _synth_ak(),
        _synth_ak() + "\u200b",
        _synth_ak() + "\u202e",
        _synth_ak() + "\u2028",
        _synth_ak() + "\u2029",
        "\u00a0" + _synth_ak(),
    ],
)
def test_raw_stdin_rejects_controls_ansi_invisible_and_nbsp(
    tmp_path: Path, bad_raw: str
) -> None:
    env = _clean_base_env(tmp_path, tmp_path / "bin")
    rc, out, err = _run_main(
        ["ovh-store.py", "OVH_APPLICATION_KEY"],
        stdin=io.StringIO(bad_raw),
        env=env,
    )
    assert rc == 1
    assert out == ""
    assert _synth_ak() not in err
    assert err.startswith("REFUSED OVH_APPLICATION_KEY:")


# --- Strict type, control-char, HOME, PATH, and timeout validation ---


def test_has_forbidden_char_rejects_all_c0_including_tab_lf_cr_and_unicode() -> None:
    for code in list(range(0x20)) + list(range(0x7F, 0xA0)):
        assert MOD._has_forbidden_char(f"a{chr(code)}b") is True, f"missed U+{code:04X}"
    for ch in (
        "\t",
        "\n",
        "\r",
        "\u200b",
        "\ufeff",
        "\u202e",
        "\u2028",
        "\u2029",
        "\ud800",
        "\udfff",
    ):
        assert MOD._has_forbidden_char(ch) is True
    assert MOD._has_forbidden_char("plain ASCII text 123") is False


def test_shapes_anchors_reject_trailing_newline() -> None:
    for name, val in (
        ("OVH_APPLICATION_KEY", _synth_ak()),
        ("OVH_APPLICATION_SECRET", _synth_as()),
        ("OVH_CONSUMER_KEY", _synth_ck()),
        ("OVH_ENDPOINT", "ovh-us"),
    ):
        pattern, _desc = MOD.SHAPES[name]
        assert pattern.match(val) is not None
        assert pattern.match(val + "\n") is None
        with pytest.raises(ValueError):
            MOD._validate_credential_value(name, val + "\n")
        with pytest.raises(ValueError):
            MOD._validate_credential_value(name, _StrSub(val))


@pytest.mark.parametrize(
    "bad_timeout",
    [
        True,
        False,
        None,
        "10",
        _IntSub(5),
        _FloatSub(5.0),
        0,
        0.0,
        -1,
        -0.1,
        600.1,
        1e9,
        10**400,
        float("nan"),
        float("inf"),
        float("-inf"),
    ],
)
def test_validate_timeout_strict_exact_types_and_bounds(bad_timeout: Any) -> None:
    with pytest.raises(ValueError):
        MOD._validate_timeout(bad_timeout)


def test_validate_timeout_accepts_valid_values() -> None:
    assert MOD._validate_timeout(1) == 1.0
    assert MOD._validate_timeout(0.5) == 0.5
    assert MOD._validate_timeout(600.0) == 600.0


def test_validate_home_and_path_rules(tmp_path: Path) -> None:
    # Accept /tmp/a..b (double dots inside filename, not a '..' segment).
    assert MOD._validate_home("/tmp/a..b") == "/tmp/a..b"
    assert MOD._validate_path_list("/tmp/a..b:/usr/bin") == "/tmp/a..b:/usr/bin"

    for bad_home in (
        "",
        "relative/dir",
        " /tmp/spaced",
        "/tmp/spaced ",
        "/tmp/../etc",
        "../etc",
        "/tmp/bad\x00home",
        "/tmp/bad\nhome",
        "/tmp/bad\thome",
        "/tmp/bad\rhome",
        "/tmp/bad\x1b[31mhome",
        "/tmp/bad\x85home",
        "/tmp/bad\u200bhome",
        _StrSub("/tmp/ok"),
        123,
        None,
    ):
        with pytest.raises(ValueError):
            MOD._validate_home(bad_home)

    with pytest.raises(ValueError, match="PATH"):
        MOD._validate_path_list("/usr/bin:/tmp/../evil")

    # Relative '.' / empty PATH entry must never execute ./sudo-secretspec.
    cwd_bin = _make_fake_secretspec(tmp_path, "exit 0\n")
    assert cwd_bin.is_file()
    with pytest.raises(ValueError, match="not found"):
        MOD._resolve_secretspec_binary({"PATH": ".:relative/bin:"})

    # Symlink to a regular executable (NixOS/Homebrew pattern) is accepted.
    real_dir = tmp_path / "store"
    link_dir = tmp_path / "swbin"
    real_bin = _make_fake_secretspec(real_dir, "exit 0\n")
    link_dir.mkdir()
    link_bin = link_dir / "sudo-secretspec"
    os.symlink(real_bin, link_bin)
    assert MOD._resolve_secretspec_binary({"PATH": str(link_dir)}) == str(link_bin)


def test_build_clean_env_allows_empty_optional_vars(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    base_env = _clean_base_env(tmp_path, bin_dir)
    optional_str_keys = (
        "USER",
        "LOGNAME",
        "TERM",
        "NO_COLOR",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TZ",
    )
    env_with_empty = dict(base_env)
    for key in optional_str_keys:
        env_with_empty[key] = ""
    for key in MOD._PATH_ENV_KEYS:
        env_with_empty[key] = ""

    cleaned = MOD._build_clean_env(env_with_empty)
    for key in optional_str_keys:
        assert key in cleaned and cleaned[key] == ""
    for key in MOD._PATH_ENV_KEYS:
        assert key not in cleaned

    # Required/strict guards still reject empty HOME/PATH, str subclasses, and bad paths.
    with pytest.raises(ValueError, match="HOME"):
        MOD._build_clean_env({**base_env, "HOME": ""})
    with pytest.raises(ValueError, match="PATH"):
        MOD._build_clean_env({**base_env, "PATH": ""})
    with pytest.raises(ValueError, match="exact str"):
        MOD._build_clean_env({**base_env, "LC_ALL": _StrSub("")})
    with pytest.raises(ValueError, match="exact str"):
        MOD._build_clean_env({**base_env, "XDG_CONFIG_HOME": _StrSub("")})
    with pytest.raises(ValueError, match="absolute path"):
        MOD._build_clean_env({**base_env, "XDG_CONFIG_HOME": "relative/dir"})

    # End-to-end invocation succeeds with empty locale, TZ, and XDG/TMPDIR vars.
    capture = tmp_path / "env_captured.txt"
    _make_fake_secretspec(
        bin_dir,
        f"""
        printf 'LC_ALL=[%s] LANG=[%s] TZ=[%s] XDG_SET=[%s]\\n' \\
            "${{LC_ALL+set}}" "${{LANG+set}}" "${{TZ+set}}" "${{XDG_CONFIG_HOME+set}}" > "{capture}"
        exit 0
        """,
    )
    rc, out, err = _run_main(
        ["ovh-store.py", "OVH_ENDPOINT"],
        stdin=io.StringIO("ovh-us"),
        env=env_with_empty,
    )
    assert rc == 0, err
    assert err == ""
    assert out.strip() == "OK OVH_ENDPOINT: stored, len=6, shape=ovh-us|ovh-eu|ovh-ca"
    assert (
        capture.read_text(encoding="utf-8")
        == "LC_ALL=[set] LANG=[set] TZ=[set] XDG_SET=[]\n"
    )


# --- Safe subprocess execution, BrokenPipe, timeout, output cap, killpg guard ---


def test_subprocess_broken_pipe_secret_redaction_and_exit_code(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    ak = _synth_ak()
    tok = _join("cccc", "3333", "dddd", "4444")
    auth_echo = _join("Bea", "rer ", tok)
    _make_fake_secretspec(
        bin_dir,
        f"""
        # Exit immediately without reading stdin, echoing secret and ANSI to stderr.
        printf '\\033[31mbroker rejected {ak} with {auth_echo}\\033[0m\\n' >&2
        exit 7
        """,
    )
    env = _clean_base_env(tmp_path, bin_dir)
    rc, out, err = _run_main(
        ["ovh-store.py", "OVH_APPLICATION_KEY"],
        stdin=io.StringIO(ak),
        env=env,
    )
    assert rc == 7
    assert out == ""
    assert "\x1b" not in err
    assert ak not in err
    assert tok not in err
    assert "FAILED OVH_APPLICATION_KEY:" in err
    assert "[REDACTED]" in err


_DEAD_PROC_STATES: frozenset[str] = frozenset({"Z", "X", "x"})


def _proc_stat_state_and_pgrp(pid: int) -> tuple[str, int] | None:
    raw = Path(f"/proc/{pid}/stat").read_text(encoding="ascii", errors="ignore")
    rparen = raw.rfind(")")
    if rparen == -1:
        return None
    fields = raw[rparen + 2 :].split()
    if len(fields) < 3:
        return None
    return fields[0], int(fields[2])


def _pid_missing(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    except PermissionError:
        return False
    return False


def _is_pid_terminated(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    except PermissionError:
        return False
    if Path("/proc").is_dir():
        try:
            info = _proc_stat_state_and_pgrp(pid)
        except (FileNotFoundError, ProcessLookupError):
            return _pid_missing(pid)
        except (OSError, ValueError):
            return False
        return info is not None and info[0] in _DEAD_PROC_STATES
    try:
        res = subprocess.run(
            ["ps", "-o", "stat=", "-p", str(pid)],
            capture_output=True,
            text=True,
            timeout=2.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    state = res.stdout.strip()
    if res.returncode != 0 and not state:
        return _pid_missing(pid)
    return state.startswith("Z")


def _is_pgrp_terminated(pgid: int) -> bool:
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return True
    except PermissionError:
        return False
    proc_root = Path("/proc")
    if proc_root.is_dir():
        try:
            entries = list(proc_root.iterdir())
        except OSError:
            return False
        for entry in entries:
            if not entry.name.isdigit():
                continue
            try:
                info = _proc_stat_state_and_pgrp(int(entry.name))
            except (FileNotFoundError, ProcessLookupError, ValueError):
                continue
            except OSError:
                return False
            if (
                info is not None
                and info[1] == pgid
                and info[0] not in _DEAD_PROC_STATES
            ):
                return False
        return True
    try:
        res = subprocess.run(
            ["ps", "-axo", "pgid=,stat="],
            capture_output=True,
            text=True,
            timeout=2.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    if res.returncode != 0:
        return False
    for line in res.stdout.splitlines():
        parts = line.split()
        if len(parts) < 2 or not parts[0].isdigit():
            continue
        if int(parts[0]) == pgid and not parts[1].startswith("Z"):
            return False
    return True


def _wait_until_terminated(check_fn: Callable[[], bool], timeout: float = 1.0) -> bool:
    deadline = time.monotonic() + timeout
    while True:
        if check_fn():
            return True
        remaining = deadline - time.monotonic()
        if remaining <= 0.0:
            return False
        time.sleep(min(0.02, remaining))


def test_subprocess_timeout_kills_process_group(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    pid_file = tmp_path / "grandchild.pid"
    _make_fake_secretspec(
        bin_dir,
        f"""
        cat >/dev/null
        sleep 30 &
        echo $! > "{pid_file}"
        wait
        """,
    )
    env = _clean_base_env(tmp_path, bin_dir)
    t0 = time.monotonic()
    rc, out, err = _run_main(
        ["ovh-store.py", "OVH_ENDPOINT"],
        stdin=io.StringIO("ovh-us"),
        env=env,
        timeout=0.4,
    )
    dt = time.monotonic() - t0
    assert rc == 124
    assert out == ""
    assert "timed out" in err
    assert dt < 5.0

    if pid_file.exists():
        gc_pid = int(pid_file.read_text(encoding="utf-8").strip())
        assert _wait_until_terminated(
            lambda: _is_pid_terminated(gc_pid), timeout=1.0
        ), "grandchild process was not killed with process group"


def test_subprocess_output_cap_kills_flooding_child(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    _make_fake_secretspec(
        bin_dir,
        """
        cat >/dev/null
        dd if=/dev/zero bs=4096 count=128 2>/dev/null | tr '\\0' 'x' >&2
        exit 1
        """,
    )
    env = _clean_base_env(tmp_path, bin_dir)
    rc, out, err = _run_main(
        ["ovh-store.py", "OVH_ENDPOINT"],
        stdin=io.StringIO("ovh-us"),
        env=env,
        timeout=5.0,
    )
    assert rc == 1
    assert out == ""
    assert "exceeded" in err


def test_subprocess_signal_exit_code_mapped_to_128_plus_sig(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    _make_fake_secretspec(
        bin_dir,
        """
        cat >/dev/null
        kill -TERM $$
        """,
    )
    env = _clean_base_env(tmp_path, bin_dir)
    rc, out, err = _run_main(
        ["ovh-store.py", "OVH_ENDPOINT"],
        stdin=io.StringIO("ovh-us"),
        env=env,
        timeout=5.0,
    )
    assert rc == 128 + signal.SIGTERM
    assert out == ""
    assert "FAILED OVH_ENDPOINT:" in err


def test_kill_process_group_guards_invalid_pids() -> None:
    class _FakeProc:
        def __init__(self, pid: Any) -> None:
            self.pid = pid

        def poll(self) -> int | None:
            return None

        def wait(self, timeout: float | None = None) -> int:
            return 0

    with mock.patch.object(MOD.os, "killpg") as killpg_mock:
        for bad_pid in (
            None,
            0,
            1,
            -1,
            -42,
            True,
            False,
            "123",
            _IntSub(99999),
            os.getpgrp(),
        ):
            MOD._kill_process_group(_FakeProc(bad_pid))
        killpg_mock.assert_not_called()


def test_kill_process_group_escalates_when_leader_exits_early() -> None:
    class _EarlyLeaderProc:
        def __init__(self, pid: int) -> None:
            self.pid = pid
            self.poll_calls = 0

        def poll(self) -> int | None:
            self.poll_calls += 1
            return 0

        def wait(self, timeout: float | None = None) -> int:
            return 0

    target_pid = os.getpgrp() + 100_000
    seen_sigs: list[int] = []
    killed = False

    def _fake_killpg(pgid: int, sig: int) -> None:
        nonlocal killed
        assert pgid == target_pid
        seen_sigs.append(sig)
        if sig == signal.SIGKILL:
            killed = True
        elif sig == 0 and killed:
            raise ProcessLookupError

    proc = _EarlyLeaderProc(target_pid)
    with (
        mock.patch.object(MOD, "_KILL_GRACE_SECONDS", 0.05),
        mock.patch.object(MOD.os, "killpg", side_effect=_fake_killpg),
    ):
        MOD._kill_process_group(proc)

    assert proc.poll_calls >= 1
    assert seen_sigs[0] == signal.SIGTERM
    assert 0 in seen_sigs
    assert signal.SIGKILL in seen_sigs
    assert (
        seen_sigs.index(signal.SIGTERM)
        < seen_sigs.index(0)
        < seen_sigs.index(signal.SIGKILL)
    )


def test_kill_process_group_kills_sigterm_ignoring_descendant() -> None:
    # Leader keeps default SIGTERM (exits immediately), descendant ignores SIGTERM.
    child_code = (
        "import signal, time; "
        "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
        "time.sleep(30)"
    )
    leader_code = (
        "import subprocess, sys, time; "
        f"p = subprocess.Popen([sys.executable, '-c', {child_code!r}]); "
        "print(p.pid, flush=True); "
        "time.sleep(30)"
    )
    with subprocess.Popen(
        [sys.executable, "-c", leader_code],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        start_new_session=True,
    ) as proc:
        assert proc.stdout is not None
        line = proc.stdout.readline().strip()
        assert line.isdigit(), f"unexpected child pid line: {line!r}"
        child_pid = int(line)
        try:
            MOD._kill_process_group(proc)
            assert proc.poll() is not None
            assert _wait_until_terminated(
                lambda: _is_pid_terminated(child_pid), timeout=1.0
            ), f"descendant pid {child_pid} still alive"
            assert _wait_until_terminated(
                lambda: _is_pgrp_terminated(proc.pid), timeout=1.0
            ), f"process group {proc.pid} still has live members"
        finally:
            for sig_fn in (
                lambda: os.killpg(proc.pid, signal.SIGKILL),
                lambda: os.kill(child_pid, signal.SIGKILL),
            ):
                try:
                    sig_fn()
                except OSError:
                    pass


def test_is_pid_and_pgrp_terminated_distinguish_zombie_from_live(
    tmp_path: Path,
) -> None:
    stat_file = tmp_path / "stat"
    stat_file.write_text("42 (weird ) name) Z 1 42 42 0\n", encoding="ascii")
    with (
        mock.patch.object(os, "kill"),
        mock.patch.object(
            Path, "read_text", return_value=stat_file.read_text(encoding="ascii")
        ),
    ):
        assert _is_pid_terminated(42) is True

    with (
        mock.patch.object(os, "kill"),
        mock.patch.object(Path, "read_text", return_value="42 (sleep) S 1 42 42 0\n"),
    ):
        assert _is_pid_terminated(42) is False

    with mock.patch.object(os, "kill", side_effect=ProcessLookupError):
        assert _is_pid_terminated(42) is True

    with (
        mock.patch.object(os, "killpg"),
        mock.patch.object(Path, "iterdir", return_value=[Path("/proc/42")]),
        mock.patch.object(
            Path, "read_text", return_value="42 (weird ) name) Z 1 42 42 0\n"
        ),
    ):
        assert _is_pgrp_terminated(42) is True

    with (
        mock.patch.object(os, "killpg"),
        mock.patch.object(Path, "iterdir", return_value=[Path("/proc/42")]),
        mock.patch.object(Path, "read_text", return_value="42 (sleep) S 1 42 42 0\n"),
    ):
        assert _is_pgrp_terminated(42) is False

    with mock.patch.object(os, "killpg", side_effect=ProcessLookupError):
        assert _is_pgrp_terminated(42) is True


def test_run_store_command_selector_failure_cleans_up_child(tmp_path: Path) -> None:
    class _FakePipe:
        def __init__(self) -> None:
            self.closed = False

        def close(self) -> None:
            self.closed = True

    class _FakeProc:
        def __init__(self) -> None:
            self.pid = os.getpgrp() + 100_001
            self.stdin = _FakePipe()
            self.stdout = _FakePipe()
            self.stderr = _FakePipe()

        def poll(self) -> int | None:
            return None

    fake_proc = _FakeProc()
    bin_path = str(tmp_path / "sudo-secretspec")
    env = {"HOME": str(tmp_path), "PATH": str(tmp_path)}
    with (
        mock.patch.object(MOD.subprocess, "Popen", return_value=fake_proc),
        mock.patch.object(
            MOD.selectors, "DefaultSelector", side_effect=OSError("enfile")
        ),
        mock.patch.object(MOD, "_kill_process_group") as kill_mock,
        pytest.raises(OSError, match="enfile"),
    ):
        MOD._run_store_command(bin_path, "OVH_ENDPOINT", "ovh-us", env=env)
    kill_mock.assert_called_once_with(fake_proc)
    assert fake_proc.stdin.closed
    assert fake_proc.stdout.closed
    assert fake_proc.stderr.closed


def test_run_store_command_interrupt_kills_group_even_after_leader_exit(
    tmp_path: Path,
) -> None:
    class _FakePipe:
        def __init__(self) -> None:
            self.closed = False

        def fileno(self) -> int:
            return 99

        def close(self) -> None:
            self.closed = True

    class _FakeProc:
        def __init__(self) -> None:
            self.pid = os.getpgrp() + 100_002
            self.stdin = _FakePipe()
            self.stdout = _FakePipe()
            self.stderr = _FakePipe()

        def poll(self) -> int | None:
            # Leader already exited while a descendant still holds a pipe open.
            return 0

    class _FakeSelector:
        def __init__(self) -> None:
            self.closed = False
            self._map: dict[int, object] = {}

        def register(self, fileobj: Any, events: int, data: Any = None) -> None:
            self._map[id(fileobj)] = (fileobj, events, data)

        def get_map(self) -> dict[int, object]:
            return self._map

        def select(self, timeout: float | None = None) -> list[Any]:
            raise KeyboardInterrupt

        def close(self) -> None:
            self.closed = True

    fake_proc = _FakeProc()
    fake_sel = _FakeSelector()
    bin_path = str(tmp_path / "sudo-secretspec")
    env = {"HOME": str(tmp_path), "PATH": str(tmp_path)}
    with (
        mock.patch.object(MOD.subprocess, "Popen", return_value=fake_proc),
        mock.patch.object(MOD.os, "set_blocking"),
        mock.patch.object(MOD.selectors, "DefaultSelector", return_value=fake_sel),
        mock.patch.object(MOD, "_kill_process_group") as kill_mock,
        pytest.raises(KeyboardInterrupt),
    ):
        MOD._run_store_command(bin_path, "OVH_ENDPOINT", "ovh-us", env=env)
    kill_mock.assert_called_once_with(fake_proc)
    assert fake_sel.closed
    assert fake_proc.stdin.closed
    assert fake_proc.stdout.closed
    assert fake_proc.stderr.closed


# --- Shared bin/diag_redact.py delegation, exact-secret scrubbing, and portability ---


def test_sanitize_diagnostic_delegates_to_shared_diag_redact() -> None:
    bin_dir = str(REPO_ROOT / "bin")
    if bin_dir not in sys.path:
        sys.path.insert(0, bin_dir)
    import diag_redact

    assert MOD.REDACTED == diag_redact.REDACTED
    assert MOD.DEFAULT_MAX_LEN == diag_redact.DEFAULT_MAX_LEN
    assert MOD._shared_sanitize_diagnostic is diag_redact.sanitize_diagnostic

    with mock.patch.object(
        MOD,
        "_shared_sanitize_diagnostic",
        wraps=diag_redact.sanitize_diagnostic,
    ) as spy:
        out = MOD.sanitize_diagnostic("hello", max_len=64, single_line=True)
        assert out == "hello"
        spy.assert_called_once_with(
            "hello",
            max_len=64,
            max_bytes=None,
            single_line=True,
        )

    with mock.patch.object(
        MOD,
        "_shared_sanitize_diagnostic",
        wraps=diag_redact.sanitize_diagnostic,
    ) as spy:
        out = MOD._format_diagnostic("plain error")
        assert out == "plain error"
        spy.assert_called_once_with(
            "plain error",
            max_len=MOD.MAX_DIAG_CHARS,
            max_bytes=None,
            single_line=True,
        )

    # Exact-secret scrubbing handles straddling truncation boundaries without splitting [REDACTED].
    ak = _synth_ak()
    straddling = ("x" * (MOD.MAX_DIAG_CHARS - 4)) + ak + " tail"
    formatted = MOD._format_diagnostic(straddling, secrets=(ak,))
    assert len(formatted) <= MOD.MAX_DIAG_CHARS
    assert ak not in formatted
    assert ak[:8] not in formatted
    assert "[RED" not in formatted or MOD.REDACTED in formatted

    assert (
        MOD.sanitize_diagnostic(f"val {ak}", secrets=(ak,), max_len=None)
        == f"val {MOD.REDACTED}"
    )
    assert MOD.sanitize_diagnostic(f"val {ak}", secrets=(ak,), max_len=0) == ""
    with pytest.raises(TypeError):
        MOD.sanitize_diagnostic(f"val {ak}", secrets=(ak,), max_len=True)


def test_sanitize_diagnostic_integration_redaction_and_preservation() -> None:
    secret = "aaaa1111bbbb2222"
    gh_tok = _join("gh", "p_", "aaaa1111bbbb2222cccc3333")
    cases = [
        (
            _join("\x1b[31merr\x1b[0m ht", "tps://alice:", secret, "@192.0.2.55/r"),
            (secret, "\x1b"),
        ),
        (_join("Authori", "zation: Bea", "rer ", secret), (secret,)),
        (_join("OVH_APPLICATION_", "KEY: ", secret), (secret,)),
        (_join("ovh_application_", "secret=", secret), (secret,)),
        (_join("tok=", gh_tok), (gh_tok,)),
        (
            _join("cu", "rl", " -", "u ", "alice:", secret, " https://192.0.2.55/a"),
            (secret,),
        ),
        (
            _join(
                "cu",
                "rl",
                " --",
                "us",
                "er=",
                "alice:",
                secret,
                " https://192.0.2.55/a",
            ),
            (secret,),
        ),
    ]
    for sample, forbidden in cases:
        once = MOD.sanitize_diagnostic(sample)
        twice = MOD.sanitize_diagnostic(once)
        assert once == twice
        assert MOD.REDACTED in once
        for item in forbidden:
            assert item not in once

    benign = (
        "OK OVH_ENDPOINT: stored, len=6, shape=ovh-us|ovh-eu|ovh-ca",
        "git@github.com:owner/repo.git",
        "https://example.com/path?foo=bar&page=2",
        "exit code=0 status=ok",
        "python -u script.py",
        "adb --user 0",
        MOD.REDACTED,
    )
    for item in benign:
        assert MOD.sanitize_diagnostic(item) == item


def test_sys_path_idempotent_symlink_and_copied_skill_fallback(tmp_path: Path) -> None:
    clean_path = [entry for entry in sys.path if entry != MOD._BIN_DIR]
    with mock.patch.object(sys, "path", clean_path):
        for mod_name in ("ovh_store_reload_1", "ovh_store_reload_2"):
            try:
                spec = importlib.util.spec_from_file_location(
                    mod_name, str(SCRIPT_PATH)
                )
                assert spec is not None and spec.loader is not None
                reloaded = importlib.util.module_from_spec(spec)
                sys.modules[mod_name] = reloaded
                spec.loader.exec_module(reloaded)
                assert sys.path.count(MOD._BIN_DIR) == 1
            finally:
                sys.modules.pop(mod_name, None)

    ak = _synth_ak()
    bin_dir = tmp_path / "bin"
    stored = tmp_path / "stored.txt"
    _make_fake_secretspec(
        bin_dir,
        f"""
        cat > "{stored}"
        exit 0
        """,
    )
    env = _clean_base_env(tmp_path, bin_dir)

    # 1. Symlinked invocation in isolated Python mode (-I).
    link_path = tmp_path / "ovh_store_link.py"
    link_path.symlink_to(SCRIPT_PATH)
    proc = subprocess.run(
        [sys.executable, "-I", str(link_path), "OVH_APPLICATION_KEY"],
        input=f"{ak}\n",
        text=True,
        capture_output=True,
        env=env,
        timeout=20,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert "ModuleNotFoundError" not in proc.stderr
    assert stored.read_text(encoding="utf-8") == ak

    # 2. Completely isolated skill copy without repo bin/ or .skill-everywhere marker.
    iso_skill = tmp_path / "isolated" / "ovhcloud-api"
    shutil.copytree(SCRIPT_PATH.parents[1], iso_skill)
    iso_script = iso_skill / "scripts" / "ovh-store.py"
    fail_bin = tmp_path / "fail_bin"
    tok = _join("cccc", "3333", "dddd", "4444")
    quoted_kv = _join("eeee", "5555")
    quoted_bearer = _join("ffff", "6666")
    _make_fake_secretspec(
        fail_bin,
        f"""
        printf '\\033[31mrejected {ak} ht''tps://alice:{tok}@192.0.2.55 api_key="{quoted_kv}" Bea''rer "{quoted_bearer}"\\033[0m\\n' >&2
        exit 9
        """,
    )
    iso_proc = subprocess.run(
        [sys.executable, "-I", str(iso_script), "OVH_APPLICATION_KEY"],
        input=f"{ak}\n",
        text=True,
        capture_output=True,
        env=_clean_base_env(tmp_path, fail_bin),
        timeout=20,
        check=False,
    )
    assert iso_proc.returncode == 9, iso_proc.stderr
    assert "ModuleNotFoundError" not in iso_proc.stderr
    assert ak not in iso_proc.stderr
    assert tok not in iso_proc.stderr
    assert quoted_kv not in iso_proc.stderr
    assert quoted_bearer not in iso_proc.stderr
    assert "\x1b" not in iso_proc.stderr
    assert MOD.REDACTED in iso_proc.stderr

    # 3. Copied skill install with .skill-everywhere marker resolves shared bin/diag_redact.py.
    marked_skill = tmp_path / "marked" / "ovhcloud-api"
    shutil.copytree(SCRIPT_PATH.parents[1], marked_skill)
    (marked_skill / ".skill-everywhere").write_text(
        f"source={SCRIPT_PATH.parents[1]}\n",
        encoding="utf-8",
    )
    marked_script = marked_skill / "scripts" / "ovh-store.py"
    probe = subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            (
                "import importlib.util; "
                f"sp = importlib.util.spec_from_file_location('ovh_m', {str(marked_script)!r}); "
                "m = importlib.util.module_from_spec(sp); sp.loader.exec_module(m); "
                "assert m._shared_sanitize_diagnostic is not m._fallback_sanitize_diagnostic; "
                "u = 'ht' + 'tps://alice:' + 'aaaa1111bbbb2222' + '@192.0.2.55'; "
                "assert 'aaaa1111bbbb2222' not in m.sanitize_diagnostic(u); "
                "print('SHARED_OK')"
            ),
        ],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert probe.returncode == 0, probe.stderr
    assert "SHARED_OK" in probe.stdout


def test_fallback_sanitizer_quoted_json_unclosed_and_linear_time() -> None:
    sec_a = _join("aaaa", "1111")
    sec_b = _join("bbbb", "2222")
    cases: list[tuple[str, str, tuple[str, ...]]] = [
        (f'api_key="{sec_a}"', 'api_key="[REDACTED]"', (sec_a,)),
        (f"password='{sec_a}'", "password='[REDACTED]'", (sec_a,)),
        (
            f'{{"api_key": "{sec_a}", "ok": 1}}',
            '{"api_key": "[REDACTED]", "ok": 1}',
            (sec_a,),
        ),
        (
            f'{{\\"api_key\\": \\"{sec_a}\\", \\"ok\\": 1}}',
            '{\\"api_key\\": \\"[REDACTED]\\", \\"ok\\": 1}',
            (sec_a,),
        ),
        (
            f'api_key="{sec_a}\nX-Ok: 1',
            'api_key="[REDACTED]" X-Ok: 1',
            (sec_a,),
        ),
        (
            f"password='{sec_a}\nX-Ok: 1",
            "password='[REDACTED]' X-Ok: 1",
            (sec_a,),
        ),
        (
            _join("Bea", 'rer "', sec_b, '"'),
            _join("Bea", 'rer "[REDACTED]"'),
            (sec_b,),
        ),
        (
            _join("Bea", "rer '", sec_b, "'"),
            _join("Bea", "rer '[REDACTED]'"),
            (sec_b,),
        ),
        (
            _join("Bea", 'rer "', sec_b, "\nX-Ok: 1"),
            _join("Bea", 'rer "[REDACTED]" X-Ok: 1'),
            (sec_b,),
        ),
        (
            _join('{"Authorization": "', "Bea", 'rer \\"', sec_b, '\\""}'),
            _join('{"Authorization": "', "Bea", 'rer \\"[REDACTED]\\""}'),
            (sec_b,),
        ),
        (
            _join("ovh_application_", 'secret="', sec_a, '"'),
            'ovh_application_secret="[REDACTED]"',
            (sec_a,),
        ),
    ]
    for raw, expected, forbidden in cases:
        once = MOD._fallback_sanitize_diagnostic(raw)
        twice = MOD._fallback_sanitize_diagnostic(once)
        assert once == expected, f"{raw!r} -> {once!r} != {expected!r}"
        assert twice == once, f"not idempotent: {once!r} -> {twice!r}"
        for item in forbidden:
            assert item not in once

    # Adversarial 50k inputs stay strictly linear-time (no ReDoS).
    for payload in (
        'api_key="' + ("\\" * 50_000),
        _join("Bea", 'rer "') + ("a" * 50_000),
        'api_key=\\"' + ("a" * 50_000),
        ("a" * 50_000) + _join(" ht", "tps://alice:aaaa1111@192.0.2.55"),
    ):
        t0 = time.perf_counter()
        out = MOD._fallback_sanitize_diagnostic(payload, max_len=None)
        dt = time.perf_counter() - t0
        assert dt < 0.2, f"fallback sanitizer took {dt:.3f}s on 50k input"
        assert MOD.REDACTED in out
