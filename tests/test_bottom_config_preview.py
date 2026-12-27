"""Tests for skills/bottom-config/scripts/preview.py hardening."""

from __future__ import annotations

import ast
import importlib.util
import io
import os
import shutil
import stat
import subprocess
import sys
import textwrap
import time
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import ModuleType, SimpleNamespace
from unittest import mock

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
PREVIEW_PATH = REPO_ROOT / "skills" / "bottom-config" / "scripts" / "preview.py"


def _join(*parts: str) -> str:
    return "".join(parts)


def _load_preview() -> ModuleType:
    spec = importlib.util.spec_from_file_location("bottom_config_preview", PREVIEW_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


PREVIEW = _load_preview()


def _make_fake_bin(path: Path, body: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/bin/sh\n" + textwrap.dedent(body), encoding="utf-8")
    os.chmod(path, 0o755)
    return path


def _base_env(tmp_path: Path, *, path_val: str | None = None) -> dict[str, str]:
    resolved_path = (
        os.environ.get("PATH", "/usr/bin:/bin") if path_val is None else path_val
    )
    return {
        "HOME": str(tmp_path),
        "PATH": resolved_path,
        "TERM": "xterm-256color",
    }


def _run_main(
    argv: list[str],
    *,
    env: dict[str, str],
) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = PREVIEW.main(argv, env=env)
    return rc, out.getvalue(), err.getvalue()


def test_python39_syntax_and_no_forbidden_constructs() -> None:
    source = PREVIEW_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(PREVIEW_PATH), feature_version=(3, 9))
    for node in ast.walk(tree):
        assert not isinstance(node, ast.Assert), (
            "production code must not contain assert"
        )
    assert _join("type", ": ", "ignore") not in source
    assert _join("no", "sec") not in source
    assert _join("filter", "=", '"', "data", '"') not in source
    assert _join("adversary", "-", "verdict") not in source
    assert _join("/", "ho", "me/") not in source
    assert _join("/", "Us", "ers/") not in source
    assert not any(
        isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and ".*" in node.value
        for node in ast.walk(tree)
    ), "regexes must not contain '.*'"
    mode = stat.S_IMODE(os.lstat(PREVIEW_PATH).st_mode)
    assert mode & 0o111, "preview.py must remain executable"


def test_help_works_without_home() -> None:
    out = io.StringIO()
    with redirect_stdout(out), pytest.raises(SystemExit) as exc:
        PREVIEW.main(["--help"], env={"PATH": "/usr/bin:/bin"})
    assert exc.value.code == 0
    text = out.getvalue()
    for flag in ("--config", "--bin", "--width", "--height", "--keys", "--seconds"):
        assert flag in text


@pytest.mark.skipif(shutil.which("tmux") is None, reason="tmux not installed")
def test_live_tmux_preview_happy_path_and_env_allowlist(tmp_path: Path) -> None:
    cfg = tmp_path / "a..b" / "bottom.toml"
    cfg.parent.mkdir(parents=True)
    cfg.write_text(
        "[processes]\nsplit_command = true\n# separator ┊ ellipsis …\n",
        encoding="utf-8",
    )

    fake_btm = _make_fake_bin(
        tmp_path / "a..b" / "btm-mt",
        """\
        printf 'ARGS:%s\\n' "$*"
        if [ -n "${FAKE_SECRET_ENV:-}" ]; then
          printf 'LEAKED_ENV\\n'
        else
          printf 'ENV_CLEAN\\n'
        fi
        sleep 5
        """,
    )
    env = _base_env(tmp_path)
    env["FAKE_SECRET_ENV"] = _join("top", "secret", "value")
    env[_join("AWS_SECRET_", "ACCESS_KEY")] = _join("demo", "val", "0000")

    rc, stdout, stderr = _run_main(
        [
            "--config",
            str(cfg),
            "--bin",
            str(fake_btm),
            "--width",
            "120",
            "--height",
            "20",
            "--seconds",
            "0.4",
            "--",
            "--hide_table_gap",
            "--color",
            "nord",
        ],
        env=env,
    )
    assert rc == 0, stderr
    assert stderr == ""
    unwrapped = " ".join(part.strip() for part in stdout.splitlines())
    assert "ENV_CLEAN" in stdout
    assert "LEAKED_ENV" not in stdout
    assert "--default_widget_type proc" in unwrapped
    assert "--hide_table_gap --color nord" in unwrapped


@pytest.mark.skipif(shutil.which("tmux") is None, reason="tmux not installed")
def test_live_tmux_keys_literal_dash_and_exit_1_on_early_exit(tmp_path: Path) -> None:
    cfg = tmp_path / "bottom.toml"
    cfg.write_text('title = "ok"\n', encoding="utf-8")
    cat_bin = _make_fake_bin(tmp_path / "reader", "exec cat\n")
    env = _base_env(tmp_path)
    orig_run = PREVIEW._run_capture

    def _run_with_pause(cmd, **kwargs):
        res = orig_run(cmd, **kwargs)
        if "new-session" in cmd or "send-keys" in cmd:
            time.sleep(0.2)
        return res

    with mock.patch.object(PREVIEW, "_run_capture", side_effect=_run_with_pause):
        rc, stdout, stderr = _run_main(
            [
                "--config",
                str(cfg),
                "--bin",
                str(cat_bin),
                "--keys=-tP",
                "--seconds",
                "0.2",
            ],
            env=env,
        )
    assert rc == 0, stderr
    assert "-tP" in stdout

    exit_fast = _make_fake_bin(tmp_path / "exiter", "exit 0\n")
    rc2, stdout2, stderr2 = _run_main(
        ["--config", str(cfg), "--bin", str(exit_fast), "--seconds", "0.3"],
        env=env,
    )
    assert rc2 == 1
    assert stdout2 == ""
    assert "btm exited before it could be captured" in stderr2


def test_defaults_from_home_and_missing_tmux(tmp_path: Path) -> None:
    cfg = tmp_path / ".config" / "bottom" / "bottom.toml"
    cfg.parent.mkdir(parents=True)
    cfg.write_text("a = 1\n", encoding="utf-8")
    _make_fake_bin(tmp_path / ".local" / "bin" / "btm-mt", "sleep 2\n")

    empty_path = tmp_path / "empty-bin"
    empty_path.mkdir()
    rc, _, stderr = _run_main([], env=_base_env(tmp_path, path_val=str(empty_path)))
    assert rc == 2
    assert "tmux not found" in stderr

    # Explicit --config/--bin work even when HOME is unset.
    no_home_env = {"PATH": str(empty_path)}
    rc2, _, stderr2 = _run_main(
        ["--config", str(cfg), "--bin", str(tmp_path / ".local/bin/btm-mt")],
        env=no_home_env,
    )
    assert rc2 == 2
    assert "tmux not found" in stderr2

    # Missing HOME fails cleanly when defaults are needed.
    rc3, _, stderr3 = _run_main([], env={"PATH": str(empty_path)})
    assert rc3 == 2
    assert "HOME is not set" in stderr3


def test_new_session_failure_stderr_is_sanitized(tmp_path: Path) -> None:
    cfg = tmp_path / "bottom.toml"
    cfg.write_text("ok = true\n", encoding="utf-8")
    bin_file = _make_fake_bin(tmp_path / "btm-mt", "exit 0\n")
    secret = _join("ghp_", "0" * 24)
    hdr_line = _join("Authori", "zation: ", "Bea", "rer ", secret)
    fake_tmux = _make_fake_bin(
        tmp_path / "bin" / "tmux",
        f"printf '{hdr_line}\\n' >&2\nexit 1\n",
    )
    assert fake_tmux.exists()
    env = _base_env(tmp_path, path_val=str(tmp_path / "bin"))
    rc, stdout, stderr = _run_main(
        ["--config", str(cfg), "--bin", str(bin_file), "--seconds", "0"],
        env=env,
    )
    assert rc == 2
    assert stdout == ""
    assert secret not in stderr
    assert "[REDACTED]" in stderr


def test_binary_and_config_safe_io_guards(tmp_path: Path) -> None:
    cfg = tmp_path / "bottom.toml"
    cfg.write_text("k = 1\n", encoding="utf-8")
    hardlink_src = tmp_path / "hl-src.toml"
    hardlink_src.write_text("k = 2\n", encoding="utf-8")
    hardlink_cfg = tmp_path / "hl-dst.toml"
    os.link(hardlink_src, hardlink_cfg)
    real_bin = _make_fake_bin(tmp_path / "btm-mt", "exit 0\n")
    nonexec_bin = tmp_path / "nonexec"
    nonexec_bin.write_text("#!/bin/sh\n", encoding="utf-8")
    os.chmod(nonexec_bin, 0o644)
    sym_bin = tmp_path / "sym-btm"
    sym_bin.symlink_to(real_bin)
    sym_cfg = tmp_path / "sym.toml"
    sym_cfg.symlink_to(cfg)
    fifo_cfg = tmp_path / "fifo.toml"
    os.mkfifo(fifo_cfg)
    bad_utf8 = tmp_path / "bad-utf8.toml"
    bad_utf8.write_bytes(b"\xff\xfe\x00")
    big_cfg = tmp_path / "big.toml"
    big_cfg.write_bytes(b"a = 1\n" + b"#" * (PREVIEW.MAX_TOML_BYTES + 16))
    trav_cfg = str(tmp_path / "sub" / ".." / "bottom.toml")
    (tmp_path / "sub").mkdir()

    env = _base_env(tmp_path)
    fake_tmux = _make_fake_bin(tmp_path / "bin" / "tmux", "exit 0\n")
    assert fake_tmux.exists()
    env["PATH"] = str(tmp_path / "bin")

    for bad_bin, msg in (
        (tmp_path / "missing-btm", "binary not found"),
        (sym_bin, "symlink"),
        (tmp_path / "sub", "not a regular file"),
        (nonexec_bin, "not executable"),
    ):
        rc, _, err = _run_main(["--config", str(cfg), "--bin", str(bad_bin)], env=env)
        assert rc == 2
        assert msg in err

    for bad_cfg in (
        sym_cfg,
        hardlink_cfg,
        fifo_cfg,
        tmp_path / "sub",
        bad_utf8,
        big_cfg,
        Path(trav_cfg),
    ):
        rc, _, err = _run_main(
            ["--config", str(bad_cfg), "--bin", str(real_bin)], env=env
        )
        assert rc == 2
        assert err.strip() != ""

    with pytest.raises(ValueError, match="hardlink"):
        PREVIEW._read_regular_file_text(hardlink_cfg, max_bytes=1024)

    # Streaming byte-cap enforcement even if fstat lies about st_size.
    fake_st = SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_size=1, st_nlink=1)
    with (
        mock.patch.object(PREVIEW.os, "open", return_value=99),
        mock.patch.object(PREVIEW.os, "fstat", return_value=fake_st),
        mock.patch.object(PREVIEW.os, "close"),
        mock.patch.object(PREVIEW.os, "read", side_effect=[b"a" * 64, b"b" * 64, b""]),
        pytest.raises(ValueError, match="byte limit"),
    ):
        PREVIEW._read_regular_file_text(cfg, max_bytes=100)


def test_cli_dim_seconds_keys_extra_and_tmpdir_validation(tmp_path: Path) -> None:
    cfg = tmp_path / "bottom.toml"
    cfg.write_text("ok = true\n", encoding="utf-8")
    bin_file = _make_fake_bin(tmp_path / "btm-mt", "exit 0\n")
    _make_fake_bin(tmp_path / "bin" / "tmux", "exit 0\n")
    env = _base_env(tmp_path, path_val=str(tmp_path / "bin"))

    bad_flag_cases = [
        ["--width", "0"],
        ["--width=-1"],
        ["--width", "1001"],
        ["--width", "abc"],
        ["--height", "0"],
        ["--height", "501"],
        ["--seconds=-1"],
        ["--seconds", "nan"],
        ["--seconds", "inf"],
        ["--seconds=-inf"],
        ["--seconds", "1e9"],
        ["--seconds", "1e999"],
        ["--seconds", "10**400"],
        ["--seconds", "true"],
        ["--seconds", "600.1"],
        ["--keys", "a\nb"],
        ["--keys", "a\tb"],
        ["--keys", "a\rb"],
        ["--keys", "\x1b[A"],
        ["--keys", "x" * (PREVIEW.MAX_KEYS_LEN + 1)],
        ["--", "ok", "bad\x00arg"],
        ["--", *([f"--a{i}" for i in range(PREVIEW.MAX_EXTRA_ARGS + 1)])],
    ]
    for extra in bad_flag_cases:
        rc, _, err = _run_main(
            ["--config", str(cfg), "--bin", str(bin_file), *extra], env=env
        )
        assert rc == 2, f"expected rc=2 for {extra!r}, got {rc}: {err!r}"

    bad_tmpdir_env = dict(env)
    bad_tmpdir_env["TMPDIR"] = str(tmp_path / "does-not-exist-tmp")
    rc, _, _ = _run_main(
        ["--config", str(cfg), "--bin", str(bin_file), "--seconds", "0"],
        env=bad_tmpdir_env,
    )
    assert rc == 2

    dotdot_tmpdir_env = dict(env)
    dotdot_tmpdir_env["TMPDIR"] = "/tmp/a/../b"
    rc2, _, _ = _run_main(
        ["--config", str(cfg), "--bin", str(bin_file), "--seconds", "0"],
        env=dotdot_tmpdir_env,
    )
    assert rc2 == 2


def test_exact_validation_and_home_rules() -> None:
    class StrSub(str):
        pass

    assert PREVIEW._validate_home("/tmp/a..b") == Path("/tmp/a..b")
    for bad_home in (
        StrSub("/tmp/ok"),
        b"/tmp/ok",
        "",
        "relative/path",
        " /tmp/ok",
        "/tmp/ok ",
        "/tmp/../ok",
        "/tmp/ok\t",
        "/tmp/ok\n",
        "/tmp/ok\r",
        "/tmp/ok\x00",
        "/tmp/ok\x1b[31m",
        "/tmp/ok\x7f",
        "/tmp/ok\x80",
        "/tmp/ok\u200b",
        "/tmp/ok\ud800",
        "/tmp/ok\u2028",
        "/tmp/ok\u2029",
    ):
        with pytest.raises(ValueError):
            PREVIEW._validate_home(bad_home)

    for bad_timeout in (
        True,
        False,
        "1",
        float("nan"),
        float("inf"),
        float("-inf"),
        0,
        -1,
        600.1,
        1e9,
        10**400,
    ):
        with pytest.raises(ValueError):
            PREVIEW._require_exact_timeout(bad_timeout)
    assert PREVIEW._require_exact_timeout(1) == 1.0
    assert PREVIEW._require_exact_timeout(600.0) == 600.0
    assert PREVIEW._require_exact_timeout(0, allow_zero=True) == 0.0


def test_toml_preparse_gate_and_py39_fallback() -> None:
    valid_samples = [
        "",
        '[processes]\nsplit_command = true\nseparator = "┊"\n',
        '[[row]]\nratio = 30\nitems = [{ type = "proc", ratio = 1 }]\n',
        "a.b.c = 1\nmax_ok = 1e+308\nhex_ok = 0xdeadbeef\noct_ok = 0o755\nbin_ok = 0b1010\n",
        "ml = \"\"\"\nhello\nworld\n\"\"\"\nlit = '''a\\nb'''\nwhen = 2026-12-21T05:00:00Z\n",
        'foo.123.bar = "numeric key"\n',
        "column1e999 = true\n",
        "inline = { column1e999 = 1, 1e999 = 2 }\n",
        "subnormal = 1e-309\nunderflow = 1e-324\n",
        "a = 1e-999\n",
    ]
    for sample in valid_samples:
        assert isinstance(PREVIEW._strict_toml_loads(sample), dict)

    invalid_samples = [
        "a = " + "9" * 65,
        "a = 0x" + "f" * 54,
        "a = 1e999",
        "a = 1e+309",
        "a = [1e999]",
        "a = 1.0e999",
        "a = 10e308",
        "a = 1e-" + "0" * 200,
        "a = 1." + "0" * 200,
        "a = nan",
        "a = inf",
        "a = -inf",
        "a = +nan",
        "a = +inf",
        "a = 1\na = 2",
        'a = 1\n"\\u0061" = 2',
        "[t]\na = 1\n[t]\nb = 2",
        'a = "\\uD800"',
        'a = "\\U0000DFFF"',
        "a = '\ud800'",
        "# comment \ud800\na = 1",
        "a = " + "[" * 40 + "1" + "]" * 40,
        "a = " + "{ a = " * 40 + "1" + " }" * 40,
        ".".join(f"k{i}" for i in range(40)) + " = 1",
        "[" + ".".join(f"k{i}" for i in range(40)) + "]",
        "a = [1, 2",
        "a = 1}",
        "a = 1]",
        "a = \x00",
    ]
    for bad in invalid_samples:
        with pytest.raises(ValueError):
            PREVIEW._strict_toml_loads(bad)

    with pytest.raises(ValueError, match="node limit"):
        PREVIEW._strict_toml_loads("a = [1, 2, 3, 4, 5, 6, 7, 8]", max_nodes=5)

    with (
        mock.patch.object(PREVIEW, "tomllib", None),
        pytest.raises(ValueError, match="TOML parser unavailable"),
    ):
        PREVIEW._strict_toml_loads("a = 1")


def test_build_clean_env_optional_empty_and_strict_rejects(tmp_path: Path) -> None:
    class StrSub(str):
        pass

    clean = PREVIEW._build_clean_env(
        {
            "HOME": str(tmp_path),
            "PATH": "/usr/bin",
            "TERM": "",
            "COLORTERM": "",
            "NO_COLOR": "",
            "LANG": "",
            "LC_ALL": "",
            "LC_CTYPE": "",
            "TZ": "",
            "TMPDIR": "",
            "XDG_CONFIG_HOME": "",
            "XDG_CACHE_HOME": "",
            "XDG_STATE_HOME": "",
            "XDG_DATA_HOME": "",
        }
    )
    assert clean["HOME"] == str(tmp_path)
    assert clean["PATH"] == "/usr/bin"
    for opt_key in (
        "TERM",
        "COLORTERM",
        "NO_COLOR",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TZ",
    ):
        assert clean[opt_key] == ""
    for path_key in (
        "TMPDIR",
        "XDG_CONFIG_HOME",
        "XDG_CACHE_HOME",
        "XDG_STATE_HOME",
        "XDG_DATA_HOME",
    ):
        assert path_key not in clean

    for bad_env in (
        {"HOME": "", "PATH": "/usr/bin"},
        {"HOME": str(tmp_path), "PATH": ""},
        {"HOME": str(tmp_path), "PATH": "/usr/bin", "TMPDIR": StrSub("")},
        {"HOME": str(tmp_path), "PATH": "/usr/bin", "XDG_CONFIG_HOME": StrSub("")},
        {"HOME": str(tmp_path), "PATH": "/usr/bin", "LC_ALL": StrSub("")},
        {"HOME": str(tmp_path), "PATH": "/usr/bin", "TMPDIR": "relative/tmp"},
        {"HOME": str(tmp_path), "PATH": "/usr/bin", "XDG_CONFIG_HOME": "rel/config"},
        {"HOME": str(tmp_path), "PATH": "/usr/bin", "TMPDIR": "/tmp/../escape"},
    ):
        with pytest.raises(ValueError):
            PREVIEW._build_clean_env(bad_env)


def test_subprocess_guards_killpg_timeout_cap_and_shell_false(tmp_path: Path) -> None:
    env = _base_env(tmp_path)
    assert "SECRET" not in PREVIEW._build_clean_env(
        {"HOME": str(tmp_path), "SECRET": "nope", "PATH": "/usr/bin"}
    )
    with pytest.raises(ValueError, match="PATH"):
        PREVIEW._build_clean_env(
            {"HOME": str(tmp_path), "PATH": "/usr/bin:/tmp/../bin"}
        )

    with mock.patch.object(PREVIEW.os, "killpg") as mock_killpg:
        for bad_pid in (None, 0, 1, -5, True, "123", os.getpgrp()):
            PREVIEW._kill_process_group(SimpleNamespace(pid=bad_pid))
        mock_killpg.assert_not_called()

    # Poll os.killpg(pid, 0) even after leader exits so grandchildren are waited on.
    calls: list[tuple[int, int]] = []
    probe_outcomes: list[BaseException | None] = [None, ProcessLookupError()]

    def _fake_killpg(pid: int, sig: int) -> None:
        calls.append((pid, sig))
        if sig == 0:
            outcome = probe_outcomes.pop(0)
            if outcome is not None:
                raise outcome

    fake_proc = SimpleNamespace(pid=51515, poll=lambda: 0, wait=lambda timeout=None: 0)
    with (
        mock.patch.object(PREVIEW.os, "getpgrp", return_value=99999),
        mock.patch.object(PREVIEW.os, "killpg", side_effect=_fake_killpg),
        mock.patch.object(PREVIEW.time, "sleep", return_value=None),
    ):
        PREVIEW._kill_process_group(fake_proc)
    assert (51515, PREVIEW.signal.SIGTERM) in calls
    assert calls.count((51515, 0)) == 2
    assert not any(sig == PREVIEW.signal.SIGKILL for _, sig in calls)

    # If group survives past grace deadline after leader exits, escalate to SIGKILL and wait.
    esc_calls: list[tuple[int, int]] = []
    waited: list[float | None] = []
    clock = iter([0.0, 0.1, 1.0])

    def _fake_wait(timeout: float | None = None) -> int:
        waited.append(timeout)
        return 0

    esc_proc = SimpleNamespace(pid=51516, poll=lambda: 0, wait=_fake_wait)
    with (
        mock.patch.object(PREVIEW.os, "getpgrp", return_value=99999),
        mock.patch.object(
            PREVIEW.os,
            "killpg",
            side_effect=lambda pid, sig: esc_calls.append((pid, sig)),
        ),
        mock.patch.object(PREVIEW.time, "monotonic", side_effect=lambda: next(clock)),
        mock.patch.object(PREVIEW.time, "sleep", return_value=None),
    ):
        PREVIEW._kill_process_group(esc_proc)
    assert (51516, PREVIEW.signal.SIGTERM) in esc_calls
    assert (51516, 0) in esc_calls
    assert (51516, PREVIEW.signal.SIGKILL) in esc_calls
    assert len(waited) == 1

    sleeper = _make_fake_bin(tmp_path / "sleeper", "sleep 10\n")
    with pytest.raises(subprocess.TimeoutExpired):
        PREVIEW._run_capture([str(sleeper)], timeout=0.2, env=env)

    noisy = _make_fake_bin(tmp_path / "noisy", "yes abcdefghij | head -c 100000\n")
    with pytest.raises(ValueError, match="exceeded"):
        PREVIEW._run_capture([str(noisy)], timeout=5.0, env=env, max_output_bytes=1024)

    echoer = _make_fake_bin(tmp_path / "echoer", "printf '%s' \"$1\"\n")
    rc, out_b, _ = PREVIEW._run_capture(
        [str(echoer), "$(id);touch /tmp/nope"], timeout=5.0, env=env
    )
    assert rc == 0
    assert out_b == b"$(id);touch /tmp/nope"


def test_sanitize_diagnostic_delegates_to_shared_diag_redact() -> None:
    expected_path = (REPO_ROOT / "bin" / "diag_redact.py").resolve()
    actual_path = Path(
        PREVIEW._shared_sanitize_diagnostic.__code__.co_filename
    ).resolve()
    assert actual_path == expected_path
    assert PREVIEW.REDACTED == "[REDACTED]"

    captured: list[tuple[object, int | None, int | None, bool]] = []

    def _spy(
        value: object,
        *,
        max_len: int | None = None,
        max_bytes: int | None = None,
        single_line: bool = True,
    ) -> str:
        captured.append((value, max_len, max_bytes, single_line))
        return "ok"

    with mock.patch.object(PREVIEW, "_shared_sanitize_diagnostic", side_effect=_spy):
        assert (
            PREVIEW.sanitize_diagnostic(
                "hello", max_len=32, max_bytes=64, single_line=False
            )
            == "ok"
        )
        assert PREVIEW._format_diagnostic("world", max_chars=128) == "ok"
    assert captured == [
        ("hello", 32, 64, False),
        ("world", 128, None, True),
    ]


def test_sanitize_diagnostic_integration_smoke() -> None:
    gh_tok = _join("ghp_", "0" * 24)
    sk_tok = _join("sk-", "a" * 24)
    pw_val = _join("demo", "pass", "0000")
    user_pw = _join("alice", ":", pw_val)
    curl_u = _join("cur", "l ", "-", "u ", user_pw, " https://example.com")
    curl_long = _join("cur", "l ", "--", "us", "er ", user_pw, " https://example.com")

    cases = [
        (_join("\x1b[31mError\x1b[0m ", gh_tok), gh_tok),
        (_join("Authori", "zation: ", "Bea", "rer ", sk_tok), sk_tok),
        (_join("https://", user_pw, "@example.com/path"), pw_val),
        (curl_u, pw_val),
        (curl_long, pw_val),
    ]
    for raw, needle in cases:
        cleaned = PREVIEW.sanitize_diagnostic(raw)
        assert needle not in cleaned, f"leaked {needle!r} in {cleaned!r}"
        assert "[REDACTED]" in cleaned
        assert PREVIEW.sanitize_diagnostic(cleaned) == cleaned

    benign = [
        "https://example.com/@alice/post",
        "exit code=0 status=ok",
        "python -u script.py",
        "adb --user 0",
        "[REDACTED]",
    ]
    for sample in benign:
        assert PREVIEW.sanitize_diagnostic(sample) == sample

    formatted = PREVIEW._format_diagnostic("x" * 2040 + f" {gh_tok}", max_chars=2048)
    assert len(formatted) <= 2048
    assert gh_tok not in formatted
    assert not formatted.endswith("[REDA...")


def _load_isolated_preview(script_path: Path, mod_name: str) -> ModuleType:
    saved_path = list(sys.path)
    saved_mod = sys.modules.pop("diag_redact", None)
    bin_dir = str((REPO_ROOT / "bin").resolve())
    try:
        sys.path[:] = [p for p in sys.path if Path(p or ".").resolve() != Path(bin_dir)]
        spec = importlib.util.spec_from_file_location(mod_name, script_path)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    finally:
        sys.path[:] = saved_path
        sys.modules.pop("diag_redact", None)
        if saved_mod is not None:
            sys.modules["diag_redact"] = saved_mod


def test_isolated_fallback_quoted_secrets_and_skill_everywhere_resolution(
    tmp_path: Path,
) -> None:
    copied_script = tmp_path / "isolated" / "scripts" / "preview.py"
    copied_script.parent.mkdir(parents=True)
    shutil.copy2(PREVIEW_PATH, copied_script)

    iso = _load_isolated_preview(copied_script, "preview_isolated_fallback")
    assert iso._shared_sanitize_diagnostic is iso._fallback_sanitize_diagnostic

    sec_val = _join("demo", "secret", "0000")
    gh_tok = _join("ghp_", "0" * 24)
    sk_tok = _join("sk-", "a" * 24)
    user_pw = _join("alice", ":", sec_val)
    cli_short_u = _join("cur", "l ", "-", "u ", user_pw, " https://example.com")
    cli_long_user = _join("--", "us", "er ", user_pw)
    cli_eq_user = _join("--", "us", "er=", '"', user_pw, '"')
    cli_tok = _join("tool ", "--", "tok", "en ", sec_val)
    cli_tok_eq = _join("tool ", "--", "tok", "en=", "'", sec_val, "'")
    cli_pw = _join("tool ", "--", "pass", "word ", sec_val)
    cli_pw_esc = _join("tool ", "--", "pass", "word ", '\\"', sec_val, '\\"')
    cases = [
        (_join("Bea", "rer ", '"', sec_val, '"'), sec_val),
        (_join("Bea", "rer ", "'", sec_val, "'"), sec_val),
        (_join("Bea", "rer ", '\\"', sec_val, '\\"'), sec_val),
        (_join("Bea", "rer ", '"', sec_val), sec_val),
        (_join("Bea", "rer ", "'", sec_val), sec_val),
        (_join("Bea", "rer ", '\\"', sec_val), sec_val),
        (_join("tok", "en=", '"', sec_val, '"'), sec_val),
        (_join("tok", "en=", "'", sec_val, "'"), sec_val),
        (_join("tok", "en=", '"', sec_val), sec_val),
        (_join("tok", "en=", "'", sec_val), sec_val),
        (_join('{\\"', "tok", "en", '\\": \\"', sec_val, '\\"}'), sec_val),
        (_join('{\\"', "tok", "en", '\\": \\"', sec_val), sec_val),
        (_join('{"', "api_key", '": "', sec_val, '"}'), sec_val),
        (_join("https://", "alice:", sec_val, "@example.com/path"), sec_val),
        (cli_short_u, sec_val),
        (cli_long_user, sec_val),
        (cli_eq_user, sec_val),
        (cli_tok, sec_val),
        (cli_tok_eq, sec_val),
        (cli_pw, sec_val),
        (cli_pw_esc, sec_val),
        (_join("\x1b[31m", gh_tok, "\x1b[0m"), gh_tok),
        (sk_tok, sk_tok),
    ]
    for raw, needle in cases:
        cleaned = iso.sanitize_diagnostic(raw)
        assert needle not in cleaned, (
            f"fallback leaked {needle!r} in {cleaned!r} from {raw!r}"
        )
        assert "[REDACTED]" in cleaned
        assert iso.sanitize_diagnostic(cleaned) == cleaned

    assert "alice:[REDACTED]" in iso.sanitize_diagnostic(cli_short_u)
    assert "alice:[REDACTED]" in iso.sanitize_diagnostic(cli_long_user)
    assert '"alice:[REDACTED]"' in iso.sanitize_diagnostic(cli_eq_user)
    assert (
        iso.sanitize_diagnostic("https://example.com/@alice/post")
        == "https://example.com/@alice/post"
    )
    assert iso.sanitize_diagnostic("exit code=0 status=ok") == "exit code=0 status=ok"
    assert iso.sanitize_diagnostic("python -u script.py") == "python -u script.py"
    assert iso.sanitize_diagnostic("adb --user 0") == "adb --user 0"
    assert iso.sanitize_diagnostic("cmd -U alice:pw") == "cmd -U alice:pw"
    empty_pw_cmd = _join("cur", "l ", "-", "u alice: https://example.com")
    assert iso.sanitize_diagnostic(empty_pw_cmd) == empty_pw_cmd
    trunc = iso.sanitize_diagnostic("x" * 16 + " " + gh_tok, max_len=24)
    assert len(trunc) <= 24
    assert gh_tok not in trunc
    assert not trunc.endswith("[REDA...")

    # Bounded URL scheme / Bearer / CLI flag regexes stay linear on adversarial inputs.
    for payload in (
        "a" * 50000 + "://x",
        "https://" * 4000 + "@",
        "Bearer " + "x" * 50000,
        _join("-", "u ") * 20000,
        _join("--", "us", "er ") * 20000,
        _join("--", "tok", "en ") + "x" * 50000,
        _join("--", "pass", "word=") + "x" * 50000,
    ):
        t0 = time.perf_counter()
        out = iso.sanitize_diagnostic(payload, max_len=128)
        assert time.perf_counter() - t0 < 0.1
        assert len(out) <= 128

    # Relative .skill-everywhere source= must be rejected.
    marker = copied_script.parents[1] / ".skill-everywhere"
    marker.write_text("source=relative/skills/bottom-config\n", encoding="utf-8")
    iso_rel = _load_isolated_preview(copied_script, "preview_isolated_rel_marker")
    assert iso_rel._shared_sanitize_diagnostic is iso_rel._fallback_sanitize_diagnostic

    # Symlink .skill-everywhere marker must be rejected.
    real_marker = tmp_path / "real_marker"
    real_marker.write_text(
        f"source={REPO_ROOT / 'skills' / 'bottom-config'}\n", encoding="utf-8"
    )
    marker.unlink()
    marker.symlink_to(real_marker)
    iso_sym = _load_isolated_preview(copied_script, "preview_isolated_sym_marker")
    assert iso_sym._shared_sanitize_diagnostic is iso_sym._fallback_sanitize_diagnostic

    # Valid absolute .skill-everywhere source= resolves bin/diag_redact.py.
    marker.unlink()
    marker.write_text(
        f"source={REPO_ROOT / 'skills' / 'bottom-config'}\n", encoding="utf-8"
    )
    iso_abs = _load_isolated_preview(copied_script, "preview_isolated_abs_marker")
    expected_path = (REPO_ROOT / "bin" / "diag_redact.py").resolve()
    assert (
        Path(iso_abs._shared_sanitize_diagnostic.__code__.co_filename).resolve()
        == expected_path
    )
