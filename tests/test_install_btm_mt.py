"""Tests for skills/bottom-config/scripts/install_btm_mt.py."""

from __future__ import annotations

import ast
import errno
import importlib.util
import io
import os
import shutil
import stat
import subprocess
import sys
import tarfile
import time
from pathlib import Path
from types import ModuleType
from typing import Any
from unittest import mock

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO_ROOT / "skills" / "bottom-config" / "scripts" / "install_btm_mt.py"


def _load_module() -> Any:
    spec = importlib.util.spec_from_file_location("install_btm_mt", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["install_btm_mt"] = mod
    spec.loader.exec_module(mod)
    return mod


MOD = _load_module()


def _j(*parts: str) -> str:
    """Assemble synthetic test strings across multiple arguments."""
    return "".join(parts)


def _make_tar_gz(path: Path, members: list[tuple[str, bytes, bytes]]) -> None:
    """Create a .tar.gz with (name, payload, tar_type) tuples."""
    with tarfile.open(str(path), "w:gz") as tar:
        for name, data, kind in members:
            info = tarfile.TarInfo(name=name)
            info.type = kind
            if kind == tarfile.REGTYPE:
                info.size = len(data)
                info.mode = 0o755
                tar.addfile(info, io.BytesIO(data))
            elif kind in (tarfile.SYMTYPE, tarfile.LNKTYPE):
                info.linkname = data.decode("utf-8")
                tar.addfile(info)
            else:
                tar.addfile(info)


class _SubStr(str):
    pass


class _SubInt(int):
    pass


# --- Validation tests ---


def test_exact_type_validators() -> None:
    assert MOD._require_exact_str("hello", "x") == "hello"
    for bad in (_SubStr("hello"), b"hello", 123, None, ""):
        with pytest.raises(ValueError):
            MOD._require_exact_str(bad, "x")
    for bad_ch in (
        "\x00",
        "\x1b[31m",
        "\x07",
        "\x7f",
        "\x9b31m",
        "\u200b",
        "\u202e",
        "\ufeff",
        "\ud800",
        "\u2028",
        "\u2029",
    ):
        with pytest.raises(ValueError):
            MOD._require_exact_str("ok" + bad_ch + "val", "x")

    assert MOD._require_exact_int(42, "n", minimum=1, maximum=100) == 42
    for bad_i in (True, False, _SubInt(5), 5.0, "5", 0, 101):
        with pytest.raises(ValueError):
            MOD._require_exact_int(bad_i, "n", minimum=1, maximum=100)

    assert MOD._require_exact_timeout(10) == 10.0
    assert MOD._require_exact_timeout(0.5) == 0.5
    for bad_t in (
        True,
        False,
        0,
        -1,
        float("nan"),
        float("inf"),
        float("-inf"),
        601,
        "10",
    ):
        with pytest.raises(ValueError):
            MOD._require_exact_timeout(bad_t)


def test_validate_home_and_dest(tmp_path: Path) -> None:
    valid_home = str(tmp_path / "user")
    assert MOD._validate_home(valid_home) == Path(valid_home)
    for bad_home in (
        "",
        "relative/dir",
        str(tmp_path / ".." / "evil"),
        "/a/../b",
        valid_home + "\x00",
        valid_home + "\x1b[31m",
        valid_home + "\u200b",
        valid_home + "\u2028",
        valid_home + "\ud800",
        _SubStr(valid_home),
        Path(valid_home),
    ):
        with pytest.raises(ValueError):
            MOD._validate_home(bad_home)

    dest = tmp_path / "bin" / "btm-mt"
    assert MOD._validate_dest(str(dest)) == dest
    for bad_dest in (
        "",
        str(tmp_path) + "/",
        str(tmp_path / ".." / "btm-mt"),
        str(tmp_path) + "/.",
        str(tmp_path / "a" / ("x" * 201)),
        str(dest) + "\x00",
        str(dest) + "\x1b[31m",
        str(dest) + "\u202e",
        _SubStr(str(dest)),
    ):
        with pytest.raises(ValueError):
            MOD._validate_dest(bad_dest)


def test_validate_sha_run_id_and_constants(monkeypatch: pytest.MonkeyPatch) -> None:
    good_sha = "a" * 40
    assert MOD._validate_sha(good_sha) == good_sha
    for bad_sha in (
        "a" * 39,
        "a" * 41,
        "A" * 40,
        "g" * 40,
        "-" + "a" * 39,
        good_sha + "\n",
    ):
        with pytest.raises(ValueError):
            MOD._validate_sha(bad_sha)

    assert MOD._validate_run_id(123456) == "123456"
    for bad_id in (True, False, 0, -5, 10**20, "123456", 123.0, _SubInt(7)):
        with pytest.raises(ValueError):
            MOD._validate_run_id(bad_id)

    MOD._validate_constants()
    monkeypatch.setattr(MOD, "REPO", "../evil")
    with pytest.raises(ValueError):
        MOD._validate_constants()


# --- Strict JSON pre-parse gate tests ---


def test_strict_json_valid_and_escaped_backslash() -> None:
    data = MOD._strict_json_loads(
        '[{"databaseId": 98765, "note": "\\\\uD800", "emoji": "\\uD83D\\uDE00"}]'
    )
    assert data[0]["databaseId"] == 98765
    assert data[0]["note"] == "\\uD800"
    assert len(data[0]["emoji"]) == 1


@pytest.mark.parametrize(
    "payload",
    [
        "",
        "   ",
        "{",
        "[1, 2",
        '{"a": 1, "a": 2}',
        '{"a": 1, "\\u0061": 2}',
        "NaN",
        "Infinity",
        "-Infinity",
        "[1e999]",
        "[-1e999]",
        '["\\uD800"]',
        '["\\uDC00"]',
        '["\\uD800\\u0041"]',
        '["\\uD800\\uD800"]',
        '{"\\uD800": 1}',
        '["\x01"]',
        "[" + "1" * 100 + "]",
        '{"a": 1} trailing',
    ],
)
def test_strict_json_rejects_malformed_and_hazards(payload: str) -> None:
    with pytest.raises(ValueError):
        MOD._strict_json_loads(payload)


def test_strict_json_raw_lone_surrogate_and_limits() -> None:
    with pytest.raises(ValueError):
        MOD._strict_json_loads('["\ud800"]')
    with pytest.raises(ValueError):
        MOD._strict_json_loads(
            "[" * (MOD.MAX_JSON_DEPTH + 1) + "]" * (MOD.MAX_JSON_DEPTH + 1)
        )
    with pytest.raises(ValueError):
        MOD._strict_json_loads("[" + ",".join(["1"] * (MOD.MAX_JSON_NODES + 1)) + "]")
    with pytest.raises(ValueError):
        MOD._strict_json_loads('"' + "a" * (MOD.MAX_JSON_BYTES + 1) + '"')


# --- Safe I/O tests ---


def test_safe_regular_file_io_and_atomic_write(tmp_path: Path) -> None:
    target = tmp_path / "data.txt"
    MOD._atomic_write_bytes(target, b"hello utf8")
    assert stat.S_IMODE(os.lstat(target).st_mode) == 0o600
    assert MOD._read_regular_file_text(target, max_bytes=1024) == "hello utf8"

    # Reject oversized file.
    with pytest.raises(ValueError):
        MOD._read_regular_file_bytes(target, max_bytes=5)

    # Reject invalid UTF-8.
    bad_utf8 = tmp_path / "bad.bin"
    MOD._atomic_write_bytes(bad_utf8, b"\xff\xfe")
    with pytest.raises(UnicodeDecodeError):
        MOD._read_regular_file_text(bad_utf8, max_bytes=1024)

    # Reject symlink read and symlink write target.
    link = tmp_path / "link.txt"
    link.symlink_to(target)
    with pytest.raises(OSError):
        MOD._read_regular_file_bytes(link, max_bytes=1024)
    with pytest.raises(ValueError):
        MOD._atomic_write_bytes(link, b"nope")

    # Reject directory target.
    subdir = tmp_path / "subdir"
    subdir.mkdir()
    with pytest.raises(ValueError):
        MOD._atomic_write_bytes(subdir, b"nope")
    with pytest.raises(ValueError):
        MOD._read_regular_file_bytes(subdir, max_bytes=1024)

    # Reject FIFO without blocking.
    fifo = tmp_path / "pipe.fifo"
    os.mkfifo(fifo)
    start = time.monotonic()
    with pytest.raises(ValueError):
        MOD._read_regular_file_bytes(fifo, max_bytes=1024)
    assert time.monotonic() - start < 1.0
    with pytest.raises(ValueError):
        MOD._atomic_write_bytes(fifo, b"nope")


def test_fsync_dir_errno_handling(tmp_path: Path) -> None:
    ignored = [errno.EINVAL, errno.EROFS, errno.EBADF]
    for name in ("ENOTSUP", "EOPNOTSUPP"):
        val = getattr(errno, name, None)
        if val is not None and val not in ignored:
            ignored.append(val)
    for code in ignored:
        with mock.patch.object(MOD.os, "fsync", side_effect=OSError(code, "ignored")):
            MOD._fsync_dir(tmp_path)
    for fatal in (errno.EIO, errno.ENOSPC):
        with mock.patch.object(MOD.os, "fsync", side_effect=OSError(fatal, "fatal")):
            with pytest.raises(OSError) as exc_info:
                MOD._fsync_dir(tmp_path)
            assert exc_info.value.errno == fatal


def test_extract_btm_binary_guards(tmp_path: Path) -> None:
    good_tar = tmp_path / "good.tar.gz"
    _make_tar_gz(good_tar, [("btm", b"#!/bin/sh\necho btm 0.12.3\n", tarfile.REGTYPE)])
    out_bin = tmp_path / "btm"
    ident = MOD._extract_btm_binary(good_tar, out_bin)
    assert ident[2] > 0
    assert stat.S_IMODE(os.lstat(out_bin).st_mode) == 0o755

    # Reject symlink archive.
    link_tar = tmp_path / "link.tar.gz"
    link_tar.symlink_to(good_tar)
    with pytest.raises(OSError):
        MOD._extract_btm_binary(link_tar, tmp_path / "out1")

    # Reject missing btm member.
    miss_tar = tmp_path / "miss.tar.gz"
    _make_tar_gz(miss_tar, [("other", b"abc", tarfile.REGTYPE)])
    with pytest.raises(ValueError):
        MOD._extract_btm_binary(miss_tar, tmp_path / "out2")

    # Reject duplicate btm member.
    dup_tar = tmp_path / "dup.tar.gz"
    _make_tar_gz(
        dup_tar, [("btm", b"a", tarfile.REGTYPE), ("btm", b"b", tarfile.REGTYPE)]
    )
    with pytest.raises(ValueError):
        MOD._extract_btm_binary(dup_tar, tmp_path / "out3")

    # Reject symlink btm member.
    sym_tar = tmp_path / "sym.tar.gz"
    _make_tar_gz(sym_tar, [("btm", b"/bin/sh", tarfile.SYMTYPE)])
    with pytest.raises(ValueError):
        MOD._extract_btm_binary(sym_tar, tmp_path / "out4")

    # Reject traversal path member.
    trav_tar = tmp_path / "trav.tar.gz"
    _make_tar_gz(
        trav_tar, [("../evil", b"x", tarfile.REGTYPE), ("btm", b"a", tarfile.REGTYPE)]
    )
    with pytest.raises(ValueError):
        MOD._extract_btm_binary(trav_tar, tmp_path / "out5")

    # Reject too many members.
    many_tar = tmp_path / "many.tar.gz"
    _make_tar_gz(
        many_tar,
        [(f"f{i}", b"x", tarfile.REGTYPE) for i in range(MOD.MAX_TAR_MEMBERS + 1)],
    )
    with pytest.raises(ValueError):
        MOD._extract_btm_binary(many_tar, tmp_path / "out6")


def test_install_binary_detects_toctou_swap(tmp_path: Path) -> None:
    bin_path = tmp_path / "btm"
    dest_path = tmp_path / "dest"
    MOD._atomic_write_bytes(bin_path, b"first-version", mode=0o755)
    st = os.lstat(bin_path)
    MOD._atomic_write_bytes(bin_path, b"second-version", mode=0o755)
    with pytest.raises(ValueError):
        MOD._install_binary_atomic(
            bin_path, dest_path, (st.st_dev, st.st_ino, st.st_size)
        )
    assert not dest_path.exists()


# --- Subprocess tests ---


def test_python39_ast_compatibility() -> None:
    source = SCRIPT_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(SCRIPT_PATH), feature_version=(3, 9))
    assert isinstance(tree, ast.Module)


def test_env_allowlist_separation(tmp_path: Path) -> None:
    gh_tok_val = _j("val", "_", "for", "_", "gh", "_", "env", "_", "test")
    raw_env = {
        "HOME": str(tmp_path),
        "PATH": "/usr/bin:/bin",
        "GH_TOKEN": gh_tok_val,
        "GITHUB_TOKEN": gh_tok_val,
        "LANG": "",
        "TZ": "",
        "GH_HOST": "",
        "TMPDIR": "",
        "XDG_CONFIG_HOME": "",
        "GH_CONFIG_DIR": "",
        "SSL_CERT_FILE": "",
        "LD_PRELOAD": "/tmp/evil.so",
        "PYTHONPATH": "/tmp/evil",
        "CUSTOM_UNLISTED": "should_drop",
    }
    gh_env = MOD._build_clean_env("gh", raw_env)
    assert gh_env["GH_TOKEN"] == gh_tok_val
    assert gh_env["GH_PROMPT_DISABLED"] == "1"
    assert gh_env["GH_NO_UPDATE_NOTIFIER"] == "1"
    assert gh_env["LANG"] == ""
    assert gh_env["TZ"] == ""
    assert gh_env["GH_HOST"] == ""
    assert "TMPDIR" not in gh_env
    assert "XDG_CONFIG_HOME" not in gh_env
    assert "GH_CONFIG_DIR" not in gh_env
    assert "SSL_CERT_FILE" not in gh_env
    assert "LD_PRELOAD" not in gh_env
    assert "PYTHONPATH" not in gh_env
    assert "CUSTOM_UNLISTED" not in gh_env

    bin_env = MOD._build_clean_env(str(tmp_path / "btm"), raw_env)
    assert "GH_TOKEN" not in bin_env
    assert "GITHUB_TOKEN" not in bin_env
    assert "LD_PRELOAD" not in bin_env
    assert bin_env["HOME"] == str(tmp_path)
    assert bin_env["LANG"] == ""
    assert "TMPDIR" not in bin_env

    for bad_env in (
        {"HOME": str(tmp_path), "PATH": ""},
        {"HOME": str(tmp_path), "PATH": "/usr/bin:/a/../b"},
        {"HOME": str(tmp_path), "TMPDIR": "relative/tmp"},
        {"HOME": str(tmp_path), "TMPDIR": "/tmp/../evil"},
        {"HOME": str(tmp_path), "TMPDIR": _SubStr("")},
        {"HOME": str(tmp_path), "XDG_CONFIG_HOME": "relative/cfg"},
        {"HOME": str(tmp_path), "GH_CONFIG_DIR": "/cfg/../evil"},
        {"HOME": str(tmp_path), "SSL_CERT_FILE": "relative.pem"},
        {"HOME": str(tmp_path), "LANG": "en\x1b[31m"},
    ):
        with pytest.raises(ValueError):
            MOD._build_clean_env("gh", bad_env)


def _pid_is_alive_non_zombie(pid: int) -> bool:
    stat_path = Path(f"/proc/{pid}/stat")
    if stat_path.exists():
        try:
            content = stat_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return False
        rparen = content.rfind(")")
        if rparen != -1:
            fields = content[rparen + 2 :].split()
            if fields and fields[0] in ("Z", "X"):
                return False
        return True
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def test_kill_process_group_pid_guards(monkeypatch: pytest.MonkeyPatch) -> None:
    own_pgrp = os.getpgrp()
    with mock.patch.object(MOD.os, "killpg") as mock_killpg:
        for bad_pid in (
            None,
            True,
            False,
            0,
            1,
            -1,
            -42,
            "123",
            _SubInt(500),
            own_pgrp,
        ):
            fake = mock.Mock()
            fake.pid = bad_pid
            MOD._kill_process_group(fake)
        mock_killpg.assert_not_called()

    # Leader exited and group is gone -> stop after SIGTERM + probe 0.
    with mock.patch.object(
        MOD.os, "killpg", side_effect=[None, ProcessLookupError()]
    ) as mock_killpg:
        good = mock.Mock()
        good.pid = own_pgrp + 10000
        good.poll.return_value = 0
        MOD._kill_process_group(good)
        assert mock_killpg.call_args_list == [
            mock.call(good.pid, MOD.signal.SIGTERM),
            mock.call(good.pid, 0),
        ]

    # Leader exited but a grandchild stays alive in group -> escalate to SIGKILL + wait.
    monkeypatch.setattr(MOD, "_KILL_GRACE_SECONDS", 0.05)
    with mock.patch.object(MOD.os, "killpg", return_value=None) as mock_killpg:
        stubborn = mock.Mock()
        stubborn.pid = own_pgrp + 10001
        stubborn.poll.return_value = 0
        MOD._kill_process_group(stubborn)
        assert mock_killpg.call_args_list[0] == mock.call(
            stubborn.pid, MOD.signal.SIGTERM
        )
        assert mock_killpg.call_args_list[-1] == mock.call(
            stubborn.pid, MOD.signal.SIGKILL
        )
        stubborn.wait.assert_called_once()


def test_run_capture_selector_failure_cleans_up(tmp_path: Path) -> None:
    with (
        mock.patch.object(
            MOD.selectors, "DefaultSelector", side_effect=OSError("selector boom")
        ),
        pytest.raises(OSError, match="selector boom"),
    ):
        MOD._run_capture(
            [sys.executable, "-c", "import time; time.sleep(10)"],
            timeout=1.0,
            env={
                "HOME": str(tmp_path),
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            },
        )


def test_run_timeout_reaps_grandchild_group(tmp_path: Path) -> None:
    pid_file = tmp_path / "grandchild.pid"
    script = (
        "import os, pathlib, subprocess, sys, time; "
        "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)']); "
        f"tmp = pathlib.Path({str(tmp_path / 'grandchild.tmp')!r}); "
        f"dst = pathlib.Path({str(pid_file)!r}); "
        "tmp.write_text(str(child.pid), encoding='utf-8'); "
        "os.replace(tmp, dst); "
        "time.sleep(30)"
    )
    with pytest.raises(subprocess.TimeoutExpired):
        MOD.run(
            sys.executable,
            "-c",
            script,
            timeout=1.0,
            env={
                "HOME": str(tmp_path),
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            },
        )
    assert pid_file.exists(), "grandchild did not write pid file before timeout"
    gc_pid = int(pid_file.read_text(encoding="utf-8").strip())
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline and _pid_is_alive_non_zombie(gc_pid):
        time.sleep(0.05)
    assert not _pid_is_alive_non_zombie(gc_pid)


def test_run_subprocess_streaming_bounds_timeout_and_sanitization(
    tmp_path: Path,
) -> None:
    out = MOD.run(
        sys.executable,
        "-c",
        "print('ok')",
        env={"HOME": str(tmp_path), "PATH": os.environ.get("PATH", "/usr/bin:/bin")},
    )
    assert out.strip() == "ok"

    # Reject shell=True and unknown kwargs.
    with pytest.raises(ValueError):
        MOD.run(sys.executable, "-c", "pass", shell=True)
    with pytest.raises(TypeError):
        MOD.run(sys.executable, "-c", "pass", preexec_fn=lambda: None)

    # Nonzero exit sanitizes secrets in stderr.
    secret = _j("gh", "p_", "A1b2C3d4E5f6G7h8I9j0K1l2")
    with pytest.raises(SystemExit) as exc_info:
        MOD.run(
            sys.executable,
            "-c",
            "import sys; sys.stderr.write(sys.argv[1]); sys.exit(1)",
            secret,
            env={
                "HOME": str(tmp_path),
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            },
        )
    msg = str(exc_info.value)
    assert secret not in msg
    assert "[REDACTED]" in msg

    # Output cap kills child and raises ValueError.
    with pytest.raises(ValueError):
        MOD.run(
            sys.executable,
            "-c",
            "import sys; sys.stdout.write('x' * 50000)",
            max_output_bytes=1024,
            env={
                "HOME": str(tmp_path),
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            },
        )

    # Invalid UTF-8 stdout fails closed.
    with pytest.raises(SystemExit):
        MOD.run(
            sys.executable,
            "-c",
            "import sys; sys.stdout.buffer.write(b'\\xff\\xfe')",
            env={
                "HOME": str(tmp_path),
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            },
        )

    # Monotonic timeout triggers TimeoutExpired.
    with pytest.raises(subprocess.TimeoutExpired):
        MOD.run(
            sys.executable,
            "-c",
            "import time; time.sleep(10)",
            timeout=0.3,
            env={
                "HOME": str(tmp_path),
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            },
        )

    # Bounded stdin input works cleanly.
    echoed = MOD.run(
        sys.executable,
        "-c",
        "import sys; sys.stdout.write(sys.stdin.read())",
        input="ping-pong",
        env={"HOME": str(tmp_path), "PATH": os.environ.get("PATH", "/usr/bin:/bin")},
    )
    assert echoed == "ping-pong"


# --- Shared diagnostic redactor delegation & fallback tests ---


def test_sanitize_diagnostic_delegates_to_shared_diag_redact() -> None:
    expected_path = (REPO_ROOT / "bin" / "diag_redact.py").resolve()
    actual_path = Path(MOD._shared_sanitize_diagnostic.__code__.co_filename).resolve()
    assert actual_path == expected_path
    assert MOD.REDACTED == "[REDACTED]"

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

    with mock.patch.object(MOD, "_shared_sanitize_diagnostic", side_effect=_spy):
        assert (
            MOD.sanitize_diagnostic(
                "hello", max_len=32, max_bytes=64, single_line=False
            )
            == "ok"
        )
        assert MOD.sanitize_text("multi\nline") == "ok"
        assert MOD._format_diagnostic("world", max_chars=128) == "ok"
    assert captured == [
        ("hello", 32, 64, False),
        ("multi\nline", None, None, False),
        ("world", 128, None, True),
    ]


def test_sanitize_diagnostic_integration_smoke() -> None:
    tok_a = _j("Ab9", "Xy2", "Mn7", "Pq4", "Rs8")
    ghp_tok = _j("gh", "p_", "0" * 24)
    sk_proj_tok = _j("sk", "-proj-", "AbCd", "EfGh", "IjKl", "MnOp")
    pw_val = _j("demo", "pass", "0000")
    user_pw = _j("alice", ":", pw_val)
    curl_u = _j("cur", "l ", "-", "u ", user_pw, " https://example.com")
    curl_long = _j("cur", "l ", "--", "us", "er ", user_pw, " https://example.com")
    pem_hdr = _j("-----", "BEGIN ", "RSA ", "PRIVATE ", "KEY", "-----")
    pem_ftr = _j("-----", "END ", "RSA ", "PRIVATE ", "KEY", "-----")
    pem_body = _j("MIIE", "owIB", "AAKC", "AQEA", "SYNTH", "BODY")
    slk_tail = _j("T0001", "AAA", "/", "B0002", "BBB", "/", "Demo", "Hook", "999")
    jwt_h = _j("ey", "J", "hbGci", "OiJIUz", "I1NiJ9")
    jwt_p = _j("ey", "J", "zdWIi", "OiIxMj", "M0NTYifQ")
    jwt_s = _j("SflKxw", "RJSMeK", "KF2QT4", "fwpMeJ")

    cases = [
        (_j("\x1b[31merr\x1b[0m ", ghp_tok), ["\x1b", ghp_tok]),
        (_j("\x1b]0;title\x07msg ", sk_proj_tok), ["\x1b", "\x07", sk_proj_tok]),
        (_j("to\u202eken=", tok_a), ["\u202e", tok_a]),
        (_j(pem_hdr, "\n", pem_body, "\n", pem_ftr), [pem_body]),
        (_j("Authorization: Be", "arer ", tok_a), [tok_a]),
        (_j('"Authorization": "Be', "arer ", tok_a, '"'), [tok_a]),
        (_j('\\"Authorization\\": \\"Be', "arer ", tok_a, '\\"'), [tok_a]),
        (_j("https://", user_pw, "@example.com/path"), [pw_val]),
        (_j("https://", "hooks.slack.com", "/services/", slk_tail), [slk_tail]),
        (_j(jwt_h, ".", jwt_p, ".", jwt_s), [jwt_h, jwt_p, jwt_s]),
        (curl_u, [pw_val]),
        (curl_long, [pw_val]),
        (_j("cli --to", "ken ", tok_a), [tok_a]),
        (_j("cli --pass", "word=", pw_val), [pw_val]),
    ]
    for raw, forbidden in cases:
        cleaned = MOD.sanitize_text(raw)
        assert "[REDACTED]" in cleaned, f"missing [REDACTED] in {cleaned!r}"
        for needle in forbidden:
            assert needle not in cleaned, f"leaked {needle!r} in {cleaned!r}"
        assert MOD.sanitize_text(cleaned) == cleaned

    benign = [
        "git@github.com:org/repo.git",
        "https://github.com/djbclark/bottom.git",
        "https://example.com/@alice",
        "mailto:alice@example.com",
        "python3 -u script.py",
        "adb --user 0",
        "[REDACTED]",
    ]
    for sample in benign:
        assert MOD.sanitize_text(sample) == sample

    sha = "a1b2c3d4" * 5
    msg = f"installed /opt/bin/btm-mt: bottom 0.12.3, commit {sha}, run 123456"
    assert MOD.sanitize_text(msg) == msg

    formatted = MOD._format_diagnostic("x" * 1016 + f" {ghp_tok}", max_chars=1024)
    assert len(formatted) <= 1024
    assert ghp_tok not in formatted
    assert not formatted.endswith("[REDA...")

    for payload in (
        "a" * 50000 + "://x",
        "https://" * 4000 + "@",
        "Bearer " + "x" * 50000,
        _j("to", "ken=") + "a" * 50000,
        "\x1b]0;" + "a" * 50000,
    ):
        t0 = time.monotonic()
        out = MOD.sanitize_diagnostic(payload, max_len=128)
        assert time.monotonic() - t0 < 0.2
        assert len(out) <= 128


def _load_isolated_module(script_path: Path, mod_name: str) -> ModuleType:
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
    copied_script = tmp_path / "isolated" / "scripts" / "install_btm_mt.py"
    copied_script.parent.mkdir(parents=True)
    shutil.copy2(SCRIPT_PATH, copied_script)

    iso = _load_isolated_module(copied_script, "install_btm_mt_isolated_fallback")
    assert iso._shared_sanitize_diagnostic is iso._fallback_sanitize_diagnostic

    sec_val = _j("demo", "val", "0000")
    gh_tok = _j("gh", "p_", "0" * 24)
    sk_tok = _j("sk", "-", "a" * 24)
    user_pw = _j("alice", ":", sec_val)
    cli_short_u = _j("cur", "l ", "-", "u ", user_pw, " https://example.com")
    cli_long_user = _j("--", "us", "er ", user_pw)
    cli_eq_user = _j("--", "us", "er=", '"', user_pw, '"')
    cli_tok = _j("tool ", "--", "tok", "en ", sec_val)
    cli_tok_eq = _j("tool ", "--", "tok", "en=", "'", sec_val, "'")
    cli_pw = _j("tool ", "--", "pass", "word ", sec_val)
    cli_pw_esc = _j("tool ", "--", "pass", "word ", '\\"', sec_val, '\\"')
    cases = [
        (_j("Bea", "rer ", '"', sec_val, '"'), sec_val),
        (_j("Bea", "rer ", "'", sec_val, "'"), sec_val),
        (_j("Bea", "rer ", '\\"', sec_val, '\\"'), sec_val),
        (_j("Bea", "rer ", '"', sec_val), sec_val),
        (_j("Bea", "rer ", "'", sec_val), sec_val),
        (_j("Bea", "rer ", '\\"', sec_val), sec_val),
        (_j("tok", "en=", '"', sec_val, '"'), sec_val),
        (_j("tok", "en=", "'", sec_val, "'"), sec_val),
        (_j("tok", "en=", '"', sec_val), sec_val),
        (_j("tok", "en=", "'", sec_val), sec_val),
        (_j("{\\", '"tok', "en", '\\": \\"', sec_val, '\\"}'), sec_val),
        (_j("{\\", '"tok', "en", '\\": \\"', sec_val), sec_val),
        (_j('{"', "api_key", '": "', sec_val, '"}'), sec_val),
        (_j("https://", "alice:", sec_val, "@example.com/path"), sec_val),
        (cli_short_u, sec_val),
        (cli_long_user, sec_val),
        (cli_eq_user, sec_val),
        (cli_tok, sec_val),
        (cli_tok_eq, sec_val),
        (cli_pw, sec_val),
        (cli_pw_esc, sec_val),
        (_j("\x1b[31m", gh_tok, "\x1b[0m"), gh_tok),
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
    empty_pw_cmd = _j("cur", "l ", "-", "u alice: https://example.com")
    assert iso.sanitize_diagnostic(empty_pw_cmd) == empty_pw_cmd

    trunc = iso.sanitize_diagnostic("x" * 16 + " " + gh_tok, max_len=24)
    assert len(trunc) <= 24
    assert gh_tok not in trunc
    assert not trunc.endswith("[REDA...")

    trunc_b = iso.sanitize_diagnostic(
        "x" * 16 + " " + gh_tok, max_len=None, max_bytes=24
    )
    assert len(trunc_b.encode("utf-8")) <= 24
    assert gh_tok not in trunc_b
    assert not trunc_b.endswith("[REDA...")

    for payload in (
        "a" * 50000 + "://x",
        "https://" * 4000 + "@",
        "Bearer " + "x" * 50000,
        _j("-", "u ") * 20000,
        _j("--", "us", "er ") * 20000,
        _j("--", "tok", "en ") + "x" * 50000,
        _j("--", "pass", "word=") + "x" * 50000,
    ):
        t0 = time.perf_counter()
        out = iso.sanitize_diagnostic(payload, max_len=128)
        assert time.perf_counter() - t0 < 0.1
        assert len(out) <= 128

    # Relative .skill-everywhere source= must be rejected.
    marker = copied_script.parents[1] / ".skill-everywhere"
    marker.write_text("source=relative/skills/bottom-config\n", encoding="utf-8")
    iso_rel = _load_isolated_module(copied_script, "install_btm_mt_isolated_rel_marker")
    assert iso_rel._shared_sanitize_diagnostic is iso_rel._fallback_sanitize_diagnostic

    # Symlink .skill-everywhere marker must be rejected.
    real_marker = tmp_path / "real_marker"
    real_marker.write_text(
        f"source={REPO_ROOT / 'skills' / 'bottom-config'}\n", encoding="utf-8"
    )
    marker.unlink()
    marker.symlink_to(real_marker)
    iso_sym = _load_isolated_module(copied_script, "install_btm_mt_isolated_sym_marker")
    assert iso_sym._shared_sanitize_diagnostic is iso_sym._fallback_sanitize_diagnostic

    # Valid absolute .skill-everywhere source= resolves bin/diag_redact.py.
    marker.unlink()
    marker.write_text(
        f"source={REPO_ROOT / 'skills' / 'bottom-config'}\n", encoding="utf-8"
    )
    iso_ok = _load_isolated_module(copied_script, "install_btm_mt_isolated_ok_marker")
    expected_path = (REPO_ROOT / "bin" / "diag_redact.py").resolve()
    assert (
        Path(iso_ok._shared_sanitize_diagnostic.__code__.co_filename).resolve()
        == expected_path
    )


# --- End-to-end main() tests ---


def test_main_happy_path_and_cli_contract(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    home = tmp_path / "user"
    dest = tmp_path / "bin" / "btm-mt"
    dest.parent.mkdir(parents=True)
    sha = "b" * 40
    calls: list[tuple[str, ...]] = []
    secret_ver = _j("gh", "p_", "9876", "5432", "1098", "zyxw", "vuts")

    def fake_run(*cmd: str, **kw: Any) -> str:
        calls.append(cmd)
        if cmd[:2] == ("gh", "api"):
            return sha + "\n"
        if cmd[:3] == ("gh", "run", "list"):
            return '[{"databaseId": 424242}]'
        if cmd[:3] == ("gh", "run", "download"):
            out_dir = Path(cmd[cmd.index("-D") + 1])
            _make_tar_gz(
                out_dir / f"{MOD.ARTIFACT}.tar.gz",
                [("btm", b"fake-macho-binary", tarfile.REGTYPE)],
            )
            return ""
        if cmd[:2] == ("xattr", "-c"):
            return ""
        if len(cmd) == 2 and cmd[1] == "--version":
            assert kw.get("timeout") == 30.0
            return f"bottom 0.12.3 {secret_ver}\n"
        raise AssertionError(f"unexpected cmd: {cmd!r}")

    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setattr(MOD, "run", fake_run)
    rc = MOD.main(["--dest", str(dest)])
    assert rc == 0
    assert dest.read_bytes() == b"fake-macho-binary"
    assert stat.S_IMODE(os.lstat(dest).st_mode) == 0o755
    captured = capsys.readouterr()
    assert f"commit {sha}, run 424242" in captured.out
    assert secret_ver not in captured.out
    assert "[REDACTED]" in captured.out
    assert calls[0] == (
        "gh",
        "api",
        f"repos/{MOD.REPO}/branches/{MOD.BRANCH}",
        "-q",
        ".commit.sha",
    )
    assert calls[1] == (
        "gh",
        "run",
        "list",
        "-R",
        MOD.REPO,
        "--workflow",
        MOD.WORKFLOW,
        "--event",
        "push",
        "--branch",
        MOD.BRANCH,
        "--commit",
        sha,
        "--status",
        "success",
        "--limit",
        "1",
        "--json",
        "databaseId",
    )


def test_main_failure_paths_preserve_existing_dest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "user"
    dest = tmp_path / "btm-mt"
    dest.write_bytes(b"old-good-binary")
    sha = "c" * 40
    monkeypatch.setenv("HOME", str(home))

    # Timeout during --version must preserve existing binary.
    def timeout_run(*cmd: str, **kw: Any) -> str:
        if cmd[:2] == ("gh", "api"):
            return sha + "\n"
        if cmd[:3] == ("gh", "run", "list"):
            return '[{"databaseId": 999}]'
        if cmd[:3] == ("gh", "run", "download"):
            out_dir = Path(cmd[cmd.index("-D") + 1])
            _make_tar_gz(
                out_dir / f"{MOD.ARTIFACT}.tar.gz",
                [("btm", b"new-bad-binary", tarfile.REGTYPE)],
            )
            return ""
        if cmd[:2] == ("xattr", "-c"):
            return ""
        if len(cmd) == 2 and cmd[1] == "--version":
            raise subprocess.TimeoutExpired(list(cmd), 30.0)
        raise AssertionError(f"unexpected cmd: {cmd!r}")

    monkeypatch.setattr(MOD, "run", timeout_run)
    with pytest.raises(SystemExit) as exc_info:
        MOD.main(["--dest", str(dest)])
    assert (
        str(exc_info.value)
        == "the downloaded binary did not answer --version within 30 s; nothing installed"
    )
    assert dest.read_bytes() == b"old-good-binary"

    # Empty runs list exits cleanly.
    def empty_runs(*cmd: str, **kw: Any) -> str:
        if cmd[:2] == ("gh", "api"):
            return sha + "\n"
        if cmd[:3] == ("gh", "run", "list"):
            return "[]"
        raise AssertionError(f"unexpected cmd: {cmd!r}")

    monkeypatch.setattr(MOD, "run", empty_runs)
    with pytest.raises(SystemExit) as exc_info2:
        MOD.main(["--dest", str(dest)])
    assert "no successful push run" in str(exc_info2.value)

    # Boolean databaseId rejected.
    def bool_id_runs(*cmd: str, **kw: Any) -> str:
        if cmd[:2] == ("gh", "api"):
            return sha + "\n"
        if cmd[:3] == ("gh", "run", "list"):
            return '[{"databaseId": true}]'
        raise AssertionError(f"unexpected cmd: {cmd!r}")

    monkeypatch.setattr(MOD, "run", bool_id_runs)
    with pytest.raises(SystemExit):
        MOD.main(["--dest", str(dest)])

    # Missing HOME rejected.
    monkeypatch.delenv("HOME", raising=False)
    with pytest.raises(SystemExit):
        MOD.main(["--dest", str(dest)])
