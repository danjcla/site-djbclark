"""Tests for skills/firecrawl/scripts/live-suite/suite.py."""

from __future__ import annotations

import ast
import errno
import importlib.util
import json
import math
import os
import shutil
import stat
import sys
import threading
import time
import types
from pathlib import Path
from typing import Any
from unittest import mock

import pytest

ROOT = Path(__file__).resolve().parent.parent
SUITE_PATH = ROOT / "skills" / "firecrawl" / "scripts" / "live-suite" / "suite.py"


def _join(*parts: str) -> str:
    return "".join(parts)


def _load_suite() -> Any:
    spec = importlib.util.spec_from_file_location(
        "firecrawl_live_suite", str(SUITE_PATH)
    )
    if spec is None or spec.loader is None:
        raise RuntimeError("failed to create module spec for suite.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


suite = _load_suite()


class _SubStr(str):
    pass


class _SubInt(int):
    pass


class _SubFloat(float):
    pass


class _FakeProc:
    def __init__(self, pid: int = 999999, hang_first: bool = False) -> None:
        self.pid = pid
        self.hang_first = hang_first
        self.terminated = 0
        self.killed = 0
        self.waits = 0

    def terminate(self) -> None:
        self.terminated += 1

    def kill(self) -> None:
        self.killed += 1

    def wait(self, timeout: float = 1.0) -> int:
        self.waits += 1
        if self.hang_first and self.waits == 1:
            raise TimeoutError("timed out")
        return 0


def test_split_at_recs_contract_for_secondary_script(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_secret = _join("synth", "_sec_", "1234", "5678")
    fake_common: Any = types.ModuleType("common")
    fake_common.NEED = ["TEST_URL", "TEST_KEY"]
    fake_common._pl = {"TEST_URL": "https://example.invalid", "TEST_KEY": fake_secret}
    fake_common.post = lambda *a, **k: {
        "status": 200,
        "secs": 0.1,
        "hdr": {},
        "body": {},
    }
    fake_common.spawn = lambda *a, **k: _FakeProc()

    monkeypatch.setitem(sys.modules, "common", fake_common)
    src = SUITE_PATH.read_text(encoding="utf-8").split("recs = []")[0]
    out_literal = repr(str(tmp_path))
    patched = src.replace("OUT = sys.argv[1]; ", f"OUT = {out_literal}; ", 1)
    assert patched != src
    ns: dict[str, Any] = {"__name__": "__main__", "__file__": str(SUITE_PATH)}
    exec(compile(patched, str(SUITE_PATH), "exec"), ns)

    for name in (
        "OUT",
        "SECRETS",
        "STOP_AT",
        "W",
        "U",
        "Q",
        "J",
        "val",
        "S",
        "st",
        "it",
        "num",
        "bo",
        "arr",
        "has",
        "ans_has",
        "js_ok",
    ):
        assert name in ns
    assert ns["OUT"] == str(tmp_path)
    assert ns["SECRETS"] == [fake_secret]
    assert ns["Q"]("hi", mode="directQuote") == [
        {"type": "query", "prompt": "hi", "mode": "directQuote"}
    ]
    assert ns["J"]("p", ns["S"](a=ns["st"])) == [
        {
            "type": "json",
            "prompt": "p",
            "schema": {
                "type": "object",
                "properties": {"a": {"type": "string"}},
                "required": ["a"],
            },
        }
    ]


def test_val_and_js_ok_strict_types_and_nonfinite() -> None:
    assert suite.val(1.0, {"type": "integer"}) == []
    assert suite.val(True, {"type": "integer"})
    assert suite.val(True, {"type": "number"})
    assert suite.val(float("inf"), {"type": "integer"})
    assert suite.val(float("nan"), {"type": "integer"})
    assert suite.val(float("inf"), {"type": "number"})
    assert suite.val(_SubStr("x"), {"type": "string"})
    assert suite.val("x", {"type": "nonsense", "properties": 5}) == []
    assert suite.val({"a": "ok"}, {"type": "object", "properties": 5}) == []

    deep: dict[str, Any] = {"type": "string"}
    for _ in range(70):
        deep = {"type": "object", "properties": {"x": deep}}
    deep_val: Any = "leaf"
    for _ in range(70):
        deep_val = {"x": deep_val}
    errs = suite.val(deep_val, deep)
    assert errs and "depth" in errs[0]

    ok, note = suite.js_ok(suite.S(n=suite.num))({"json": {"n": float("nan")}})
    assert not ok and "invalid json" in note
    ok, _ = suite.js_ok(suite.S(s=suite.st))({"json": {"s": "a\ud800b"}})
    assert not ok
    ok, note = suite.js_ok(suite.S(a=suite.st), lambda j: j["a"] == "ok")(
        {"json": {"a": "ok"}}
    )
    assert ok and '"ok"' in note


def test_safe_io_reads_writes_and_fsync(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "data.txt"
    suite._atomic_write_text(str(target), "hello\n")
    assert target.read_text(encoding="utf-8") == "hello\n"
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert suite._read_regular_text_bounded(str(target), max_bytes=32) == "hello\n"

    with pytest.raises(ValueError, match="size limit"):
        suite._read_regular_bytes_bounded(str(target), max_bytes=3)

    bad_utf8 = tmp_path / "bad.bin"
    bad_utf8.write_bytes(b"\xff\xfe")
    with pytest.raises(UnicodeDecodeError):
        suite._read_regular_text_bounded(str(bad_utf8), max_bytes=16)

    link = tmp_path / "link.txt"
    os.symlink(target, link)
    with pytest.raises(OSError):
        suite._read_regular_bytes_bounded(str(link), max_bytes=32)
    with pytest.raises(OSError):
        suite._append_secure_text(str(link), "nope\n")

    sym_dir = tmp_path / "symdir"
    real_dir = tmp_path / "realdir"
    real_dir.mkdir()
    os.symlink(real_dir, sym_dir)
    with pytest.raises(ValueError, match="real directory"):
        suite._atomic_write_text(str(sym_dir / "x.txt"), "hi")

    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    with pytest.raises(ValueError, match="regular file"):
        suite._read_regular_bytes_bounded(str(fifo), max_bytes=16)

    # Atomic write leaves no temp files on failure
    real_replace = os.replace

    def fail_replace(src: str, dst: str) -> None:
        raise OSError(errno.EIO, "disk failure")

    monkeypatch.setattr(os, "replace", fail_replace)
    with pytest.raises(OSError):
        suite._atomic_write_text(str(tmp_path / "fail.txt"), "boom")
    monkeypatch.setattr(os, "replace", real_replace)
    assert not list(tmp_path.glob(".fail.txt.*.tmp"))

    # dir fsync ignores only EINVAL/EROFS/EBADF/ENOTSUP/EOPNOTSUPP, re-raises EIO/ENOSPC
    for name in ("EINVAL", "EROFS", "EBADF", "ENOTSUP", "EOPNOTSUPP"):
        code = getattr(errno, name, None)
        if code is None:
            continue
        monkeypatch.setattr(
            os, "fsync", lambda _fd, c=code: (_ for _ in ()).throw(OSError(c, "ign"))
        )
        suite._fsync_dir(str(tmp_path))

    for name in ("EIO", "ENOSPC"):
        code = getattr(errno, name)
        monkeypatch.setattr(
            os, "fsync", lambda _fd, c=code: (_ for _ in ()).throw(OSError(c, "fatal"))
        )
        with pytest.raises(OSError) as exc_info:
            suite._fsync_dir(str(tmp_path))
        assert exc_info.value.errno == code


def test_validation_guards(tmp_path: Path) -> None:
    assert suite._validate_home("/tmp/test-home") == "/tmp/test-home"
    assert suite._validate_home("/tmp/a..b") == "/tmp/a..b"
    for bad_home in (
        None,
        "",
        "relative/path",
        "~",
        "~/sub",
        _SubStr("/tmp/x"),
        "/tmp/../etc",
        "/tmp/..",
        "/..",
        "/tmp/a\x00b",
        "/tmp/a\nb",
        "/tmp/a\rb",
        "/tmp/a\tb",
        "/tmp/é\nb",
        "/tmp/a\x1b[31m",
        "/tmp/a\u202eb",
        "/tmp/a\u2028b",
        "/tmp/a\u2029b",
        "/tmp/a\ud800b",
    ):
        with pytest.raises(ValueError):
            suite._validate_home(bad_home)

    for bad_port in (True, False, "80", 0, -1, 65536, _SubInt(8080)):
        with pytest.raises(ValueError):
            suite._validate_port(bad_port)
    assert suite._validate_port(19101) == 19101

    for bad_t in (
        True,
        False,
        0,
        -1,
        float("nan"),
        float("inf"),
        float("-inf"),
        "5",
        _SubFloat(1.5),
        1e9,
        600.1,
        10**400,
    ):
        with pytest.raises(ValueError):
            suite._validate_timeout(bad_t)
    assert suite._validate_timeout(2) == 2.0
    assert suite._validate_timeout(2.5) == 2.5
    assert suite._validate_timeout(600.0) == 600.0

    assert (
        suite._validate_url("https://example.com/a?b=1") == "https://example.com/a?b=1"
    )
    assert suite._validate_url("http://127.0.0.1:9/api") == "http://127.0.0.1:9/api"
    bad_urls = [
        "",
        "ftp://example.com/f",
        "file:///etc/passwd",
        _join("https://", "usr", ":", "pw", "@", "example.com/"),
        "https://@example.com/",
        "https://example.com/\r\nX-Inject: 1",
        "https://example.com/a b",
        "https://example.com\\evil",
        "https://example.com:99999/",
        "https://example.com:abc/",
        "https:///no-host",
        _SubStr("https://example.com"),
    ]
    for bad in bad_urls:
        with pytest.raises(ValueError):
            suite._validate_url(bad)

    f = tmp_path / "file"
    f.write_text("x", encoding="utf-8")
    sym = tmp_path / "sym"
    os.symlink(tmp_path, sym)
    with pytest.raises(ValueError):
        suite._validate_out_dir(str(tmp_path / "missing"))
    with pytest.raises(ValueError):
        suite._validate_out_dir(str(f))
    with pytest.raises(ValueError):
        suite._validate_out_dir(str(sym))
    assert suite._validate_out_dir(str(tmp_path)) == str(tmp_path)


def test_json_preparse_guards() -> None:
    assert suite._parse_json_strict('{"ok": true, "emoji": "\\uD83D\\uDE00"}') == {
        "ok": True,
        "emoji": "\U0001f600",
    }
    assert suite._parse_json_strict(b'{"a": [1, 2, 3]}') == {"a": [1, 2, 3]}

    with pytest.raises(ValueError, match="duplicate"):
        suite._parse_json_strict('{"a": 1, "a": 2}')
    with pytest.raises(ValueError, match="duplicate"):
        suite._parse_json_strict('{"x": {"k": 1, "k": 2}}')
    for bad_const in ("NaN", "Infinity", "-Infinity"):
        with pytest.raises(ValueError, match="non-finite"):
            suite._parse_json_strict(f'{{"v": {bad_const}}}')
    for bad_surr in ('"\\uD800"', '"\\uDC00"', '"\\uD800\\u0041"', "a\ud800b"):
        with pytest.raises(ValueError, match="surrogate"):
            suite._parse_json_strict(bad_surr)
    with pytest.raises(ValueError, match="depth"):
        suite._parse_json_strict("[" * 5000 + "]" * 5000, max_depth=64)
    with pytest.raises(ValueError, match="node"):
        suite._parse_json_strict(
            "[" + ",".join("1" for _ in range(200)) + "]", max_nodes=50
        )
    with pytest.raises(ValueError, match="size"):
        suite._parse_json_strict('{"a":"1234567890"}', max_bytes=8)
    with pytest.raises(ValueError, match="control"):
        suite._parse_json_strict('"line1\nline2"')


def test_safe_killpg_and_stop_process(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[Any] = []
    monkeypatch.setattr(os, "getpgid", lambda pid: pid)
    monkeypatch.setattr(os, "getpgrp", lambda: 111)
    monkeypatch.setattr(os, "killpg", lambda pgid, sig: calls.append((pgid, sig)))

    for bad_pid in (True, False, 0, -1, 1, "42"):
        assert suite._safe_killpg(bad_pid, 15) is False
    assert suite._safe_killpg(111, 15) is False  # never kill caller pgid
    assert calls == []
    assert suite._safe_killpg(222, 15) is True
    assert calls == [(222, 15)]

    proc = _FakeProc(pid=333, hang_first=True)
    monkeypatch.setattr(os, "getpgid", lambda pid: 111)
    suite._stop_process(proc, timeout=0.2)
    assert proc.terminated == 1 and proc.killed == 1


def test_python39_syntax_and_no_suppressions() -> None:
    source = SUITE_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(SUITE_PATH), feature_version=(3, 9))
    for node in ast.walk(tree):
        assert not isinstance(node, ast.Assert), (
            "production code must not contain assert"
        )
    assert _join("type", ": ", "ignore") not in source
    assert _join("no", "sec") not in source
    assert _join("no", "qa") not in source
    assert _join("filter", "=", '"', "data", '"') not in source
    assert _join("adversary", "-", "verdict") not in source
    assert _join("/", "ho", "me/") not in source
    assert _join("/", "Us", "ers/") not in source


def test_split_at_recs_contract_without_dunder_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_secret = _join("synth", "_sec_", "nofile", "99")
    fake_common: Any = types.ModuleType("common")
    fake_common.NEED = ["TEST_URL", "TEST_KEY"]
    fake_common._pl = {"TEST_URL": "https://example.invalid", "TEST_KEY": fake_secret}
    fake_common.post = lambda *a, **k: {
        "status": 200,
        "secs": 0.1,
        "hdr": {},
        "body": {},
    }
    fake_common.spawn = lambda *a, **k: _FakeProc()

    monkeypatch.setitem(sys.modules, "common", fake_common)
    monkeypatch.chdir(SUITE_PATH.parent)
    src = SUITE_PATH.read_text(encoding="utf-8").split("recs = []")[0]
    patched = src.replace("OUT = sys.argv[1]; ", f"OUT = {str(tmp_path)!r}; ", 1)
    assert patched != src
    ns: dict[str, Any] = {"__name__": "__main__"}
    exec(compile(patched, str(SUITE_PATH), "exec"), ns)
    assert ns["OUT"] == str(tmp_path)
    assert ns["SECRETS"] == [fake_secret]
    assert (
        ns["sanitize_diagnostic"]("x " + fake_secret, secrets=ns["SECRETS"])
        == "x [REDACTED]"
    )


def test_sanitize_diagnostic_delegates_to_shared_diag_redact() -> None:
    expected_path = (ROOT / "bin" / "diag_redact.py").resolve()
    actual_path = Path(suite._shared_sanitize_diagnostic.__code__.co_filename).resolve()
    assert actual_path == expected_path
    assert suite.REDACTED == "[REDACTED]"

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

    with mock.patch.object(suite, "_shared_sanitize_diagnostic", side_effect=_spy):
        assert (
            suite.sanitize_diagnostic(
                "hello", max_len=32, max_bytes=64, single_line=False
            )
            == "ok"
        )
    assert captured == [("hello", 32, 64, False)]


def test_sanitize_diagnostic_exact_secrets_and_integration_smoke() -> None:
    gh_tok = _join("ghp_", "0" * 24)
    sk_tok = _join("sk-", "a" * 24)
    pw_val = _join("demo", "pass", "0000")
    user_pw = _join("alice", ":", pw_val)
    raw_sec = _join("synth", "Opaque", "Secret", "77")
    curl_u = _join("cur", "l ", "-", "u ", user_pw, " https://example.com")
    curl_long = _join("cur", "l ", "--", "us", "er ", user_pw, " https://example.com")
    pem_hdr = _join("-----BEGIN ", "RSA PRIVATE ", "KEY-----")
    pem_ftr = _join("-----END ", "RSA PRIVATE ", "KEY-----")
    pem_body = _join("QWJj", "ZGVm", "MTIz", "NDU2")

    cases = [
        (_join("\x1b[31mError\x1b[0m ", gh_tok), gh_tok),
        (_join("Authori", "zation: ", "Bea", "rer ", sk_tok), sk_tok),
        (f"{pem_hdr}\n{pem_body}\n{pem_ftr}", pem_body),
        (_join("https://", user_pw, "@example.com/path"), pw_val),
        (curl_u, pw_val),
        (curl_long, pw_val),
    ]
    for raw, needle in cases:
        cleaned = suite.sanitize_diagnostic(raw)
        assert needle not in cleaned, f"leaked {needle!r} in {cleaned!r}"
        assert "[REDACTED]" in cleaned
        assert suite.sanitize_diagnostic(cleaned) == cleaned

    # Exact secrets redacted before final truncation so straddling values never leak
    straddle = "x" * 95 + raw_sec + "y" * 20
    trunc = suite.sanitize_diagnostic(straddle, max_len=100, secrets=[raw_sec])
    assert raw_sec not in trunc
    assert raw_sec[:5] not in trunc[95:]
    assert len(trunc) <= 100
    assert not trunc.endswith("[REDA...")

    # Unbounded exact secret pass and edge cases
    assert (
        suite.sanitize_diagnostic(
            f"pre {raw_sec} post", max_len=None, max_bytes=None, secrets=[raw_sec]
        )
        == "pre [REDACTED] post"
    )
    assert suite.sanitize_diagnostic(raw_sec, max_len=0, secrets=[raw_sec]) == ""
    assert suite.sanitize_diagnostic(raw_sec, max_bytes=0, secrets=[raw_sec]) == ""
    bad_true: Any = True
    bad_false: Any = False
    with pytest.raises(TypeError):
        suite.sanitize_diagnostic("x", max_len=bad_true, secrets=[raw_sec])
    with pytest.raises(TypeError):
        suite.sanitize_diagnostic("x", max_bytes=bad_false, secrets=[raw_sec])
    # Exact secret overlapping [REDACTED] substring must not corrupt marker
    assert (
        suite.sanitize_diagnostic(
            f"Authorization: Bearer {sk_tok}\nmsg={raw_sec}", secrets=["ED", raw_sec]
        )
        == 'Authorization: "Bearer [REDACTED]" msg=[REDACTED]'
    )

    benign = [
        "https://example.com/@alice/post",
        "exit code=0 status=ok",
        "python -u script.py",
        "adb --user 0",
        "[REDACTED]",
    ]
    for sample in benign:
        assert suite.sanitize_diagnostic(sample) == sample


def _load_isolated_suite(script_path: Path, mod_name: str) -> types.ModuleType:
    saved_path = list(sys.path)
    saved_mod = sys.modules.pop("diag_redact", None)
    bin_dir = str((ROOT / "bin").resolve())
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


def test_isolated_fallback_quoted_newline_cli_and_skill_everywhere_resolution(
    tmp_path: Path,
) -> None:
    copied_script = tmp_path / "isolated" / "scripts" / "live-suite" / "suite.py"
    copied_script.parent.mkdir(parents=True)
    shutil.copy2(SUITE_PATH, copied_script)

    iso = _load_isolated_suite(copied_script, "firecrawl_suite_isolated_fallback")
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
        (_join("Bea", "rer\n  ", sec_val), sec_val),
        (_join("tok", "en=", '"', sec_val, '"'), sec_val),
        (_join("tok", "en=", "'", sec_val, "'"), sec_val),
        (_join("tok", "en=", '"', sec_val), sec_val),
        (_join("tok", "en=", "'", sec_val), sec_val),
        (_join("tok", "en:\n  ", sec_val), sec_val),
        (_join("sec", "ret=\n  ", sec_val), sec_val),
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

    # Multi-line newline-folded Bearer/KV redaction without collapsing newlines
    nl_bearer = _join("Bea", "rer\n   ", sec_val)
    nl_cleaned = iso.sanitize_diagnostic(nl_bearer, single_line=False)
    assert sec_val not in nl_cleaned and "[REDACTED]" in nl_cleaned
    assert iso.sanitize_diagnostic(nl_cleaned, single_line=False) == nl_cleaned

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
    trunc_b = iso.sanitize_diagnostic(
        "x" * 16 + " " + gh_tok, max_len=None, max_bytes=24
    )
    assert len(trunc_b.encode("utf-8")) <= 24
    assert gh_tok not in trunc_b
    assert not trunc_b.endswith("[REDA...")

    # Bounded URL scheme / Bearer / KV / CLI flag regexes stay linear on 50-175KB adversarial inputs.
    iso.sanitize_diagnostic("warm")
    for payload in (
        "a" * 50000 + "://x",
        "https://" * 4000 + "@",
        "Bearer " + "x" * 50000,
        "Bearer\n" * 25000,
        "token=\n" + " \n" * 25000 + "tok",
        _join("-", "u ") * 20000,
        _join("--", "us", "er ") * 20000,
        _join("--", "tok", "en ") + "x" * 50000,
        _join("--", "pass", "word=") + "x" * 50000,
    ):
        t0 = time.perf_counter()
        out = iso.sanitize_diagnostic(payload, max_len=128)
        assert time.perf_counter() - t0 < 0.3
        assert len(out) <= 128

    # Relative .skill-everywhere source= must be rejected.
    marker = copied_script.parents[2] / ".skill-everywhere"
    marker.write_text("source=relative/skills/firecrawl\n", encoding="utf-8")
    iso_rel = _load_isolated_suite(copied_script, "firecrawl_suite_isolated_rel")
    assert iso_rel._shared_sanitize_diagnostic is iso_rel._fallback_sanitize_diagnostic

    # Symlink .skill-everywhere marker must be rejected.
    real_marker = tmp_path / "real_marker"
    real_marker.write_text(
        f"source={ROOT / 'skills' / 'firecrawl'}\n", encoding="utf-8"
    )
    marker.unlink()
    marker.symlink_to(real_marker)
    iso_sym = _load_isolated_suite(copied_script, "firecrawl_suite_isolated_sym")
    assert iso_sym._shared_sanitize_diagnostic is iso_sym._fallback_sanitize_diagnostic

    # Valid absolute .skill-everywhere source= resolves bin/diag_redact.py.
    marker.unlink()
    marker.write_text(f"source={ROOT / 'skills' / 'firecrawl'}\n", encoding="utf-8")
    iso_abs = _load_isolated_suite(copied_script, "firecrawl_suite_isolated_abs")
    expected_path = (ROOT / "bin" / "diag_redact.py").resolve()
    assert (
        Path(iso_abs._shared_sanitize_diagnostic.__code__.co_filename).resolve()
        == expected_path
    )


def test_run_inst_and_leakscan_end_to_end(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret = _join("synth", "LIVE", "secret", "XYZ99")
    monkeypatch.setattr(suite, "OUT", str(tmp_path))
    monkeypatch.setattr(suite, "SECRETS", [secret])
    monkeypatch.setattr(suite, "recs", [])
    monkeypatch.setattr(suite, "procs", [])
    monkeypatch.setattr(suite, "lock", threading.Lock())
    monkeypatch.setattr(
        suite,
        "post",
        lambda *a, **k: {
            "status": 500,
            "secs": 0.2,
            "hdr": {"X-Firecrawl-LLM": f"rung\x1b[31m {secret}"},
            "body": {
                "error": f"Authorization: Bearer {secret}\nline2",
                "bad": math.nan,
            },
        },
    )
    monkeypatch.setattr(suite, "spawn", lambda port, logpath, **env: _FakeProc(pid=444))

    p = suite.inst(
        19101,
        FIRECRAWL_ROUTER_SIPB_BASE="http://127.0.0.1:9/api",
        FIRECRAWL_ROUTER_LITELLM_BASE="",
    )
    assert p.pid == 444
    log_path = tmp_path / "router-19101.log"
    assert stat.S_IMODE(log_path.stat().st_mode) == 0o600

    rec = suite.run(
        "t.case", 19101, "https://example.com", ["markdown"], lambda d: (True, "ok")
    )
    assert rec is not None and not rec["ok"]
    assert secret not in json.dumps(rec)
    assert "\x1b" not in json.dumps(rec)
    results_path = tmp_path / "results.jsonl"
    assert stat.S_IMODE(results_path.stat().st_mode) == 0o600

    # Secret straddling a leakscan chunk boundary is still detected
    chunk_edge = tmp_path / "router-19101.log"
    pad = b"x" * (suite._LEAKSCAN_CHUNK_BYTES - 5)
    chunk_edge.write_bytes(pad + secret.encode("utf-8"))

    # Symlink and FIFO are reported as unscanned instead of silently skipped
    os.symlink(tmp_path / "missing-target", tmp_path / "bad-link")
    os.mkfifo(tmp_path / "bad-fifo")

    leaks, unscanned = suite._leakscan_and_write(str(tmp_path), [secret], suite.recs)
    assert any("router-19101.log" in item for item in leaks)
    assert any("bad-link" in item for item in unscanned)
    assert any("bad-fifo" in item for item in unscanned)
    assert stat.S_IMODE((tmp_path / "leakscan.txt").stat().st_mode) == 0o600
    assert stat.S_IMODE((tmp_path / "summary.md").stat().st_mode) == 0o600
    summary = (tmp_path / "summary.md").read_text(encoding="utf-8")
    assert secret not in summary


def test_isolated_fallback_none_and_absent_warning_preserve_check_note(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    copied_script = tmp_path / "isolated" / "scripts" / "live-suite" / "suite.py"
    copied_script.parent.mkdir(parents=True)
    shutil.copy2(SUITE_PATH, copied_script)
    iso = _load_isolated_suite(copied_script, "firecrawl_suite_isolated_none_warn")
    assert iso._shared_sanitize_diagnostic is iso._fallback_sanitize_diagnostic

    # Matches bin/diag_redact.py: None sanitizes to "", never the string "None".
    assert iso._fallback_sanitize_diagnostic(None) == ""
    assert iso.sanitize_diagnostic(None, secrets=["unused-secret"]) == ""
    assert iso.sanitize_diagnostic(None) == suite.sanitize_diagnostic(None) == ""

    out = tmp_path / "out"
    out.mkdir(mode=0o700)
    monkeypatch.setattr(iso, "OUT", str(out))
    monkeypatch.setattr(iso, "SECRETS", [])
    monkeypatch.setattr(iso, "recs", [])
    monkeypatch.setattr(iso, "lock", threading.Lock())
    bodies: list[dict[str, Any]] = [{"warning": None}, {}]
    for idx, body in enumerate(bodies):
        monkeypatch.setattr(
            iso,
            "post",
            lambda *a, _b=body, **k: {
                "status": 200,
                "secs": 0.1,
                "hdr": {},
                "body": _b,
            },
        )
        rec = iso.run(
            f"none.warn.{idx}",
            19102,
            "https://example.com",
            ["markdown"],
            lambda d: (True, "note-marker-keep"),
        )
        assert rec is not None
        assert rec["warn"] == ""
        assert rec["note"] == "note-marker-keep"

    iso._leakscan_and_write(str(out), [], iso.recs)
    summary = (out / "summary.md").read_text(encoding="utf-8")
    assert summary.count("note-marker-keep") == len(bodies)
    assert "| None |" not in summary
