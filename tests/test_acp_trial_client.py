"""Tests for hardened research/acp-trial/trial_client.py."""

from __future__ import annotations

import asyncio
import importlib.util
import json
import os
import signal
import stat
import subprocess
import sys
import types
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO_ROOT / "research" / "acp-trial" / "trial_client.py"
BIN_DIR = str(REPO_ROOT / "bin")
if BIN_DIR not in sys.path:
    sys.path.insert(0, BIN_DIR)

import diag_redact


def _join(*parts: str) -> str:
    return "".join(parts)


def _install_acp_stubs() -> dict[str, types.ModuleType | None]:
    saved: dict[str, types.ModuleType | None] = {
        "acp": sys.modules.get("acp"),
        "acp.schema": sys.modules.get("acp.schema"),
    }
    acp_mod = types.ModuleType("acp")
    schema_mod = types.ModuleType("acp.schema")

    class RequestError(Exception):
        @classmethod
        def method_not_found(cls, method: str) -> RequestError:
            return cls(f"method not found: {method}")

    class Client:
        pass

    class _BaseModel:
        def __init__(self, **kw: Any) -> None:
            for k, v in kw.items():
                setattr(self, k, v)

        def model_dump(
            self,
            *,
            mode: str = "python",
            by_alias: bool = False,
            exclude_none: bool = False,
        ) -> dict[str, Any]:
            _ = (mode, by_alias)
            data = dict(self.__dict__)
            if exclude_none:
                data = {k: v for k, v in data.items() if v is not None}
            return data

    class AgentMessageChunk(_BaseModel):
        pass

    class AllowedOutcome(_BaseModel):
        pass

    class ClientCapabilities(_BaseModel):
        pass

    class DeniedOutcome(_BaseModel):
        pass

    class Implementation(_BaseModel):
        pass

    class RequestPermissionResponse(_BaseModel):
        pass

    class TextContentBlock(_BaseModel):
        pass

    def connect_to_agent(client: Any, stdin: Any, stdout: Any) -> Any:
        raise RuntimeError("stub connect_to_agent")

    for name, val in (
        ("PROTOCOL_VERSION", 1),
        ("Client", Client),
        ("RequestError", RequestError),
        ("connect_to_agent", connect_to_agent),
    ):
        setattr(acp_mod, name, val)

    for schema_name, schema_val in (
        ("AgentMessageChunk", AgentMessageChunk),
        ("AllowedOutcome", AllowedOutcome),
        ("ClientCapabilities", ClientCapabilities),
        ("DeniedOutcome", DeniedOutcome),
        ("Implementation", Implementation),
        ("RequestPermissionResponse", RequestPermissionResponse),
        ("TextContentBlock", TextContentBlock),
    ):
        setattr(schema_mod, schema_name, schema_val)

    sys.modules["acp"] = acp_mod
    sys.modules["acp.schema"] = schema_mod
    return saved


def _load_module() -> Any:
    saved: dict[str, types.ModuleType | None] | None = None
    if importlib.util.find_spec("acp") is None:
        saved = _install_acp_stubs()
    try:
        spec = importlib.util.spec_from_file_location(
            "trial_client_under_test", SCRIPT_PATH
        )
        if spec is None or spec.loader is None:
            raise RuntimeError("failed to load trial_client.py spec")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    finally:
        if saved is not None:
            for name, prev in saved.items():
                if prev is None:
                    sys.modules.pop(name, None)
                else:
                    sys.modules[name] = prev


TC = _load_module()


class _FakeModel:
    def __init__(self, data: dict[str, Any]) -> None:
        self._data = data
        self.session_update = ""

    def model_dump(
        self,
        *,
        mode: str = "python",
        by_alias: bool = False,
        exclude_none: bool = False,
    ) -> dict[str, Any]:
        _ = (mode, by_alias)
        if exclude_none:
            return {k: v for k, v in self._data.items() if v is not None}
        return dict(self._data)


class _FakeOption(_FakeModel):
    def __init__(self, option_id: str, kind: str) -> None:
        super().__init__({"optionId": option_id, "kind": kind})
        self.option_id = option_id
        self.kind = kind


class _FakeToolCall(_FakeModel):
    def __init__(self, title: str) -> None:
        super().__init__({"title": title})
        self.title = title


class _FakeWriter:
    def __init__(self) -> None:
        self.closed = False

    def close(self) -> None:
        self.closed = True

    async def wait_closed(self) -> None:
        return None


class _FakeProc:
    def __init__(
        self,
        pid: int = 4242,
        ignore_term: bool = False,
        stderr_data: bytes = b"",
    ) -> None:
        self.pid = pid
        self.returncode: int | None = None
        self.stdin = _FakeWriter()
        self.stdout: Any = None
        self.stderr: Any = None
        self._stderr_data = stderr_data
        self._ignore_term = ignore_term
        self.terminated = False
        self.killed = False

    def bind_streams(self) -> None:
        self.stdout = asyncio.StreamReader()
        self.stdout.feed_eof()
        self.stderr = asyncio.StreamReader()
        if self._stderr_data:
            self.stderr.feed_data(self._stderr_data)
        self.stderr.feed_eof()

    def terminate(self) -> None:
        self.terminated = True
        if not self._ignore_term:
            self.returncode = -signal.SIGTERM

    def kill(self) -> None:
        self.killed = True
        self.returncode = -signal.SIGKILL

    async def wait(self) -> int:
        while self.returncode is None:
            await asyncio.sleep(0.01)
        return self.returncode


def test_parse_cli_args_valid_and_invalid(tmp_path: Path) -> None:
    label = str(tmp_path / "run1")
    work = tmp_path / "work"
    work.mkdir()

    parsed = TC.parse_cli_args([label, str(work), "fix bug", "--", "echo", "hi"])
    assert parsed == (label, str(work), "fix bug", ["echo", "hi"])

    bad_cases = [
        [label, str(work), "prompt"],
        [label, str(work), "--", "echo"],
        [label, str(work), "prompt", "extra", "--", "echo"],
        [label, str(work), "prompt", "--"],
        ["", str(work), "prompt", "--", "echo"],
        [str(tmp_path / ".." / "escape"), str(work), "prompt", "--", "echo"],
        ["-leading-dash", str(work), "prompt", "--", "echo"],
        [label + "/", str(work), "prompt", "--", "echo"],
        [label + "\x00bad", str(work), "prompt", "--", "echo"],
        [label, str(work), "", "--", "echo"],
        [label, str(work), "p\x00x", "--", "echo"],
        [label, str(tmp_path / "missing"), "prompt", "--", "echo"],
        [label, str(work), "prompt", "--", ""],
        [label, str(work), "prompt", "--", "echo", "a\x00b"],
    ]
    for argv in bad_cases:
        with pytest.raises(ValueError):
            TC.parse_cli_args(argv)

    link_dir = tmp_path / "link_work"
    link_dir.symlink_to(work)
    with pytest.raises(ValueError):
        TC.parse_cli_args([label, str(link_dir), "prompt", "--", "echo"])

    reg_file = tmp_path / "not_a_dir"
    reg_file.write_text("x", encoding="utf-8")
    with pytest.raises(ValueError):
        TC.parse_cli_args([label, str(reg_file), "prompt", "--", "echo"])


def test_open_secure_log_file_rejects_symlink_hardlink_fifo_and_sets_0600(
    tmp_path: Path,
) -> None:
    target = tmp_path / "out.jsonl"
    handle = TC.open_secure_log_file(str(target))
    try:
        handle.write('{"ok": true}\n')
    finally:
        handle.close()
    assert stat.S_IMODE(os.lstat(target).st_mode) == 0o600

    sym = tmp_path / "sym.jsonl"
    sym.symlink_to(target)
    with pytest.raises(OSError):
        TC.open_secure_log_file(str(sym))

    hard = tmp_path / "hard.jsonl"
    os.link(target, hard)
    with pytest.raises(OSError):
        TC.open_secure_log_file(str(hard))
    hard.unlink()

    if hasattr(os, "mkfifo"):
        fifo = tmp_path / "pipe.jsonl"
        os.mkfifo(fifo)
        with pytest.raises(OSError):
            TC.open_secure_log_file(str(fifo))


def test_atomic_write_text_mode_replace_guards_and_cleanup(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dest = tmp_path / "run.stderr"
    TC.atomic_write_text(str(dest), "hello\ud800world\n")
    assert dest.read_text(encoding="utf-8") == "hello?world\n"
    assert stat.S_IMODE(os.lstat(dest).st_mode) == 0o600

    sym = tmp_path / "sym.stderr"
    sym.symlink_to(dest)
    with pytest.raises(OSError):
        TC.atomic_write_text(str(sym), "nope")

    hard = tmp_path / "hard.stderr"
    os.link(dest, hard)
    with pytest.raises(OSError):
        TC.atomic_write_text(str(hard), "nope")
    hard.unlink()

    with pytest.raises(ValueError):
        TC.atomic_write_text(str(dest), "x" * 16, max_bytes=8)

    def _boom_replace(src: str, dst: str) -> None:
        _ = (src, dst)
        raise OSError("replace failed")

    monkeypatch.setattr(os, "replace", _boom_replace)
    with pytest.raises(OSError):
        TC.atomic_write_text(str(tmp_path / "clean.stderr"), "data")
    assert list(tmp_path.glob(".clean.stderr.*.tmp")) == []


def test_json_dumps_safe_handles_nan_cycles_depth_and_surrogates() -> None:
    cyclic: dict[str, Any] = {"name": "a"}
    cyclic["self"] = cyclic
    dumped = TC.json_dumps_safe(cyclic)
    parsed = json.loads(dumped)
    assert parsed == {"name": "a", "self": "[cycle]"}

    deep: Any = "leaf"
    for _ in range(TC.MAX_JSON_DEPTH + 10):
        deep = [deep]
    assert "[max-depth-exceeded]" in TC.json_dumps_safe(deep)

    vals = {"nan": float("nan"), "inf": float("inf"), "sur": "ok\ud800end"}
    parsed_vals = json.loads(TC.json_dumps_safe(vals))
    assert parsed_vals == {"nan": None, "inf": None, "sur": "okend"}


def test_terminate_process_group_uses_killpg_and_verifies_pgid(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    signals_sent: list[tuple[int, int]] = []
    monkeypatch.setattr(TC, "TERMINATE_TIMEOUT_S", 0.05)
    monkeypatch.setattr(TC, "KILL_TIMEOUT_S", 0.05)
    monkeypatch.setattr(os, "getpgid", lambda pid: pid)

    def _fake_killpg(pgid: int, sig: int) -> None:
        signals_sent.append((pgid, sig))
        if sig == signal.SIGKILL:
            proc.returncode = -signal.SIGKILL

    monkeypatch.setattr(os, "killpg", _fake_killpg)
    proc = _FakeProc(pid=7777, ignore_term=True)
    asyncio.run(TC._terminate_process_group(proc))
    assert signals_sent == [(7777, signal.SIGTERM), (7777, signal.SIGKILL)]
    assert proc.stdin.closed is True

    # Mismatched PGID must fall back to proc.terminate(), never killpg.
    signals_sent.clear()
    monkeypatch.setattr(os, "getpgid", lambda pid: pid + 1)
    proc2 = _FakeProc(pid=8888, ignore_term=False)
    asyncio.run(TC._terminate_process_group(proc2))
    assert signals_sent == []
    assert proc2.terminated is True


def test_trial_client_permissions_updates_and_bounds(tmp_path: Path) -> None:
    log_path = tmp_path / "events.jsonl"
    secret = _join("aaaa", "1111", "bbbb", "2222")
    with TC.open_secure_log_file(str(log_path)) as log:
        client = TC.TrialClient(log)

        async def _exercise() -> tuple[Any, Any]:
            allow_resp = await client.request_permission(
                "s1",
                _FakeToolCall(_join("Run with ", "Author", "ization: Bearer ", secret)),
                [
                    _FakeOption("opt-deny", "reject_once"),
                    _FakeOption("opt-allow", "allow_once"),
                ],
            )
            deny_resp = await client.request_permission(
                "s1",
                _FakeToolCall("Delete file"),
                [_FakeOption("opt-deny", "reject_once")],
            )
            text_block = TC.TextContentBlock(type="text", text="DONE")
            chunk = TC.AgentMessageChunk(
                session_update="agent_message_chunk", content=text_block
            )
            await client.session_update("s1", chunk)
            usage_update = _FakeModel(
                {
                    "sessionUpdate": "usage_update",
                    "used": 100,
                    "size": 1000,
                    "total_tokens": 166795,
                }
            )
            usage_update.session_update = "usage_update"
            await client.session_update("s1", usage_update)
            with pytest.raises(TC.RequestError):
                await client.ext_method("unknown/method", {})
            await client.ext_notification("unknown/note", {})
            return allow_resp, deny_resp

        allow_resp, deny_resp = asyncio.run(_exercise())

    assert allow_resp.outcome.outcome == "selected"
    assert allow_resp.outcome.option_id == "opt-allow"
    assert deny_resp.outcome.outcome == "cancelled"
    assert client.text == ["DONE"]
    assert client.usage["total_tokens"] == 166795
    logged = log_path.read_text(encoding="utf-8")
    assert secret not in logged
    assert "[REDACTED]" in logged

    # Rolling buffer bound protects against runaway chunks.
    with TC.open_secure_log_file(str(tmp_path / "buf.jsonl")) as log2:
        c2 = TC.TrialClient(log2)
        c2._append_text("a" * (TC.MAX_TEXT_BUFFER_CHARS + 500) + "TAIL")
        assert "".join(c2.text).endswith("TAIL")
        assert sum(len(x) for x in c2.text) <= TC.MAX_TEXT_BUFFER_CHARS


def test_run_trial_sanitizes_stderr_and_handles_spawn_and_protocol_errors(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    work = tmp_path / "work"
    work.mkdir()
    label = str(tmp_path / "trial")
    secret = _join("cccc", "3333", "dddd", "4444")

    async def _fail_spawn(*cmd: str, **kw: Any) -> Any:
        _ = (cmd, kw)
        raise OSError(_join("bad spawn ", "tok", "en=", secret))

    code, out = asyncio.run(
        TC._run_trial(label, str(work), "go", ["nonexistent"], spawn_fn=_fail_spawn)
    )
    assert code == 1
    assert secret not in out["error"]
    assert "[REDACTED]" in out["error"]

    class _FakeConn:
        async def initialize(self, **kw: Any) -> Any:
            _ = kw
            return types.SimpleNamespace(
                agent_info=_FakeModel({"name": "fake", "version": "1"})
            )

        async def new_session(self, **kw: Any) -> Any:
            _ = kw
            return types.SimpleNamespace(session_id="sess-1")

        async def prompt(self, **kw: Any) -> Any:
            _ = kw
            raise RuntimeError(
                _join("boom https://", "alice", ":", secret, "@example.invalid/api")
            )

    async def _ok_spawn(*cmd: str, **kw: Any) -> Any:
        _ = (cmd, kw)
        stderr_payload = _join(
            "warn \x1b[31mAuthor", "ization: ", "Bearer ", secret, "\x1b[0m\n"
        ).encode()
        p = _FakeProc(pid=9999, stderr_data=stderr_payload)
        p.bind_streams()
        return p

    curl_bin = _join("cu", "rl")
    flag_u = _join("-", "u")
    monkeypatch.setattr(TC, "connect_to_agent", lambda c, i, o: _FakeConn())
    monkeypatch.setattr(os, "getpgid", lambda pid: pid + 1)
    code2, out2 = asyncio.run(
        TC._run_trial(
            label,
            str(work),
            "go",
            [curl_bin, flag_u, _join("alice", ":", secret), "https://example.invalid"],
            spawn_fn=_ok_spawn,
        )
    )
    assert code2 == 0
    assert secret not in json.dumps(out2)
    assert out2["cmd"] == [curl_bin, flag_u, "[REDACTED]", "https://example.invalid"]
    stderr_text = (tmp_path / "trial.stderr").read_text(encoding="utf-8")
    assert secret not in stderr_text
    assert "\x1b" not in stderr_text
    assert "[REDACTED]" in stderr_text
    assert stat.S_IMODE(os.lstat(tmp_path / "trial.stderr").st_mode) == 0o600


def test_run_trial_handles_subprocess_error_and_cli_exit(tmp_path: Path) -> None:
    res = subprocess.run(
        [sys.executable, str(SCRIPT_PATH), "--missing-sep"],
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    # Note: when acp isn't installed in non-acp envs, import fails before main; otherwise exit 2.
    if importlib.util.find_spec("acp") is not None:
        assert res.returncode == 2
        assert "usage:" in res.stderr

    work = tmp_path / "work"
    work.mkdir()
    label = str(tmp_path / "suberr")

    async def _sub_err(*cmd: str, **kw: Any) -> Any:
        _ = (cmd, kw)
        raise subprocess.SubprocessError("spawn failure")

    code, out = asyncio.run(
        TC._run_trial(label, str(work), "go", ["cmd"], spawn_fn=_sub_err)
    )
    assert code == 1
    assert "SubprocessError" in out["error"]


def test_sanitize_cmd_cross_argv_boundaries_and_safe_flags() -> None:
    secret = _join("aaaa", "1111", "bbbb", "2222")
    curl_bin = _join("cu", "rl")
    flag_u = _join("-", "u")
    flag_ssu = _join("-sS", "u")
    flag_user = _join("--", "user")
    flag_bearer = _join("--", "bearer")
    flag_token = _join("--", "token")

    assert TC._sanitize_cmd(
        [curl_bin, flag_u, _join("alice", ":", secret), "https://example.invalid"]
    ) == [curl_bin, flag_u, "[REDACTED]", "https://example.invalid"]
    assert TC._sanitize_cmd(
        [curl_bin, flag_ssu, _join("alice", ":", secret), "https://example.invalid"]
    ) == [curl_bin, flag_ssu, "[REDACTED]", "https://example.invalid"]
    assert TC._sanitize_cmd(["mycli", flag_bearer, "Bearer", secret]) == [
        "mycli",
        flag_bearer,
        "[REDACTED]",
        "[REDACTED]",
    ]
    assert TC._sanitize_cmd(["mycli", flag_user, flag_token, secret]) == [
        "mycli",
        flag_user,
        flag_token,
        "[REDACTED]",
    ]
    assert TC._sanitize_cmd(["mycli", _join(flag_token, "=", secret)]) == [
        "mycli",
        _join(flag_token, "=[REDACTED]"),
    ]
    assert TC._sanitize_cmd(["python3", flag_u, "script.py"]) == [
        "python3",
        flag_u,
        "script.py",
    ]
    assert TC._sanitize_cmd(["adb", flag_user, "0", "shell"]) == [
        "adb",
        flag_user,
        "0",
        "shell",
    ]


def test_truncate_tail_str_never_splits_redacted_marker() -> None:
    assert TC._truncate_tail_str("abc [REDACTED] xyz", 8) == " xyz"
    assert TC._truncate_tail_str("abc [REDACTED] xyz", 13) == " xyz"
    assert TC._truncate_tail_str("abc [REDACTED] xyz", 14) == "[REDACTED] xyz"
    assert TC._truncate_tail_str("[REDACTED]", 5) == ""


def test_sanitize_delegates_to_shared_diag_redact(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert TC.REDACTED is diag_redact.REDACTED
    assert TC.sanitize_diagnostic is diag_redact.sanitize_diagnostic

    # End-to-end unmocked smoke check: preserves newlines, strips ANSI, redacts secrets.
    sec = _join("aaaa", "1111", "bbbb", "2222")
    raw = _join(
        "line1 \x1b[31mAuthor",
        "ization: ",
        "Bearer ",
        sec,
        "\x1b[0m\nline2 https://alice:",
        sec,
        "@example.invalid/api",
    )
    sanitized = TC.sanitize_text(raw)
    assert sec not in sanitized
    assert "\x1b" not in sanitized
    assert "\n" in sanitized
    assert sanitized == TC.sanitize_text(sanitized)

    # Delegation spy check: sanitize_text and _format_error must route through diag_redact.
    calls: list[tuple[Any, int | None, bool]] = []

    def _spy(
        value: object,
        *,
        max_len: int | None = diag_redact.DEFAULT_MAX_LEN,
        max_bytes: int | None = None,
        single_line: bool = True,
    ) -> str:
        _ = max_bytes
        calls.append((value, max_len, single_line))
        return f"SPY<{value}>"

    monkeypatch.setattr(TC, "sanitize_diagnostic", _spy)
    assert TC.sanitize_text("a\nb") == "SPY<a\nb>"
    assert TC._format_error(RuntimeError("boom")) == "SPY<RuntimeError: boom>"
    assert calls == [
        ("a\nb", None, False),
        ("RuntimeError: boom", TC.MAX_ERROR_CHARS, True),
    ]

    # Oversized input is capped before delegating.
    calls.clear()
    monkeypatch.setattr(TC, "MAX_SANITIZE_INPUT_CHARS", 8)
    assert TC.sanitize_text("0123456789abcdef") == "SPY<01234567\n...[truncated]...>"
    assert calls == [("01234567\n...[truncated]...", None, False)]


def test_append_text_retains_partial_oldest_chunk_on_overflow(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Full-buffer chunk followed by a short tail must keep the trailing 65,536 chars
    # (and thus the full final_text tail), not drop the entire first chunk.
    with TC.open_secure_log_file(str(tmp_path / "partial.jsonl")) as log:
        client = TC.TrialClient(log)
        client._append_text("X" * TC.MAX_TEXT_BUFFER_CHARS)
        client._append_text("DONE")
        joined = "".join(client.text)
        assert len(joined) == TC.MAX_TEXT_BUFFER_CHARS
        assert client._text_chars == TC.MAX_TEXT_BUFFER_CHARS
        assert joined == ("X" * (TC.MAX_TEXT_BUFFER_CHARS - 4)) + "DONE"
        assert (
            TC._truncate_tail_str(joined, TC.MAX_FINAL_TEXT_CHARS)
            == ("X" * (TC.MAX_FINAL_TEXT_CHARS - 4)) + "DONE"
        )

    # Multi-chunk trimming, exact boundary, and empty chunk handling.
    monkeypatch.setattr(TC, "MAX_TEXT_BUFFER_CHARS", 6)
    with TC.open_secure_log_file(str(tmp_path / "multi.jsonl")) as log2:
        c2 = TC.TrialClient(log2)
        c2._append_text("")
        assert c2.text == []
        assert c2._text_chars == 0
        c2._append_text("abc")
        c2._append_text("def")
        c2._append_text("ghij")
        assert c2.text == ["ef", "ghij"]
        assert c2._text_chars == 6
        c2._append_text("klmnop")
        assert c2.text == ["klmnop"]
        assert c2._text_chars == 6


def test_legacy_asyncio_timeout_error_handled_across_all_paths(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _LegacyAsyncTimeoutError(Exception):
        """Simulates Python 3.9/3.10 asyncio.TimeoutError (not a TimeoutError)."""

    assert not issubclass(_LegacyAsyncTimeoutError, TimeoutError)
    assert asyncio.TimeoutError in TC._TIMEOUT_ERRORS
    assert TimeoutError in TC._TIMEOUT_ERRORS
    monkeypatch.setattr(asyncio, "TimeoutError", _LegacyAsyncTimeoutError)
    legacy_mod = _load_module()
    assert legacy_mod._TIMEOUT_ERRORS == (_LegacyAsyncTimeoutError, TimeoutError)
    monkeypatch.setattr(TC, "_TIMEOUT_ERRORS", (_LegacyAsyncTimeoutError,))

    # 1. _terminate_process_group: stdin wait_closed, SIGTERM wait, and SIGKILL wait.
    signals_sent: list[tuple[int, int]] = []
    monkeypatch.setattr(os, "getpgid", lambda pid: pid)

    def _fake_killpg(pgid: int, sig: int) -> None:
        signals_sent.append((pgid, sig))

    monkeypatch.setattr(os, "killpg", _fake_killpg)

    async def _always_legacy_timeout(aw: Any, timeout: float | None = None) -> Any:
        _ = timeout
        if asyncio.iscoroutine(aw):
            aw.close()
        raise _LegacyAsyncTimeoutError("timed out")

    monkeypatch.setattr(asyncio, "wait_for", _always_legacy_timeout)
    proc = _FakeProc(pid=4242, ignore_term=True)
    asyncio.run(TC._terminate_process_group(proc))
    assert signals_sent == [(4242, signal.SIGTERM), (4242, signal.SIGKILL)]
    assert proc.stdin.closed is True

    # 2. _run_trial spawn_fn raising legacy asyncio.TimeoutError.
    work = tmp_path / "work"
    work.mkdir()

    async def _timeout_spawn(*cmd: str, **kw: Any) -> Any:
        _ = (cmd, kw)
        raise _LegacyAsyncTimeoutError("spawn timed out")

    code, out = asyncio.run(
        TC._run_trial(
            str(tmp_path / "spawn_to"),
            str(work),
            "go",
            ["cmd"],
            spawn_fn=_timeout_spawn,
        )
    )
    assert code == 1
    assert "_LegacyAsyncTimeoutError" in out["error"]

    # 3. _run_trial protocol timeout and stderr drain timeout both handled cleanly.
    class _FakeConn:
        async def initialize(self, **kw: Any) -> Any:
            _ = kw
            return types.SimpleNamespace(
                agent_info=_FakeModel({"name": "fake", "version": "1"})
            )

        async def new_session(self, **kw: Any) -> Any:
            _ = kw
            return types.SimpleNamespace(session_id="sess-1")

        async def prompt(self, **kw: Any) -> Any:
            _ = kw
            return types.SimpleNamespace(stop_reason="end_turn", usage=None)

    async def _ok_spawn(*cmd: str, **kw: Any) -> Any:
        _ = (cmd, kw)
        p = _FakeProc(pid=5151, stderr_data=b"stderr-line\n")
        p.bind_streams()
        return p

    wait_calls: list[int] = []

    async def _selective_timeout(aw: Any, timeout: float | None = None) -> Any:
        _ = timeout
        wait_calls.append(1)
        if asyncio.iscoroutine(aw):
            aw.close()
        raise _LegacyAsyncTimeoutError("wait timed out")

    monkeypatch.setattr(TC, "connect_to_agent", lambda c, i, o: _FakeConn())
    monkeypatch.setattr(os, "getpgid", lambda pid: pid + 1)
    monkeypatch.setattr(asyncio, "wait_for", _selective_timeout)
    stderr_label = str(tmp_path / "proto_to")
    code2, out2 = asyncio.run(
        TC._run_trial(stderr_label, str(work), "go", ["cmd"], spawn_fn=_ok_spawn)
    )
    assert code2 == 0
    assert "_LegacyAsyncTimeoutError" in out2["error"]
    assert wait_calls
    stderr_text = (tmp_path / "proto_to.stderr").read_text(encoding="utf-8")
    assert "[stderr truncated]" in stderr_text
    assert (tmp_path / "proto_to.jsonl").exists()
