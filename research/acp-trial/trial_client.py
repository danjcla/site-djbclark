"""Minimal ACP client for the trial: spawn an agent over stdio, send one prompt,
auto-approve permission requests (logging each), record every session update,
and print a JSON summary. Usage: trial_client.py LABEL WORKDIR PROMPT -- CMD..."""

from __future__ import annotations

import asyncio
import errno
import json
import math
import os
import re
import signal
import stat
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any, TextIO

from acp import PROTOCOL_VERSION, Client, RequestError, connect_to_agent
from acp.schema import (
    AgentMessageChunk,
    AllowedOutcome,
    ClientCapabilities,
    DeniedOutcome,
    Implementation,
    RequestPermissionResponse,
    TextContentBlock,
)

_BIN_DIR = str(Path(__file__).resolve().parents[2] / "bin")
if _BIN_DIR not in sys.path:
    sys.path.insert(0, _BIN_DIR)

from diag_redact import REDACTED, sanitize_diagnostic

# Resource, timeout, and validation bounds.
INIT_TIMEOUT_S = 120.0
SESSION_TIMEOUT_S = 120.0
PROMPT_TIMEOUT_S = 600.0
TERMINATE_TIMEOUT_S = 10.0
KILL_TIMEOUT_S = 5.0
STDERR_DRAIN_TIMEOUT_S = 5.0

# On Python 3.9/3.10, asyncio.TimeoutError is distinct from built-in TimeoutError.
_TIMEOUT_ERRORS: tuple[type[Exception], ...] = (
    (TimeoutError,)
    if issubclass(asyncio.TimeoutError, TimeoutError)
    else (asyncio.TimeoutError, TimeoutError)
)

MAX_LABEL_BYTES = 4096
MAX_LABEL_NAME_BYTES = 240
MAX_WORKDIR_BYTES = 4096
MAX_PROMPT_BYTES = 1024 * 1024
MAX_CMD_ARGS = 256
MAX_CMD_BYTES = 256 * 1024
MAX_STREAM_LINE_BYTES = 4 * 1024 * 1024
MAX_STDERR_BYTES = 1024 * 1024
MAX_JSONL_BYTES = 16 * 1024 * 1024
MAX_JSONL_RECORD_BYTES = 512 * 1024
MAX_JSON_DEPTH = 64
MAX_FINAL_TEXT_CHARS = 400
MAX_TEXT_BUFFER_CHARS = 65536
MAX_PERMS = 1000
MAX_UPDATE_KINDS = 256
MAX_ERROR_CHARS = 500
MAX_WRITE_BYTES = 2 * 1024 * 1024
MAX_SANITIZE_INPUT_CHARS = 2 * 1024 * 1024

_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_NUMERIC_UID_RE = re.compile(r"^\d{1,5}$")
_CURL_CLUSTERED_USER_FLAG_RE = re.compile(r"^-[sSLfkivgGNqI046]*[uU]$")

# CLI flag metadata for cross-argv secret redaction in _sanitize_cmd().
_CLI_SECRET_FLAGS = frozenset(
    {
        "token",
        "access-token",
        "refresh-token",
        "id-token",
        "auth-token",
        "api-token",
        "api-key",
        "api_key",
        "apikey",
        "client-secret",
        "secret",
        "secret-key",
        "private-key",
        "password",
        "passwd",
        "pass",
        "pwd",
        "bearer",
        "bearer-token",
        "oauth2-bearer",
        "auth-bearer",
        "auth",
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "oauth-token",
        "session-token",
        "session-id",
        "csrf-token",
        "webhook-secret",
        "signing-key",
        "master-key",
        "encryption-key",
        "proxy-user",
        "user",
        "basic-auth",
        "digest-auth",
    }
)
_CURL_LIKE_CMDS = frozenset(
    {
        "curl",
        "wget",
        "http",
        "https",
        "aria2c",
        "mysql",
        "mariadb",
        "psql",
        "redis-cli",
        "mongo",
        "mongosh",
        "sshpass",
        "gh",
        "git",
    }
)
_AUTH_SCHEME_NAMES = frozenset({"bearer", "token", "basic", "digest"})
_SCHEME_CLI_FLAGS = frozenset(
    {
        "bearer",
        "bearer-token",
        "oauth2-bearer",
        "auth-bearer",
        "auth",
        "authorization",
        "proxy-authorization",
    }
)


def _clean_surrogates(text: str) -> str:
    if _SURROGATE_RE.search(text) is not None:
        return text.encode("utf-8", "replace").decode("utf-8")
    return text


def sanitize_text(text: Any) -> str:
    """Delegate diagnostic sanitization and secret redaction to shared bin/diag_redact.py."""
    if isinstance(text, str) and len(text) > MAX_SANITIZE_INPUT_CHARS:
        text = text[:MAX_SANITIZE_INPUT_CHARS] + "\n...[truncated]..."
    return sanitize_diagnostic(text, max_len=None, single_line=False)


def _format_error(exc: BaseException) -> str:
    """Format an exception as a bounded, single-line redacted diagnostic."""
    return sanitize_diagnostic(
        f"{type(exc).__name__}: {exc}",
        max_len=MAX_ERROR_CHARS,
    )


def _truncate_tail_str(text: str, limit: int) -> str:
    """Truncate from the left without splitting a `[REDACTED]` marker."""
    if limit <= 0:
        return ""
    if len(text) <= limit:
        return text
    start = len(text) - limit
    close_idx = text.find("]", start)
    if close_idx >= 0 and close_idx < start + len(REDACTED):
        open_idx = text.rfind("[", max(0, close_idx - len(REDACTED)), close_idx)
        if (
            open_idx >= 0
            and open_idx < start
            and text[open_idx : close_idx + 1] == REDACTED
        ):
            return text[close_idx + 1 :]
    return text[start:]


def _json_prepare(obj: Any, *, depth: int = 0, seen: set[int] | None = None) -> Any:
    """Recursively sanitize values and guard depth, cycles, surrogates, and NaN/Inf."""
    if depth > MAX_JSON_DEPTH:
        return "[max-depth-exceeded]"
    if obj is None or isinstance(obj, bool):
        return obj
    if isinstance(obj, int):
        return obj
    if isinstance(obj, float):
        return obj if math.isfinite(obj) else None
    if isinstance(obj, str):
        return sanitize_text(obj)
    if isinstance(obj, bytes):
        return sanitize_text(obj.decode("utf-8", "replace"))
    if seen is None:
        seen = set()
    obj_id = id(obj)
    if obj_id in seen:
        return "[cycle]"
    if isinstance(obj, dict):
        seen.add(obj_id)
        try:
            out: dict[str, Any] = {}
            for k, v in obj.items():
                sk = sanitize_text(k if isinstance(k, str) else str(k))
                out[sk] = _json_prepare(v, depth=depth + 1, seen=seen)
            return out
        finally:
            seen.discard(obj_id)
    if isinstance(obj, (list, tuple)):
        seen.add(obj_id)
        try:
            return [_json_prepare(item, depth=depth + 1, seen=seen) for item in obj]
        finally:
            seen.discard(obj_id)
    return sanitize_text(str(obj))


def json_dumps_safe(obj: Any, *, indent: int | None = None) -> str:
    """Serialize JSON strictly with allow_nan=False, depth/cycle/surrogate guards."""
    try:
        prepared = _json_prepare(obj)
        return json.dumps(prepared, indent=indent, allow_nan=False, ensure_ascii=False)
    except (ValueError, TypeError, RecursionError) as exc:
        fallback = {"error": _format_error(exc)}
        return json.dumps(fallback, indent=indent, allow_nan=False, ensure_ascii=False)


def _validate_path_chars(path: str, name: str, max_bytes: int) -> None:
    if not path or not path.strip():
        raise ValueError(f"{name} must not be empty")
    if "\x00" in path:
        raise ValueError(f"{name} must not contain NUL bytes")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in path):
        raise ValueError(f"{name} must not contain control characters")
    if len(path.encode("utf-8", "replace")) > max_bytes:
        raise ValueError(f"{name} exceeds maximum length")


def _validate_label(label: str) -> str:
    _validate_path_chars(label, "label", MAX_LABEL_BYTES)
    if label.endswith("/"):
        raise ValueError("label must not end with '/'")
    parts = label.split("/")
    for part in parts:
        if part == "..":
            raise ValueError("label must not contain '..' path segments")
    base = os.path.basename(label)
    if not base or base in (".", ".."):
        raise ValueError("label must end with a valid file prefix")
    if base.startswith("-"):
        raise ValueError("label basename must not start with '-'")
    if len(base.encode("utf-8", "replace")) > MAX_LABEL_NAME_BYTES:
        raise ValueError("label basename exceeds maximum length")
    return label


def _validate_workdir(workdir: str) -> str:
    _validate_path_chars(workdir, "workdir", MAX_WORKDIR_BYTES)
    try:
        st = os.lstat(workdir)
    except OSError as exc:
        raise ValueError(f"workdir is not accessible: {exc}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise ValueError("workdir must not be a symlink")
    if not stat.S_ISDIR(st.st_mode):
        raise ValueError("workdir must be a directory")
    if not os.access(workdir, os.R_OK | os.X_OK):
        raise ValueError("workdir must be readable and searchable")
    return workdir


def parse_cli_args(argv: Sequence[str]) -> tuple[str, str, str, list[str]]:
    """Parse and validate `LABEL WORKDIR PROMPT -- CMD...` arguments."""
    if "--" not in argv:
        raise ValueError("usage: trial_client.py LABEL WORKDIR PROMPT -- CMD...")
    sep = list(argv).index("--")
    if sep != 3:
        raise ValueError("expected exactly LABEL WORKDIR PROMPT before '--'")
    label = _validate_label(argv[0])
    workdir = _validate_workdir(argv[1])
    prompt = argv[2]
    if not prompt:
        raise ValueError("prompt must not be empty")
    if "\x00" in prompt:
        raise ValueError("prompt must not contain NUL bytes")
    if len(prompt.encode("utf-8", "replace")) > MAX_PROMPT_BYTES:
        raise ValueError("prompt exceeds maximum length")
    cmd = list(argv[sep + 1 :])
    if not cmd:
        raise ValueError("command after '--' must not be empty")
    if len(cmd) > MAX_CMD_ARGS:
        raise ValueError("command has too many arguments")
    if not cmd[0] or not cmd[0].strip():
        raise ValueError("command executable must not be empty")
    total_bytes = 0
    for arg in cmd:
        if "\x00" in arg:
            raise ValueError("command arguments must not contain NUL bytes")
        total_bytes += len(arg.encode("utf-8", "replace"))
    if total_bytes > MAX_CMD_BYTES:
        raise ValueError("command exceeds maximum total length")
    return label, workdir, prompt, cmd


def _validate_existing_target(path: str) -> None:
    """Fail closed if target already exists as symlink, hardlink, special file, or foreign-owned."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    if not stat.S_ISREG(st.st_mode):
        raise OSError(errno.EINVAL, f"target is not a regular file: {path}")
    if st.st_nlink != 1:
        raise OSError(errno.EMLINK, f"target must not have hardlinks: {path}")
    if hasattr(os, "getuid") and st.st_uid != os.getuid():
        raise OSError(errno.EPERM, f"target is not owned by current user: {path}")


def _fsync_parent_dir(path: str) -> None:
    parent = os.path.dirname(os.path.abspath(path)) or "."
    dir_flags = (
        os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        dir_fd = os.open(parent, dir_flags)
    except OSError:
        return
    try:
        os.fsync(dir_fd)
    except OSError as exc:
        if exc.errno not in (
            errno.EINVAL,
            errno.EBADF,
            errno.EROFS,
            getattr(errno, "EOPNOTSUPP", errno.EINVAL),
        ):
            raise
    finally:
        os.close(dir_fd)


def open_secure_log_file(path: str) -> TextIO:
    """Open a regular 0o600 log file safely using O_NOFOLLOW | O_NONBLOCK and st_nlink == 1."""
    _validate_path_chars(path, "log path", MAX_LABEL_BYTES + 16)
    _validate_existing_target(path)
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = os.open(path, flags, 0o600)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, f"log path is not a regular file: {path}")
        if st.st_nlink != 1:
            raise OSError(errno.EMLINK, f"log path must not have hardlinks: {path}")
        if hasattr(os, "getuid") and st.st_uid != os.getuid():
            raise OSError(errno.EPERM, f"log path is not owned by current user: {path}")
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        os.ftruncate(fd, 0)
        return os.fdopen(fd, "w", encoding="utf-8", errors="replace")
    except BaseException:
        os.close(fd)
        raise


def atomic_write_text(
    path: str, content: str, *, mode: int = 0o600, max_bytes: int = MAX_WRITE_BYTES
) -> None:
    """Atomically write UTF-8 text via mkstemp (0o600) + fsync + os.replace + parent dir fsync."""
    _validate_path_chars(path, "output path", MAX_LABEL_BYTES + 16)
    _validate_existing_target(path)
    raw = _clean_surrogates(content).encode("utf-8", "replace")
    if len(raw) > max_bytes:
        raise ValueError("content exceeds maximum write size")
    abs_path = os.path.abspath(path)
    parent = os.path.dirname(abs_path) or "."
    base = os.path.basename(abs_path)
    fd, tmp_path = tempfile.mkstemp(prefix=f".{base}.", suffix=".tmp", dir=parent)
    closed = False
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, mode)
        view = memoryview(raw)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError(errno.EIO, "short write to temporary file")
            written += n
        os.fsync(fd)
        os.close(fd)
        closed = True
        os.replace(tmp_path, abs_path)
        _fsync_parent_dir(abs_path)
    except BaseException:
        if not closed:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def _verified_pgid(pid: int) -> int | None:
    if os.name != "posix" or not hasattr(os, "getpgid") or pid <= 0:
        return None
    try:
        pgid = os.getpgid(pid)
    except OSError:
        return None
    return pgid if pgid == pid else None


def _signal_process_group(proc: asyncio.subprocess.Process, sig: int) -> None:
    if proc.returncode is not None:
        return
    pgid = _verified_pgid(proc.pid)
    if pgid is not None and hasattr(os, "killpg"):
        try:
            os.killpg(pgid, sig)
            return
        except ProcessLookupError:
            return
        except OSError:
            pass
    try:
        if sig == getattr(signal, "SIGKILL", signal.SIGTERM):
            proc.kill()
        else:
            proc.terminate()
    except (ProcessLookupError, OSError):
        pass


async def _terminate_process_group(proc: asyncio.subprocess.Process) -> None:
    """Terminate a child process group cleanly, escalating to SIGKILL on timeout."""
    if proc.stdin is not None:
        try:
            proc.stdin.close()
        except (OSError, RuntimeError):
            pass
        try:
            await asyncio.wait_for(proc.stdin.wait_closed(), 1.0)
        except _TIMEOUT_ERRORS + (OSError, RuntimeError):
            pass

    if proc.returncode is None:
        _signal_process_group(proc, signal.SIGTERM)
        try:
            await asyncio.wait_for(proc.wait(), TERMINATE_TIMEOUT_S)
        except _TIMEOUT_ERRORS:
            if proc.returncode is None:
                _signal_process_group(proc, getattr(signal, "SIGKILL", signal.SIGTERM))
                try:
                    await asyncio.wait_for(proc.wait(), KILL_TIMEOUT_S)
                except _TIMEOUT_ERRORS + (ProcessLookupError, OSError):
                    pass
        except (ProcessLookupError, OSError):
            pass


async def _drain_stderr(
    stream: asyncio.StreamReader | None, chunks: list[bytes], state: dict[str, Any]
) -> None:
    """Drain child stderr continuously while bounding retained bytes."""
    if stream is None:
        return
    retained = 0
    while True:
        try:
            data = await stream.read(65536)
        except (OSError, ValueError):
            break
        if not data:
            break
        if retained < MAX_STDERR_BYTES:
            keep = data[: MAX_STDERR_BYTES - retained]
            chunks.append(keep)
            retained += len(keep)
            if len(keep) < len(data):
                state["truncated"] = True
        else:
            state["truncated"] = True


def _dump_obj(obj: Any, *, by_alias: bool = True) -> Any:
    if hasattr(obj, "model_dump"):
        return obj.model_dump(mode="json", by_alias=by_alias, exclude_none=True)
    return obj


class TrialClient(Client):
    """ACP trial client that auto-approves permissions and logs bounded sanitized events."""

    def __init__(self, log: TextIO):
        self.log = log
        self.text: list[str] = []
        self.perms: list[dict[str, Any]] = []
        self.kinds: dict[str, int] = {}
        self.usage: Any | None = None
        self._text_chars = 0
        self._log_bytes = 0
        self._log_truncated = False
        self._perms_truncated = False
        self._kinds_truncated = False
        self._log_errors = 0

    def _write_log_line(self, line: str) -> None:
        raw_len = len(line.encode("utf-8", "replace"))
        if self._log_bytes + raw_len > MAX_JSONL_BYTES:
            if not self._log_truncated:
                self._log_truncated = True
                sentinel = (
                    json_dumps_safe({"t": round(time.time(), 3), "kind": "truncated"})
                    + "\n"
                )
                try:
                    self.log.write(sentinel)
                    self.log.flush()
                except (OSError, ValueError):
                    self._log_errors += 1
            return
        try:
            self.log.write(line)
            self._log_bytes += raw_len
        except (OSError, ValueError):
            self._log_errors += 1

    def _rec(self, kind: str, obj: Any) -> None:
        try:
            payload = _dump_obj(obj, by_alias=True)
            line = (
                json_dumps_safe(
                    {"t": round(time.time(), 3), "kind": kind, "data": payload}
                )
                + "\n"
            )
            if len(line.encode("utf-8", "replace")) > MAX_JSONL_RECORD_BYTES:
                line = (
                    json_dumps_safe(
                        {
                            "t": round(time.time(), 3),
                            "kind": kind,
                            "truncated": True,
                            "original_bytes": len(line.encode("utf-8", "replace")),
                        }
                    )
                    + "\n"
                )
            self._write_log_line(line)
        except (OSError, ValueError, TypeError, RecursionError):
            self._log_errors += 1

    def _append_text(self, chunk: str) -> None:
        clean = _clean_surrogates(chunk)
        if not clean:
            return
        self.text.append(clean)
        self._text_chars += len(clean)
        excess = self._text_chars - MAX_TEXT_BUFFER_CHARS
        while excess > 0 and self.text:
            head = self.text[0]
            if len(head) <= excess:
                self.text.pop(0)
                self._text_chars -= len(head)
                excess -= len(head)
            else:
                self.text[0] = head[excess:]
                self._text_chars -= excess
                excess = 0

    async def request_permission(
        self, session_id: Any, tool_call: Any, options: Any, **kw: Any
    ) -> Any:
        opts = list(options) if options is not None else []
        self._rec(
            "permission",
            {
                "tool_call": _dump_obj(tool_call, by_alias=True),
                "options": [
                    o.model_dump(mode="json", by_alias=True)
                    if hasattr(o, "model_dump")
                    else o
                    for o in opts
                ],
            },
        )
        pick = next(
            (
                o
                for o in opts
                if getattr(o, "kind", None) in ("allow_once", "allow_always")
            ),
            None,
        )
        if len(self.perms) < MAX_PERMS:
            raw_title = getattr(tool_call, "title", None)
            title = (
                sanitize_text(raw_title) if isinstance(raw_title, str) else raw_title
            )
            self.perms.append({"title": title, "picked": pick.kind if pick else None})
        else:
            self._perms_truncated = True
        if pick is None:
            return RequestPermissionResponse(outcome=DeniedOutcome(outcome="cancelled"))
        return RequestPermissionResponse(
            outcome=AllowedOutcome(outcome="selected", option_id=pick.option_id)
        )

    async def session_update(self, session_id: Any, update: Any, **kw: Any) -> None:
        k = getattr(update, "session_update", type(update).__name__)
        if k in self.kinds:
            self.kinds[k] += 1
        elif len(self.kinds) < MAX_UPDATE_KINDS:
            self.kinds[k] = 1
        else:
            self._kinds_truncated = True
            self.kinds["__other__"] = self.kinds.get("__other__", 0) + 1
        self._rec("update", update)
        if isinstance(update, AgentMessageChunk) and isinstance(
            update.content, TextContentBlock
        ):
            self._append_text(update.content.text)
        if k == "usage_update":
            self.usage = _json_prepare(_dump_obj(update, by_alias=True))

    async def ext_method(self, method: str, params: Any) -> Any:
        raise RequestError.method_not_found(method)

    async def ext_notification(self, method: str, params: Any) -> None:
        pass


def _close_log_safely(log: TextIO | None, log_path: str) -> None:
    if log is None:
        return
    try:
        log.flush()
        os.fsync(log.fileno())
    except OSError:
        pass
    finally:
        try:
            log.close()
        except OSError:
            pass
    try:
        _fsync_parent_dir(log_path)
    except OSError:
        pass


def _sanitize_cmd(cmd: Sequence[str]) -> list[str]:
    """Sanitize argv entries while honoring preceding secret flags across arg boundaries."""
    sanitized: list[str] = []
    cmd_name = os.path.basename(cmd[0]).lower() if cmd else ""
    in_curl_like = cmd_name in _CURL_LIKE_CMDS
    redact_next = False
    redact_next_user = False
    redact_scheme_tail = False
    for idx, arg in enumerate(cmd):
        if redact_next:
            redact_next = False
            was_user = redact_next_user
            was_scheme = redact_scheme_tail
            redact_next_user = False
            redact_scheme_tail = False
            if not (
                arg == "--"
                or (arg.startswith("--") and len(arg) > 2 and arg[2].isalpha())
            ):
                if was_user and _NUMERIC_UID_RE.match(arg):
                    sanitized.append(arg)
                    continue
                sanitized.append(REDACTED)
                if was_scheme and arg.lower() in _AUTH_SCHEME_NAMES:
                    redact_next = True
                continue
        sanitized.append(sanitize_text(arg))
        if idx == 0:
            continue
        if arg.startswith("--") and "=" not in arg:
            flag = arg[2:].lower()
            if flag in _CLI_SECRET_FLAGS:
                redact_next = True
                redact_next_user = flag == "user"
                redact_scheme_tail = flag in _SCHEME_CLI_FLAGS
        elif arg in ("-u", "-U") or (
            in_curl_like and _CURL_CLUSTERED_USER_FLAG_RE.match(arg) is not None
        ):
            next_arg = cmd[idx + 1] if idx + 1 < len(cmd) else ""
            if next_arg and (
                ":" in next_arg
                or (
                    in_curl_like
                    and (arg.endswith("U") or not _NUMERIC_UID_RE.match(next_arg))
                )
            ):
                redact_next = True
                redact_next_user = arg.endswith("u")
    return sanitized


async def _run_trial(
    label: str,
    workdir: str,
    prompt: str,
    cmd: list[str],
    *,
    spawn_fn: Callable[..., Any] = asyncio.create_subprocess_exec,
) -> tuple[int, dict[str, Any]]:
    log_path = f"{label}.jsonl"
    stderr_path = f"{label}.stderr"
    t0 = time.time()
    out: dict[str, Any] = {
        "label": sanitize_text(label),
        "cmd": _sanitize_cmd(cmd),
    }

    log: TextIO | None = None
    try:
        log = open_secure_log_file(log_path)
        _validate_existing_target(stderr_path)
    except (OSError, ValueError) as exc:
        _close_log_safely(log, log_path)
        out["error"] = _format_error(exc)
        out["seconds"] = round(time.time() - t0, 1)
        return 1, out

    spawn_kwargs: dict[str, Any] = {
        "cwd": workdir,
        "stdin": asyncio.subprocess.PIPE,
        "stdout": asyncio.subprocess.PIPE,
        "stderr": asyncio.subprocess.PIPE,
        "limit": MAX_STREAM_LINE_BYTES,
    }
    if os.name == "posix":
        spawn_kwargs["start_new_session"] = True

    proc: asyncio.subprocess.Process | None = None
    stderr_chunks: list[bytes] = []
    stderr_state: dict[str, Any] = {"truncated": False}
    stderr_task: asyncio.Task[None] | None = None
    client = TrialClient(log)
    spawn_failed = False

    try:
        try:
            proc = await spawn_fn(*cmd, **spawn_kwargs)
        except _TIMEOUT_ERRORS + (
            OSError,
            ValueError,
            subprocess.SubprocessError,
        ) as exc:
            spawn_failed = True
            out["error"] = _format_error(exc)
        else:
            stderr_task = asyncio.create_task(
                _drain_stderr(proc.stderr, stderr_chunks, stderr_state)
            )
            conn = connect_to_agent(client, proc.stdin, proc.stdout)
            try:
                init = await asyncio.wait_for(
                    conn.initialize(
                        protocol_version=PROTOCOL_VERSION,
                        client_capabilities=ClientCapabilities(),
                        client_info=Implementation(
                            name="acp-trial", title="ACP trial", version="0.1"
                        ),
                    ),
                    INIT_TIMEOUT_S,
                )
                out["agent"] = (
                    _json_prepare(init.agent_info.model_dump(exclude_none=True))
                    if getattr(init, "agent_info", None)
                    else None
                )
                sess = await asyncio.wait_for(
                    conn.new_session(mcp_servers=[], cwd=workdir),
                    SESSION_TIMEOUT_S,
                )
                resp = await asyncio.wait_for(
                    conn.prompt(
                        session_id=sess.session_id,
                        prompt=[TextContentBlock(type="text", text=prompt)],
                    ),
                    PROMPT_TIMEOUT_S,
                )
                out["stop_reason"] = resp.stop_reason
                out["prompt_usage"] = (
                    _json_prepare(resp.usage.model_dump(mode="json", exclude_none=True))
                    if getattr(resp, "usage", None)
                    else None
                )
            except _TIMEOUT_ERRORS + (
                RequestError,
                OSError,
                ValueError,
                TypeError,
                LookupError,
                RuntimeError,
                AttributeError,
                ArithmeticError,
                RecursionError,
                subprocess.SubprocessError,
            ) as exc:
                out["error"] = _format_error(exc)
    finally:
        if proc is not None:
            await _terminate_process_group(proc)
        if stderr_task is not None:
            try:
                await asyncio.wait_for(stderr_task, STDERR_DRAIN_TIMEOUT_S)
            except _TIMEOUT_ERRORS:
                stderr_task.cancel()
                try:
                    await stderr_task
                except (asyncio.CancelledError, OSError, ValueError, RuntimeError):
                    stderr_state["truncated"] = True
            except (OSError, ValueError, RuntimeError):
                stderr_state["truncated"] = True
        raw_stderr = b"".join(stderr_chunks).decode("utf-8", "replace")
        sanitized_stderr = sanitize_text(raw_stderr)
        if stderr_state.get("truncated"):
            sanitized_stderr = sanitized_stderr + "\n...[stderr truncated]...\n"
        try:
            atomic_write_text(stderr_path, sanitized_stderr, mode=0o600)
        except (OSError, ValueError) as exc:
            if "error" not in out:
                out["error"] = _format_error(exc)
        _close_log_safely(log, log_path)

    final_text = _truncate_tail_str(
        sanitize_text("".join(client.text)), MAX_FINAL_TEXT_CHARS
    )
    out.update(
        seconds=round(time.time() - t0, 1),
        final_text=final_text,
        permissions=client.perms,
        update_kinds=client.kinds,
        usage_update=client.usage,
    )
    if client._perms_truncated:
        out["permissions_truncated"] = True
    if client._log_truncated:
        out["log_truncated"] = True
    return (1 if spawn_failed else 0), out


async def main(argv: Sequence[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else list(argv)
    try:
        label, workdir, prompt, cmd = parse_cli_args(args)
    except ValueError as exc:
        sys.stderr.write(
            f"error: {sanitize_diagnostic(str(exc), max_len=MAX_ERROR_CHARS)}\n"
        )
        return 2
    code, out = await _run_trial(label, workdir, prompt, cmd)
    print(json_dumps_safe(out, indent=1))
    return code


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
