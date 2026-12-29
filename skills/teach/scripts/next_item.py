#!/usr/bin/env python3
"""Pick /teach's day from the rollout checklist and print it as JSON (or ping it).

Usage: next_item.py [--file PATH] [--today YYYY-MM-DD] [--day N | --list | --ping PREFIX]

Each day is one checklist line: `- [ ] **Day N[, YYYY-MM-DD]** — <item>. **Use:** <item>`;
a ticked line carries the date it was done.

Pacing (djbclark, 2026-10-17): one day number per calendar day, advanced only by
running /teach, never by the calendar.
  * A day already ticked today comes back again ("mode": "repeat"), with any other
    days ticked today in "also" (Day 1 and Day 1b were both done on 2026-10-17).
  * Otherwise the first unticked day ("mode": "new"). Missed calendar days never
    skip a day number: four idle days later the next /teach still gets Day N+1.
  * "last" recaps the most recent day(s) completed BEFORE today by name only:
    the slash commands and plugin names in backticks on those lines.
--ping PREFIX sends "<PREFIX> Day N — <item> | Last time (...): <names>" through
hermes-ping (the 04:14 launchd job com.djbclark.mods-reminder); when every day is
ticked it says so once and boots out the launchd label in $CHECKLIST_PING_LABEL.
No model, no network beyond hermes-ping. HERMES_PING_DRY=1 prints instead of sending.
"""

from __future__ import annotations

import argparse
import datetime
import errno
import json
import math
import os
import pwd
import re
import selectors
import signal
import stat
import subprocess
import sys
import time
import unicodedata
from collections.abc import Sequence
from pathlib import Path
from typing import Any

LINE = re.compile(
    r"^- \[(?P<tick>[ x])\] \*\*Day (?P<day>[0-9]+[a-z]?)"
    r"(?:, (?P<date>[0-9]{4}-[0-9]{2}-[0-9]{2})[^*]*)?\*\* — (?P<body>.*)$"
)
_USE_SPLIT_RE = re.compile(r"\*\*Use(?: only)?:\*\*\s*")
_LABEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,254}\Z")
_ISO_DATE_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}\Z")

KEEP_PREFIXES = ("cc-plugin-", "claude ", "anthropic-skills:", "composio ")

_MISSING = object()
_BAD_UNICODE_CATS = frozenset(("Cc", "Cf", "Cs", "Zl", "Zp"))
_MACOS_ROOT_ALIASES = frozenset(("var", "tmp", "etc"))
_FSYNC_TOLERATED_ERRNOS = frozenset(
    code
    for code in (
        errno.EINVAL,
        errno.EROFS,
        getattr(errno, "ENOTSUP", errno.EOPNOTSUPP),
        getattr(errno, "EOPNOTSUPP", errno.ENOTSUP),
    )
    if type(code) is int
)

_MAX_PATH_LEN = 4096
_MAX_CHECKLIST_BYTES = 2 * 1024 * 1024
_MAX_SUBPROCESS_BYTES = 65536
_MAX_SUBPROCESS_BYTES_CAP = 16 * 1024 * 1024
_MAX_TIMEOUT_SECONDS = 3600.0
_PING_TIMEOUT_SECONDS = 30.0
_LAUNCHCTL_TIMEOUT_SECONDS = 15.0
_KILL_GRACE_SECONDS = 0.2
_MAX_PREFIX_LEN = 256
_MAX_DAY_ARG_LEN = 64

_ASCII_LOWER_TRANS = str.maketrans(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    "abcdefghijklmnopqrstuvwxyz",
)
_TRUE_VALUES = frozenset(("1", "true", "yes", "on"))
_FALSE_VALUES = frozenset(("", "0", "false", "no", "off"))


def _has_bad_unicode(text: str) -> bool:
    for ch in text:
        if unicodedata.category(ch) in _BAD_UNICODE_CATS:
            return True
    return False


def _is_valid_iso_date(value: Any) -> bool:
    if type(value) is not str:
        return False
    if not _ISO_DATE_RE.match(value):
        return False
    try:
        datetime.date.fromisoformat(value)
    except ValueError:
        return False
    return True


def _validate_home_value(value: Any, source: str) -> str:
    if type(value) is not str:
        raise ValueError(f"invalid {source}: must be exact str")
    if value == "":
        raise ValueError(f"invalid {source}: empty")
    if len(value) > _MAX_PATH_LEN:
        raise ValueError(f"invalid {source}: too long")
    if _has_bad_unicode(value):
        raise ValueError(f"invalid {source}: contains control or format character")
    if not value.startswith("/"):
        raise ValueError(f"invalid {source}: must be absolute")
    if ".." in value.split("/"):
        raise ValueError(f"invalid {source}: contains parent traversal")
    return value


def _resolve_home() -> str:
    raw = os.environ.get("HOME", _MISSING)
    if raw is _MISSING:
        try:
            fallback = pwd.getpwuid(os.getuid()).pw_dir
        except (KeyError, OSError) as exc:
            raise ValueError("HOME absent and passwd lookup failed") from exc
        return _validate_home_value(fallback, "HOME fallback")
    return _validate_home_value(raw, "HOME")


def _expand_home_rel(*parts: str) -> str:
    home = _resolve_home()
    return os.path.join(home, *parts)


def _default_checklist_path() -> str:
    return _expand_home_rel(
        "ops",
        "site-private",
        "memory",
        "project_claude_code_mods_rollout.md",
    )


def _default_hermes_ping_path() -> str:
    return _expand_home_rel(".local", "bin", "hermes-ping")


def _try_default_checklist_path() -> str:
    try:
        return _default_checklist_path()
    except ValueError:
        return ""


DEFAULT = _try_default_checklist_path()


def _validate_hermes_ping_bin() -> str:
    raw = os.environ.get("HERMES_PING_BIN", _MISSING)
    if raw is _MISSING:
        return _default_hermes_ping_path()
    if type(raw) is not str:
        raise ValueError("invalid HERMES_PING_BIN: must be exact str")
    if raw == "":
        return _default_hermes_ping_path()
    if len(raw) > _MAX_PATH_LEN:
        raise ValueError("invalid HERMES_PING_BIN: too long")
    if _has_bad_unicode(raw):
        raise ValueError(
            "invalid HERMES_PING_BIN: contains control or format character"
        )
    if raw.strip() == "":
        raise ValueError("invalid HERMES_PING_BIN: blank")
    if raw.startswith("-"):
        raise ValueError("invalid HERMES_PING_BIN: must not start with '-'")
    if ".." in raw.split("/"):
        raise ValueError("invalid HERMES_PING_BIN: contains parent traversal")
    return raw


def _validate_checklist_ping_label() -> str:
    raw = os.environ.get("CHECKLIST_PING_LABEL", _MISSING)
    if raw is _MISSING or raw == "":
        return ""
    if type(raw) is not str:
        raise ValueError("invalid CHECKLIST_PING_LABEL: must be exact str")
    if _has_bad_unicode(raw):
        raise ValueError(
            "invalid CHECKLIST_PING_LABEL: contains control or format character"
        )
    if ".." in raw or not _LABEL_RE.match(raw):
        raise ValueError("invalid CHECKLIST_PING_LABEL: invalid launchd label")
    return raw


def _validate_hermes_ping_dry() -> bool:
    raw = os.environ.get("HERMES_PING_DRY", _MISSING)
    if raw is _MISSING:
        return False
    if type(raw) is not str:
        raise ValueError("invalid HERMES_PING_DRY: must be exact str")
    if raw.isspace():
        return False
    if _has_bad_unicode(raw):
        raise ValueError(
            "invalid HERMES_PING_DRY: contains control or format character"
        )
    low = raw.translate(_ASCII_LOWER_TRANS)
    if low in _TRUE_VALUES:
        return True
    if low in _FALSE_VALUES:
        return False
    raise ValueError("invalid HERMES_PING_DRY: unrecognized boolean value")


# --- Shared diagnostic redactor delegation (with standalone O(N) fallback) ---

_FALLBACK_MAX_LEN = 512
_FALLBACK_REDACTED = "[REDACTED]"
_UNPRINTABLE_ERRORS = (
    ArithmeticError,
    AttributeError,
    BufferError,
    EOFError,
    LookupError,
    OSError,
    RuntimeError,
    TypeError,
    UnicodeError,
    ValueError,
)
_RESOLVED_SCRIPT = Path(__file__).resolve()
_BIN_DIR = (
    str(_RESOLVED_SCRIPT.parents[3] / "bin")
    if len(_RESOLVED_SCRIPT.parents) >= 4
    else ""
)

__all__ = [
    "DEFAULT_MAX_LEN",
    "REDACTED",
    "main",
    "sanitize_diagnostic",
    "sanitize_line",
    "sanitize_text",
]


def _candidate_bin_dirs() -> list[str]:
    dirs: list[str] = []
    if _BIN_DIR:
        dirs.append(_BIN_DIR)
    if len(_RESOLVED_SCRIPT.parents) >= 2:
        marker = _RESOLVED_SCRIPT.parents[1] / ".skill-everywhere"
        try:
            if marker.is_file() and not marker.is_symlink():
                lines = marker.read_text(encoding="utf-8", errors="ignore").splitlines()
                first_line = lines[0].strip() if lines else ""
                if first_line.startswith("source="):
                    src_raw = first_line[len("source=") :].strip()
                    if src_raw and Path(src_raw).is_absolute():
                        src_resolved = Path(src_raw).resolve()
                        if len(src_resolved.parents) >= 2:
                            dirs.append(str(src_resolved.parents[1] / "bin"))
        except OSError:
            pass
    return dirs


_FALLBACK_QUOTED_OR_RAW = (
    r'\\"(?:\\[^"]|[^"\\])*(?:\\")?'
    r'|"(?:\\.|[^"\\])*\\?"?'
    r"|'(?:\\.|[^'\\])*\\?'?"
    r"|[^\s,;\"'&}]+"
)
_FALLBACK_BEARER_VAL = (
    r'\\"(?:\\[^"]|[^"\\])*(?:\\")?'
    r'|"(?:\\.|[^"\\])*\\?"?'
    r"|'(?:\\.|[^'\\])*\\?'?"
    r"|[^\s\"'&}]+"
)
_FALLBACK_ANSI_RE = re.compile(
    r"\x1b(?:\][^\x07\x1b\r\n]*(?:\x07|\x1b\\)?|\[[0-?]*[ -/]*[@-~])"
)
_FALLBACK_ASCII_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
_FALLBACK_BEARER_RE = re.compile(
    rf"(?i)\b(Bearer[ \t\n]+)({_FALLBACK_BEARER_VAL})",
    re.DOTALL,
)
_FALLBACK_KV_RE = re.compile(
    rf"""(?i)((?:token|secret|password|api[-_]?key)(?:\\"|["'])?[ \t]*[:=][ \t]*)({_FALLBACK_QUOTED_OR_RAW})""",
    re.DOTALL,
)
_FALLBACK_CLI_USER_RE = re.compile(
    rf"""(?i)(?<![A-Za-z0-9_-])((?:--user|(?-i:-u))(?:[ \t]*=[ \t]*|[ \t]+))({_FALLBACK_QUOTED_OR_RAW})""",
    re.DOTALL,
)
_FALLBACK_CLI_FLAG_RE = re.compile(
    rf"""(?i)(?<![A-Za-z0-9_-])(--(?:token|password)(?:[ \t]*=[ \t]*|[ \t]+))({_FALLBACK_QUOTED_OR_RAW})""",
    re.DOTALL,
)
_FALLBACK_URI_USERINFO_RE = re.compile(
    r"(?i)(?<![a-z0-9+.-])([a-z][a-z0-9+.-]{0,15}://)[^/\s?#]+@"
)
_FALLBACK_PREFIX_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9_]{16,}|sk-[A-Za-z0-9_-]{16,})"
)
_FALLBACK_WS_RE = re.compile(r"[ \t\r\n]+")


def _redact_fallback_val(match: re.Match[str]) -> str:
    prefix, val = match.group(1), match.group(2)
    if val.startswith('\\"'):
        return f'{prefix}\\"{_FALLBACK_REDACTED}\\"'
    if val.startswith('"'):
        return f'{prefix}"{_FALLBACK_REDACTED}"'
    if val.startswith("'"):
        return f"{prefix}'{_FALLBACK_REDACTED}'"
    return f"{prefix}{_FALLBACK_REDACTED}"


def _redact_fallback_cli_user(match: re.Match[str]) -> str:
    prefix, val = match.group(1), match.group(2)
    colon = val.find(":")
    if colon == -1 or not val[colon + 1 :].strip("\"'\\"):
        return match.group(0)
    head = val[: colon + 1]
    if val.startswith('\\"'):
        return f'{prefix}{head}{_FALLBACK_REDACTED}\\"'
    if val.startswith('"'):
        return f'{prefix}{head}{_FALLBACK_REDACTED}"'
    if val.startswith("'"):
        return f"{prefix}{head}{_FALLBACK_REDACTED}'"
    return f"{prefix}{head}{_FALLBACK_REDACTED}"


def _cut_atomic_fallback_redacted(text: str, cut: int) -> str:
    if cut <= 0:
        return ""
    rlen = len(_FALLBACK_REDACTED)
    idx = text.find(_FALLBACK_REDACTED, max(0, cut - rlen + 1), cut + rlen - 1)
    return text[: idx if idx != -1 and idx < cut < idx + rlen else cut]


def _fallback_sanitize_diagnostic(
    value: object,
    *,
    max_len: int | None = _FALLBACK_MAX_LEN,
    max_bytes: int | None = None,
    single_line: bool = True,
) -> str:
    """Minimal O(N) fallback sanitizer when copied outside the repo without bin/diag_redact.py."""
    if type(max_len) is bool or type(max_bytes) is bool:
        raise TypeError("max_len and max_bytes must be int or None, not bool")
    if (max_len is not None and max_len <= 0) or (
        max_bytes is not None and max_bytes <= 0
    ):
        return ""
    if value is None:
        return ""
    if type(value) is bytes:
        s = value.decode("utf-8", errors="replace")
    elif type(value) is bytearray:
        s = bytes(value).decode("utf-8", errors="replace")
    elif type(value) is memoryview:
        try:
            s = value.tobytes().decode("utf-8", errors="replace")
        except _UNPRINTABLE_ERRORS:
            s = "<unprintable>"
    else:
        try:
            coerced = str(value)
            s = coerced if type(coerced) is str else str.__str__(coerced)
        except _UNPRINTABLE_ERRORS:
            s = "<unprintable>"
    if "\x1b" in s:
        s = _FALLBACK_ANSI_RE.sub("", s)
    s = s.replace("\r\n", "\n").replace("\r", "\n")
    s = _FALLBACK_ASCII_CTRL_RE.sub("", s)
    if not s.isascii():
        s = s.replace("\u2028", "\n").replace("\u2029", "\n")
        if any(
            ch not in ("\n", "\t") and unicodedata.category(ch) in _BAD_UNICODE_CATS
            for ch in s
        ):
            s = "".join(
                ch
                for ch in s
                if ch in ("\n", "\t")
                or unicodedata.category(ch) not in _BAD_UNICODE_CATS
            )
    lower = s.lower()
    if "://" in s and "@" in s:
        s = _FALLBACK_URI_USERINFO_RE.sub(rf"\1{_FALLBACK_REDACTED}@", s)
    if "bearer" in lower:
        s = _FALLBACK_BEARER_RE.sub(_redact_fallback_val, s)
    if "gh" in s or "sk-" in s:
        s = _FALLBACK_PREFIX_RE.sub(_FALLBACK_REDACTED, s)
    if ":" in s and ("--user" in lower or "-u" in s):
        s = _FALLBACK_CLI_USER_RE.sub(_redact_fallback_cli_user, s)
    if "--token" in lower or "--password" in lower:
        s = _FALLBACK_CLI_FLAG_RE.sub(_redact_fallback_val, s)
    if ":" in s or "=" in s:
        s = _FALLBACK_KV_RE.sub(_redact_fallback_val, s)
    if single_line:
        s = _FALLBACK_WS_RE.sub(" ", s).strip()
    if max_len is not None and len(s) > max_len:
        if max_len >= 3:
            s = _cut_atomic_fallback_redacted(s, max_len - 3) + "..."
        else:
            s = s[:max_len]
    if max_bytes is not None:
        enc = s.encode("utf-8", errors="replace")
        if len(enc) > max_bytes:
            if max_bytes >= 3:
                cut = len(enc[: max_bytes - 3].decode("utf-8", errors="ignore"))
                s = _cut_atomic_fallback_redacted(s, cut) + "..."
            else:
                s = enc[:max_bytes].decode("utf-8", errors="ignore")
    return s


if _BIN_DIR and Path(_BIN_DIR, "diag_redact.py").is_file() and _BIN_DIR not in sys.path:
    sys.path.insert(0, _BIN_DIR)

try:
    from diag_redact import (
        DEFAULT_MAX_LEN,
        REDACTED,
    )
    from diag_redact import (
        sanitize_diagnostic as _shared_sanitize_diagnostic,
    )
except ImportError:
    DEFAULT_MAX_LEN = _FALLBACK_MAX_LEN
    REDACTED = _FALLBACK_REDACTED
    _shared_sanitize_diagnostic = _fallback_sanitize_diagnostic
    for _cand in _candidate_bin_dirs():
        if _cand != _BIN_DIR and Path(_cand, "diag_redact.py").is_file():
            if _cand not in sys.path:
                sys.path.insert(0, _cand)
            try:
                from diag_redact import (
                    DEFAULT_MAX_LEN,
                    REDACTED,
                )
                from diag_redact import (
                    sanitize_diagnostic as _shared_sanitize_diagnostic,
                )

                break
            except ImportError:
                pass


def sanitize_diagnostic(
    value: object,
    *,
    max_len: int | None = DEFAULT_MAX_LEN,
    max_bytes: int | None = None,
    single_line: bool = True,
) -> str:
    """Scrub terminal escapes/controls and redact secrets via shared bin/diag_redact.py."""
    return _shared_sanitize_diagnostic(
        value,
        max_len=max_len,
        max_bytes=max_bytes,
        single_line=single_line,
    )


def sanitize_text(
    value: object,
    *,
    max_len: int | None = None,
    max_bytes: int | None = None,
) -> str:
    """Strip ANSI/controls and redact credentials while preserving newlines."""
    return sanitize_diagnostic(
        value,
        max_len=max_len,
        max_bytes=max_bytes,
        single_line=False,
    )


def sanitize_line(
    value: object,
    *,
    max_len: int | None = None,
    max_bytes: int | None = None,
) -> str:
    """Single-line variant of sanitize_text suitable for ping and error output."""
    return sanitize_diagnostic(
        value,
        max_len=max_len,
        max_bytes=max_bytes,
        single_line=True,
    )


def _sanitize_json_value(value: Any) -> Any:
    vtype = type(value)
    if vtype is str:
        return sanitize_text(value)
    if vtype is list:
        return [_sanitize_json_value(item) for item in value]
    if vtype is dict:
        return {k: _sanitize_json_value(v) for k, v in value.items()}
    return value


def _validate_timeout(timeout: Any) -> float:
    if type(timeout) is not int and type(timeout) is not float:
        raise ValueError("timeout must be exact int or float")
    try:
        val = float(timeout)
    except (OverflowError, ValueError) as exc:
        raise ValueError("timeout out of float range") from exc
    if not math.isfinite(val) or val <= 0.0 or val > _MAX_TIMEOUT_SECONDS:
        raise ValueError("timeout must be finite and within (0, 3600]")
    return val


def _kill_process_group(proc: subprocess.Popen[bytes], sig: int) -> None:
    pid = getattr(proc, "pid", None)
    if type(pid) is not int or pid <= 1:
        return
    try:
        if pid == os.getpgrp():
            return
    except OSError:
        return
    try:
        os.killpg(pid, sig)
    except (ProcessLookupError, PermissionError, OSError):
        pass


def _close_stream_quietly(stream: Any) -> None:
    if stream is not None:
        try:
            stream.close()
        except OSError:
            pass


def _run_bounded(
    argv: Sequence[str],
    *,
    timeout: float = _PING_TIMEOUT_SECONDS,
    max_bytes: int = _MAX_SUBPROCESS_BYTES,
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Run argv in a new session with combined byte cap, deadline, killpg, and reap.

    Neither bin/hermes-ping nor launchctl bootout accepts '--' as an option terminator;
    callers validate message prefixes and launchd labels before calling this helper.
    """
    timeout_val = _validate_timeout(timeout)
    if (
        type(max_bytes) is not int
        or max_bytes <= 0
        or max_bytes > _MAX_SUBPROCESS_BYTES_CAP
    ):
        raise ValueError("max_bytes must be an exact int within allowed bounds")
    if type(argv) is not list and type(argv) is not tuple:
        raise ValueError("argv must be a list or tuple")
    if not argv:
        raise ValueError("argv must not be empty")
    cmd: list[str] = []
    for item in argv:
        if type(item) is not str:
            raise ValueError("argv entries must be exact str")
        if "\x00" in item:
            raise ValueError("argv entries must not contain NUL")
        cmd.append(item)
    if cmd[0] == "" or _has_bad_unicode(cmd[0]):
        raise ValueError("executable must be non-empty without control characters")

    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
        close_fds=True,
        env=env,
    )
    if proc.stdout is None or proc.stderr is None:
        _kill_process_group(proc, signal.SIGKILL)
        _close_stream_quietly(proc.stdout)
        _close_stream_quietly(proc.stderr)
        try:
            proc.wait(timeout=1.0)
        except subprocess.TimeoutExpired:
            pass
        raise RuntimeError("subprocess stdout/stderr pipe unavailable")

    stdout_chunks: list[bytes] = []
    stderr_chunks: list[bytes] = []
    total_bytes = 0
    truncated = False
    timed_out = False
    deadline = time.monotonic() + timeout_val
    sel: selectors.BaseSelector | None = None
    try:
        sel = selectors.DefaultSelector()
        for stream, bucket in (
            (proc.stdout, stdout_chunks),
            (proc.stderr, stderr_chunks),
        ):
            fd = stream.fileno()
            os.set_blocking(fd, False)
            sel.register(fd, selectors.EVENT_READ, data=bucket)
        while sel.get_map():
            remaining_time = deadline - time.monotonic()
            if remaining_time <= 0.0:
                timed_out = True
                break
            try:
                events = sel.select(timeout=remaining_time)
            except InterruptedError:
                continue
            if not events:
                timed_out = True
                break
            for key, _ in events:
                remaining_bytes = max_bytes - total_bytes
                read_size = min(8192, remaining_bytes + 1)
                try:
                    chunk = os.read(key.fd, read_size)
                except BlockingIOError:
                    continue
                except OSError:
                    sel.unregister(key.fd)
                    continue
                if not chunk:
                    sel.unregister(key.fd)
                    continue
                if len(chunk) > remaining_bytes:
                    if remaining_bytes > 0:
                        key.data.append(chunk[:remaining_bytes])
                        total_bytes += remaining_bytes
                    truncated = True
                    break
                key.data.append(chunk)
                total_bytes += len(chunk)
            if truncated:
                break
    except BaseException:
        _kill_process_group(proc, signal.SIGKILL)
        try:
            proc.wait(timeout=1.0)
        except (subprocess.TimeoutExpired, ChildProcessError, OSError):
            pass
        raise
    finally:
        if sel is not None:
            try:
                sel.close()
            except OSError:
                pass
        _close_stream_quietly(proc.stdout)
        _close_stream_quietly(proc.stderr)

    if timed_out or truncated:
        _kill_process_group(proc, signal.SIGTERM)
        try:
            proc.wait(timeout=_KILL_GRACE_SECONDS)
        except subprocess.TimeoutExpired:
            _kill_process_group(proc, signal.SIGKILL)
            try:
                proc.wait(timeout=1.0)
            except subprocess.TimeoutExpired:
                pass
    else:
        wait_remaining = max(0.0, deadline - time.monotonic())
        try:
            proc.wait(timeout=wait_remaining)
        except subprocess.TimeoutExpired:
            timed_out = True
            _kill_process_group(proc, signal.SIGTERM)
            try:
                proc.wait(timeout=_KILL_GRACE_SECONDS)
            except subprocess.TimeoutExpired:
                _kill_process_group(proc, signal.SIGKILL)
                try:
                    proc.wait(timeout=1.0)
                except subprocess.TimeoutExpired:
                    pass

    return {
        "returncode": proc.returncode,
        "stdout": b"".join(stdout_chunks),
        "stderr": b"".join(stderr_chunks),
        "timed_out": timed_out,
        "truncated": truncated,
    }


def _fsync_dir_tolerating(dir_fd: int) -> None:
    try:
        os.fsync(dir_fd)
    except OSError as exc:
        if exc.errno not in _FSYNC_TOLERATED_ERRNOS:
            raise


def _open_macos_root_alias(root_fd: int, part: str, dir_flags: int) -> int:
    """Safely traverse macOS root symlinks (/var, /tmp, /etc -> private/<part>)."""
    if part not in _MACOS_ROOT_ALIASES:
        raise PermissionError("disallowed macOS root alias")
    st = os.lstat(part, dir_fd=root_fd)
    if not stat.S_ISLNK(st.st_mode):
        return os.open(part, dir_flags, dir_fd=root_fd)
    if st.st_uid != 0:
        raise PermissionError(f"root alias /{part} is not owned by root")
    target = os.readlink(part, dir_fd=root_fd)
    if target not in (f"private/{part}", f"/private/{part}"):
        raise OSError(errno.ELOOP, f"unexpected root alias target for /{part}")
    private_fd = os.open("private", dir_flags, dir_fd=root_fd)
    try:
        p_st = os.fstat(private_fd)
        if (
            not stat.S_ISDIR(p_st.st_mode)
            or p_st.st_uid != 0
            or (p_st.st_mode & 0o022) != 0
        ):
            raise PermissionError("unsafe /private directory metadata")
        target_fd = os.open(part, dir_flags, dir_fd=private_fd)
    finally:
        os.close(private_fd)
    try:
        t_st = os.fstat(target_fd)
        if not stat.S_ISDIR(t_st.st_mode) or t_st.st_uid != 0:
            raise PermissionError(f"unsafe /private/{part} directory metadata")
        mode_bits = t_st.st_mode & 0o7777
        if part == "tmp":
            if (mode_bits & 0o022) != 0 and mode_bits != 0o1777:
                raise PermissionError("unsafe /private/tmp mode")
        else:
            if (mode_bits & 0o022) != 0:
                raise PermissionError(f"unsafe /private/{part} mode")
    except BaseException:
        os.close(target_fd)
        raise
    return target_fd


def _read_checklist_text(path: str, max_bytes: int = _MAX_CHECKLIST_BYTES) -> str:
    """Read a regular UTF-8 checklist file via dir_fd + O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC."""
    if type(path) is not str:
        raise ValueError("checklist path must be exact str")
    if path == "" or len(path) > _MAX_PATH_LEN:
        raise ValueError("invalid checklist path length")
    if _has_bad_unicode(path):
        raise ValueError("checklist path contains control or format character")
    if path.endswith("/"):
        raise IsADirectoryError(errno.EISDIR, "checklist path must be a file")
    if type(max_bytes) is not int or max_bytes <= 0:
        raise ValueError("max_bytes must be a positive exact int")

    nofollow = getattr(os, "O_NOFOLLOW", 0)
    nonblock = getattr(os, "O_NONBLOCK", 0)
    cloexec = getattr(os, "O_CLOEXEC", 0)
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | nofollow | nonblock | cloexec
    file_flags = os.O_RDONLY | nofollow | nonblock | cloexec

    is_abs = path.startswith("/")
    raw_parts = [p for p in path.split("/") if p not in ("", ".")]
    if not raw_parts:
        raise IsADirectoryError(errno.EISDIR, "checklist path must be a file")

    base = "/" if is_abs else "."
    cur_fd = os.open(base, dir_flags)
    try:
        at_root = is_abs
        for part in raw_parts[:-1]:
            if at_root and sys.platform == "darwin" and part in _MACOS_ROOT_ALIASES:
                next_fd = _open_macos_root_alias(cur_fd, part, dir_flags)
            else:
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            try:
                nst = os.fstat(next_fd)
                if not stat.S_ISDIR(nst.st_mode):
                    raise NotADirectoryError(
                        errno.ENOTDIR, "path component is not a directory"
                    )
            except BaseException:
                os.close(next_fd)
                raise
            os.close(cur_fd)
            cur_fd = next_fd
            if part != "..":
                at_root = False
        _fsync_dir_tolerating(cur_fd)
        leaf = raw_parts[-1]
        if leaf == "..":
            raise IsADirectoryError(errno.EISDIR, "checklist path must be a file")
        file_fd = os.open(leaf, file_flags, dir_fd=cur_fd)
        try:
            fst = os.fstat(file_fd)
            if not stat.S_ISREG(fst.st_mode):
                raise OSError(errno.EINVAL, "checklist path is not a regular file")
            if fst.st_size > max_bytes:
                raise ValueError("checklist file exceeds size limit")
            chunks: list[bytes] = []
            total = 0
            while True:
                remaining = max_bytes - total
                chunk = os.read(file_fd, min(65536, remaining + 1))
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise ValueError("checklist file exceeds size limit")
                chunks.append(chunk)
        finally:
            os.close(file_fd)
    finally:
        os.close(cur_fd)
    return b"".join(chunks).decode("utf-8", errors="strict")


def _split_use_section(body: str) -> tuple[str, str]:
    m = _USE_SPLIT_RE.search(body)
    if not m:
        return body.strip(), ""
    return body[: m.start()].strip(), body[m.end() :].strip()


def names(text: str) -> list[str]:
    """Command and plugin names in backticks: `/radar`, `agent-radar@mkt` -> agent-radar."""
    if type(text) is not str:
        raise ValueError("names input must be exact str")
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        start = text.find("`", pos)
        if start < 0:
            break
        end = text.find("`", start + 1)
        if end < 0:
            break
        if end == start + 1:
            pos = end
            continue
        tok = text[start + 1 : end].strip()
        pos = end + 1
        if tok.startswith("/") and len(tok) > 1 and "/" not in tok[1:]:
            name = tok
        elif "@" in tok and "/" not in tok and " " not in tok:
            name = tok.split("@", 1)[0]
        elif tok.startswith(KEEP_PREFIXES):
            name = tok
        else:
            continue
        if name not in out:
            out.append(name)
    return out


def parse(path: str) -> list[dict[str, Any]]:
    content = _read_checklist_text(path)
    days: list[dict[str, Any]] = []
    for line in content.split("\n"):
        m = LINE.match(line)
        if not m:
            continue
        raw_date = m.group("date")
        date_val = (
            raw_date
            if (raw_date is not None and _is_valid_iso_date(raw_date))
            else None
        )
        body = m.group("body")
        install, use = _split_use_section(body)
        if install.translate(_ASCII_LOWER_TRANS).startswith("install "):
            install = install[len("install ") :]
        if body.startswith("**Use only:**"):
            install = ""
            if use == "":
                use = body
        days.append(
            {
                "day": m.group("day"),
                "done": m.group("tick") == "x",
                "date": date_val,
                "install": install,
                "use": use,
                "names": names(body),
                "raw": body,
            }
        )
    return days


def last_recap(days: list[dict[str, Any]], today: str) -> dict[str, Any] | None:
    if type(days) is not list:
        raise ValueError("days must be exact list")
    if not _is_valid_iso_date(today):
        raise ValueError("today must be a valid YYYY-MM-DD date")
    before = [
        d
        for d in days
        if type(d) is dict
        and d.get("done") is True
        and _is_valid_iso_date(d.get("date"))
        and d["date"] < today
    ]
    if not before:
        return None
    date = max(d["date"] for d in before)
    group = [d for d in before if d["date"] == date]
    merged: list[str] = []
    for d in group:
        d_names = d.get("names")
        if type(d_names) is list:
            for nm in d_names:
                if type(nm) is str and nm not in merged:
                    merged.append(nm)
    return {"date": date, "days": [d["day"] for d in group], "names": merged}


def pick(days: list[dict[str, Any]], today: str) -> dict[str, Any]:
    if type(days) is not list:
        raise ValueError("days must be exact list")
    if not _is_valid_iso_date(today):
        raise ValueError("today must be a valid YYYY-MM-DD date")
    done_today = [
        d
        for d in days
        if type(d) is dict
        and d.get("done") is True
        and _is_valid_iso_date(d.get("date"))
        and d["date"] == today
    ]
    if done_today:
        first = dict(done_today[0], mode="repeat")
        first["also"] = [{"day": d["day"], "names": d["names"]} for d in done_today[1:]]
        return first
    todo = [d for d in days if type(d) is dict and d.get("done") is False]
    if todo:
        return dict(todo[0], mode="new", also=[])
    return {"mode": "done", "day": None, "message": "every day is ticked", "also": []}


def ping(prefix: str, result: dict[str, Any]) -> None:
    if type(prefix) is not str:
        raise ValueError("ping prefix must be exact str")
    if len(prefix) > _MAX_PREFIX_LEN:
        raise ValueError("ping prefix too long")
    if type(result) is not dict:
        raise ValueError("result must be exact dict")

    hp = _validate_hermes_ping_bin()
    label = _validate_checklist_ping_label()
    dry = _validate_hermes_ping_dry()
    safe_prefix = sanitize_line(prefix)
    safe_label = sanitize_line(label)

    if result.get("mode") == "done":
        msg = f"{safe_prefix} every day is ticked; reminder job {safe_label} stops now"
    else:
        day_val = result.get("day")
        also_val = result.get("also")
        also_days = [
            sanitize_line(a["day"])
            for a in (also_val if type(also_val) is list else [])
            if type(a) is dict and type(a.get("day")) is str
        ]
        days = "+".join(
            [sanitize_line(day_val if type(day_val) is str else "")] + also_days
        )
        raw_item = result.get("raw")
        item = (raw_item if type(raw_item) is str else "").replace("**", "")
        item = sanitize_line(item, max_len=300)
        again = (
            " (already done today; /teach repeats it)"
            if result.get("mode") == "repeat"
            else ""
        )
        msg = f"{safe_prefix} Day {days}{again} — {item}"
        last = result.get("last")
        if type(last) is dict:
            last_names = last.get("names")
            last_days = last.get("days")
            last_date = last.get("date")
            if type(last_names) is list and last_names:
                clean_names = [sanitize_line(x) for x in last_names if type(x) is str]
                clean_days = [
                    sanitize_line(x)
                    for x in (last_days if type(last_days) is list else [])
                    if type(x) is str
                ]
                clean_date = sanitize_line(last_date if type(last_date) is str else "")
                msg += f" | Last time (Day {'+'.join(clean_days)}, {clean_date}): {', '.join(clean_names)}"

    msg = sanitize_line(msg)
    if msg == "" or msg.startswith("-"):
        raise ValueError("ping message must be non-empty and must not start with '-'")

    if dry:
        print(msg)
    else:
        env = dict(os.environ)
        env.pop("HERMES_PING_DRY", None)
        res = _run_bounded(
            [hp, msg], timeout=_PING_TIMEOUT_SECONDS, max_bytes=_MAX_SUBPROCESS_BYTES, env=env
        )
        if res["timed_out"] or res["truncated"] or res["returncode"] != 0:
            err_detail = res["stderr"].decode("utf-8", errors="replace")
            if err_detail:
                cleaned_err = sanitize_line(err_detail, max_len=200)
                err_detail = f": {cleaned_err}" if cleaned_err else ""
            status = (
                "timed out"
                if res["timed_out"]
                else (
                    "output truncated"
                    if res["truncated"]
                    else f"rc={res['returncode']}"
                )
            )
            print(f"hermes-ping warning ({status}){err_detail}", file=sys.stderr)

    if result.get("mode") == "done" and label and not dry:
        uid = os.getuid()
        if type(uid) is not int or uid < 0:
            raise ValueError("invalid uid")
        _run_bounded(
            ["launchctl", "bootout", f"gui/{uid}/{label}"],
            timeout=_LAUNCHCTL_TIMEOUT_SECONDS,
            max_bytes=_MAX_SUBPROCESS_BYTES,
        )


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--file", default=None)
    ap.add_argument("--today", default=datetime.date.today().isoformat())
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--day")
    g.add_argument("--list", action="store_true")
    g.add_argument("--ping", metavar="PREFIX")
    a = ap.parse_args()

    if not _is_valid_iso_date(a.today):
        sys.exit(f"invalid --today date: {sanitize_diagnostic(a.today)}")
    if a.day is not None and (
        type(a.day) is not str
        or len(a.day) > _MAX_DAY_ARG_LEN
        or _has_bad_unicode(a.day)
    ):
        sys.exit("invalid --day argument")
    if a.ping is not None and (
        type(a.ping) is not str or len(a.ping) > _MAX_PREFIX_LEN
    ):
        sys.exit("invalid --ping prefix")

    try:
        checklist_path = _default_checklist_path() if a.file is None else a.file
    except ValueError as exc:
        sys.exit(f"invalid configuration: {sanitize_diagnostic(str(exc))}")

    try:
        days = parse(checklist_path)
    except FileNotFoundError:
        if a.ping is not None:
            try:
                ping(a.ping, {"mode": "done", "day": None, "also": []})
            except (OSError, ValueError, RuntimeError) as exc:
                sys.exit(f"ping failed: {sanitize_diagnostic(str(exc))}")
        sys.exit(f"checklist missing: {sanitize_diagnostic(checklist_path)}")
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        sys.exit(f"checklist error: {sanitize_diagnostic(str(exc))}")

    if a.list:
        json.dump(_sanitize_json_value(days), sys.stdout, indent=1, ensure_ascii=False)
        print()
        return
    result: dict[str, Any]
    if a.day:
        hit = [d for d in days if d["day"] == a.day]
        if hit:
            result = dict(hit[0], mode="named", also=[])
        else:
            result = {
                "mode": "none",
                "day": None,
                "message": f"no Day {sanitize_diagnostic(a.day)}",
                "also": [],
            }
    else:
        result = pick(days, a.today)
    result["last"] = last_recap(days, a.today)
    if a.ping is not None:
        try:
            ping(a.ping, result)
        except (OSError, ValueError, RuntimeError) as exc:
            sys.exit(f"ping failed: {sanitize_diagnostic(str(exc))}")
        return
    json.dump(_sanitize_json_value(result), sys.stdout, indent=1, ensure_ascii=False)
    print()


if __name__ == "__main__":
    main()
