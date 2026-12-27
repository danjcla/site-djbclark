#!/usr/bin/env python3
"""Store an OVH credential from the clipboard, with shape validation.

Reads the value on stdin (pipe `pbpaste` into this), validates that it looks like
the named OVH credential, and only then stores it via sudo-secretspec. One process
does the classify and the forward, so the clipboard race in
sudo-secretspec/SKILL.md cannot store whatever arrived second.

Usage:  pbpaste | python3 ovh-store.py NAME
Prints only a length and a boolean shape verdict - never the value.
"""

from __future__ import annotations

import math
import os
import re
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import time
import unicodedata
from collections.abc import Mapping, Sequence
from pathlib import Path
from re import Pattern
from typing import Any

# OVH AK/AS/CK are alphanumeric; the docs' examples are 16 and 32 characters.
SHAPES: dict[str, tuple[Pattern[str], str]] = {
    "OVH_APPLICATION_KEY": (re.compile(r"\A[A-Za-z0-9]{16}\Z"), "16 alphanumeric"),
    "OVH_APPLICATION_SECRET": (re.compile(r"\A[A-Za-z0-9]{32}\Z"), "32 alphanumeric"),
    "OVH_CONSUMER_KEY": (re.compile(r"\A[A-Za-z0-9]{32}\Z"), "32 alphanumeric"),
    "OVH_ENDPOINT": (re.compile(r"\Aovh-(us|eu|ca)\Z"), "ovh-us|ovh-eu|ovh-ca"),
}

DEFAULT_REASON = "store the OVH API credential for the VPS instance"

MAX_STDIN_BYTES = 64 * 1024
MAX_SUBPROCESS_OUTPUT_BYTES = 256 * 1024
MAX_ARG_BYTES = 4096
MAX_PATH_BYTES = 4096
MAX_ENV_VAL_BYTES = 256
MAX_DIAG_CHARS = 2048
DEFAULT_TIMEOUT_SECONDS = 120.0
MAX_TIMEOUT_SECONDS = 600.0
_READ_CHUNK_BYTES = 4096
_COPY_CHUNK = 65536
_KILL_GRACE_SECONDS = 0.5
_WAIT_AFTER_KILL_SECONDS = 1.0
_EXACT_SECRET_PRE_CAP = 65_536

_ENV_ALLOWLIST: tuple[str, ...] = (
    "HOME",
    "PATH",
    "USER",
    "LOGNAME",
    "TMPDIR",
    "TERM",
    "NO_COLOR",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TZ",
    "XDG_CONFIG_HOME",
    "XDG_CACHE_HOME",
    "XDG_STATE_HOME",
    "XDG_DATA_HOME",
    "XDG_RUNTIME_DIR",
)
_PATH_ENV_KEYS: frozenset[str] = frozenset(
    {
        "TMPDIR",
        "XDG_CONFIG_HOME",
        "XDG_CACHE_HOME",
        "XDG_STATE_HOME",
        "XDG_DATA_HOME",
        "XDG_RUNTIME_DIR",
    }
)

_FORBIDDEN_UNICODE_CATEGORIES: frozenset[str] = frozenset(
    {"Cc", "Cf", "Cs", "Zl", "Zp"}
)
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_CTRL_RAW_STDIN_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
_LONE_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")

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
    "DEFAULT_REASON",
    "MAX_DIAG_CHARS",
    "MAX_STDIN_BYTES",
    "REDACTED",
    "SHAPES",
    "main",
    "sanitize_diagnostic",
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
                    if src_raw:
                        src_resolved = Path(src_raw).resolve()
                        if len(src_resolved.parents) >= 2:
                            dirs.append(str(src_resolved.parents[1] / "bin"))
        except OSError:
            pass
    return dirs


_FALLBACK_QUOTED_OR_RAW = (
    r'\\"(?:\\[^"\r\n]|[^"\\\r\n])*(?:\\")?'
    r'|"(?:\\[^\r\n]|[^"\\\r\n])*\\?"?'
    r"|'(?:\\[^\r\n]|[^'\\\r\n])*\\?'?"
    r"|[^\s,;\"'}]+"
)
_FALLBACK_BEARER_VAL = (
    r'\\"(?:\\[^"\r\n]|[^"\\\r\n])*(?:\\")?'
    r'|"(?:\\[^\r\n]|[^"\\\r\n])*\\?"?'
    r"|'(?:\\[^\r\n]|[^'\\\r\n])*\\?'?"
    r"|[^\s\"'}]+"
)
_FALLBACK_BEARER_RE = re.compile(rf"(?i)\b(Bearer[ \t]+)({_FALLBACK_BEARER_VAL})")
_FALLBACK_KV_RE = re.compile(
    rf"""(?i)((?:token|secret|password|api[-_]?key|ovh_(?:application(?:_key|_secret)?|consumer(?:_key)?|signature))(?:\\"|["'])?[ \t]*[:=][ \t]*)({_FALLBACK_QUOTED_OR_RAW})"""
)


def _redact_fallback_val(match: re.Match[str]) -> str:
    prefix, val = match.group(1), match.group(2)
    if val.startswith('\\"'):
        return f'{prefix}\\"{_FALLBACK_REDACTED}\\"'
    if val.startswith('"'):
        return f'{prefix}"{_FALLBACK_REDACTED}"'
    if val.startswith("'"):
        return f"{prefix}'{_FALLBACK_REDACTED}'"
    return f"{prefix}{_FALLBACK_REDACTED}"


def _fallback_sanitize_diagnostic(
    value: object,
    *,
    max_len: int | None = _FALLBACK_MAX_LEN,
    max_bytes: int | None = None,
    single_line: bool = True,
) -> str:
    """Minimal fallback sanitizer when copied outside the repository without bin/diag_redact.py."""
    if isinstance(max_len, bool) or isinstance(max_bytes, bool):
        raise TypeError("max_len and max_bytes must be int or None, not bool")
    if (max_len is not None and max_len <= 0) or (
        max_bytes is not None and max_bytes <= 0
    ):
        return ""
    if isinstance(value, (bytes, bytearray, memoryview)):
        s = bytes(value).decode("utf-8", errors="replace")
    else:
        try:
            s = str(value)
        except _UNPRINTABLE_ERRORS:
            s = "<unprintable>"
    if "\x1b" in s:
        s = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", s)
    s = s.replace("\r\n", "\n").replace("\r", "\n")
    s = re.sub(
        r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069\ud800-\udfff]",
        "",
        s,
    )
    if "://" in s and "@" in s:
        s = re.sub(
            r"(?i)(?<![a-z0-9+.-])([a-z][a-z0-9+.-]{0,15}://)[^/\s@]+@",
            rf"\1{_FALLBACK_REDACTED}@",
            s,
        )
    if "bearer" in s.lower():
        s = _FALLBACK_BEARER_RE.sub(_redact_fallback_val, s)
    if "gh" in s or "sk-" in s:
        s = re.sub(
            r"(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{16,}|sk-[A-Za-z0-9_-]{16,})",
            _FALLBACK_REDACTED,
            s,
        )
    if ":" in s or "=" in s:
        s = _FALLBACK_KV_RE.sub(_redact_fallback_val, s)
    if single_line:
        s = re.sub(r"\s+", " ", s).strip()
    if max_len is not None and len(s) > max_len:
        s = s[: max(0, max_len - 3)] + "..." if max_len >= 3 else s[:max_len]
    if max_bytes is not None:
        enc = s.encode("utf-8", errors="replace")
        if len(enc) > max_bytes:
            if max_bytes >= 3:
                s = enc[: max_bytes - 3].decode("utf-8", errors="ignore") + "..."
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


def _redact_exact_secrets(text: str, secrets: Sequence[str]) -> str:
    if not secrets:
        return text
    clean = sorted(
        {s for s in secrets if type(s) is str and s != ""},
        key=len,
        reverse=True,
    )
    for sec in clean:
        if sec not in text:
            continue
        if REDACTED in text:
            parts = text.split(REDACTED)
            text = REDACTED.join(part.replace(sec, REDACTED) for part in parts)
        else:
            text = text.replace(sec, REDACTED)
    return text


def sanitize_diagnostic(
    value: object,
    *,
    secrets: Sequence[str] = (),
    max_len: int | None = DEFAULT_MAX_LEN,
    max_bytes: int | None = None,
    single_line: bool = True,
) -> str:
    """Scrub terminal escapes/controls and redact secrets via shared bin/diag_redact.py."""
    if not secrets:
        return _shared_sanitize_diagnostic(
            value,
            max_len=max_len,
            max_bytes=max_bytes,
            single_line=single_line,
        )
    if isinstance(max_len, bool) or isinstance(max_bytes, bool):
        raise TypeError("max_len and max_bytes must be int or None, not bool")
    if (max_len is not None and max_len <= 0) or (
        max_bytes is not None and max_bytes <= 0
    ):
        return ""
    pre_max_len: int | None
    if max_len is None and max_bytes is None:
        pre_max_len = None
    else:
        pre_max_len = max(max_len or 0, max_bytes or 0, _EXACT_SECRET_PRE_CAP)
    cleaned = _shared_sanitize_diagnostic(
        value,
        max_len=pre_max_len,
        max_bytes=None,
        single_line=single_line,
    )
    redacted = _redact_exact_secrets(cleaned, secrets)
    if max_len is None and max_bytes is None:
        return redacted
    return _shared_sanitize_diagnostic(
        redacted,
        max_len=max_len,
        max_bytes=max_bytes,
        single_line=single_line,
    )


def _format_diagnostic(
    value: object,
    *,
    secrets: Sequence[str] = (),
    max_chars: int = MAX_DIAG_CHARS,
) -> str:
    return sanitize_diagnostic(
        value,
        secrets=secrets,
        max_len=max_chars,
        single_line=True,
    )


# --- Validation helpers ---


def _has_forbidden_char(raw: str) -> bool:
    """Reject all C0/C1/DEL controls (including tab/LF/CR) and Cc/Cf/Cs/Zl/Zp."""
    if _CTRL_RE.search(raw) is not None:
        return True
    if not raw.isascii():
        for ch in raw:
            code = ord(ch)
            if 0xD800 <= code <= 0xDFFF:
                return True
            if (
                code >= 0x80
                and unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATEGORIES
            ):
                return True
    return False


def _has_forbidden_raw_stdin_char(raw: str) -> bool:
    """Reject NUL/ANSI/C1/Cc (except ASCII tab/CR/LF) and Cf/Cs/Zl/Zp on raw stdin."""
    if _CTRL_RAW_STDIN_RE.search(raw) is not None:
        return True
    if not raw.isascii():
        for ch in raw:
            code = ord(ch)
            if 0xD800 <= code <= 0xDFFF:
                return True
            if (
                code >= 0x80
                and unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATEGORIES
            ):
                return True
    return False


def _require_exact_str(
    value: object,
    name: str,
    *,
    allow_empty: bool = False,
    require_trimmed: bool = True,
    max_bytes: int = MAX_ARG_BYTES,
) -> str:
    if type(value) is not str:
        raise ValueError(f"{name} must be exact str")
    if not allow_empty and not value:
        raise ValueError(f"{name} must not be empty")
    if require_trimmed and value != value.strip():
        raise ValueError(f"{name} must not have leading or trailing whitespace")
    if _has_forbidden_char(value):
        raise ValueError(f"{name} contains forbidden control or format characters")
    if len(value.encode("utf-8", errors="strict")) > max_bytes:
        raise ValueError(f"{name} exceeds byte limit")
    return value


def _validate_timeout(value: object) -> float:
    if isinstance(value, int) and type(value) is int:
        if value.bit_length() > 1024:
            raise ValueError("timeout exceeds finite float range")
        try:
            val = float(value)
        except OverflowError as exc:
            raise ValueError("timeout exceeds finite float range") from exc
    elif isinstance(value, float) and type(value) is float:
        val = value
    else:
        raise ValueError("timeout must be exact int or float")
    if not math.isfinite(val):
        raise ValueError("timeout must be finite")
    if val <= 0.0:
        raise ValueError("timeout must be positive")
    if val > MAX_TIMEOUT_SECONDS:
        raise ValueError(f"timeout exceeds maximum ({MAX_TIMEOUT_SECONDS}s)")
    return val


def _validate_home(value: object) -> str:
    raw = _require_exact_str(value, "HOME", allow_empty=False, max_bytes=MAX_PATH_BYTES)
    if not os.path.isabs(raw):
        raise ValueError("HOME must be an absolute path")
    if ".." in Path(raw).parts:
        raise ValueError("HOME must not contain '..' segments")
    return raw


def _validate_path_env(value: object, name: str, *, require_abs: bool = True) -> str:
    raw = _require_exact_str(value, name, allow_empty=False, max_bytes=MAX_PATH_BYTES)
    if require_abs and not os.path.isabs(raw):
        raise ValueError(f"{name} must be an absolute path")
    if ".." in Path(raw).parts:
        raise ValueError(f"{name} must not contain '..' segments")
    return raw


def _validate_path_list(value: object) -> str:
    raw = _require_exact_str(value, "PATH", allow_empty=False, max_bytes=MAX_PATH_BYTES)
    for entry in raw.split(os.pathsep):
        if entry and ".." in Path(entry).parts:
            raise ValueError("PATH must not contain '..' segments")
    return raw


def _validate_credential_name(value: object) -> str:
    if type(value) is not str or _has_forbidden_char(value) or value not in SHAPES:
        raise ValueError("unknown or invalid credential name")
    return value


def _validate_credential_value(name: str, value: object) -> str:
    valid_name = _validate_credential_name(name)
    if type(value) is not str or not value or _has_forbidden_char(value):
        raise ValueError(
            f"{valid_name} value is empty or contains forbidden characters"
        )
    pattern, _described = SHAPES[valid_name]
    if pattern.match(value) is None:
        raise ValueError(f"{valid_name} value does not match expected shape")
    return value


def _longest_ascii_alnum_run(text: str) -> int:
    best = 0
    cur = 0
    for ch in text:
        if ("0" <= ch <= "9") or ("A" <= ch <= "Z") or ("a" <= ch <= "z"):
            cur += 1
            best = max(best, cur)
        else:
            cur = 0
    return best


# --- Bounded stdin I/O ---


def _read_stdin_bounded(stream: Any, *, max_bytes: int = MAX_STDIN_BYTES) -> str:
    if type(max_bytes) is not int or max_bytes < 1 or max_bytes > MAX_STDIN_BYTES:
        raise ValueError("max_bytes out of range")
    if stream is None:
        raise ValueError("stdin is unavailable")

    buf = getattr(stream, "buffer", None)
    if buf is not None:
        try:
            fd = buf.fileno()
        except (AttributeError, OSError, ValueError):
            fd = -1
        if type(fd) is int and fd >= 0:
            try:
                st = os.fstat(fd)
            except OSError:
                st = None
            if st is not None and stat.S_ISREG(st.st_mode) and st.st_size > max_bytes:
                raise ValueError(
                    f"stdin exceeds maximum allowed size ({max_bytes} bytes)"
                )

        chunks: list[bytes] = []
        total = 0
        while True:
            to_read = min(_READ_CHUNK_BYTES, max_bytes - total + 1)
            chunk = buf.read(to_read)
            if not chunk:
                break
            if type(chunk) is not bytes:
                raise ValueError("stdin binary stream returned non-bytes")
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(
                    f"stdin exceeds maximum allowed size ({max_bytes} bytes)"
                )
            chunks.append(chunk)
        try:
            return b"".join(chunks).decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise ValueError("stdin is not valid UTF-8") from exc

    text_chunks: list[str] = []
    total_chars = 0
    while True:
        to_read = min(_READ_CHUNK_BYTES, max_bytes - total_chars + 1)
        chunk = stream.read(to_read)
        if not chunk:
            break
        if type(chunk) is not str:
            raise ValueError("stdin text stream returned non-str")
        total_chars += len(chunk)
        if total_chars > max_bytes:
            raise ValueError(f"stdin exceeds maximum allowed size ({max_bytes} bytes)")
        text_chunks.append(chunk)
    combined = "".join(text_chunks)
    if _LONE_SURROGATE_RE.search(combined) is not None:
        raise ValueError("stdin contains lone UTF-16 surrogates")
    if len(combined.encode("utf-8", errors="strict")) > max_bytes:
        raise ValueError(f"stdin exceeds maximum allowed size ({max_bytes} bytes)")
    return combined


# --- Safe subprocess execution ---


def _build_clean_env(source_env: Mapping[str, str] | None = None) -> dict[str, str]:
    base = os.environ if source_env is None else source_env
    clean: dict[str, str] = {}
    if "HOME" in base:
        clean["HOME"] = _validate_home(base["HOME"])
    for key in _ENV_ALLOWLIST:
        if key == "HOME" or key not in base:
            continue
        raw_val = base[key]
        if key == "PATH":
            clean[key] = _validate_path_list(raw_val)
        elif key in _PATH_ENV_KEYS:
            if type(raw_val) is str and not raw_val:
                continue
            clean[key] = _validate_path_env(raw_val, key, require_abs=True)
        elif key == "NO_COLOR":
            clean[key] = _require_exact_str(
                raw_val, key, allow_empty=True, max_bytes=64
            )
        else:
            clean[key] = _require_exact_str(
                raw_val, key, allow_empty=True, max_bytes=MAX_ENV_VAL_BYTES
            )
    return clean


def _resolve_store_binary(clean_env: Mapping[str, str]) -> str:
    raw_path = clean_env.get("PATH", "")
    abs_entries = [
        entry for entry in raw_path.split(os.pathsep) if entry and os.path.isabs(entry)
    ]
    if not abs_entries:
        raise ValueError("sudo-secretspec not found in PATH")
    found = shutil.which("sudo-secretspec", path=os.pathsep.join(abs_entries))
    if found is None:
        raise ValueError("sudo-secretspec not found in PATH")
    validated = _validate_path_env(found, "sudo-secretspec", require_abs=True)
    try:
        st = os.stat(validated)
    except OSError as exc:
        raise ValueError(f"sudo-secretspec not accessible: {exc}") from exc
    if (
        not stat.S_ISREG(st.st_mode)
        or (st.st_mode & 0o111) == 0
        or not os.access(validated, os.X_OK)
    ):
        raise ValueError("sudo-secretspec is not an executable regular file")
    return validated


_resolve_secretspec_binary = _resolve_store_binary


def _kill_process_group(proc: Any) -> None:
    pid = getattr(proc, "pid", None)
    if type(pid) is not int or pid <= 1:
        return
    try:
        self_pgid = os.getpgrp()
    except OSError:
        self_pgid = -1
    if pid == self_pgid:
        return

    try:
        for sig in (signal.SIGTERM, signal.SIGKILL):
            try:
                os.killpg(pid, sig)
            except ProcessLookupError:
                raise
            except PermissionError:
                # Recheck as children exit, including after a denied signal.
                pass
            except OSError:
                break
            deadline = time.monotonic() + _KILL_GRACE_SECONDS
            while True:
                # Reap the leader so a zombie-only group disappears on Linux and Darwin.
                proc.poll()
                remaining = deadline - time.monotonic()
                try:
                    os.killpg(pid, 0)
                except ProcessLookupError:
                    raise
                except PermissionError:
                    pass
                except OSError:
                    break
                if remaining <= 0.0:
                    break
                time.sleep(min(0.02, remaining))
    except ProcessLookupError:
        pass
    try:
        proc.wait(timeout=_WAIT_AFTER_KILL_SECONDS)
    except (subprocess.TimeoutExpired, ChildProcessError, OSError):
        pass


def _close_quietly(stream: Any) -> None:
    if stream is not None and not getattr(stream, "closed", False):
        try:
            stream.close()
        except OSError:
            pass


def _run_store_command(
    store_bin: str,
    name: str,
    value: str,
    *,
    env: Mapping[str, str],
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    max_output_bytes: int = MAX_SUBPROCESS_OUTPUT_BYTES,
) -> tuple[int, bytes, bytes]:
    bin_path = _validate_path_env(store_bin, "sudo-secretspec", require_abs=True)
    valid_name = _validate_credential_name(name)
    valid_value = _validate_credential_value(valid_name, value)
    timeout_f = _validate_timeout(timeout)
    if (
        type(max_output_bytes) is not int
        or max_output_bytes < 1
        or max_output_bytes > MAX_SUBPROCESS_OUTPUT_BYTES
    ):
        raise ValueError("max_output_bytes out of range")

    argv = [bin_path, "set", valid_name, "--reason", DEFAULT_REASON]
    input_bytes = valid_value.encode("utf-8", errors="strict")

    sel: selectors.BaseSelector | None = None
    proc = subprocess.Popen(
        argv,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        shell=False,
        close_fds=True,
        start_new_session=True,
        env=dict(env),
    )
    try:
        deadline = time.monotonic() + timeout_f
        stdout_chunks: list[bytes] = []
        stderr_chunks: list[bytes] = []
        stdout_len = 0
        stderr_len = 0
        written = 0
        sel = selectors.DefaultSelector()
        if proc.stdin is not None:
            if input_bytes:
                os.set_blocking(proc.stdin.fileno(), False)
                sel.register(proc.stdin, selectors.EVENT_WRITE, data="stdin")
            else:
                _close_quietly(proc.stdin)
        if proc.stdout is not None:
            os.set_blocking(proc.stdout.fileno(), False)
            sel.register(proc.stdout, selectors.EVENT_READ, data="stdout")
        if proc.stderr is not None:
            os.set_blocking(proc.stderr.fileno(), False)
            sel.register(proc.stderr, selectors.EVENT_READ, data="stderr")

        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                _kill_process_group(proc)
                raise subprocess.TimeoutExpired(
                    argv,
                    timeout_f,
                    output=b"".join(stdout_chunks),
                    stderr=b"".join(stderr_chunks),
                )
            events = sel.select(timeout=min(remaining, 0.25))
            if not events:
                continue
            for key, _ in events:
                tag = key.data
                fileobj = key.fileobj
                fd = key.fd
                if tag == "stdin":
                    try:
                        n_sent = os.write(
                            fd, input_bytes[written : written + _COPY_CHUNK]
                        )
                    except (BlockingIOError, InterruptedError):
                        continue
                    except (BrokenPipeError, OSError):
                        sel.unregister(fileobj)
                        _close_quietly(fileobj)
                        continue
                    written += n_sent
                    if written >= len(input_bytes):
                        sel.unregister(fileobj)
                        _close_quietly(fileobj)
                    continue

                try:
                    chunk = os.read(fd, _COPY_CHUNK)
                except (BlockingIOError, InterruptedError):
                    continue
                if not chunk:
                    sel.unregister(fileobj)
                    _close_quietly(fileobj)
                    continue
                if tag == "stdout":
                    stdout_len += len(chunk)
                    if stdout_len > max_output_bytes:
                        _kill_process_group(proc)
                        raise ValueError(
                            f"subprocess stdout exceeded {max_output_bytes} bytes"
                        )
                    stdout_chunks.append(chunk)
                else:
                    stderr_len += len(chunk)
                    if stderr_len > max_output_bytes:
                        _kill_process_group(proc)
                        raise ValueError(
                            f"subprocess stderr exceeded {max_output_bytes} bytes"
                        )
                    stderr_chunks.append(chunk)

        remaining = max(0.0, deadline - time.monotonic())
        try:
            rc = proc.wait(timeout=remaining)
        except subprocess.TimeoutExpired:
            _kill_process_group(proc)
            raise subprocess.TimeoutExpired(
                argv,
                timeout_f,
                output=b"".join(stdout_chunks),
                stderr=b"".join(stderr_chunks),
            ) from None
        return rc, b"".join(stdout_chunks), b"".join(stderr_chunks)
    except BaseException:
        _kill_process_group(proc)
        raise
    finally:
        if sel is not None:
            sel.close()
        for pipe in (proc.stdin, proc.stdout, proc.stderr):
            _close_quietly(pipe)


def main(
    argv: Sequence[str] | None = None,
    *,
    stdin: Any = None,
    env: Mapping[str, str] | None = None,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
) -> int:
    args = list(sys.argv if argv is None else argv)
    raw_prog = args[0] if args and type(args[0]) is str else "ovh-store.py"
    prog = _format_diagnostic(raw_prog) or "ovh-store.py"

    if (
        len(args) != 2
        or type(args[1]) is not str
        or _has_forbidden_char(args[1])
        or args[1] not in SHAPES
    ):
        print(f"usage: pbpaste | {prog} NAME", file=sys.stderr)
        print(f"known names: {', '.join(sorted(SHAPES))}", file=sys.stderr)
        return 2

    name = args[1]
    pattern, described = SHAPES[name]
    in_stream = sys.stdin if stdin is None else stdin

    try:
        raw_text = _read_stdin_bounded(in_stream, max_bytes=MAX_STDIN_BYTES)
    except KeyboardInterrupt:
        print(f"FAILED {name}: interrupted", file=sys.stderr)
        return 130
    except (ValueError, OSError) as exc:
        print(f"REFUSED {name}: {_format_diagnostic(exc)}", file=sys.stderr)
        return 1

    if _has_forbidden_raw_stdin_char(raw_text):
        print(
            f"REFUSED {name}: value contains forbidden control or invisible characters "
            f"(len={len(raw_text)}). Re-copy from OVH and try again.",
            file=sys.stderr,
        )
        return 1

    value = raw_text.strip(" \t\r\n")
    if not value:
        print(
            f"REFUSED {name}: nothing on stdin (is the clipboard empty?)",
            file=sys.stderr,
        )
        return 1
    if _has_forbidden_char(value) or pattern.match(value) is None:
        # Do not try to salvage it: a masked UI rendering looks like a key and is not one.
        print(
            f"REFUSED {name}: value is not the expected shape ({described}). "
            f"len={len(value)} longest-alnum-run={_longest_ascii_alnum_run(value)}. "
            "Re-copy from OVH and try again.",
            file=sys.stderr,
        )
        return 1

    try:
        timeout_f = _validate_timeout(timeout)
        clean_env = _build_clean_env(env)
        store_bin = _resolve_store_binary(clean_env)
        rc, stdout_bytes, stderr_bytes = _run_store_command(
            store_bin,
            name,
            value,
            env=clean_env,
            timeout=timeout_f,
        )
    except KeyboardInterrupt:
        print(f"FAILED {name}: interrupted", file=sys.stderr)
        return 130
    except subprocess.TimeoutExpired:
        print(
            f"FAILED {name}: sudo-secretspec timed out after {timeout_f:g}s",
            file=sys.stderr,
        )
        return 124
    except (ValueError, OSError) as exc:
        print(
            f"FAILED {name}: {_format_diagnostic(exc, secrets=(value,))}",
            file=sys.stderr,
        )
        return 1

    if rc != 0:
        if 1 <= rc <= 255:
            exit_status = rc
        elif -127 <= rc <= -1:
            exit_status = 128 + (-rc)
        else:
            exit_status = 1
        raw_err = stderr_bytes.decode("utf-8", errors="replace").strip()
        if not raw_err and stdout_bytes:
            raw_err = stdout_bytes.decode("utf-8", errors="replace").strip()
        diag = _format_diagnostic(raw_err, secrets=(value,))
        if diag:
            print(f"FAILED {name}: {diag}", file=sys.stderr)
        elif rc < 0:
            print(f"FAILED {name}: terminated by signal {-rc}", file=sys.stderr)
        else:
            print(f"FAILED {name}: exited with status {exit_status}", file=sys.stderr)
        return exit_status

    # Length only, never the value.
    print(f"OK {name}: stored, len={len(value)}, shape={described}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
