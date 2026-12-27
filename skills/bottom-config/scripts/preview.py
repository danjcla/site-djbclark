#!/usr/bin/env python3
"""Start bottom in a private tmux server with a config, print what it drew.

    preview.py [--config FILE] [--bin PATH] [--width N] [--height N]
               [--keys KEYS] [--seconds S] [-- EXTRA_BTM_ARGS...]

Defaults: the fork build ~/.local/bin/btm-mt, ~/.config/bottom/bottom.toml,
140x30, process widget expanded (`-e --default_widget_type proc`), 4 s.
--keys is sent after startup (e.g. `t` for tree mode, `P` for name/command);
letters only, no Enter.

It uses its own tmux server (own socket, no user tmux config), so the user's
tmux sessions are never touched, and kills that server when done. The config
must already exist and parse as TOML: bottom writes a default config to any
`-C` path it cannot read, so a mistyped path would create or overwrite a file.
"""

from __future__ import annotations

import argparse
import datetime
import math
import os
import re
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unicodedata
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

tomllib: Any
try:
    import tomllib as _tomllib
except ImportError:  # pragma: no cover - Python < 3.11
    try:
        import importlib

        tomllib = importlib.import_module("tomli")
    except ImportError:
        tomllib = None
else:
    tomllib = _tomllib

MAX_TOML_BYTES = 1 * 1024 * 1024
MAX_TOML_DEPTH = 32
MAX_TOML_NODES = 10000
MAX_INT_DIGITS = 64
MAX_FLOAT_TOKEN_LEN = 128
MAX_PATH_BYTES = 4096
MAX_ARG_BYTES = 4096
MAX_EXTRA_ARGS = 64
MAX_KEYS_LEN = 64
MAX_TERM_WIDTH = 1000
MAX_TERM_HEIGHT = 500
MAX_TIMEOUT_SECONDS = 600.0
DEFAULT_TMUX_TIMEOUT = 30.0
KILL_TMUX_TIMEOUT = 5.0
MAX_SUBPROCESS_OUTPUT_BYTES = 2 * 1024 * 1024
MAX_DIAG_CHARS = 2048
_COPY_CHUNK = 65536
_KILL_GRACE_SECONDS = 0.5
_WAIT_AFTER_KILL_SECONDS = 1.0

_OPEN_NOFOLLOW_RO = (
    os.O_RDONLY
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_NONBLOCK", 0)
    | getattr(os, "O_CLOEXEC", 0)
)

_ENV_ALLOWLIST: tuple[str, ...] = (
    "HOME",
    "PATH",
    "TMPDIR",
    "TERM",
    "COLORTERM",
    "NO_COLOR",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TZ",
    "XDG_CONFIG_HOME",
    "XDG_CACHE_HOME",
    "XDG_STATE_HOME",
    "XDG_DATA_HOME",
)
_PATH_ENV_KEYS: frozenset[str] = frozenset(
    {
        "TMPDIR",
        "XDG_CONFIG_HOME",
        "XDG_CACHE_HOME",
        "XDG_STATE_HOME",
        "XDG_DATA_HOME",
    }
)

_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_FORBIDDEN_UNICODE_CATEGORIES: frozenset[str] = frozenset(
    {"Cc", "Cf", "Cs", "Zl", "Zp"}
)
_LONE_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_HEX4_RE = re.compile(r"\A[0-9A-Fa-f]{4}\Z")
_HEX8_RE = re.compile(r"\A[0-9A-Fa-f]{8}\Z")
_CLI_INT_RE = re.compile(r"\A[0-9]+\Z")
_CLI_FLOAT_RE = re.compile(
    r"\A(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]{1,3})?\Z"
)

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
    "MAX_DIAG_CHARS",
    "REDACTED",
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
                    if src_raw and Path(src_raw).is_absolute():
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
    r"|[^\s,;\"'&}]+"
)
_FALLBACK_BEARER_VAL = (
    r'\\"(?:\\[^"\r\n]|[^"\\\r\n])*(?:\\")?'
    r'|"(?:\\[^\r\n]|[^"\\\r\n])*\\?"?'
    r"|'(?:\\[^\r\n]|[^'\\\r\n])*\\?'?"
    r"|[^\s\"'&}]+"
)
_FALLBACK_ANSI_RE = re.compile(
    r"\x1b(?:\][^\x07\x1b\r\n]*(?:\x07|\x1b\\)?|\[[0-?]*[ -/]*[@-~])"
)
_FALLBACK_CTRL_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069\ud800-\udfff]"
)
_FALLBACK_BEARER_RE = re.compile(rf"(?i)\b(Bearer[ \t]+)({_FALLBACK_BEARER_VAL})")
_FALLBACK_KV_RE = re.compile(
    rf"""(?i)((?:token|secret|password|api[-_]?key)(?:\\"|["'])?[ \t]*[:=][ \t]*)({_FALLBACK_QUOTED_OR_RAW})"""
)
_FALLBACK_CLI_USER_RE = re.compile(
    rf"""(?i)(?<![A-Za-z0-9_-])((?:--user|(?-i:-u))(?:[ \t]*=[ \t]*|[ \t]+))({_FALLBACK_QUOTED_OR_RAW})"""
)
_FALLBACK_CLI_SECRET_RE = re.compile(
    rf"""(?i)(?<![A-Za-z0-9_-])(--(?:token|password)(?:[ \t]*=[ \t]*|[ \t]+))({_FALLBACK_QUOTED_OR_RAW})"""
)
_FALLBACK_URI_USERINFO_RE = re.compile(
    r"(?i)(?<![a-z0-9+.-])([a-z][a-z0-9+.-]{0,15}://)[^/\s?#]+@"
)
_FALLBACK_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9_]{16,}|sk-[A-Za-z0-9_-]{16,})"
)
_FALLBACK_WS_RE = re.compile(r"\s+")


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
    tail = text.rfind(_FALLBACK_REDACTED, max(0, cut - len(_FALLBACK_REDACTED)), cut)
    if tail != -1 and tail + len(_FALLBACK_REDACTED) > cut:
        cut = tail
    return text[:cut]


def _fallback_sanitize_diagnostic(
    value: object,
    *,
    max_len: int | None = _FALLBACK_MAX_LEN,
    max_bytes: int | None = None,
    single_line: bool = True,
) -> str:
    """Minimal O(N) fallback sanitizer when copied outside the repo without bin/diag_redact.py."""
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
        s = _FALLBACK_ANSI_RE.sub("", s)
    s = s.replace("\r\n", "\n").replace("\r", "\n")
    s = _FALLBACK_CTRL_RE.sub("", s)
    lower = s.lower()
    if "://" in s and "@" in s:
        s = _FALLBACK_URI_USERINFO_RE.sub(rf"\1{_FALLBACK_REDACTED}@", s)
    if "bearer" in lower:
        s = _FALLBACK_BEARER_RE.sub(_redact_fallback_val, s)
    if "gh" in s or "sk-" in s:
        s = _FALLBACK_TOKEN_RE.sub(_FALLBACK_REDACTED, s)
    if "--user" in lower or "-u" in s:
        s = _FALLBACK_CLI_USER_RE.sub(_redact_fallback_cli_user, s)
    if "--token" in lower or "--password" in lower:
        s = _FALLBACK_CLI_SECRET_RE.sub(_redact_fallback_val, s)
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


def _format_diagnostic(value: object, *, max_chars: int = MAX_DIAG_CHARS) -> str:
    return sanitize_diagnostic(
        value,
        max_len=max_chars,
        single_line=True,
    )


# --- Validation and safe I/O ---


def _has_forbidden_char(raw: str) -> bool:
    if _CTRL_RE.search(raw) is not None:
        return True
    if not raw.isascii():
        for ch in raw:
            if unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATEGORIES:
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


def _validate_home(home: object) -> Path:
    raw = _require_exact_str(home, "HOME", allow_empty=False, max_bytes=MAX_PATH_BYTES)
    if not os.path.isabs(raw):
        raise ValueError("HOME must be an absolute path")
    p = Path(raw)
    if ".." in p.parts:
        raise ValueError("HOME must not contain '..' segments")
    return p


def _resolve_home(source_env: Mapping[str, str]) -> Path:
    if "HOME" not in source_env:
        raise ValueError("HOME is not set")
    return _validate_home(source_env["HOME"])


def _validate_path_arg(value: object, name: str, *, require_abs: bool = False) -> Path:
    raw = _require_exact_str(value, name, allow_empty=False, max_bytes=MAX_PATH_BYTES)
    if require_abs and not os.path.isabs(raw):
        raise ValueError(f"{name} must be an absolute path")
    p = Path(raw)
    if ".." in p.parts:
        raise ValueError(f"{name} must not contain '..' segments")
    return p


def _require_exact_timeout(value: object, *, allow_zero: bool = False) -> float:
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
    if (allow_zero and val < 0.0) or (not allow_zero and val <= 0.0):
        msg = (
            "timeout must be non-negative" if allow_zero else "timeout must be positive"
        )
        raise ValueError(msg)
    if val > MAX_TIMEOUT_SECONDS:
        raise ValueError(f"timeout exceeds maximum ({MAX_TIMEOUT_SECONDS}s)")
    return val


def _parse_cli_dim(raw: object, name: str, *, minimum: int, maximum: int) -> int:
    text = _require_exact_str(raw, name, allow_empty=False, max_bytes=16)
    if _CLI_INT_RE.match(text) is None:
        raise ValueError(f"{name} must be a positive integer")
    val = int(text)
    if val < minimum or val > maximum:
        raise ValueError(f"{name} must be between {minimum} and {maximum}")
    return val


def _parse_cli_seconds(raw: object) -> float:
    text = _require_exact_str(raw, "seconds", allow_empty=False, max_bytes=64)
    if _CLI_FLOAT_RE.match(text) is None:
        raise ValueError("seconds must be a finite non-negative number")
    val = float(text)
    return _require_exact_timeout(val, allow_zero=True)


def _validate_keys(raw: object) -> str:
    text = _require_exact_str(
        raw, "keys", allow_empty=True, require_trimmed=False, max_bytes=MAX_KEYS_LEN * 4
    )
    if len(text) > MAX_KEYS_LEN:
        raise ValueError(f"keys exceeds maximum length ({MAX_KEYS_LEN})")
    return text


def _validate_extra_args(extra: object) -> list[str]:
    if type(extra) is not list:
        raise ValueError("extra args must be a list")
    if len(extra) > MAX_EXTRA_ARGS:
        raise ValueError(f"too many extra args (max {MAX_EXTRA_ARGS})")
    cleaned: list[str] = []
    for idx, item in enumerate(extra):
        cleaned.append(
            _require_exact_str(
                item, f"extra[{idx}]", allow_empty=True, require_trimmed=False
            )
        )
    return cleaned


def _validate_binary_path(bin_path: Path) -> Path:
    abs_path = Path(os.path.abspath(str(bin_path)))
    _validate_path_arg(str(abs_path), "bin", require_abs=True)
    try:
        st = os.lstat(str(abs_path))
    except OSError as exc:
        raise ValueError(f"binary not found: {abs_path} ({exc})") from exc
    if stat.S_ISLNK(st.st_mode):
        raise ValueError(f"binary must not be a symlink: {abs_path}")
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"binary is not a regular file: {abs_path}")
    if (st.st_mode & 0o111) == 0 or not os.access(str(abs_path), os.X_OK):
        raise ValueError(f"binary is not executable: {abs_path}")
    return abs_path


def _resolve_tmux_binary(clean_env: Mapping[str, str]) -> str:
    found = shutil.which("tmux", path=clean_env.get("PATH", ""))
    if found is None:
        raise ValueError("tmux not found")
    validated = _validate_path_arg(found, "tmux", require_abs=True)
    try:
        st = os.stat(str(validated))
    except OSError as exc:
        raise ValueError(f"tmux not accessible: {exc}") from exc
    if (
        not stat.S_ISREG(st.st_mode)
        or (st.st_mode & 0o111) == 0
        or not os.access(str(validated), os.X_OK)
    ):
        raise ValueError("tmux is not an executable regular file")
    return str(validated)


def _read_regular_file_text(path: Path, *, max_bytes: int) -> str:
    _validate_path_arg(str(path), "config")
    fd = os.open(str(path), _OPEN_NOFOLLOW_RO)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError("not a regular file")
        if st.st_nlink != 1:
            raise ValueError("config file must not be a hardlink")
        if st.st_size > max_bytes:
            raise ValueError(f"file exceeds {max_bytes} byte limit")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, _COPY_CHUNK)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"file exceeds {max_bytes} byte limit")
            chunks.append(chunk)
        return b"".join(chunks).decode("utf-8", errors="strict")
    finally:
        os.close(fd)


# --- Strict iterative O(N) TOML pre-parse gate ---


def _check_toml_unicode_escape(raw: str, i: int, width: int) -> int:
    hex_str = raw[i : i + width]
    pat = _HEX4_RE if width == 4 else _HEX8_RE
    if len(hex_str) != width or pat.match(hex_str) is None:
        raise ValueError("invalid unicode escape in TOML string")
    cp = int(hex_str, 16)
    if 0xD800 <= cp <= 0xDFFF:
        raise ValueError("lone UTF-16 surrogate escape in TOML string")
    if cp > 0x10FFFF:
        raise ValueError("out-of-range unicode escape in TOML string")
    return i + width


def _scan_toml_basic_string(raw: str, start: int, multiline: bool) -> int:
    length = len(raw)
    i = start + (3 if multiline else 1)
    while i < length:
        ch = raw[i]
        if ch == "\\":
            if i + 1 >= length:
                raise ValueError("unterminated escape in TOML string")
            nxt = raw[i + 1]
            if nxt == "u":
                i = _check_toml_unicode_escape(raw, i + 2, 4)
                continue
            if nxt == "U":
                i = _check_toml_unicode_escape(raw, i + 2, 8)
                continue
            i += 2
            continue
        if ch == '"':
            if not multiline:
                return i + 1
            if raw.startswith('"""', i):
                end = i + 3
                while end < length and raw[end] == '"' and end - (i + 3) < 2:
                    end += 1
                return end
        if not multiline and ch == "\n":
            raise ValueError("unterminated TOML basic string")
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            raise ValueError("lone UTF-16 surrogate in TOML string")
        if code < 0x20 and ch not in ("\t", "\n", "\r"):
            raise ValueError("control character in TOML string")
        if code == 0x7F:
            raise ValueError("control character in TOML string")
        i += 1
    raise ValueError("unterminated TOML basic string")


def _scan_toml_literal_string(raw: str, start: int, multiline: bool) -> int:
    length = len(raw)
    i = start + (3 if multiline else 1)
    while i < length:
        ch = raw[i]
        if ch == "'":
            if not multiline:
                return i + 1
            if raw.startswith("'''", i):
                end = i + 3
                while end < length and raw[end] == "'" and end - (i + 3) < 2:
                    end += 1
                return end
        if not multiline and ch == "\n":
            raise ValueError("unterminated TOML literal string")
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            raise ValueError("lone UTF-16 surrogate in TOML string")
        if code < 0x20 and ch not in ("\t", "\n", "\r"):
            raise ValueError("control character in TOML string")
        if code == 0x7F:
            raise ValueError("control character in TOML string")
        i += 1
    raise ValueError("unterminated TOML literal string")


def _preparse_toml_gate(
    raw: str,
    *,
    max_bytes: int = MAX_TOML_BYTES,
    max_depth: int = MAX_TOML_DEPTH,
    max_nodes: int = MAX_TOML_NODES,
) -> None:
    if type(raw) is not str:
        raise ValueError("TOML input must be exact str")
    if _LONE_SURROGATE_RE.search(raw) is not None:
        raise ValueError("TOML contains lone UTF-16 surrogate")
    if len(raw.encode("utf-8", errors="strict")) > max_bytes:
        raise ValueError(f"TOML exceeds {max_bytes} byte limit")

    length = len(raw)
    stack: list[str] = []
    nodes = 0
    i = 0
    at_line_start = True
    in_key = True
    dotted_depth = 0

    while i < length:
        ch = raw[i]
        if ch == "\n":
            at_line_start = True
            if not stack:
                in_key = True
                dotted_depth = 0
            i += 1
            continue
        if ch in (" ", "\t", "\r"):
            i += 1
            continue
        if ch == "#":
            nl = raw.find("\n", i + 1)
            i = length if nl == -1 else nl
            continue
        if ch == '"':
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("TOML exceeds node limit")
            i = _scan_toml_basic_string(raw, i, raw.startswith('"""', i))
            at_line_start = False
            continue
        if ch == "'":
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("TOML exceeds node limit")
            i = _scan_toml_literal_string(raw, i, raw.startswith("'''", i))
            at_line_start = False
            continue
        if at_line_start and not stack and ch == "[":
            is_aot = raw.startswith("[[", i)
            i += 2 if is_aot else 1
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("TOML exceeds node limit")
            seg_depth = 1
            while i < length:
                hc = raw[i]
                if hc == '"':
                    i = _scan_toml_basic_string(raw, i, False)
                    continue
                if hc == "'":
                    i = _scan_toml_literal_string(raw, i, False)
                    continue
                if hc == ".":
                    seg_depth += 1
                    if seg_depth > max_depth:
                        raise ValueError("TOML exceeds depth limit")
                    i += 1
                    continue
                if hc == "]":
                    if is_aot:
                        if not raw.startswith("]]", i):
                            raise ValueError("unclosed '[[' table header in TOML")
                        i += 2
                    else:
                        i += 1
                    break
                if hc == "\n":
                    raise ValueError("unclosed table header in TOML")
                i += 1
            else:
                raise ValueError("unclosed table header in TOML")
            at_line_start = False
            in_key = True
            dotted_depth = 0
            continue
        if ch == "{":
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("TOML exceeds node limit")
            stack.append("{")
            if len(stack) + dotted_depth > max_depth:
                raise ValueError("TOML exceeds depth limit")
            at_line_start = False
            in_key = True
            dotted_depth = 0
            i += 1
            continue
        if ch == "[":
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("TOML exceeds node limit")
            stack.append("[")
            if len(stack) + dotted_depth > max_depth:
                raise ValueError("TOML exceeds depth limit")
            at_line_start = False
            in_key = False
            i += 1
            continue
        if ch == "}":
            if not stack or stack[-1] != "{":
                raise ValueError("mismatched '}' in TOML")
            stack.pop()
            at_line_start = False
            dotted_depth = 0
            in_key = bool(stack and stack[-1] == "{")
            i += 1
            continue
        if ch == "]":
            if not stack or stack[-1] != "[":
                raise ValueError("mismatched ']' in TOML")
            stack.pop()
            at_line_start = False
            in_key = False
            i += 1
            continue
        if ch == "=":
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("TOML exceeds node limit")
            at_line_start = False
            in_key = False
            dotted_depth = 0
            i += 1
            continue
        if ch == ",":
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("TOML exceeds node limit")
            at_line_start = False
            dotted_depth = 0
            in_key = bool(stack and stack[-1] == "{")
            i += 1
            continue
        if ch == "." and in_key:
            dotted_depth += 1
            if len(stack) + dotted_depth > max_depth:
                raise ValueError("TOML exceeds depth limit")
            at_line_start = False
            i += 1
            continue
        if not in_key and "0" <= ch <= "9":
            at_line_start = False
            num_start = i
            j = i
            digits = 0
            if ch == "0" and i + 1 < length and raw[i + 1] in ("x", "o", "b"):
                base_ch = raw[i + 1]
                j = i + 2
                while j < length and (raw[j].isalnum() or raw[j] == "_"):
                    if raw[j] != "_":
                        digits += 1
                    j += 1
                if j - num_start > MAX_FLOAT_TOKEN_LEN:
                    raise ValueError("TOML numeric token exceeds maximum length")
                max_base_digits = (
                    53 if base_ch == "x" else (70 if base_ch == "o" else 212)
                )
                if digits > max_base_digits:
                    raise ValueError("TOML integer exceeds maximum digit limit")
                i = j
                continue
            while j < length and (("0" <= raw[j] <= "9") or raw[j] == "_"):
                if raw[j] != "_":
                    digits += 1
                j += 1
            if digits > MAX_INT_DIGITS:
                raise ValueError("TOML integer exceeds maximum digit limit")
            if j < length and raw[j] == ".":
                j += 1
                while j < length and (("0" <= raw[j] <= "9") or raw[j] == "_"):
                    j += 1
            if j < length and raw[j] in ("e", "E"):
                ej = j + 1
                exp_neg = False
                if ej < length and raw[ej] in ("+", "-"):
                    exp_neg = raw[ej] == "-"
                    ej += 1
                exp_start = ej
                exp_digits = 0
                while ej < length and (("0" <= raw[ej] <= "9") or raw[ej] == "_"):
                    if raw[ej] != "_":
                        exp_digits += 1
                    ej += 1
                exp_str = raw[exp_start:ej].replace("_", "").lstrip("0") or "0"
                if (
                    exp_digits > 0
                    and not exp_neg
                    and (len(exp_str) > 3 or int(exp_str) > 308)
                ):
                    raise ValueError("TOML float exponent exceeds finite limit")
                j = ej
            if j - num_start > MAX_FLOAT_TOKEN_LEN:
                raise ValueError("TOML numeric token exceeds maximum length")
            i = j
            continue
        code = ord(ch)
        if code < 0x20 or code == 0x7F:
            raise ValueError("control character in TOML")
        at_line_start = False
        i += 1
    if stack:
        raise ValueError("unclosed container in TOML")


def _validate_parsed_toml(
    parsed: Any,
    *,
    max_depth: int = MAX_TOML_DEPTH,
    max_nodes: int = MAX_TOML_NODES,
) -> dict[str, Any]:
    if type(parsed) is not dict:
        raise ValueError("TOML root must be a table")
    stack: list[tuple[Any, int]] = [(parsed, 0)]
    nodes = 0
    while stack:
        node, depth = stack.pop()
        nodes += 1
        if nodes > max_nodes:
            raise ValueError("TOML exceeds node limit")
        if depth > max_depth:
            raise ValueError("TOML exceeds depth limit")
        t = type(node)
        if t is dict:
            for k, v in node.items():
                if type(k) is not str:
                    raise ValueError("TOML key must be exact str")
                if _LONE_SURROGATE_RE.search(k) is not None:
                    raise ValueError("TOML key contains lone surrogate")
                stack.append((v, depth + 1))
        elif t is list:
            for item in node:
                stack.append((item, depth + 1))
        elif t is float:
            if not math.isfinite(node):
                raise ValueError("non-finite float in TOML")
        elif t is int:
            if node.bit_length() > 216 or len(str(abs(node))) > MAX_INT_DIGITS:
                raise ValueError("TOML integer exceeds maximum digit limit")
        elif t is str:
            if _LONE_SURROGATE_RE.search(node) is not None:
                raise ValueError("TOML string contains lone surrogate")
        elif t is bool or t in (datetime.datetime, datetime.date, datetime.time):
            continue
        else:
            raise ValueError("unsupported value type in TOML")
    return parsed


def _strict_toml_loads(
    raw: str,
    *,
    max_bytes: int = MAX_TOML_BYTES,
    max_depth: int = MAX_TOML_DEPTH,
    max_nodes: int = MAX_TOML_NODES,
) -> dict[str, Any]:
    if tomllib is None:
        raise ValueError(
            "TOML parser unavailable (requires Python 3.11+ tomllib or tomli)"
        )
    _preparse_toml_gate(
        raw, max_bytes=max_bytes, max_depth=max_depth, max_nodes=max_nodes
    )
    parsed = tomllib.loads(raw)
    return _validate_parsed_toml(parsed, max_depth=max_depth, max_nodes=max_nodes)


# --- Safe subprocess execution ---


def _build_clean_env(source_env: Mapping[str, str] | None = None) -> dict[str, str]:
    base = os.environ if source_env is None else source_env
    clean: dict[str, str] = {}
    if "HOME" in base:
        clean["HOME"] = str(_validate_home(base["HOME"]))
    for key in _ENV_ALLOWLIST:
        if key == "HOME" or key not in base:
            continue
        raw_val = base[key]
        if key == "PATH":
            val = _require_exact_str(
                raw_val, key, allow_empty=False, max_bytes=MAX_PATH_BYTES
            )
            for entry in val.split(os.pathsep):
                if entry and ".." in Path(entry).parts:
                    raise ValueError("PATH must not contain '..' segments")
            clean[key] = val
        elif key in _PATH_ENV_KEYS:
            if type(raw_val) is str and not raw_val:
                continue
            clean[key] = str(_validate_path_arg(raw_val, key, require_abs=True))
        elif key == "NO_COLOR":
            clean[key] = _require_exact_str(
                raw_val, key, allow_empty=True, max_bytes=64
            )
        else:
            clean[key] = _require_exact_str(
                raw_val, key, allow_empty=True, max_bytes=256
            )
    return clean


def _can_signal_process_group(pid: int) -> bool:
    try:
        return pid != os.getpgrp()
    except OSError:
        return False


def _kill_process_group(proc: Any) -> None:
    pid = getattr(proc, "pid", None)
    if type(pid) is not int or pid <= 1 or not _can_signal_process_group(pid):
        return
    try:
        os.killpg(pid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError, OSError):
        return
    deadline = time.monotonic() + _KILL_GRACE_SECONDS
    while time.monotonic() < deadline:
        reaped = proc.poll() is not None
        try:
            os.killpg(pid, 0)
        except ProcessLookupError:
            if not reaped:
                try:
                    proc.wait(timeout=_WAIT_AFTER_KILL_SECONDS)
                except (subprocess.TimeoutExpired, ChildProcessError, OSError):
                    pass
            return
        except (PermissionError, OSError):
            if reaped:
                return
        time.sleep(0.02)
    if _can_signal_process_group(pid):
        try:
            os.killpg(pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            pass
    try:
        proc.wait(timeout=_WAIT_AFTER_KILL_SECONDS)
    except (subprocess.TimeoutExpired, ChildProcessError, OSError):
        pass


def _run_capture(
    cmd: Sequence[str],
    *,
    timeout: float = DEFAULT_TMUX_TIMEOUT,
    env: Mapping[str, str],
    max_output_bytes: int = MAX_SUBPROCESS_OUTPUT_BYTES,
) -> tuple[int, bytes, bytes]:
    argv = list(cmd)
    if not argv:
        raise ValueError("command must not be empty")
    for idx, arg in enumerate(argv):
        _require_exact_str(
            arg, f"cmd[{idx}]", allow_empty=(idx > 0), require_trimmed=False
        )
    timeout_f = _require_exact_timeout(timeout)
    if (
        type(max_output_bytes) is not int
        or max_output_bytes < 1
        or max_output_bytes > MAX_SUBPROCESS_OUTPUT_BYTES
    ):
        raise ValueError("max_output_bytes out of range")

    proc = subprocess.Popen(
        argv,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        shell=False,
        close_fds=True,
        start_new_session=True,
        env=dict(env),
    )
    deadline = time.monotonic() + timeout_f
    stdout_chunks: list[bytes] = []
    stderr_chunks: list[bytes] = []
    stdout_len = 0
    stderr_len = 0
    sel = selectors.DefaultSelector()
    try:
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
                try:
                    chunk = os.read(fd, _COPY_CHUNK)
                except (BlockingIOError, InterruptedError):
                    continue
                if not chunk:
                    sel.unregister(fileobj)
                    stream = proc.stdout if tag == "stdout" else proc.stderr
                    if stream is not None and not stream.closed:
                        stream.close()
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
        if proc.poll() is None:
            _kill_process_group(proc)
        raise
    finally:
        sel.close()
        for pipe in (proc.stdout, proc.stderr):
            if pipe is not None and not pipe.closed:
                try:
                    pipe.close()
                except OSError:
                    pass


def main(
    argv: Sequence[str] | None = None,
    *,
    env: Mapping[str, str] | None = None,
) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--config", default=None)
    parser.add_argument("--bin", default=None)
    parser.add_argument("--width", default="140")
    parser.add_argument("--height", default="30")
    parser.add_argument("--keys", default="")
    parser.add_argument("--seconds", default="4.0")
    parser.add_argument("extra", nargs="*")
    args = parser.parse_args(argv)

    source_env = os.environ if env is None else env
    try:
        clean_env = _build_clean_env(source_env)
        width = _parse_cli_dim(args.width, "width", minimum=1, maximum=MAX_TERM_WIDTH)
        height = _parse_cli_dim(
            args.height, "height", minimum=1, maximum=MAX_TERM_HEIGHT
        )
        keys = _validate_keys(args.keys)
        seconds = _parse_cli_seconds(args.seconds)
        extra = _validate_extra_args(args.extra)

        if args.config is None or args.bin is None:
            home = _resolve_home(source_env)
            raw_config = (
                str(home / ".config/bottom/bottom.toml")
                if args.config is None
                else args.config
            )
            raw_bin = str(home / ".local/bin/btm-mt") if args.bin is None else args.bin
        else:
            raw_config = args.config
            raw_bin = args.bin

        config_path = _validate_path_arg(raw_config, "config")
        bin_path = _validate_path_arg(raw_bin, "bin")
        tmux_bin = _resolve_tmux_binary(clean_env)
    except ValueError as exc:
        print(_format_diagnostic(exc), file=sys.stderr)
        return 2

    try:
        abs_bin = _validate_binary_path(bin_path)
    except ValueError as exc:
        print(_format_diagnostic(exc), file=sys.stderr)
        return 2

    abs_config = Path(os.path.abspath(str(config_path)))
    try:
        raw_toml = _read_regular_file_text(config_path, max_bytes=MAX_TOML_BYTES)
        _strict_toml_loads(raw_toml, max_bytes=MAX_TOML_BYTES)
    except (OSError, ValueError) as exc:
        msg = f"refusing to start: {config_path} is not a readable TOML file ({exc})"
        print(_format_diagnostic(msg), file=sys.stderr)
        return 2

    try:
        sock_dir_str = tempfile.mkdtemp(
            prefix="btm-preview-", dir=clean_env.get("TMPDIR")
        )
    except OSError as exc:
        print(_format_diagnostic(exc), file=sys.stderr)
        return 2
    try:
        sock_dir = _validate_path_arg(sock_dir_str, "sock_dir", require_abs=True)
        sock_path = sock_dir / "sock"
        _validate_path_arg(str(sock_path), "sock_path", require_abs=True)
    except ValueError as exc:
        shutil.rmtree(sock_dir_str, ignore_errors=True)
        print(_format_diagnostic(exc), file=sys.stderr)
        return 2

    def tmux(
        *targs: str, timeout: float = DEFAULT_TMUX_TIMEOUT
    ) -> tuple[int, bytes, bytes]:
        return _run_capture(
            [tmux_bin, "-S", str(sock_path), "-f", "/dev/null", *targs],
            timeout=timeout,
            env=clean_env,
        )

    cmd = [
        str(abs_bin),
        "-C",
        str(abs_config),
        "-e",
        "--default_widget_type",
        "proc",
        *extra,
    ]
    server_attempted = False
    try:
        server_attempted = True
        rc, _, stderr_b = tmux(
            "new-session",
            "-d",
            "-s",
            "preview",
            "-x",
            str(width),
            "-y",
            str(height),
            "--",
            *cmd,
        )
        if rc != 0:
            err_text = stderr_b.decode("utf-8", errors="replace").strip()
            print(_format_diagnostic(err_text), file=sys.stderr)
            return 2
        if seconds > 0.0:
            time.sleep(seconds)
        if keys:
            tmux("send-keys", "-t", "preview", "-l", "--", *list(keys))
            time.sleep(2)
        shot_rc, shot_stdout, _ = tmux("capture-pane", "-t", "preview", "-p")
        if shot_rc != 0:
            print(
                "btm exited before it could be captured (bad config or flag?)",
                file=sys.stderr,
            )
            return 1
        out_text = shot_stdout.decode("utf-8", errors="replace")
        if "\r" in out_text:
            out_text = out_text.replace("\r\n", "\n").replace("\r", "\n")
        print(out_text, end="")
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        print(_format_diagnostic(exc), file=sys.stderr)
        return 2
    finally:
        if server_attempted:
            try:
                tmux("kill-server", timeout=KILL_TMUX_TIMEOUT)
            except (OSError, ValueError, subprocess.TimeoutExpired):
                pass
        shutil.rmtree(sock_dir_str, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
