#!/usr/bin/env -S uv run --quiet --script
# /// script
# requires-python = ">=3.11"
# dependencies = ["jsonschema>=4"]
# ///
"""Check a bottom (btm) config file against bottom's JSON schema, strictly.

bottom ignores unknown keys in release builds, so a typo like
`split_comand = true` is silently dropped. The published schema does not
forbid unknown keys either, so this script adds additionalProperties=false to
every object that lists properties and suggests the nearest real key.

    validate.py [CONFIG] [--schema SCHEMA.json]

Exit 0: valid. Exit 1: problems printed. Exit 2: cannot read an input.
"""

from __future__ import annotations

import argparse
import datetime
import difflib
import json
import math
import os
import pwd
import re
import stat
import sys
import unicodedata
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import Any

from jsonschema.exceptions import SchemaError
from jsonschema.validators import validator_for

tomllib: Any
try:
    import tomllib as _tomllib
except ImportError:  # pragma: no cover - Python < 3.11 fallback
    try:
        import importlib

        tomllib = importlib.import_module("tomli")
    except ImportError:
        tomllib = None
else:
    tomllib = _tomllib

MAX_JSON_BYTES = 4 * 1024 * 1024
MAX_TOML_BYTES = 1 * 1024 * 1024
MAX_JSON_DEPTH = 32
MAX_JSON_NODES = 20000
MAX_TOML_DEPTH = 32
MAX_TOML_NODES = 10000
MAX_INT_DIGITS = 64
MAX_FLOAT_TOKEN_LEN = 128
MAX_PATH_BYTES = 4096
MAX_ERROR_DEPTH = 32
MAX_ERROR_COUNT = 256
MAX_UNKNOWN_KEYS = 64
MAX_SUGGEST_KEY_LEN = 128
MAX_SUGGEST_KNOWN = 256
MAX_DIAG_CHARS = 2048
_COPY_CHUNK = 65536

_OPEN_NOFOLLOW_RO = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_FORBIDDEN_UNICODE_CATEGORIES: frozenset[str] = frozenset(
    {"Cc", "Cf", "Cs", "Zl", "Zp"}
)
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_LONE_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_HEX4_RE = re.compile(r"\A[0-9A-Fa-f]{4}\Z")
_HEX8_RE = re.compile(r"\A[0-9A-Fa-f]{8}\Z")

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
    "describe",
    "leaves",
    "main",
    "make_strict",
    "sanitize_diagnostic",
    "where",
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
    if "://" in s and "@" in s:
        s = _FALLBACK_URI_USERINFO_RE.sub(rf"\1{_FALLBACK_REDACTED}@", s)
    if "bearer" in s.lower():
        s = _FALLBACK_BEARER_RE.sub(_redact_fallback_val, s)
    if "gh" in s or "sk-" in s:
        s = _FALLBACK_TOKEN_RE.sub(_FALLBACK_REDACTED, s)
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


# --- Validation helpers ---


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
) -> str:
    if type(value) is not str:
        raise ValueError(f"{name} must be an exact str")
    if not allow_empty and not value:
        raise ValueError(f"{name} must not be empty")
    if require_trimmed and value != value.strip():
        raise ValueError(f"{name} must not have leading or trailing whitespace")
    if _has_forbidden_char(value):
        raise ValueError(f"{name} contains forbidden control or format characters")
    return value


def _validate_home(home: object) -> Path:
    raw = _require_exact_str(home, "HOME", allow_empty=False, require_trimmed=True)
    if not raw.startswith("/"):
        raise ValueError("HOME must be an absolute path")
    if ".." in raw.split("/"):
        raise ValueError("HOME must not contain '..' segments")
    if len(raw.encode("utf-8", errors="strict")) > MAX_PATH_BYTES:
        raise ValueError("HOME exceeds maximum path length")
    return Path(raw)


def _resolve_home() -> Path:
    if "HOME" in os.environ:
        return _validate_home(os.environ["HOME"])
    try:
        pw_dir = pwd.getpwuid(os.getuid()).pw_dir
    except KeyError as exc:
        raise ValueError("HOME is not set") from exc
    return _validate_home(pw_dir)


def _validate_path_arg(value: object, name: str) -> Path:
    raw = _require_exact_str(value, name, allow_empty=False, require_trimmed=False)
    if not raw.strip():
        raise ValueError(f"{name} must not be empty")
    if len(raw.encode("utf-8", errors="strict")) > MAX_PATH_BYTES:
        raise ValueError(f"{name} exceeds maximum path length")
    if raw.endswith("/"):
        raise ValueError(f"{name} must name a file")
    parts = raw.split("/")
    if ".." in parts:
        raise ValueError(f"{name} must not contain '..' segments")
    if parts[-1] in ("", "."):
        raise ValueError(f"{name} must name a file")
    return Path(raw)


def _safe_default_path(rel: str) -> Path | None:
    try:
        return _resolve_home() / rel
    except (OSError, ValueError):
        return None


DEFAULT_CONFIG: Path | None = _safe_default_path(".config/bottom/bottom.toml")
# The fork's schema: it knows processes.split_command, upstream's does not.
DEFAULT_SCHEMA: Path | None = _safe_default_path(
    "src/bottom/schema/nightly/bottom.json"
)


# --- Safe regular-file I/O ---


def _read_regular_file_text(path: Path, *, max_bytes: int) -> str:
    validated = _validate_path_arg(os.fspath(path), "path")
    fd = os.open(str(validated), _OPEN_NOFOLLOW_RO)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(
                f"not a regular file: {_format_diagnostic(str(validated))}"
            )
        if st.st_size > max_bytes:
            raise ValueError(f"file exceeds size limit ({max_bytes} bytes)")
        chunks: list[bytes] = []
        total = 0
        while True:
            to_read = min(_COPY_CHUNK, (max_bytes - total) + 1)
            try:
                chunk = os.read(fd, to_read)
            except InterruptedError:
                continue
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"file exceeds size limit ({max_bytes} bytes)")
            chunks.append(chunk)
        raw_bytes = b"".join(chunks)
    finally:
        os.close(fd)
    return raw_bytes.decode("utf-8", errors="strict")


# --- Strict iterative O(N) JSON pre-parse gate ---


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"non-finite JSON constant: {_format_diagnostic(token)}")


def _parse_finite_float(token: str) -> float:
    if len(token) > MAX_FLOAT_TOKEN_LEN:
        raise ValueError("JSON float token exceeds length limit")
    val = float(token)
    if not math.isfinite(val):
        raise ValueError("non-finite float in JSON")
    return val


def _parse_bounded_int(token: str) -> int:
    digits = token.removeprefix("-")
    if len(digits) > MAX_INT_DIGITS:
        raise ValueError("JSON integer exceeds maximum digit limit")
    return int(token)


def _no_dup_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, val in pairs:
        if type(key) is not str:
            raise ValueError("JSON object key must be str")
        if key in obj:
            raise ValueError("duplicate key in JSON object")
        obj[key] = val
    return obj


def _scan_json_string(raw: str, start: int) -> int:
    length = len(raw)
    i = start + 1
    while i < length:
        ch = raw[i]
        if ord(ch) < 0x20:
            raise ValueError("control character in JSON string")
        if ch == '"':
            return i + 1
        if ch == "\\":
            i += 1
            if i >= length:
                raise ValueError("unterminated escape in JSON string")
            esc = raw[i]
            if esc in ('"', "\\", "/", "b", "f", "n", "r", "t"):
                i += 1
                continue
            if esc == "u":
                hx = raw[i + 1 : i + 5]
                if not _HEX4_RE.match(hx):
                    raise ValueError("invalid unicode escape in JSON string")
                cp = int(hx, 16)
                if 0xDC00 <= cp <= 0xDFFF:
                    raise ValueError("lone low surrogate in JSON string")
                if 0xD800 <= cp <= 0xDBFF:
                    if raw[i + 5 : i + 7] != "\\u":
                        raise ValueError("lone high surrogate in JSON string")
                    hx2 = raw[i + 7 : i + 11]
                    if not _HEX4_RE.match(hx2):
                        raise ValueError("invalid surrogate pair in JSON string")
                    cp2 = int(hx2, 16)
                    if not (0xDC00 <= cp2 <= 0xDFFF):
                        raise ValueError("lone high surrogate in JSON string")
                    i += 11
                    continue
                i += 5
                continue
            raise ValueError("invalid escape sequence in JSON string")
        i += 1
    raise ValueError("unterminated JSON string")


def _preparse_json_gate(
    raw: str,
    *,
    max_bytes: int = MAX_JSON_BYTES,
    max_depth: int = MAX_JSON_DEPTH,
    max_nodes: int = MAX_JSON_NODES,
) -> None:
    if type(raw) is not str:
        raise ValueError("JSON input must be exact str")
    if len(raw) > max_bytes:
        raise ValueError("JSON input exceeds byte limit")
    if _LONE_SURROGATE_RE.search(raw) is not None:
        raise ValueError("JSON input contains lone surrogate")
    encoded = raw.encode("utf-8", errors="strict")
    if len(encoded) > max_bytes:
        raise ValueError("JSON input exceeds byte limit")

    length = len(raw)
    i = 0
    nodes = 0
    stack: list[str] = []

    while i < length:
        ch = raw[i]
        if ch in (" ", "\t", "\r", "\n"):
            i += 1
            continue
        if ch == "{":
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("JSON exceeds node limit")
            stack.append("{")
            if len(stack) > max_depth:
                raise ValueError("JSON exceeds depth limit")
            i += 1
            continue
        if ch == "[":
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("JSON exceeds node limit")
            stack.append("[")
            if len(stack) > max_depth:
                raise ValueError("JSON exceeds depth limit")
            i += 1
            continue
        if ch == "}":
            if not stack or stack[-1] != "{":
                raise ValueError("mismatched '}' in JSON")
            stack.pop()
            i += 1
            continue
        if ch == "]":
            if not stack or stack[-1] != "[":
                raise ValueError("mismatched ']' in JSON")
            stack.pop()
            i += 1
            continue
        if ch in (":", ","):
            i += 1
            continue
        if ch == '"':
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("JSON exceeds node limit")
            i = _scan_json_string(raw, i)
            continue
        if ch == "-" or ("0" <= ch <= "9"):
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("JSON exceeds node limit")
            j = i + 1 if ch == "-" else i
            int_start = j
            while j < length and "0" <= raw[j] <= "9":
                j += 1
            if j == int_start:
                raise ValueError("invalid number in JSON")
            if j - int_start > MAX_INT_DIGITS:
                raise ValueError("JSON integer exceeds maximum digit limit")
            if j - int_start > 1 and raw[int_start] == "0":
                raise ValueError("leading zero in JSON number")
            if j < length and raw[j] == ".":
                j += 1
                frac_start = j
                while j < length and "0" <= raw[j] <= "9":
                    j += 1
                if j == frac_start:
                    raise ValueError("invalid fractional number in JSON")
            if j < length and raw[j] in ("e", "E"):
                j += 1
                if j < length and raw[j] in ("+", "-"):
                    j += 1
                exp_start = j
                while j < length and "0" <= raw[j] <= "9":
                    j += 1
                if j == exp_start:
                    raise ValueError("invalid exponent in JSON")
                exp_digits = raw[exp_start:j].lstrip("0") or "0"
                if len(exp_digits) > 4:
                    raise ValueError("JSON float exponent exceeds limit")
            if j - i > MAX_FLOAT_TOKEN_LEN and (
                "." in raw[i:j] or "e" in raw[i:j] or "E" in raw[i:j]
            ):
                raise ValueError("JSON float token exceeds length limit")
            i = j
            continue
        if raw.startswith("true", i):
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("JSON exceeds node limit")
            i += 4
            continue
        if raw.startswith("false", i):
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("JSON exceeds node limit")
            i += 5
            continue
        if raw.startswith("null", i):
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("JSON exceeds node limit")
            i += 4
            continue
        if (
            raw.startswith("NaN", i)
            or raw.startswith("Infinity", i)
            or raw.startswith("-Infinity", i)
        ):
            raise ValueError("non-finite constant in JSON")
        raise ValueError("invalid token in JSON")
    if stack:
        raise ValueError("unclosed container in JSON")
    if nodes == 0:
        raise ValueError("empty JSON input")


def _strict_json_loads(
    raw: str,
    *,
    max_bytes: int = MAX_JSON_BYTES,
    max_depth: int = MAX_JSON_DEPTH,
    max_nodes: int = MAX_JSON_NODES,
) -> Any:
    _preparse_json_gate(
        raw, max_bytes=max_bytes, max_depth=max_depth, max_nodes=max_nodes
    )
    return json.loads(
        raw,
        object_pairs_hook=_no_dup_keys,
        parse_constant=_reject_json_constant,
        parse_float=_parse_finite_float,
        parse_int=_parse_bounded_int,
    )


# --- Strict iterative O(N) TOML pre-parse gate ---


def _check_toml_unicode_escape(raw: str, i: int, width: int) -> int:
    length = len(raw)
    hx = raw[i + 1 : i + 1 + width]
    pat = _HEX4_RE if width == 4 else _HEX8_RE
    if i + 1 + width > length or not pat.match(hx):
        raise ValueError("invalid unicode escape in TOML string")
    cp = int(hx, 16)
    if 0xD800 <= cp <= 0xDFFF:
        raise ValueError("lone surrogate in TOML string")
    if cp > 0x10FFFF:
        raise ValueError("out-of-range unicode escape in TOML string")
    return i + 1 + width


def _scan_toml_basic_string(raw: str, start: int, multiline: bool) -> int:
    length = len(raw)
    i = start + (3 if multiline else 1)
    while i < length:
        ch = raw[i]
        code = ord(ch)
        if ch == "\\":
            i += 1
            if i >= length:
                raise ValueError("unterminated escape in TOML string")
            esc = raw[i]
            if esc == "u":
                i = _check_toml_unicode_escape(raw, i, 4)
                continue
            if esc == "U":
                i = _check_toml_unicode_escape(raw, i, 8)
                continue
            if multiline and esc in (" ", "\t", "\r", "\n"):
                while i < length and raw[i] in (" ", "\t"):
                    i += 1
                if i < length and raw[i] == "\r":
                    i += 1
                if i < length and raw[i] == "\n":
                    i += 1
                    while i < length and raw[i] in (" ", "\t", "\r", "\n"):
                        i += 1
                    continue
                raise ValueError("invalid line-ending backslash in TOML string")
            if esc in ("b", "t", "n", "f", "r", '"', "\\"):
                i += 1
                continue
            raise ValueError("invalid escape in TOML string")
        if ch == '"':
            if not multiline:
                return i + 1
            if raw.startswith('"""', i):
                # TOML allows up to 2 extra quotes immediately before closing """.
                qend = i
                while qend < length and raw[qend] == '"':
                    qend += 1
                if qend - i > 5:
                    raise ValueError(
                        "too many consecutive quotes in TOML multiline string"
                    )
                return qend
            i += 1
            continue
        if not multiline and ch in ("\n", "\r"):
            raise ValueError("newline in single-line TOML string")
        if code < 0x20 and ch not in ("\t", "\n", "\r") or code == 0x7F:
            raise ValueError("control character in TOML string")
        i += 1
    raise ValueError("unterminated TOML string")


def _scan_toml_literal_string(raw: str, start: int, multiline: bool) -> int:
    length = len(raw)
    i = start + (3 if multiline else 1)
    while i < length:
        ch = raw[i]
        code = ord(ch)
        if ch == "'":
            if not multiline:
                return i + 1
            if raw.startswith("'''", i):
                qend = i
                while qend < length and raw[qend] == "'":
                    qend += 1
                if qend - i > 5:
                    raise ValueError(
                        "too many consecutive quotes in TOML multiline string"
                    )
                return qend
            i += 1
            continue
        if not multiline and ch in ("\n", "\r"):
            raise ValueError("newline in single-line TOML string")
        if code < 0x20 and ch not in ("\t", "\n", "\r") or code == 0x7F:
            raise ValueError("control character in TOML string")
        i += 1
    raise ValueError("unterminated TOML string")


def _preparse_toml_gate(
    raw: str,
    *,
    max_bytes: int = MAX_TOML_BYTES,
    max_depth: int = MAX_TOML_DEPTH,
    max_nodes: int = MAX_TOML_NODES,
) -> None:
    if type(raw) is not str:
        raise ValueError("TOML input must be exact str")
    if len(raw) > max_bytes:
        raise ValueError("TOML input exceeds byte limit")
    if _LONE_SURROGATE_RE.search(raw) is not None:
        raise ValueError("TOML input contains lone surrogate")
    encoded = raw.encode("utf-8", errors="strict")
    if len(encoded) > max_bytes:
        raise ValueError("TOML input exceeds byte limit")

    length = len(raw)
    i = 0
    nodes = 0
    stack: list[str] = []
    at_line_start = True
    dotted_depth = 0
    in_key = True

    while i < length:
        ch = raw[i]
        if ch == "\n":
            at_line_start = True
            dotted_depth = 0
            in_key = not stack or stack[-1] == "{"
            i += 1
            continue
        if ch in (" ", "\t", "\r"):
            i += 1
            continue
        if ch == "#":
            nl = raw.find("\n", i + 1)
            if nl == -1:
                break
            at_line_start = True
            dotted_depth = 0
            in_key = not stack or stack[-1] == "{"
            i = nl + 1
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
            # Table header [a.b] or array-of-tables [[a.b]].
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
        if "0" <= ch <= "9":
            at_line_start = False
            j = i
            digits = 0
            # Check hex/oct/bin prefixes.
            if ch == "0" and i + 1 < length and raw[i + 1] in ("x", "o", "b"):
                j = i + 2
                while j < length and (raw[j].isalnum() or raw[j] == "_"):
                    if raw[j] != "_":
                        digits += 1
                    j += 1
                if digits > MAX_INT_DIGITS * 4:
                    raise ValueError("TOML integer exceeds maximum digit limit")
                i = j
                continue
            while j < length and (("0" <= raw[j] <= "9") or raw[j] == "_"):
                if raw[j] != "_":
                    digits += 1
                j += 1
            if digits > MAX_INT_DIGITS:
                raise ValueError("TOML integer exceeds maximum digit limit")
            if j < length and raw[j] in ("e", "E"):
                ej = j + 1
                if ej < length and raw[ej] in ("+", "-"):
                    ej += 1
                exp_start = ej
                exp_digits = 0
                while ej < length and (("0" <= raw[ej] <= "9") or raw[ej] == "_"):
                    if raw[ej] != "_":
                        exp_digits += 1
                    ej += 1
                exp_str = raw[exp_start:ej].replace("_", "").lstrip("0") or "0"
                if exp_digits > 0 and (len(exp_str) > 3 or int(exp_str) > 308):
                    raise ValueError("TOML float exponent exceeds finite limit")
                j = ej
            i = j
            continue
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


# --- Schema strictness and error formatting ---


def make_strict(node: Any) -> None:
    """Iteratively add additionalProperties=false to every schema object with properties."""
    stack: list[tuple[Any, int]] = [(node, 0)]
    seen: set[int] = set()
    nodes = 0
    while stack:
        current, depth = stack.pop()
        if depth > MAX_JSON_DEPTH:
            raise ValueError("schema exceeds depth limit")
        nodes += 1
        if nodes > MAX_JSON_NODES:
            raise ValueError("schema exceeds node limit")
        cur_type = type(current)
        if cur_type is dict:
            cid = id(current)
            if cid in seen:
                continue
            seen.add(cid)
            if (
                "properties" in current
                and type(current["properties"]) is dict
                and "additionalProperties" not in current
            ):
                current["additionalProperties"] = False
            for value in current.values():
                if type(value) is dict or type(value) is list:
                    stack.append((value, depth + 1))
        elif cur_type is list:
            cid = id(current)
            if cid in seen:
                continue
            seen.add(cid)
            for value in current:
                if type(value) is dict or type(value) is list:
                    stack.append((value, depth + 1))


def where(error: Any) -> str:
    raw = ".".join(str(p) for p in error.absolute_path) or "(top level)"
    return _format_diagnostic(raw)


def describe(error: Any) -> str:
    if error.validator == "additionalProperties" and type(error.instance) is dict:
        schema = error.schema if type(error.schema) is dict else {}
        props = schema.get("properties")
        known_raw: list[Any] = list(props.keys()) if type(props) is dict else []
        known_set = set(known_raw)
        known_suggest: list[str] = (
            [k for k in known_raw if type(k) is str and len(k) <= MAX_SUGGEST_KEY_LEN]
            if len(known_raw) <= MAX_SUGGEST_KNOWN
            else []
        )
        unknown_all = sorted((k for k in error.instance if k not in known_set), key=str)
        lines: list[str] = []
        for key in unknown_all[:MAX_UNKNOWN_KEYS]:
            hint = ""
            if type(key) is str and len(key) <= MAX_SUGGEST_KEY_LEN and known_suggest:
                near = difflib.get_close_matches(key, known_suggest, n=1)
                if near:
                    hint = f" (did you mean '{_format_diagnostic(near[0])}'?)"
            safe_key = _format_diagnostic(key)
            lines.append(f"unknown key '{safe_key}'{hint}")
        extra = len(unknown_all) - MAX_UNKNOWN_KEYS
        if extra > 0:
            lines.append(f"... ({extra} more unknown keys)")
        return _format_diagnostic("; ".join(lines))
    msg = error.message if type(error.message) is str else str(error.message)
    return _format_diagnostic(msg)


def leaves(error: Any) -> Iterator[Any]:
    """Iteratively expand anyOf/oneOf into the errors of the branch that got furthest,
    so a bad key inside `processes` is reported as that key, not as 'not valid under
    any of the given schemas'."""
    stack: list[tuple[Any, int]] = [(error, 0)]
    seen: set[int] = set()
    yielded = 0
    while stack:
        current, depth = stack.pop()
        if yielded >= MAX_ERROR_COUNT:
            return
        cid = id(current)
        if cid in seen:
            continue
        seen.add(cid)
        ctx = getattr(current, "context", None)
        if not ctx or depth >= MAX_ERROR_DEPTH:
            yielded += 1
            yield current
            continue
        ctx_list = [sub for sub in ctx if getattr(sub, "schema_path", None)]
        if not ctx_list:
            yielded += 1
            yield current
            continue
        deepest = max(ctx_list, key=lambda e: len(e.absolute_path))
        branch = deepest.schema_path[0]
        matched = [sub for sub in ctx_list if sub.schema_path[0] == branch]
        for sub in reversed(matched):
            stack.append((sub, depth + 1))


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("config", nargs="?", type=str, default=None)
    parser.add_argument("--schema", type=str, default=None)
    args = parser.parse_args(argv)

    try:
        if args.config is None:
            config_path = _resolve_home() / ".config/bottom/bottom.toml"
        else:
            config_path = _validate_path_arg(args.config, "config")
        if args.schema is None:
            schema_path = _resolve_home() / "src/bottom/schema/nightly/bottom.json"
        else:
            schema_path = _validate_path_arg(args.schema, "--schema")

        schema_text = _read_regular_file_text(schema_path, max_bytes=MAX_JSON_BYTES)
        config_text = _read_regular_file_text(config_path, max_bytes=MAX_TOML_BYTES)
        schema = _strict_json_loads(schema_text, max_bytes=MAX_JSON_BYTES)
        if type(schema) is not dict and type(schema) is not bool:
            raise ValueError("schema must be a JSON object or boolean")
        config = _strict_toml_loads(config_text, max_bytes=MAX_TOML_BYTES)
        make_strict(schema)
        validator = validator_for(schema)(schema)
    except (OSError, ValueError, SchemaError) as exc:
        print(f"cannot read input: {_format_diagnostic(exc)}", file=sys.stderr)
        return 2

    errors: list[Any] = []
    for err in validator.iter_errors(config):
        for leaf in leaves(err):
            errors.append(leaf)
            if len(errors) >= MAX_ERROR_COUNT:
                break
        if len(errors) >= MAX_ERROR_COUNT:
            break
    errors.sort(key=lambda e: [str(p) for p in e.absolute_path])
    safe_config = _format_diagnostic(str(config_path))
    if not errors:
        print(f"ok: {safe_config}")
        return 0
    for error in errors:
        print(f"{safe_config}: {where(error)}: {describe(error)}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
