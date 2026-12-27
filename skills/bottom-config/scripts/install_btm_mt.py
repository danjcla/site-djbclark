#!/usr/bin/env python3
"""Install the CI-built macOS arm64 btm-mt for the current head of the fork branch.

    install_btm_mt.py [--dest ~/.local/bin/btm-mt]

Never builds anything. It asks GitHub for the head commit of djbclark/bottom's
`middle-truncate-command` branch, finds the successful `fork build` run that
*a push* made for exactly that commit (a PR run could come from anyone, so it is
never used), downloads that run's `btm-macos-arm64` artifact into a fresh private
directory, checks the binary starts, and replaces the destination atomically.
Any failed step stops it; nothing is installed on error.
"""

from __future__ import annotations

import argparse
import errno
import json
import math
import os
import re
import selectors
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import unicodedata
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

REPO = "djbclark/bottom"
BRANCH = "middle-truncate-command"
WORKFLOW = "fork-build.yml"
ARTIFACT = "btm-macos-arm64"

DEFAULT_SUBPROCESS_TIMEOUT = 120.0
VERSION_TIMEOUT = 30.0
MAX_SUBPROCESS_TIMEOUT = 600.0
MAX_SUBPROCESS_OUTPUT_BYTES = 4 * 1024 * 1024
MAX_SUBPROCESS_INPUT_BYTES = 1 * 1024 * 1024
MAX_JSON_BYTES = 1 * 1024 * 1024
MAX_JSON_DEPTH = 32
MAX_JSON_NODES = 10000
MAX_JSON_INT_DIGITS = 64
MAX_TAR_BYTES = 128 * 1024 * 1024
MAX_TAR_MEMBERS = 64
MAX_BINARY_BYTES = 128 * 1024 * 1024
MAX_DIAG_CHARS = 1024
_COPY_CHUNK = 65536
_KILL_GRACE_SECONDS = 0.2
_WAIT_AFTER_KILL_SECONDS = 2.0

_FORBIDDEN_UNICODE_CATEGORIES: frozenset[str] = frozenset(
    {"Cc", "Cf", "Cs", "Zl", "Zp"}
)
_IGNORED_DIR_FSYNC_ERRNOS: frozenset[int] = frozenset(
    code
    for code in (
        errno.EINVAL,
        errno.EROFS,
        errno.EBADF,
        getattr(errno, "ENOTSUP", None),
        getattr(errno, "EOPNOTSUPP", None),
    )
    if code is not None
)

_SHA_RE = re.compile(r"\A[0-9a-f]{40}\Z")
_RUN_ID_RE = re.compile(r"\A[0-9]{1,20}\Z")
_REPO_RE = re.compile(r"\A[A-Za-z0-9._-]+/[A-Za-z0-9._-]+\Z")
_SAFE_NAME_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
_LONE_SURROGATE_STR_RE = re.compile(r"[\ud800-\udfff]")
_HEX4_RE = re.compile(r"\A[0-9A-Fa-f]{4}\Z")

_GH_ENV_ALLOWLIST: frozenset[str] = frozenset(
    {
        "PATH",
        "HOME",
        "USER",
        "LOGNAME",
        "TMPDIR",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TERM",
        "TZ",
        "XDG_CONFIG_HOME",
        "XDG_CACHE_HOME",
        "XDG_STATE_HOME",
        "XDG_DATA_HOME",
        "GH_CONFIG_DIR",
        "GH_HOST",
        "GH_TOKEN",
        "GITHUB_TOKEN",
        "GH_ENTERPRISE_TOKEN",
        "GH_NO_UPDATE_NOTIFIER",
        "GH_PROMPT_DISABLED",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "REQUESTS_CA_BUNDLE",
        "HTTPS_PROXY",
        "HTTP_PROXY",
        "NO_PROXY",
        "https_proxy",
        "http_proxy",
        "no_proxy",
    }
)
_MINIMAL_ENV_ALLOWLIST: frozenset[str] = frozenset(
    {"PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "LC_CTYPE", "TERM", "TZ"}
)
_PATH_ENV_KEYS: frozenset[str] = frozenset(
    {
        "TMPDIR",
        "XDG_CONFIG_HOME",
        "XDG_CACHE_HOME",
        "XDG_STATE_HOME",
        "XDG_DATA_HOME",
        "GH_CONFIG_DIR",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "REQUESTS_CA_BUNDLE",
    }
)
_ALLOWED_RUN_KWARGS: frozenset[str] = frozenset(
    {"timeout", "env", "cwd", "input", "max_output_bytes", "shell"}
)

_OPEN_NOFOLLOW_RO = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_OPEN_EXCL_WO = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
_OPEN_DIR_RO = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC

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
    "run",
    "sanitize_diagnostic",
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
_FALLBACK_CLI_FLAG_RE = re.compile(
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


def sanitize_text(text: str) -> str:
    """Redact ANSI/C1/controls, credentials, headers, URIs, and tokens via bin/diag_redact.py."""
    return sanitize_diagnostic(text, max_len=None, single_line=False)


def _format_diagnostic(value: object, *, max_chars: int = MAX_DIAG_CHARS) -> str:
    return sanitize_diagnostic(
        value,
        max_len=max_chars,
        single_line=True,
    )


# --- Validation helpers ---


def _has_forbidden_unicode(
    value: str, *, allow_newlines: bool = False, allow_tab: bool = False
) -> bool:
    for ch in value:
        if allow_newlines and ch in ("\n", "\r"):
            continue
        if allow_tab and ch == "\t":
            continue
        if unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATEGORIES:
            return True
    return False


def _require_exact_str(
    value: object,
    name: str,
    *,
    allow_empty: bool = False,
    allow_newlines: bool = False,
    allow_tab: bool = False,
) -> str:
    if type(value) is not str:
        raise ValueError(f"{name} must be an exact str")
    if not allow_empty and not value:
        raise ValueError(f"{name} must not be empty")
    if _has_forbidden_unicode(
        value, allow_newlines=allow_newlines, allow_tab=allow_tab
    ):
        raise ValueError(f"{name} contains forbidden control or format characters")
    return value


def _require_exact_int(
    value: object,
    name: str,
    *,
    minimum: int | None = None,
    maximum: int | None = None,
) -> int:
    if type(value) is not int:
        raise ValueError(f"{name} must be an exact int")
    if minimum is not None and value < minimum:
        raise ValueError(f"{name} must be >= {minimum}")
    if maximum is not None and value > maximum:
        raise ValueError(f"{name} must be <= {maximum}")
    return value


def _require_exact_timeout(value: object) -> float:
    if type(value) is not int and type(value) is not float:
        raise ValueError("timeout must be an exact int or float")
    out = float(value)
    if not math.isfinite(out) or out <= 0.0 or out > MAX_SUBPROCESS_TIMEOUT:
        raise ValueError(f"timeout must be finite and in (0, {MAX_SUBPROCESS_TIMEOUT}]")
    return out


def _validate_home(home: object) -> Path:
    raw = _require_exact_str(home, "HOME")
    if not raw.startswith("/"):
        raise ValueError("HOME must be an absolute path")
    if ".." in raw.split("/"):
        raise ValueError("HOME must not contain '..' segments")
    return Path(raw)


def _validate_path_arg(
    value: object, name: str, *, allow_relative: bool = False
) -> Path:
    raw = _require_exact_str(value, name)
    if ".." in raw.split("/"):
        raise ValueError(f"{name} must not contain '..' segments")
    if not raw.startswith("/"):
        if not allow_relative:
            raise ValueError(f"{name} must be an absolute path")
        cwd = _require_exact_str(os.getcwd(), "cwd")
        if ".." in cwd.split("/") or not cwd.startswith("/"):
            raise ValueError("cwd must be an absolute control-free path without '..'")
        raw = os.path.join(cwd, raw)
    return Path(raw)


def _validate_dest(raw_dest: object) -> Path:
    raw = _require_exact_str(raw_dest, "--dest")
    if raw.endswith("/"):
        raise ValueError("--dest must not end with '/'")
    parts = raw.split("/")
    if ".." in parts:
        raise ValueError("--dest must not contain '..' segments")
    leaf = parts[-1]
    if not leaf or leaf in (".", ".."):
        raise ValueError("--dest must name a file")
    if len(leaf.encode("utf-8", errors="strict")) > 200:
        raise ValueError("--dest filename is too long")
    dest = _validate_path_arg(raw, "--dest", allow_relative=True)
    return dest


def _validate_constants() -> None:
    repo = _require_exact_str(REPO, "REPO")
    if not _REPO_RE.match(repo) or ".." in repo.split("/"):
        raise ValueError("invalid REPO constant")
    branch = _require_exact_str(BRANCH, "BRANCH")
    if branch.startswith("-") or ".." in branch or any(ch.isspace() for ch in branch):
        raise ValueError("invalid BRANCH constant")
    workflow = _require_exact_str(WORKFLOW, "WORKFLOW")
    if not _SAFE_NAME_RE.match(workflow) or ".." in workflow:
        raise ValueError("invalid WORKFLOW constant")
    artifact = _require_exact_str(ARTIFACT, "ARTIFACT")
    if not _SAFE_NAME_RE.match(artifact) or ".." in artifact:
        raise ValueError("invalid ARTIFACT constant")


def _validate_sha(sha: object) -> str:
    val = _require_exact_str(sha, "branch head sha")
    if not _SHA_RE.match(val):
        raise ValueError(f"unexpected branch head: {_format_diagnostic(val)!r}")
    return val


def _validate_run_id(value: object) -> str:
    num = _require_exact_int(value, "databaseId", minimum=1, maximum=(10**20) - 1)
    run_id = str(num)
    if not _RUN_ID_RE.match(run_id):
        raise ValueError("invalid databaseId")
    return run_id


# --- Iterative O(N) strict JSON pre-parse gate ---


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"non-finite JSON constant: {_format_diagnostic(token)}")


def _parse_finite_float(token: str) -> float:
    val = float(token)
    if not math.isfinite(val):
        raise ValueError("non-finite float in JSON")
    return val


def _parse_bounded_int(token: str) -> int:
    digits = token.removeprefix("-")
    if len(digits) > MAX_JSON_INT_DIGITS:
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
    """Validate one JSON string starting at opening quote; reject lone surrogates and raw controls."""
    length = len(raw)
    i = start + 1
    while i < length:
        ch = raw[i]
        code = ord(ch)
        if code < 0x20:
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
                    # Must be immediately followed by valid low surrogate escape \uDC00-\uDFFF.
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
    if _LONE_SURROGATE_STR_RE.search(raw):
        raise ValueError("JSON input contains lone surrogate")
    try:
        encoded = raw.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise ValueError("JSON input is not valid UTF-8") from exc
    if len(encoded) > max_bytes:
        raise ValueError("JSON input exceeds byte limit")

    length = len(raw)
    i = 0
    nodes = 0
    stack: list[str] = []

    def _bump_node() -> None:
        nonlocal nodes
        nodes += 1
        if nodes > max_nodes:
            raise ValueError("JSON exceeds node limit")

    while i < length:
        ch = raw[i]
        if ch in (" ", "\t", "\r", "\n"):
            i += 1
            continue
        if ch == "{":
            _bump_node()
            stack.append("{")
            if len(stack) > max_depth:
                raise ValueError("JSON exceeds depth limit")
            i += 1
            continue
        if ch == "[":
            _bump_node()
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
        if ch == '"':
            _bump_node()
            i = _scan_json_string(raw, i)
            continue
        if ch in (":", ","):
            i += 1
            continue
        if ch == "-" or ("0" <= ch <= "9"):
            _bump_node()
            j = i + 1 if ch == "-" else i
            int_start = j
            while j < length and "0" <= raw[j] <= "9":
                j += 1
            if j == int_start:
                raise ValueError("invalid number in JSON")
            if j - int_start > MAX_JSON_INT_DIGITS:
                raise ValueError("JSON integer exceeds maximum digit limit")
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
            i = j
            continue
        if raw.startswith("true", i):
            _bump_node()
            i += 4
            continue
        if raw.startswith("false", i):
            _bump_node()
            i += 5
            continue
        if raw.startswith("null", i):
            _bump_node()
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


# --- Safe regular-file I/O ---


def _open_regular_readonly(path: Path, *, max_bytes: int) -> tuple[int, os.stat_result]:
    fd = os.open(str(path), _OPEN_NOFOLLOW_RO)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"not a regular file: {_format_diagnostic(str(path))}")
        if st.st_size > max_bytes:
            raise ValueError(f"file exceeds size limit ({max_bytes} bytes)")
        return fd, st
    except BaseException:
        os.close(fd)
        raise


def _read_regular_file_bytes(path: Path, *, max_bytes: int) -> bytes:
    fd, _ = _open_regular_readonly(path, max_bytes=max_bytes)
    try:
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
        return b"".join(chunks)
    finally:
        os.close(fd)


def _read_regular_file_text(path: Path, *, max_bytes: int) -> str:
    data = _read_regular_file_bytes(path, max_bytes=max_bytes)
    return data.decode("utf-8", errors="strict")


def _fsync_dir(dir_path: Path) -> None:
    dir_fd = os.open(str(dir_path), _OPEN_DIR_RO)
    try:
        try:
            os.fsync(dir_fd)
        except OSError as exc:
            if exc.errno not in _IGNORED_DIR_FSYNC_ERRNOS:
                raise
    finally:
        os.close(dir_fd)


def _ensure_dest_writable_target(dest: Path) -> None:
    parent = dest.parent
    try:
        pst = os.stat(str(parent))
    except OSError as exc:
        raise ValueError(
            f"destination directory unavailable: {_format_diagnostic(str(parent))}"
        ) from exc
    if not stat.S_ISDIR(pst.st_mode):
        raise ValueError(
            f"destination parent is not a directory: {_format_diagnostic(str(parent))}"
        )
    try:
        dst = os.lstat(str(dest))
    except FileNotFoundError:
        return
    if stat.S_ISDIR(dst.st_mode):
        raise ValueError(f"destination is a directory: {_format_diagnostic(str(dest))}")
    if stat.S_ISLNK(dst.st_mode):
        raise ValueError(f"destination is a symlink: {_format_diagnostic(str(dest))}")
    if not stat.S_ISREG(dst.st_mode):
        raise ValueError(
            f"destination is not a regular file: {_format_diagnostic(str(dest))}"
        )


def _write_all_fd(fd: int, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    total = len(view)
    while written < total:
        try:
            count = os.write(fd, view[written:])
        except InterruptedError:
            continue
        if count <= 0:
            raise OSError(errno.EIO, "short write")
        written += count


def _atomic_write_stream(
    dest: Path,
    writer: Callable[[int], None],
    *,
    mode: int = 0o600,
) -> None:
    _ensure_dest_writable_target(dest)
    fd, staged_name = tempfile.mkstemp(prefix=f".{dest.name}.", dir=str(dest.parent))
    staged_path = Path(staged_name)
    replaced = False
    try:
        os.fchmod(fd, 0o600)
        writer(fd)
        if mode != 0o600:
            os.fchmod(fd, mode)
        os.fsync(fd)
        os.close(fd)
        fd = -1
        _ensure_dest_writable_target(dest)
        os.replace(str(staged_path), str(dest))
        replaced = True
        _fsync_dir(dest.parent)
    finally:
        if fd >= 0:
            os.close(fd)
        if not replaced:
            try:
                os.unlink(str(staged_path))
            except FileNotFoundError:
                pass


def _atomic_write_bytes(dest: Path, data: bytes, *, mode: int = 0o600) -> None:
    if type(data) is not bytes:
        raise ValueError("data must be bytes")
    _atomic_write_stream(dest, lambda fd: _write_all_fd(fd, data), mode=mode)


# --- Safe subprocess runner ---


def _build_clean_env(
    cmd0: str,
    source_env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    base = os.environ if source_env is None else source_env
    if "HOME" not in base:
        raise ValueError("HOME is required")
    home_val = _validate_home(base["HOME"])
    base_name = os.path.basename(cmd0)
    allowlist = _GH_ENV_ALLOWLIST if base_name == "gh" else _MINIMAL_ENV_ALLOWLIST
    clean: dict[str, str] = {"HOME": str(home_val)}
    for key in allowlist:
        if key == "HOME" or key not in base:
            continue
        raw_val = base[key]
        if type(key) is not str or type(raw_val) is not str:
            raise ValueError(f"environment variable {key!r} must be exact str")
        if "=" in key or "\x00" in key or "\x00" in raw_val:
            raise ValueError(f"invalid environment variable {key!r}")
        if _LONE_SURROGATE_STR_RE.search(raw_val):
            raise ValueError(f"environment variable {key!r} contains lone surrogate")
        if key == "PATH":
            path_val = _require_exact_str(raw_val, key, allow_empty=False)
            for entry in path_val.split(os.pathsep):
                if entry and ".." in Path(entry).parts:
                    raise ValueError("PATH must not contain '..' segments")
            clean[key] = path_val
        elif key in _PATH_ENV_KEYS:
            if not raw_val:
                continue
            clean[key] = str(_validate_path_arg(raw_val, key, allow_relative=False))
        else:
            clean[key] = _require_exact_str(raw_val, key, allow_empty=True)
    if base_name == "gh":
        clean["GH_PROMPT_DISABLED"] = "1"
        clean["GH_NO_UPDATE_NOTIFIER"] = "1"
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
    timeout: float = DEFAULT_SUBPROCESS_TIMEOUT,
    env: Mapping[str, str] | None = None,
    cwd: str | None = None,
    input_data: bytes | None = None,
    max_output_bytes: int = MAX_SUBPROCESS_OUTPUT_BYTES,
) -> tuple[int, bytes, bytes]:
    argv = list(cmd)
    if not argv:
        raise ValueError("command must not be empty")
    for idx, arg in enumerate(argv):
        _require_exact_str(arg, f"cmd[{idx}]", allow_empty=(idx > 0))
    timeout_f = _require_exact_timeout(timeout)
    max_out = _require_exact_int(
        max_output_bytes,
        "max_output_bytes",
        minimum=1,
        maximum=MAX_SUBPROCESS_OUTPUT_BYTES * 4,
    )
    clean_cwd: str | None = None
    if cwd is not None:
        clean_cwd = str(_validate_path_arg(cwd, "cwd", allow_relative=True))
    clean_env = _build_clean_env(argv[0], env)
    if input_data is not None:
        if type(input_data) is not bytes:
            raise ValueError("input must be bytes or str")
        if len(input_data) > MAX_SUBPROCESS_INPUT_BYTES:
            raise ValueError("subprocess input exceeds byte limit")

    stdin_mode = subprocess.PIPE if input_data is not None else subprocess.DEVNULL
    proc = subprocess.Popen(
        argv,
        stdin=stdin_mode,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        shell=False,
        close_fds=True,
        start_new_session=True,
        env=clean_env,
        cwd=clean_cwd,
    )
    deadline = time.monotonic() + timeout_f
    stdout_chunks: list[bytes] = []
    stderr_chunks: list[bytes] = []
    stdout_len = 0
    stderr_len = 0
    stdin_offset = 0
    sel: selectors.BaseSelector | None = None
    try:
        sel = selectors.DefaultSelector()
        if proc.stdout is not None:
            os.set_blocking(proc.stdout.fileno(), False)
            sel.register(
                proc.stdout, selectors.EVENT_READ, data=("stdout", proc.stdout)
            )
        if proc.stderr is not None:
            os.set_blocking(proc.stderr.fileno(), False)
            sel.register(
                proc.stderr, selectors.EVENT_READ, data=("stderr", proc.stderr)
            )
        if input_data is not None and proc.stdin is not None:
            if not input_data:
                proc.stdin.close()
            else:
                os.set_blocking(proc.stdin.fileno(), False)
                sel.register(
                    proc.stdin, selectors.EVENT_WRITE, data=("stdin", proc.stdin)
                )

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
                tag, pipe_obj = key.data
                fd = pipe_obj.fileno()
                if tag == "stdin":
                    try:
                        payload = input_data if input_data is not None else b""
                        written = os.write(
                            fd, payload[stdin_offset : stdin_offset + _COPY_CHUNK]
                        )
                    except (BlockingIOError, InterruptedError):
                        continue
                    except BrokenPipeError:
                        sel.unregister(key.fileobj)
                        pipe_obj.close()
                        continue
                    stdin_offset += written
                    if input_data is None or stdin_offset >= len(input_data):
                        sel.unregister(key.fileobj)
                        pipe_obj.close()
                    continue
                try:
                    chunk = os.read(fd, _COPY_CHUNK)
                except (BlockingIOError, InterruptedError):
                    continue
                if not chunk:
                    sel.unregister(key.fileobj)
                    pipe_obj.close()
                    continue
                if tag == "stdout":
                    stdout_len += len(chunk)
                    if stdout_len > max_out:
                        _kill_process_group(proc)
                        raise ValueError(f"subprocess stdout exceeded {max_out} bytes")
                    stdout_chunks.append(chunk)
                else:
                    stderr_len += len(chunk)
                    if stderr_len > max_out:
                        _kill_process_group(proc)
                        raise ValueError(f"subprocess stderr exceeded {max_out} bytes")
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
        if sel is not None:
            sel.close()
        for pipe in (proc.stdin, proc.stdout, proc.stderr):
            if pipe is not None and not pipe.closed:
                try:
                    pipe.close()
                except OSError:
                    pass


def run(*cmd: str, **kw: Any) -> str:
    """Run a command without a shell with bounded streaming capture and sanitized errors."""
    for key in kw:
        if key not in _ALLOWED_RUN_KWARGS:
            raise TypeError(f"unexpected keyword argument {key!r}")
    if "shell" in kw and kw["shell"] is not False:
        raise ValueError("shell=True is forbidden")
    timeout = kw.get("timeout", DEFAULT_SUBPROCESS_TIMEOUT)
    env = kw.get("env")
    cwd = kw.get("cwd")
    raw_input = kw.get("input")
    input_bytes: bytes | None = None
    if raw_input is not None:
        if type(raw_input) is str:
            if _LONE_SURROGATE_STR_RE.search(raw_input):
                raise ValueError("input contains lone surrogate")
            input_bytes = raw_input.encode("utf-8", errors="strict")
        elif type(raw_input) is bytes:
            input_bytes = raw_input
        else:
            raise ValueError("input must be exact str or bytes")
    max_output_bytes = kw.get("max_output_bytes", MAX_SUBPROCESS_OUTPUT_BYTES)

    rc, out_b, err_b = _run_capture(
        cmd,
        timeout=timeout,
        env=env,
        cwd=cwd,
        input_data=input_bytes,
        max_output_bytes=max_output_bytes,
    )
    if rc != 0:
        detail_b = err_b.strip() or out_b.strip()
        try:
            detail_s = detail_b.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            detail_s = "<non-utf8 output>"
        cmd_label = _format_diagnostic(" ".join(cmd[:3]), max_chars=256)
        sys.exit(f"failed: {cmd_label}...: {_format_diagnostic(detail_s)}")
    try:
        return out_b.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        cmd_label = _format_diagnostic(" ".join(cmd[:3]), max_chars=256)
        sys.exit(f"failed: {cmd_label}...: invalid UTF-8 output")


# --- Safe tarball extraction ---


def _extract_btm_binary(tar_path: Path, dest_path: Path) -> tuple[int, int, int]:
    """Extract only the regular-file member named 'btm' without relying on tarfile filter=data."""
    tar_fd, tar_st = _open_regular_readonly(tar_path, max_bytes=MAX_TAR_BYTES)
    if tar_st.st_size <= 0:
        os.close(tar_fd)
        raise ValueError("artifact archive is empty")
    try:
        with os.fdopen(tar_fd, "rb") as fobj:
            tar_fd = -1
            with tarfile.open(fileobj=fobj, mode="r:gz") as tar:
                member_count = 0
                btm_member: tarfile.TarInfo | None = None
                while True:
                    member = tar.next()
                    if member is None:
                        break
                    member_count += 1
                    if member_count > MAX_TAR_MEMBERS:
                        raise ValueError("artifact archive exceeds member limit")
                    mname = _require_exact_str(member.name, "archive member name")
                    if mname.startswith("/") or ".." in mname.split("/"):
                        raise ValueError("artifact archive contains unsafe path")
                    if mname == "btm":
                        if btm_member is not None:
                            raise ValueError(
                                "artifact archive contains duplicate 'btm' member"
                            )
                        if not member.isreg():
                            raise ValueError(
                                "archive member 'btm' is not a regular file"
                            )
                        if (
                            type(member.size) is not int
                            or member.size <= 0
                            or member.size > MAX_BINARY_BYTES
                        ):
                            raise ValueError("archive member 'btm' has invalid size")
                        btm_member = member
                if btm_member is None:
                    raise ValueError(
                        "artifact archive does not contain regular file 'btm'"
                    )
                extracted = tar.extractfile(btm_member)
                if extracted is None:
                    raise ValueError("could not extract 'btm' from artifact archive")
                with extracted:
                    out_fd = os.open(str(dest_path), _OPEN_EXCL_WO, 0o600)
                    try:
                        os.fchmod(out_fd, 0o600)
                        total = 0
                        while True:
                            chunk = extracted.read(_COPY_CHUNK)
                            if not chunk:
                                break
                            total += len(chunk)
                            if total > MAX_BINARY_BYTES or total > btm_member.size:
                                raise ValueError(
                                    "extracted 'btm' exceeds declared size limit"
                                )
                            _write_all_fd(out_fd, chunk)
                        if total != btm_member.size or total <= 0:
                            raise ValueError("extracted 'btm' size mismatch")
                        os.fchmod(out_fd, 0o755)
                        os.fsync(out_fd)
                        fst = os.fstat(out_fd)
                        return fst.st_dev, fst.st_ino, fst.st_size
                    except BaseException:
                        os.close(out_fd)
                        out_fd = -1
                        try:
                            os.unlink(str(dest_path))
                        except FileNotFoundError:
                            pass
                        raise
                    finally:
                        if out_fd >= 0:
                            os.close(out_fd)
    finally:
        if tar_fd >= 0:
            os.close(tar_fd)


def _install_binary_atomic(
    binary: Path,
    dest: Path,
    expected_identity: tuple[int, int, int],
) -> None:
    bin_fd, bin_st = _open_regular_readonly(binary, max_bytes=MAX_BINARY_BYTES)
    try:
        identity = (bin_st.st_dev, bin_st.st_ino, bin_st.st_size)
        if identity != expected_identity or bin_st.st_size <= 0:
            raise ValueError("downloaded binary changed during verification")

        def _copy_from_bin(out_fd: int) -> None:
            total = 0
            while True:
                to_read = min(_COPY_CHUNK, (MAX_BINARY_BYTES - total) + 1)
                try:
                    chunk = os.read(bin_fd, to_read)
                except InterruptedError:
                    continue
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_BINARY_BYTES or total > bin_st.st_size:
                    raise ValueError("downloaded binary exceeds size limit")
                _write_all_fd(out_fd, chunk)
            if total != bin_st.st_size or total <= 0:
                raise ValueError("downloaded binary size mismatch")

        _atomic_write_stream(dest, _copy_from_bin, mode=0o755)
    finally:
        os.close(bin_fd)


def main(argv: Sequence[str] | None = None) -> int:
    try:
        _validate_constants()
        if "HOME" not in os.environ:
            raise ValueError("HOME is required")
        home = _validate_home(os.environ["HOME"])

        parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
        parser.add_argument("--dest", type=str, default=None)
        args = parser.parse_args(argv)

        if args.dest is None:
            dest = home / ".local" / "bin" / "btm-mt"
        else:
            dest = _validate_dest(args.dest)
        _ensure_dest_writable_target(dest)

        sha = _validate_sha(
            run(
                "gh", "api", f"repos/{REPO}/branches/{BRANCH}", "-q", ".commit.sha"
            ).strip()
        )
        raw_runs = run(
            "gh",
            "run",
            "list",
            "-R",
            REPO,
            "--workflow",
            WORKFLOW,
            "--event",
            "push",
            "--branch",
            BRANCH,
            "--commit",
            sha,
            "--status",
            "success",
            "--limit",
            "1",
            "--json",
            "databaseId",
        )
        runs = _strict_json_loads(raw_runs)
        if type(runs) is not list:
            raise ValueError("unexpected workflow run list payload")
        if not runs:
            sys.exit(
                f"no successful push run of {WORKFLOW} for {sha}; wait for CI or push first"
            )
        first = runs[0]
        if type(first) is not dict or "databaseId" not in first:
            raise ValueError("workflow run entry missing databaseId")
        run_id = _validate_run_id(first["databaseId"])

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = _validate_path_arg(tmp, "temp directory", allow_relative=False)
            run(
                "gh",
                "run",
                "download",
                run_id,
                "-R",
                REPO,
                "-n",
                ARTIFACT,
                "-D",
                str(tmp_path),
            )
            tar_path = tmp_path / f"{ARTIFACT}.tar.gz"
            binary = tmp_path / "btm"
            expected_id = _extract_btm_binary(tar_path, binary)
            run("xattr", "-c", str(binary))
            try:
                version = _format_diagnostic(
                    run(str(binary), "--version", timeout=VERSION_TIMEOUT),
                    max_chars=256,
                )
            except subprocess.TimeoutExpired:
                sys.exit(
                    "the downloaded binary did not answer --version within 30 s; nothing installed"
                )
            _install_binary_atomic(binary, dest, expected_id)
        print(
            f"installed {_format_diagnostic(str(dest), max_chars=512)}: {version}, commit {sha}, run {run_id}"
        )
        return 0
    except (ValueError, OSError, tarfile.TarError, json.JSONDecodeError) as exc:
        sys.exit(f"failed: {_format_diagnostic(str(exc))}")


if __name__ == "__main__":
    sys.exit(main())
