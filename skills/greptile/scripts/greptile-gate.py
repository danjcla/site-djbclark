#!/usr/bin/env python3
"""Greptile review gate for lander3 (lead 1e61c979, 2026-11-01; djbclark: free plan, 50 Base reviews/month, budgeted).
Run under `sudo-secretspec run --reason ... -- python3 -I greptile-gate.py CMD PR [REPO DEFAULT_BRANCH]`; prints one JSON line.
  trigger PR  -> {"ok": true} after trigger_code_review (consumes 1 credit when the review completes)
  status PR   -> {"status": "COMPLETED|RUNNING|...|NONE", "id": "...", "created": "...", "score": N|null}
The key comes from the environment (GREPTILE_API_KEY), is sent only as a bearer header, and is never printed."""

from __future__ import annotations

import contextlib
import json
import math
import os
import re
import socket
import ssl
import sys
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Sequence
from pathlib import Path
from typing import Any

URL = "https://api.greptile.com/mcp"
_EXPECTED_SCHEME = "https"
_EXPECTED_HOST = "api.greptile.com"
_EXPECTED_PATH = "/mcp"
_ALLOWED_PORTS = (None, 443)

ALLOWED_METHODS = frozenset({"initialize", "tools/call"})
ALLOWED_TOOLS = frozenset(
    {"trigger_code_review", "list_code_reviews", "get_code_review"}
)

REQUEST_TIMEOUT_SECONDS = 45.0
MAX_RESPONSE_BYTES = 8 * 1024 * 1024
READ_CHUNK_BYTES = 64 * 1024
MAX_JSON_DEPTH = 64
MAX_JSON_NODES = 100_000
MAX_NUMBER_TOKEN_LEN = 128
MAX_PR_NUMBER = 1_000_000_000
MAX_REPO_LEN = 200
MAX_BRANCH_LEN = 255
MAX_KEY_LEN = 512
MAX_ID_LEN = 128

_REJECTED_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_SAFE_KEY_RE = re.compile(r"^[\x21-\x7e]{1,512}$")
_SAFE_PR_RE = re.compile(r"^[1-9][0-9]*$")
_SAFE_REPO_RE = re.compile(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$")
_BAD_BRANCH_RE = re.compile(r"(?:\.\.|@\{|[~^:?*\[\\\s]|//)")
_SCORE_RE = re.compile(r"Confidence Score:\s*(\d)\s*/\s*5")
_SSE_SPLIT_RE = re.compile(r"\r\n|\r|\n")
_JSON_WS = frozenset(" \t\n\r")
_JSON_DELIMS = frozenset(' \t\n\r,]}:{["')
_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")

# --- Shared diagnostic redactor delegation (with standalone O(N) fallback) ---

_EXACT_SECRET_PRE_CAP = 65_536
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
_FALLBACK_CTRL_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069\ud800-\udfff]"
)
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
_FALLBACK_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9_]{16,}|sk-[A-Za-z0-9_-]{16,})"
)
_FALLBACK_WS_RE = re.compile(r"\s+")


class _JsonGuardError(ValueError):
    """Raised when JSON fails depth, node, size, duplicate-key, or finiteness guards."""


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse all HTTP redirects so the bearer token is never forwarded or downgraded."""

    def redirect_request(
        self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str
    ) -> None:
        raise urllib.error.HTTPError(
            req.full_url, code, "redirects are not allowed", headers, fp
        )


# --------------------------------------------------------------------------- validation


def validate_text(
    value: object, name: str, *, max_len: int | None = None, allow_empty: bool = False
) -> str:
    if type(value) is not str:
        raise ValueError(f"{name} must be an exact str")
    if not allow_empty and not value:
        raise ValueError(f"{name} must not be empty")
    if max_len is not None and len(value) > max_len:
        raise ValueError(f"{name} exceeds maximum length")
    for ch in value:
        if (
            ch == "\x00"
            or ch == "\x1b"
            or unicodedata.category(ch) in _REJECTED_CATEGORIES
        ):
            raise ValueError(f"{name} contains forbidden control or format characters")
    return value


def validate_home(value: object) -> str:
    home = validate_text(value, "HOME", max_len=4096, allow_empty=False)
    if not os.path.isabs(home):
        raise ValueError("HOME must be an absolute path")
    if ".." in home.replace("\\", "/").split("/"):
        raise ValueError("HOME must not contain '..' path segments")
    return home


def validate_api_key(value: object) -> str:
    key = validate_text(
        value, "GREPTILE_API_KEY", max_len=MAX_KEY_LEN, allow_empty=False
    )
    if not _SAFE_KEY_RE.match(key):
        raise ValueError("GREPTILE_API_KEY contains invalid characters")
    return key


def validate_endpoint_url(value: object) -> str:
    url = validate_text(value, "URL", max_len=256, allow_empty=False)
    parsed = urllib.parse.urlsplit(url)
    if (
        parsed.scheme != _EXPECTED_SCHEME
        or parsed.hostname != _EXPECTED_HOST
        or parsed.port not in _ALLOWED_PORTS
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path != _EXPECTED_PATH
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("endpoint URL must be https://api.greptile.com/mcp")
    return url


def validate_pr(value: object) -> int:
    raw = validate_text(value, "PR", max_len=16, allow_empty=False)
    if not _SAFE_PR_RE.match(raw):
        raise ValueError("PR must be a positive decimal integer")
    pr = int(raw, 10)
    if pr < 1 or pr > MAX_PR_NUMBER:
        raise ValueError("PR out of allowed range")
    return pr


def validate_repo(value: object) -> str:
    repo = validate_text(value, "REPO", max_len=MAX_REPO_LEN, allow_empty=False)
    if not _SAFE_REPO_RE.match(repo):
        raise ValueError("REPO must be in owner/repo format")
    owner, name = repo.split("/", 1)
    if owner in (".", "..") or name in (".", ".."):
        raise ValueError("REPO segments must not be dot paths")
    return repo


def validate_branch(value: object) -> str:
    branch = validate_text(
        value, "DEFAULT_BRANCH", max_len=MAX_BRANCH_LEN, allow_empty=False
    )
    if (
        branch.startswith(("-", "/"))
        or branch.endswith(("/", ".", ".lock"))
        or _BAD_BRANCH_RE.search(branch)
        or any(seg in ("", ".", "..") for seg in branch.split("/"))
    ):
        raise ValueError("DEFAULT_BRANCH is not a valid branch name")
    return branch


def validate_review_id(value: object) -> str:
    if value is None:
        return ""
    if type(value) is int:
        if value < 0:
            return ""
        return str(value)
    if type(value) is not str:
        return ""
    if not value or len(value) > MAX_ID_LEN:
        return ""
    for ch in value:
        if (
            ch == "\x00"
            or ch == "\x1b"
            or unicodedata.category(ch) in _REJECTED_CATEGORIES
        ):
            return ""
    return value


# --------------------------------------------------------------------------- diagnostic sanitizer delegation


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
    if isinstance(max_len, bool) or isinstance(max_bytes, bool):
        raise TypeError("max_len and max_bytes must be int or None, not bool")
    if (max_len is not None and max_len <= 0) or (
        max_bytes is not None and max_bytes <= 0
    ):
        return ""
    if value is None:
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
    from diag_redact import REDACTED
    from diag_redact import (
        sanitize_diagnostic as _shared_sanitize_diagnostic,
    )
except ImportError:
    REDACTED = _FALLBACK_REDACTED
    _shared_sanitize_diagnostic = _fallback_sanitize_diagnostic
    for _cand in _candidate_bin_dirs():
        if _cand != _BIN_DIR and Path(_cand, "diag_redact.py").is_file():
            if _cand not in sys.path:
                sys.path.insert(0, _cand)
            try:
                from diag_redact import REDACTED
                from diag_redact import (
                    sanitize_diagnostic as _shared_sanitize_diagnostic,
                )

                break
            except ImportError:
                pass


def _redact_exact_values(text: str, values: Sequence[str]) -> str:
    if not values:
        return text
    clean = sorted(
        {v for v in values if type(v) is str and v != ""},
        key=len,
        reverse=True,
    )
    for needle in clean:
        if needle not in text:
            continue
        if REDACTED in text:
            parts = text.split(REDACTED)
            text = REDACTED.join(part.replace(needle, REDACTED) for part in parts)
        else:
            text = text.replace(needle, REDACTED)
    return text


def sanitize_diag(
    text: object, limit: int | None = None, secret: str | None = None
) -> str:
    """Delegate diagnostic redaction to shared bin/diag_redact.py with exact-secret scrubbing."""
    if isinstance(limit, bool):
        raise TypeError("limit must be int or None, not bool")
    if text is None:
        return ""
    max_len: int | None
    if limit is None or (type(limit) is int and limit < 0):
        max_len = None
    elif limit == 0:
        return ""
    else:
        max_len = limit
    exact_values: list[str] = []
    if secret is not None and type(secret) is str and len(secret) >= 6:
        exact_values.append(secret)
        quoted_val = urllib.parse.quote(secret, safe="")
        if quoted_val and quoted_val != secret:
            exact_values.append(quoted_val)
    if not exact_values:
        return _shared_sanitize_diagnostic(text, max_len=max_len, single_line=True)
    pre_max_len: int | None = (
        None if max_len is None else max(max_len, _EXACT_SECRET_PRE_CAP)
    )
    cleaned = _shared_sanitize_diagnostic(text, max_len=pre_max_len, single_line=True)
    redacted = _redact_exact_values(cleaned, exact_values)
    if max_len is None:
        return redacted
    return _shared_sanitize_diagnostic(redacted, max_len=max_len, single_line=True)


# --------------------------------------------------------------------------- iterative O(N) JSON guard


def _skip_json_string(text: str, start: int) -> int:
    n = len(text)
    i = start + 1
    q = text.find('"', i)
    bs = text.find("\\", i)
    while True:
        if q == -1:
            raise _JsonGuardError("unterminated JSON string")
        if bs == -1 or q < bs:
            return q + 1
        i = bs + 2
        if i > n:
            raise _JsonGuardError("unterminated JSON escape")
        if q < i:
            q = text.find('"', i)
        bs = text.find("\\", i)


def _preparse_json_gate(text: str, *, max_depth: int, max_nodes: int) -> None:
    n = len(text)
    i = 0
    depth = 0
    nodes = 0
    stack: list[str] = []
    while i < n:
        ch = text[i]
        if ch in _JSON_WS:
            i += 1
            continue
        if ch == "{" or ch == "[":
            nodes += 1
            if nodes > max_nodes:
                raise _JsonGuardError("JSON node count exceeds limit")
            depth += 1
            if depth > max_depth:
                raise _JsonGuardError("JSON nesting depth exceeds limit")
            stack.append("}" if ch == "{" else "]")
            i += 1
            continue
        if ch == "}" or ch == "]":
            if not stack or stack[-1] != ch:
                raise _JsonGuardError("mismatched JSON delimiter")
            stack.pop()
            depth -= 1
            i += 1
            continue
        if ch == '"':
            nodes += 1
            if nodes > max_nodes:
                raise _JsonGuardError("JSON node count exceeds limit")
            i = _skip_json_string(text, i)
            continue
        if ch == ":" or ch == ",":
            i += 1
            continue
        nodes += 1
        if nodes > max_nodes:
            raise _JsonGuardError("JSON node count exceeds limit")
        while i < n and text[i] not in _JSON_DELIMS:
            i += 1
    if stack:
        raise _JsonGuardError("unclosed JSON container")
    if nodes == 0:
        raise _JsonGuardError("empty JSON payload")


def _no_dup_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise _JsonGuardError("duplicate JSON key rejected")
        obj[k] = v
    return obj


def _reject_constant(_token: str) -> Any:
    raise _JsonGuardError("non-finite JSON constant rejected")


def _parse_finite_float(token: str) -> float:
    if len(token) > MAX_NUMBER_TOKEN_LEN:
        raise _JsonGuardError("JSON float literal exceeds maximum length")
    val = float(token)
    if not math.isfinite(val):
        raise _JsonGuardError("non-finite JSON float rejected")
    return val


def _parse_bounded_int(token: str) -> int:
    if len(token) > MAX_NUMBER_TOKEN_LEN:
        raise _JsonGuardError("JSON integer literal exceeds maximum length")
    return int(token, 10)


def _reject_lone_surrogates(root: Any) -> None:
    stack: list[Any] = [root]
    while stack:
        item = stack.pop()
        if type(item) is str:
            if not item.isascii() and _SURROGATE_RE.search(item) is not None:
                raise _JsonGuardError("lone surrogate in JSON string rejected")
        elif type(item) is dict:
            for k, v in item.items():
                if (
                    type(k) is str
                    and not k.isascii()
                    and _SURROGATE_RE.search(k) is not None
                ):
                    raise _JsonGuardError("lone surrogate in JSON key rejected")
                if type(v) is str or type(v) is dict or type(v) is list:
                    stack.append(v)
        elif type(item) is list:
            for elem in item:
                if type(elem) is str or type(elem) is dict or type(elem) is list:
                    stack.append(elem)


def parse_json_strict(
    raw: bytes | str,
    *,
    max_bytes: int = MAX_RESPONSE_BYTES,
    max_depth: int = MAX_JSON_DEPTH,
    max_nodes: int = MAX_JSON_NODES,
) -> Any:
    if type(raw) is bytes:
        if len(raw) > max_bytes:
            raise _JsonGuardError("JSON payload exceeds maximum size")
        text = raw.decode("utf-8", "strict")
    elif type(raw) is str:
        if len(raw) > max_bytes:
            raise _JsonGuardError("JSON payload exceeds maximum size")
        encoded = raw.encode("utf-8", "strict")
        if len(encoded) > max_bytes:
            raise _JsonGuardError("JSON payload exceeds maximum size")
        text = raw
    else:
        raise TypeError("JSON input must be exact bytes or str")
    _preparse_json_gate(text, max_depth=max_depth, max_nodes=max_nodes)
    parsed = json.loads(
        text,
        object_pairs_hook=_no_dup_keys,
        parse_constant=_reject_constant,
        parse_float=_parse_finite_float,
        parse_int=_parse_bounded_int,
    )
    _reject_lone_surrogates(parsed)
    return parsed


# --------------------------------------------------------------------------- MCP HTTP client


def _build_opener() -> urllib.request.OpenerDirector:
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return urllib.request.build_opener(
        _NoRedirectHandler(),
        urllib.request.HTTPSHandler(context=ctx),
    )


def _set_remaining_socket_timeout(resp: Any, remaining: float) -> None:
    fp = getattr(resp, "fp", None)
    raw = getattr(fp, "raw", None)
    sock = getattr(raw, "_sock", None)
    if sock is not None and hasattr(sock, "settimeout"):
        sock.settimeout(max(0.01, remaining))


def _read_bounded_utf8(
    resp: Any,
    *,
    max_bytes: int = MAX_RESPONSE_BYTES,
    deadline: float | None = None,
) -> str:
    headers = getattr(resp, "headers", None)
    if headers is not None and hasattr(headers, "get"):
        cl_raw = headers.get("Content-Length")
        if type(cl_raw) is str and cl_raw.strip():
            cl_str = cl_raw.strip()
            if cl_str.isascii() and cl_str.isdigit() and int(cl_str, 10) > max_bytes:
                raise ValueError("response exceeds maximum allowed size")
    chunks: list[bytes] = []
    total = 0
    while True:
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("response exceeded total deadline")
            _set_remaining_socket_timeout(resp, remaining)
        to_read = min(READ_CHUNK_BYTES, max_bytes + 1 - total)
        chunk = resp.read(to_read)
        if not chunk:
            break
        if type(chunk) is not bytes:
            raise ValueError("response stream returned non-bytes chunk")
        total += len(chunk)
        if total > max_bytes:
            raise ValueError("response exceeds maximum allowed size")
        chunks.append(chunk)
    return b"".join(chunks).decode("utf-8", "strict")


def _parse_mcp_response(
    raw_text: str, content_type: str, expected_id: int
) -> dict[str, Any]:
    media_type = content_type.split(";", 1)[0].strip().lower()
    is_sse = media_type == "text/event-stream"
    if not is_sse and not media_type:
        stripped = raw_text.lstrip("\ufeff \t\r\n")
        if stripped.startswith(("data:", "event:", "id:", "retry:", ":")):
            is_sse = True
    if not is_sse:
        parsed = parse_json_strict(raw_text)
        if type(parsed) is not dict:
            raise ValueError("JSON-RPC response must be an object")
        return parsed

    text = raw_text.removeprefix("\ufeff")
    lines = _SSE_SPLIT_RE.split(text)
    data_lines: list[str] = []
    matched: dict[str, Any] | None = None
    null_error: dict[str, Any] | None = None

    def _flush_event() -> None:
        nonlocal matched, null_error
        if not data_lines:
            return
        payload = "\n".join(data_lines)
        data_lines.clear()
        obj = parse_json_strict(payload)
        if type(obj) is not dict:
            return
        if "method" in obj and "id" not in obj:
            return
        rid = obj.get("id")
        if type(rid) is int and rid == expected_id:
            matched = obj
        elif rid is None and "error" in obj and null_error is None:
            null_error = obj

    for line in lines:
        if line == "":
            _flush_event()
            continue
        if line.startswith(":"):
            continue
        if line.startswith("data:"):
            data_lines.append(line[6:] if line.startswith("data: ") else line[5:])
    _flush_event()

    if matched is not None:
        return matched
    if null_error is not None:
        return null_error
    raise ValueError("no matching JSON-RPC response in SSE stream")


def mcp(
    method: str, params: dict[str, Any] | None = None, rid: int = 1
) -> dict[str, Any]:
    if type(method) is not str or method not in ALLOWED_METHODS:
        raise ValueError("disallowed MCP method")
    if type(rid) is not int or rid < 1:
        raise ValueError("MCP request id must be a positive int")
    endpoint = validate_endpoint_url(URL)
    api_key = validate_api_key(os.environ["GREPTILE_API_KEY"])
    body = {
        "jsonrpc": "2.0",
        "id": rid,
        "method": method,
        "params": params if params is not None else {},
    }
    payload = json.dumps(body, ensure_ascii=True).encode("utf-8")
    req = urllib.request.Request(
        endpoint,
        data=payload,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "Authorization": f"Bearer {api_key}",
        },
    )
    deadline = time.monotonic() + REQUEST_TIMEOUT_SECONDS
    opener = _build_opener()
    try:
        with opener.open(req, timeout=REQUEST_TIMEOUT_SECONDS) as resp:
            raw_text = _read_bounded_utf8(
                resp, max_bytes=MAX_RESPONSE_BYTES, deadline=deadline
            )
            headers = getattr(resp, "headers", None)
            content_type = (
                headers.get("Content-Type", "")
                if headers is not None and hasattr(headers, "get")
                else ""
            )
            if type(content_type) is not str:
                content_type = ""
    except urllib.error.HTTPError as exc:
        code = exc.code
        reason = exc.reason
        with contextlib.suppress(OSError):
            exc.close()
        detail = sanitize_diag(f"HTTP {code}: {reason}", limit=200, secret=api_key)
        raise RuntimeError(detail) from None
    except (TimeoutError, socket.timeout):
        raise TimeoutError("Greptile MCP request timed out") from None

    res = _parse_mcp_response(raw_text, content_type, rid)
    res_id = res.get("id")
    if res_id is not None and (type(res_id) is not int or res_id != rid):
        raise ValueError("JSON-RPC response id mismatch")
    if "error" in res:
        err = res["error"]
        msg = err.get("message", "error") if type(err) is dict else "error"
        raise RuntimeError(sanitize_diag(msg, limit=200, secret=api_key))
    result = res.get("result")
    if result is None:
        result = {}
    if type(result) is not dict:
        raise ValueError("JSON-RPC result must be an object")
    content = result.get("content")
    if content is None:
        content = []
    if type(content) is not list:
        raise ValueError("JSON-RPC content must be a list")
    parts: list[str] = []
    for item in content:
        if type(item) is dict:
            item_text = item.get("text", "")
            if type(item_text) is str:
                parts.append(item_text)
    txt = "".join(parts)
    if result.get("isError"):
        raise RuntimeError(sanitize_diag(txt, limit=200, secret=api_key))
    if method == "initialize" and not txt:
        # Normal MCP initialize results ({protocolVersion, capabilities,
        # serverInfo}) carry no tool `content`; tool-call payloads below keep
        # the strict (non-empty) JSON guard.
        return result
    try:
        return parse_json_strict(txt)
    except _JsonGuardError:
        raise
    except ValueError:
        return {"text": txt}


def tool(name: str, args: dict[str, Any]) -> Any:
    if type(name) is not str or name not in ALLOWED_TOOLS:
        raise ValueError("disallowed MCP tool")
    return mcp("tools/call", {"name": name, "arguments": args}, rid=2)


def main() -> None:
    if "HOME" in os.environ:
        validate_home(os.environ["HOME"])
    if len(sys.argv) < 3 or len(sys.argv) > 5:
        raise ValueError("usage: greptile-gate.py CMD PR [REPO DEFAULT_BRANCH]")
    cmd = validate_text(sys.argv[1], "CMD", max_len=32, allow_empty=False)
    if cmd not in ("trigger", "status"):
        raise SystemExit(f"unknown command {sanitize_diag(cmd, limit=32)}")
    pr = validate_pr(sys.argv[2])
    repo = validate_repo(sys.argv[3]) if len(sys.argv) > 3 else "djbclark/djbclark-ade"
    branch = validate_branch(sys.argv[4]) if len(sys.argv) > 4 else "master"

    secret = os.environ.get("GREPTILE_API_KEY")
    api_key = secret if type(secret) is str else None

    mcp(
        "initialize",
        {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "lander3-greptile-gate", "version": "1"},
        },
    )
    target: dict[str, Any] = {
        "name": repo,
        "remote": "github",
        "defaultBranch": branch,
        "prNumber": pr,
    }
    if cmd == "trigger":
        tool("trigger_code_review", target)
        print(json.dumps({"ok": True}))
        return

    r = tool("list_code_reviews", {**target, "limit": 5})
    items = r.get("codeReviews", []) if type(r) is dict else []
    if type(items) is not list or not items:
        print(json.dumps({"status": "NONE"}))
        return
    x = items[0]
    if type(x) is not dict:
        raise ValueError("malformed code review entry")
    raw_status = x.get("status")
    status_val = (
        sanitize_diag(raw_status, limit=64, secret=api_key)
        if type(raw_status) is str
        else None
    )
    raw_created = x.get("createdAt")
    created_val = (
        sanitize_diag(raw_created, limit=64, secret=api_key)
        if type(raw_created) is str
        else None
    )
    out: dict[str, Any] = {
        "status": status_val,
        "id": validate_review_id(x.get("id")),
        "created": created_val,
        "score": None,
    }
    if out["status"] == "COMPLETED" and out["id"]:
        detail_resp = tool("get_code_review", {"codeReviewId": out["id"]})
        cr = detail_resp.get("codeReview") if type(detail_resp) is dict else None
        body = cr.get("body") if type(cr) is dict else ""
        if type(body) is not str:
            body = ""
        m = _SCORE_RE.search(body)
        out["score"] = int(m.group(1)) if m else None
    print(json.dumps(out))


if __name__ == "__main__":
    try:
        main()
    except Exception as e:  # noqa: BLE001
        # one JSON line either way; secrets/ANSI/controls are scrubbed
        try:
            raw_detail = str(e)
        except Exception:  # noqa: BLE001
            raw_detail = ""
        raw_secret = os.environ.get("GREPTILE_API_KEY")
        detail = sanitize_diag(
            raw_detail,
            limit=200,
            secret=raw_secret if type(raw_secret) is str else None,
        )
        print(json.dumps({"error": type(e).__name__, "detail": detail}))
        sys.exit(1)
