"""Reformat bare ``[E0927]`` citation markers into Markdown footnotes.

Preserves exact CLI invocation and output format documented in
``skills/report/SKILL.md`` while enforcing safe bounded I/O, symlink and
regular-file checks, strict UTF-8 decoding, atomic writes, linear-time
regexes, input/environment validation, and diagnostic redaction.
"""

from __future__ import annotations

import errno
import ipaddress
import json
import math
import os
import re
import secrets
import stat
import sys
import unicodedata
from collections.abc import Callable, Sequence
from urllib.parse import unquote

MAX_PATH_LEN = 4096
MAX_REPORT_BYTES = 16 * 1024 * 1024
MAX_OUTPUT_BYTES = 32 * 1024 * 1024
MAX_EVIDENCE_BYTES = 64 * 1024 * 1024
MAX_EVIDENCE_LINE_BYTES = 1 * 1024 * 1024
MAX_EVIDENCE_LINES = 100_000
MAX_JSON_DEPTH = 64
MAX_JSON_NODES = 100_000
MAX_INT_DIGITS = 4300
MAX_ERROR_SCAN_CHARS = 65_536
MAX_DIAGNOSTIC_LEN = 1024
MAX_SCHEME_LEN = 64
MAX_HOSTNAME_LEN = 253
MAX_HOST_PORT_LEN = 261
MAX_UNQUOTE_PASSES = 8
_PEM_SCAN_LIMIT = 128
_READ_CHUNK_BYTES = 65_536
_TEMP_CREATE_ATTEMPTS = 16
_DIR_SYNC_IGNORED_ERRNOS = frozenset(
    code
    for code in (errno.EINVAL, getattr(errno, "ENOTSUP", None), getattr(errno, "EOPNOTSUPP", None))
    if code is not None
)

_DROP_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_SCHEME_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+.-")
_ALPHA_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")
_URL_STOP_CHARS = frozenset(" \t\r\n\"'`<>")
_TOKEN_SPLIT_RE = re.compile(r"([\s\"'<>`{}|^]+)")
_EVIDENCE_HEADING_RE = re.compile(r"^## (?:\d+\.[ \t]*)?Evidence table\n", re.MULTILINE | re.ASCII)
_CITATION_MARKER_RE = re.compile(r"\[(E\d{4,})\]", re.ASCII)
_JSON_PRESCAN_RE = re.compile(r'\\.|"|[\[\]{}]|[^\s\[\]{}:,"\\]+', re.DOTALL)
_HAS_ANSI_RE = re.compile(r"[\x1b\x80-\x9f]")
_HOST_LABEL_RE = re.compile(r"\A[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z")
_PORT_RE = re.compile(r"\A[1-9][0-9]{0,4}\Z")
_AUTH_KV_START_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])([A-Za-z][A-Za-z0-9_.-]*)(\\?['\"])?[ \t]*([:=])[ \t]*(\\?['\"])?"
)
_STANDALONE_SCHEME_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])(bearer|basic|digest|hawk|aws4-hmac-sha256)([ \t]+)"
)
_HEADER_NAME_RE = re.compile(r"[A-Za-z][A-Za-z0-9_-]*['\"]?[ \t]*:(?:[ \t'\"]|$)")
_AUTH_PARAM_KEY_RE = re.compile(r"[A-Za-z][A-Za-z0-9_.-]*[ \t]*=")
_BARE_FRAG_RE = re.compile(r"#([A-Za-z0-9_.%-]+)=[^\s\"'<>`{}|^]*")
_BARE_FRAG_PROMOTED_RE = re.compile(r"#([A-Za-z0-9_.%-]+)=[\s\S]*")
_MATRIX_PARAM_RE = re.compile(r";([A-Za-z0-9_.%-]+)=([^;/?#\s\"'<>`{}|^]*)")
_QUERY_KV_RE = re.compile(r"([?&;])([A-Za-z0-9_.%-]+)=([^&#;\s\"'<>`{}|^]*)")
_JWT_RE = re.compile(
    r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*"
)
_KNOWN_SECRET_RE = re.compile(
    r"(?<![A-Za-z0-9_-])"
    r"(?:(?:A[KS]IA|ABIA|ACCA)[0-9A-Z]{16}(?![A-Za-z0-9])"
    r"|gh[pousr]_[A-Za-z0-9_]{20,}"
    r"|github_p[a]t_[A-Za-z0-9_]{20,}"
    r"|sk-[A-Za-z0-9_-]{20,}"
    r"|xox[abprs]-[A-Za-z0-9-]{10,}"
    r"|AIz[a][0-9A-Za-z_-]{30,})"
)
_SLACK_WEBHOOK_RE = re.compile(
    r"(?i)(https?://hooks\.slack\.com/ser[v]ices/)[^\s\"'<>`{}|^)]+"
)
_KNOWN_SECRET_HINTS = (
    "AK" + "IA",
    "AS" + "IA",
    "AB" + "IA",
    "AC" + "CA",
    "gh",
    "github_" + "pat_",
    "sk-",
    "xox",
    "AI" + "za",
)
_SLACK_WEBHOOK_MARKER = "hooks." + "slack.com/ser" + "vices/"
_KEY_SEP_RE = re.compile(r"[_.-]+")

_PEM_BEGIN = "-----" + "BEGIN "
_PEM_END = "-----" + "END "
_PEM_DASHES = "-----"
_IPV6_CHARS = frozenset("0123456789abcdefABCDEF:.")

_EXACT_AUTH_HEADERS = frozenset(
    {
        "authorization",
        "proxyauthorization",
        "wwwauthenticate",
        "proxyauthenticate",
        "cookie",
        "setcookie",
    }
)
_AUTH_SCHEME_WORDS = frozenset(
    {
        "bearer",
        "basic",
        "digest",
        "hawk",
        "token",
        "apikey",
        "oauth",
        "aws4-hmac-sha256",
    }
)
_CUSTOM_AUTH_HEADER_PARTS = (
    "auth",
    "token",
    "key",
    "secret",
    "sig",
    "session",
    "cred",
    "cookie",
    "passwd",
    "password",
)
_SECRET_PARAM_NAMES = frozenset(
    {
        "accesstoken",
        "accesskey",
        "accesskeyid",
        "apikey",
        "appkey",
        "applicationkey",
        "applicationsecret",
        "appsecret",
        "auth",
        "authorization",
        "authkey",
        "authtoken",
        "awsaccesskeyid",
        "awssecretaccesskey",
        "awssessiontoken",
        "bearer",
        "clientsecret",
        "code",
        "consumerkey",
        "cookie",
        "credential",
        "credentials",
        "csrftoken",
        "idtoken",
        "jsessionid",
        "jwt",
        "key",
        "oauthconsumerkey",
        "oauthsignature",
        "oauthtoken",
        "oauthverifier",
        "pass",
        "passwd",
        "password",
        "pat",
        "phpsessid",
        "privatekey",
        "privatetoken",
        "proxyauthorization",
        "pwd",
        "refreshtoken",
        "sas",
        "secret",
        "secretkey",
        "sess",
        "sessid",
        "session",
        "sessionid",
        "setcookie",
        "sid",
        "sig",
        "signature",
        "tok",
        "token",
        "xamzcredential",
        "xamzsecuritytoken",
        "xamzsignature",
        "xapikey",
        "xauthtoken",
        "xgoogcredential",
        "xgoogsignature",
        "xsrftoken",
    }
)
_SECRET_PARAM_SUFFIXES = (
    "apikey",
    "authkey",
    "authtoken",
    "jsessionid",
    "passwd",
    "password",
    "privatekey",
    "secret",
    "sessionid",
    "signature",
    "token",
)


def _safe_close(fd: int) -> None:
    try:
        os.close(fd)
    except OSError:
        pass


def _is_control_or_unsafe_char(ch: str) -> bool:
    code = ord(ch)
    if code == 0 or code < 0x20 or 0x7F <= code <= 0x9F or 0xD800 <= code <= 0xDFFF:
        return True
    return unicodedata.category(ch) in _DROP_CATEGORIES


def _has_control_or_unsafe_char(text: str) -> bool:
    return any(_is_control_or_unsafe_char(ch) for ch in text)


def _strip_ansi_and_controls(text: str, *, allow_newlines: bool = False) -> str:
    """Single-pass O(N) ANSI escape and control-character scrubber."""
    if text.isascii() and text.isprintable():
        return text
    has_ansi = _HAS_ANSI_RE.search(text) is not None
    if not has_ansi:
        out_fast: list[str] = []
        for ch in text:
            code = ord(ch)
            if code == 0x0A:
                out_fast.append("\n" if allow_newlines else " ")
            elif code in (0x0D, 0x09, 0x2028, 0x2029):
                out_fast.append(" ")
            elif _is_control_or_unsafe_char(ch):
                continue
            else:
                out_fast.append(ch)
        return "".join(out_fast)

    n = len(text)
    out: list[str] = []
    i = 0
    while i < n:
        ch = text[i]
        code = ord(ch)
        if code == 0x1B:
            i += 1
            if i >= n:
                break
            nxt = ord(text[i])
            if nxt == 0x5B:  # CSI: ESC [
                i += 1
                while i < n and 0x30 <= ord(text[i]) <= 0x3F:
                    i += 1
                while i < n and 0x20 <= ord(text[i]) <= 0x2F:
                    i += 1
                if i < n and 0x40 <= ord(text[i]) <= 0x7E:
                    i += 1
            elif nxt == 0x5D:  # OSC: ESC ]
                i += 1
                while i < n:
                    sc = ord(text[i])
                    if sc in (0x07, 0x9C):
                        i += 1
                        break
                    if sc == 0x1B and i + 1 < n and text[i + 1] == "\\":
                        i += 2
                        break
                    i += 1
            elif nxt in (0x50, 0x58, 0x5E, 0x5F):  # DCS, SOS, PM, APC
                i += 1
                while i < n:
                    sc = ord(text[i])
                    if sc == 0x9C:
                        i += 1
                        break
                    if sc == 0x1B and i + 1 < n and text[i + 1] == "\\":
                        i += 2
                        break
                    i += 1
            elif 0x20 <= nxt <= 0x2E:  # nF intermediate (stop before '/' 0x2F)
                i += 1
                while i < n and 0x20 <= ord(text[i]) <= 0x2E:
                    i += 1
                if i < n and 0x30 <= ord(text[i]) <= 0x7E:
                    i += 1
            elif 0x30 <= nxt <= 0x7E:
                i += 1
            continue
        if 0x80 <= code <= 0x9F:
            if code == 0x9B:  # C1 CSI
                i += 1
                while i < n and 0x30 <= ord(text[i]) <= 0x3F:
                    i += 1
                while i < n and 0x20 <= ord(text[i]) <= 0x2F:
                    i += 1
                if i < n and 0x40 <= ord(text[i]) <= 0x7E:
                    i += 1
            elif code == 0x9D:  # C1 OSC
                i += 1
                while i < n:
                    sc = ord(text[i])
                    if sc in (0x07, 0x9C):
                        i += 1
                        break
                    if sc == 0x1B and i + 1 < n and text[i + 1] == "\\":
                        i += 2
                        break
                    i += 1
            elif code in (0x90, 0x98, 0x9E, 0x9F):  # C1 DCS, SOS, PM, APC
                i += 1
                while i < n:
                    sc = ord(text[i])
                    if sc == 0x9C:
                        i += 1
                        break
                    if sc == 0x1B and i + 1 < n and text[i + 1] == "\\":
                        i += 2
                        break
                    i += 1
            else:
                i += 1
            continue
        if code == 0x0A:
            out.append("\n" if allow_newlines else " ")
        elif code in (0x0D, 0x09, 0x2028, 0x2029):
            out.append(" ")
        elif _is_control_or_unsafe_char(ch):
            pass
        else:
            out.append(ch)
        i += 1
    return "".join(out)


def _find_scheme_start(text: str, sep_idx: int, floor: int) -> int | None:
    start = sep_idx
    bound = max(floor, sep_idx - MAX_SCHEME_LEN)
    while start > bound and text[start - 1] in _SCHEME_CHARS:
        start -= 1
    while start < sep_idx and text[start] not in _ALPHA_CHARS:
        start += 1
    if start >= sep_idx:
        return None
    return start


def _truncate_for_scan(text: str, limit: int = MAX_ERROR_SCAN_CHARS) -> str:
    if len(text) <= limit:
        return text
    cut = limit
    if not text[cut - 1].isspace() and not text[cut].isspace():
        tok_start = cut - 1
        while tok_start > 0 and not text[tok_start - 1].isspace():
            tok_start -= 1
        first_sep = text.find("://", tok_start, cut)
        if first_sep != -1:
            scheme_start = _find_scheme_start(text, first_sep, tok_start)
            if scheme_start is not None:
                return f"{text[:first_sep + 3]}[REDACTED]"
            return text[:tok_start]
        eq_dbl = text.find("=//", tok_start, cut)
        if eq_dbl != -1:
            return f"{text[:eq_dbl + 3]}[REDACTED]"
    return text[:cut]


def _redact_pem_blocks(text: str) -> str:
    """O(N) PEM scanner with header lookahead capped at 128 chars."""
    if _PEM_BEGIN not in text:
        return text
    n = len(text)
    out: list[str] = []
    pos = 0
    while pos < n:
        start = text.find(_PEM_BEGIN, pos)
        if start == -1:
            out.append(text[pos:])
            break
        out.append(text[pos:start])
        label_start = start + len(_PEM_BEGIN)
        hdr_limit = min(n, start + _PEM_SCAN_LIMIT)
        hdr_end = text.find(_PEM_DASHES, label_start, hdr_limit)
        if hdr_end == -1:
            out.append(_PEM_BEGIN)
            pos = label_start
            continue
        label = text[label_start:hdr_end]
        if not label or not all(
            ("A" <= ch <= "Z") or ("0" <= ch <= "9") or ch in " -_" for ch in label
        ):
            out.append(_PEM_BEGIN)
            pos = label_start
            continue
        end_marker = f"{_PEM_END}{label}{_PEM_DASHES}"
        end_idx = text.find(end_marker, hdr_end + len(_PEM_DASHES))
        out.append("[REDACTED_PEM]")
        if end_idx == -1:
            pos = n
            break
        pos = end_idx + len(end_marker)
    return "".join(out)


def _bounded_unquote_replace(text: str, max_passes: int = MAX_UNQUOTE_PASSES) -> str:
    cur = text
    for _ in range(max_passes):
        nxt = unquote(cur, encoding="utf-8", errors="replace")
        if nxt == cur:
            break
        cur = nxt
    return cur


def _normalize_key(raw_key: str) -> str:
    key = raw_key.strip()
    if "%" in key:
        key = _bounded_unquote_replace(key)
    return _KEY_SEP_RE.sub("", key.lower())


def _is_secret_key(raw_key: str) -> bool:
    norm = _normalize_key(raw_key)
    if not norm:
        return False
    return norm in _SECRET_PARAM_NAMES or norm.endswith(_SECRET_PARAM_SUFFIXES)


def _is_auth_header_name(raw_key: str) -> bool:
    norm = _normalize_key(raw_key)
    if not norm:
        return False
    if norm in _EXACT_AUTH_HEADERS:
        return True
    return bool(norm.startswith("x") and any(part in norm for part in _CUSTOM_AUTH_HEADER_PARTS))


def _skip_hws(text: str, i: int, n: int) -> int:
    while i < n and text[i] in (" ", "\t"):
        i += 1
    return i


def _consume_quoted(text: str, start: int, quote_ch: str, n: int) -> int:
    i = start + 1
    while i < n:
        ch = text[i]
        if ch in ("\r", "\n"):
            return i
        if ch == "\\":
            i += 2 if i + 1 < n and text[i + 1] not in ("\r", "\n") else 1
            continue
        if ch == quote_ch:
            return i + 1
        i += 1
    return n


def _consume_json_esc_quoted(text: str, start: int, quote_ch: str, n: int) -> int:
    """Consume a JSON-escaped quoted string beginning with ``\\"`` or ``\\'``."""
    i = start + 2
    while i < n:
        ch = text[i]
        if ch in ("\r", "\n"):
            return i
        if ch == "\\" and i + 1 < n:
            nxt = text[i + 1]
            if nxt in ("\r", "\n"):
                return i
            if nxt == quote_ch:
                return i + 2
            if (
                nxt == "\\"
                and i + 3 < n
                and text[i + 2] == "\\"
                and text[i + 3] == quote_ch
            ):
                i += 4
                continue
            i += 2
            continue
        i += 1
    return n


def _consume_unquoted_token_with_smug_quotes(
    text: str, i: int, n: int, stop_chars: str
) -> int:
    while i < n:
        ch = text[i]
        if ch in stop_chars:
            return i
        if ch in ('"', "'"):
            # Preserve closing JSON quote when followed by delimiter or EOF;
            # consume smuggled mid-token quotes so trailing secret chars cannot leak.
            if i + 1 >= n or text[i + 1] in " \t\r\n,;}]>":
                return i
            i += 1
            continue
        if ch == "\\" and i + 1 < n and text[i + 1] in ('"', "'"):
            if i + 2 >= n or text[i + 2] in " \t\r\n,;}]>":
                return i
            i += 2
            continue
        i += 1
    return n


def _consume_value_atom(text: str, i: int, n: int, stop_chars: str) -> int:
    i = _skip_hws(text, i, n)
    if i >= n or text[i] in ("\r", "\n"):
        return i
    if text[i] == "\\" and i + 1 < n and text[i + 1] in ('"', "'"):
        end_q = _consume_json_esc_quoted(text, i, text[i + 1], n)
        if end_q < n and text[end_q] not in " \t\r\n,;)}]>":
            return _consume_unquoted_token_with_smug_quotes(text, end_q, n, stop_chars)
        return end_q
    if text[i] in ('"', "'"):
        end_q = _consume_quoted(text, i, text[i], n)
        if end_q < n and text[end_q] not in " \t\r\n,;)}]>":
            return _consume_unquoted_token_with_smug_quotes(text, end_q, n, stop_chars)
        return end_q
    return _consume_unquoted_token_with_smug_quotes(text, i, n, stop_chars)


def _consume_auth_value(
    text: str, i: int, n: int, open_q: str, *, is_cookie: bool
) -> tuple[int, str]:
    """Consume an auth/cookie header value and return ``(end_idx, closing_quote)``."""
    if open_q:
        quote_ch = open_q[-1]
        if len(open_q) == 2:
            end_q = _consume_json_esc_quoted(text, i - 2, quote_ch, n)
            has_close = end_q >= i + 2 and text[end_q - 2 : end_q] == open_q
        else:
            end_q = _consume_quoted(text, i - 1, quote_ch, n)
            has_close = end_q > i and text[end_q - 1] == quote_ch
        if end_q < n and text[end_q] not in " \t\r\n,;)}]>":
            end_q = _consume_unquoted_token_with_smug_quotes(text, end_q, n, " \t\r\n,;<>")
            return end_q, ""
        # Handle quoted scheme followed by quoted/unquoted credential:
        # e.g. Authorization: "Bearer" "secret_tok"
        if has_close:
            inner = text[i : end_q - len(open_q)].strip().lower()
            if inner in _AUTH_SCHEME_WORDS:
                j = _skip_hws(text, end_q, n)
                if (
                    j > end_q
                    and j < n
                    and text[j] not in ("\r", "\n", ",", ";", "}", "]")
                    and _HEADER_NAME_RE.match(text, j) is None
                ):
                    end_more = _consume_auth_params_tail(text, j, n)
                    return end_more, ""
        return end_q, open_q if has_close else ""

    if i >= n or text[i] in ("\r", "\n"):
        return i, ""

    if is_cookie:
        end_c = i
        while end_c < n and text[end_c] not in "\r\n":
            if text[end_c] in ('"', "'") and (
                end_c + 1 >= n or text[end_c + 1] in "\r\n,}]>"
            ):
                break
            if (
                text[end_c] == "\\"
                and end_c + 1 < n
                and text[end_c + 1] in ('"', "'")
                and (end_c + 2 >= n or text[end_c + 2] in "\r\n,}]>")
            ):
                break
            end_c += 1
        return end_c, ""

    return _consume_auth_params_tail(text, i, n), ""


def _consume_auth_params_tail(text: str, i: int, n: int) -> int:
    start = i
    pm = _AUTH_PARAM_KEY_RE.match(text, i)
    if pm is not None:
        i = _consume_value_atom(text, pm.end(), n, " \t\r\n,;<>{}")
    else:
        i = _consume_value_atom(text, i, n, " \t\r\n,;<>{}")
    if i == start:
        return i
    j = _skip_hws(text, i, n)
    if (
        j > i
        and j < n
        and text[j] not in ("\r", "\n", ",", ";", "}", "]")
        and _AUTH_KV_START_RE.match(text, j) is None
        and _HEADER_NAME_RE.match(text, j) is None
    ):
        pm2 = _AUTH_PARAM_KEY_RE.match(text, j)
        if pm2 is not None:
            i = _consume_value_atom(text, pm2.end(), n, " \t\r\n,;<>{}")
        else:
            k = _consume_value_atom(text, j, n, " \t\r\n,;<>{}")
            if k > j:
                i = k
    while i < n:
        j = _skip_hws(text, i, n)
        if j < n and text[j] in (",", ";"):
            j = _skip_hws(text, j + 1, n)
        elif j == i:
            break
        if j >= n or text[j] in ("\r", "\n", "}", "]"):
            break
        if _HEADER_NAME_RE.match(text, j) is not None:
            break
        pm = _AUTH_PARAM_KEY_RE.match(text, j)
        if pm is None:
            break
        next_i = _consume_value_atom(text, pm.end(), n, " \t\r\n,;<>{}")
        if next_i <= i:
            break
        i = next_i
    return i


def _redact_auth_and_kv(text: str) -> str:
    if ":" not in text and "=" not in text:
        return text
    n = len(text)
    out: list[str] = []
    pos = 0
    while pos < n:
        m = _AUTH_KV_START_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        name = m.group(1)
        sep = m.group(3)
        open_q = m.group(4) or ""
        is_auth_hdr = _is_auth_header_name(name)
        is_secret = is_auth_hdr or _is_secret_key(name)
        if not is_secret:
            out.append(text[pos : m.end()])
            pos = m.end()
            continue
        out.append(text[pos : m.end()])
        i = m.end()
        norm = _normalize_key(name)
        if is_auth_hdr and (
            sep == ":" or norm in ("authorization", "proxyauthorization")
        ):
            end_i, close_q = _consume_auth_value(
                text, i, n, open_q, is_cookie=norm in ("cookie", "setcookie")
            )
            if end_i == i and not open_q:
                pos = i
                continue
            out.append("[REDACTED]")
            if close_q:
                out.append(close_q)
            pos = end_i
            continue

        if open_q:
            quote_ch = open_q[-1]
            if len(open_q) == 2:
                end_q = _consume_json_esc_quoted(text, i - 2, quote_ch, n)
                has_close = end_q >= i + 2 and text[end_q - 2 : end_q] == open_q
            else:
                end_q = _consume_quoted(text, i - 1, quote_ch, n)
                has_close = end_q > i and text[end_q - 1] == quote_ch
            if end_q < n and text[end_q] not in " \t\r\n&;,)}]>":
                end_q = _consume_unquoted_token_with_smug_quotes(
                    text, end_q, n, " \t\r\n&;#,<>{}"
                )
                out.append("[REDACTED]")
                pos = end_q
                continue
            out.append("[REDACTED]")
            if has_close:
                out.append(open_q)
            pos = end_q
            continue

        if i >= n or text[i] in ("\r", "\n"):
            pos = i
            continue
        stop_chars = " \t\r\n&;#,<>{}" if sep == "=" else " \t\r\n,;<>}"
        end_i = _consume_unquoted_token_with_smug_quotes(text, i, n, stop_chars)
        if end_i == i:
            pos = i
            continue
        out.append("[REDACTED]")
        pos = end_i
    return "".join(out)


def _redact_standalone_schemes(text: str) -> str:
    low = text.lower()
    if (
        "bearer" not in low
        and "basic" not in low
        and "digest" not in low
        and "hawk" not in low
        and "aws4-hmac-sha256" not in low
    ):
        return text
    n = len(text)
    out: list[str] = []
    pos = 0
    while pos < n:
        m = _STANDALONE_SCHEME_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        scheme = m.group(1).lower()
        i = m.end()
        if i >= n or text[i] in ("\r", "\n"):
            out.append(text[pos:i])
            pos = i
            continue
        if scheme in ("digest", "hawk", "aws4-hmac-sha256"):
            if _AUTH_PARAM_KEY_RE.match(text, i) is None and text[i] not in ('"', "'", "\\"):
                out.append(text[pos:i])
                pos = i
                continue
            end_i = _consume_auth_params_tail(text, i, n)
        else:
            end_i = _consume_value_atom(text, i, n, " \t\r\n,;<>{}")
        if end_i <= i:
            out.append(text[pos:i])
            pos = i
            continue
        out.append(text[pos:i])
        out.append("[REDACTED]")
        pos = end_i
    return "".join(out)


def _split_valid_host_port(candidate: str) -> tuple[str, bool] | None:
    """Return ``(host, is_qualified)`` for a valid ``host[:port]``, else ``None``."""
    if not candidate or len(candidate) > MAX_HOST_PORT_LEN:
        return None
    if candidate.startswith("["):
        close = candidate.find("]")
        if close == -1:
            return None
        inner = candidate[1:close]
        if ":" not in inner or "%" in inner or not all(c in _IPV6_CHARS for c in inner):
            return None
        try:
            ipaddress.IPv6Address(inner)
        except ValueError:
            return None
        rest = candidate[close + 1 :]
        if rest:
            if not rest.startswith(":"):
                return None
            port_s = rest[1:]
            if _PORT_RE.fullmatch(port_s) is None or int(port_s) > 65535:
                return None
        return inner, True
    host = candidate
    if ":" in candidate:
        host, port_s = candidate.rsplit(":", 1)
        if ":" in host or _PORT_RE.fullmatch(port_s) is None or int(port_s) > 65535:
            return None
    if (
        not host
        or len(host) > MAX_HOSTNAME_LEN
        or host.startswith(".")
        or host.endswith(".")
        or ".." in host
    ):
        return None
    labels = host.split(".")
    if not all(_HOST_LABEL_RE.fullmatch(lbl) is not None for lbl in labels):
        return None
    return host, len(labels) > 1 or host.lower() == "localhost"


def _is_qualified_host(host_port: str) -> bool:
    parsed = _split_valid_host_port(host_port)
    return parsed is not None and parsed[1]


def _has_matrix_secret(text: str) -> bool:
    if ";" not in text or "=" not in text:
        return False
    return any(_is_secret_key(m.group(1)) for m in _MATRIX_PARAM_RE.finditer(text))


def _redact_matrix_secrets(text: str) -> str:
    if ";" not in text or "=" not in text:
        return text
    return _MATRIX_PARAM_RE.sub(
        lambda m: f";{m.group(1)}=[REDACTED]" if _is_secret_key(m.group(1)) else m.group(0),
        text,
    )


def _has_bare_secret_query(text: str) -> bool:
    if "?" not in text or "=" not in text:
        return False
    q_start = text.find("?")
    return any(_is_secret_key(m.group(2)) for m in _QUERY_KV_RE.finditer(text, q_start))


def _redact_bare_query_secrets(text: str) -> str:
    if "?" not in text or "=" not in text:
        return text
    q_start = text.find("?")
    prefix = text[:q_start]
    q_and_rest = text[q_start:]
    f_idx = q_and_rest.find("#")
    if f_idx != -1:
        q_part = q_and_rest[:f_idx]
        f_part = q_and_rest[f_idx:]
    else:
        q_part = q_and_rest
        f_part = ""
    q_part = _QUERY_KV_RE.sub(
        lambda m: f"{m.group(1)}{m.group(2)}=[REDACTED]"
        if _is_secret_key(m.group(2))
        else m.group(0),
        q_part,
    )
    return prefix + q_part + f_part


def _find_credential_at(before_qf: str, slash_idx: int) -> int:
    start = slash_idx + 1 if slash_idx >= 0 else 0
    best_qualified = -1
    search_pos = 0
    n = len(before_qf)
    while True:
        at_idx = before_qf.find("@", search_pos)
        if at_idx == -1:
            break
        search_pos = at_idx + 1
        seg_start = at_idx + 1
        limit = min(n, seg_start + MAX_HOST_PORT_LEN + 1)
        next_at = before_qf.find("@", seg_start, limit)
        next_slash = before_qf.find("/", seg_start, limit)
        if next_at != -1 and (next_slash == -1 or next_at < next_slash):
            continue
        if next_slash != -1:
            seg_end = next_slash
        elif n - seg_start <= MAX_HOST_PORT_LEN:
            seg_end = n
        else:
            continue
        candidate = before_qf[seg_start:seg_end].rstrip(",;)`")
        if _is_qualified_host(candidate):
            best_qualified = at_idx
    if best_qualified != -1:
        after_best = before_qf.find("@", best_qualified + 1)
        if after_best == -1 or (
            slash_idx >= 0
            and after_best > slash_idx
            and before_qf[after_best - 1] == "/"
        ):
            return best_qualified
    if slash_idx >= 0:
        at_path_idx = before_qf.find("/@", slash_idx)
        if at_path_idx != -1:
            cand_at = before_qf.rfind("@", start, at_path_idx)
            if cand_at != -1:
                return cand_at
            cand_auth = before_qf.rfind("@", 0, slash_idx)
            if cand_auth != -1:
                return cand_auth
    return before_qf.rfind("@")


def _analyze_url_authority(before_qf: str) -> str:
    if "@" not in before_qf:
        return before_qf
    slash_idx = before_qf.find("/")
    if slash_idx == -1:
        return "[REDACTED]@" + before_qf[before_qf.rfind("@") + 1 :]
    auth_part = before_qf[:slash_idx]
    path_part = before_qf[slash_idx:]
    if "@" in auth_part:
        last_at_in_auth = auth_part.rfind("@")
        host_after_auth = auth_part[last_at_in_auth + 1 :]
        if "@" not in path_part:
            return "[REDACTED]@" + before_qf[last_at_in_auth + 1 :]
        if path_part.startswith("/@") and _is_qualified_host(host_after_auth):
            limit = min(len(path_part), 2 + MAX_HOST_PORT_LEN + 1)
            next_slash = path_part.find("/", 2, limit)
            if next_slash == -1:
                if len(path_part) - 2 <= MAX_HOST_PORT_LEN:
                    next_slash = len(path_part)
                else:
                    return "[REDACTED]@" + before_qf[last_at_in_auth + 1 :]
            first_path_after_at = path_part[2:next_slash].rstrip(",;)`")
            if not _is_qualified_host(first_path_after_at):
                return "[REDACTED]@" + before_qf[last_at_in_auth + 1 :]
        at_idx = _find_credential_at(before_qf, slash_idx)
        return "[REDACTED]@" + before_qf[at_idx + 1 :]

    # No '@' before the first '/'. Keep clean host[:port]/@path intact,
    # but redact slash-containing credentials such as user:pa/ss@host/path
    # or unqualified user/@bare.
    parsed = _split_valid_host_port(auth_part)
    host_qualified = parsed is not None and parsed[1]
    has_port = False
    if parsed is not None:
        if auth_part.startswith("["):
            close = auth_part.find("]")
            has_port = close != -1 and close + 1 < len(auth_part)
        else:
            has_port = ":" in auth_part
    after_at_is_host = False
    if path_part.startswith("/@"):
        limit = min(len(path_part), 2 + MAX_HOST_PORT_LEN + 1)
        next_slash = path_part.find("/", 2, limit)
        if next_slash == -1 and len(path_part) - 2 <= MAX_HOST_PORT_LEN:
            next_slash = len(path_part)
        if next_slash != -1:
            after_at_is_host = _is_qualified_host(path_part[2:next_slash].rstrip(",;)`"))
    if not host_qualified:
        at_idx = _find_credential_at(before_qf, slash_idx)
        return "[REDACTED]@" + before_qf[at_idx + 1 :]
    if has_port and after_at_is_host:
        at_idx = _find_credential_at(before_qf, slash_idx)
        return "[REDACTED]@" + before_qf[at_idx + 1 :]
    return before_qf


def _split_before_qf(body: str) -> tuple[str, str]:
    q_idx = body.find("?")
    f_idx = body.find("#")
    if q_idx == -1 and f_idx == -1:
        return body, ""
    if q_idx == -1:
        return body[:f_idx], body[f_idx:]
    if f_idx == -1:
        return body[:q_idx], body[q_idx:]
    split_idx = min(q_idx, f_idx)
    return body[:split_idx], body[split_idx:]


def _redact_single_url_body(body: str) -> str:
    before_qf, qf = _split_before_qf(body)
    redacted_before = _redact_matrix_secrets(_analyze_url_authority(before_qf))
    if not qf:
        return redacted_before
    if qf.startswith("?"):
        return redacted_before + "?[REDACTED]"
    return redacted_before + "#[REDACTED]"


def _find_url_starts(tok: str) -> list[tuple[int, int]]:
    """Find ``(body_start, prefix_start)`` for ``scheme://`` and ``=//`` URLs."""
    hits: list[tuple[int, int]] = []
    n = len(tok)
    pos = 0
    sep = tok.find("://", 0)
    eq = tok.find("=//", 0)
    while pos < n:
        if sep != -1 and sep < pos:
            sep = tok.find("://", pos)
        if eq != -1 and eq < pos:
            eq = tok.find("=//", pos)
        if sep == -1 and eq == -1:
            break
        if eq != -1 and (sep == -1 or eq < sep):
            hits.append((eq + 1, eq + 3))
            pos = eq + 3
        else:
            scheme_start = _find_scheme_start(tok, sep, 0)
            if scheme_start is not None:
                hits.append((scheme_start, sep + 3))
            pos = sep + 3
    return hits


def _redact_urls_in_token(tok: str) -> str:
    if ":\\/\\/" in tok or "=\\/\\/" in tok:
        tok = tok.replace("\\/", "/")
    hits = _find_url_starts(tok)
    if not hits:
        return tok
    n = len(tok)
    out: list[str] = []
    pos = 0
    last_idx = len(hits) - 1
    for idx, (prefix_start, body_start) in enumerate(hits):
        if prefix_start < pos:
            continue
        out.append(tok[pos:body_start])
        body_end = hits[idx + 1][0] if idx < last_idx else n
        trailing_sep = ""
        if idx < last_idx and body_end > body_start and tok[body_end - 1] in (",", ";"):
            trailing_sep = tok[body_end - 1]
            body = tok[body_start : body_end - 1]
        elif idx == last_idx:
            # Preserve closing ')' when wrapping a Markdown link like [id](url).
            close_paren = 0
            while body_end - close_paren > body_start and tok[body_end - close_paren - 1] == ")":
                close_paren += 1
            if close_paren:
                trailing_sep = tok[body_end - close_paren : body_end]
                body = tok[body_start : body_end - close_paren]
            else:
                body = tok[body_start:body_end]
        else:
            body = tok[body_start:body_end]
        out.append(_redact_single_url_body(body))
        if trailing_sep:
            out.append(trailing_sep)
        pos = body_end
    if pos < n:
        out.append(tok[pos:])
    return "".join(out)


def _redact_bare_at_creds(tok: str) -> str:
    """Redact bare ``user:pass@host`` tokens lacking a URL scheme."""
    if "@" not in tok or ":" not in tok or "://" in tok or "=/" in tok:
        return tok
    at_idx = tok.rfind("@")
    left = tok[:at_idx]
    right = tok[at_idx + 1 :]
    if ":" not in left or not right:
        return tok
    right_host = right.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0].rstrip(",;)]")
    if _is_qualified_host(right_host) or right.startswith("/"):
        return "[REDACTED]@" + right
    return tok


def _has_auth_or_secret_kv(text: str) -> bool:
    if ":" not in text and "=" not in text:
        return False
    for m in _AUTH_KV_START_RE.finditer(text):
        name = m.group(1)
        if _is_auth_header_name(name) or _is_secret_key(name):
            return True
    return False


def _has_standalone_scheme(text: str) -> bool:
    low = text.lower()
    if (
        "bearer" not in low
        and "basic" not in low
        and "digest" not in low
        and "hawk" not in low
        and "aws4-hmac-sha256" not in low
    ):
        return False
    for m in _STANDALONE_SCHEME_RE.finditer(text):
        scheme = m.group(1).lower()
        i = m.end()
        if i >= len(text) or text[i] in ("\r", "\n"):
            continue
        if scheme in ("digest", "hawk", "aws4-hmac-sha256"):
            if _AUTH_PARAM_KEY_RE.match(text, i) is not None or text[i] in ('"', "'", "\\"):
                return True
        else:
            return True
    return False


def _needs_percent_promotion(dec: str) -> bool:
    return (
        "://" in dec
        or "=//" in dec
        or _PEM_BEGIN in dec
        or ("#" in dec and "=" in dec and _BARE_FRAG_RE.search(dec) is not None)
        or (dec.startswith("/") and "?" in dec and "=" in dec)
        or _has_bare_secret_query(dec)
        or _has_matrix_secret(dec)
        or _has_auth_or_secret_kv(dec)
        or _has_standalone_scheme(dec)
        or ("eyJ" in dec and _JWT_RE.search(dec) is not None)
        or _KNOWN_SECRET_RE.search(dec) is not None
    )


def _redact_jwt_and_known_keys(text: str) -> str:
    if "eyJ" in text:
        text = _JWT_RE.sub("[REDACTED_JWT]", text)
    if any(hint in text for hint in _KNOWN_SECRET_HINTS):
        text = _KNOWN_SECRET_RE.sub("[REDACTED]", text)
    if _SLACK_WEBHOOK_MARKER in text.lower():
        text = _SLACK_WEBHOOK_RE.sub(r"\1[REDACTED]", text)
    return text


def _redact_urls_and_tokens(text: str, *, allow_newlines: bool) -> str:
    parts = _TOKEN_SPLIT_RE.split(text)
    for idx in range(0, len(parts), 2):
        tok = parts[idx]
        if not tok:
            continue
        cand = tok
        promoted = False
        if "%" in tok:
            dec = _bounded_unquote_replace(tok)
            if dec != tok and _needs_percent_promotion(dec):
                cand = _strip_ansi_and_controls(dec, allow_newlines=allow_newlines)
                promoted = True
        if promoted:
            cand = _redact_pem_blocks(cand)
            cand = _redact_auth_and_kv(cand)
            cand = _redact_standalone_schemes(cand)
        if "://" in cand or "=//" in cand or ":\\/\\/" in cand or "=\\/\\/" in cand:
            cand = _redact_urls_in_token(cand)
        else:
            cand = _redact_bare_at_creds(cand)
        if "#" in cand and "=" in cand:
            frag_re = _BARE_FRAG_PROMOTED_RE if promoted else _BARE_FRAG_RE
            cand = frag_re.sub(r"#\1=[REDACTED]", cand)
        if cand.startswith("/") and "?" in cand and "=" in cand:
            q_idx = cand.find("?")
            cand = cand[:q_idx] + "?[REDACTED]"
        elif "?" in cand and "=" in cand:
            cand = _redact_bare_query_secrets(cand)
        if ";" in cand and "=" in cand:
            cand = _redact_matrix_secrets(cand)
        if promoted:
            cand = _redact_jwt_and_known_keys(cand)
        parts[idx] = cand
    return "".join(parts)


def _sanitize_diagnostic(
    value: object,
    *,
    max_len: int = MAX_DIAGNOSTIC_LEN,
    allow_newlines: bool = False,
) -> str:
    """Sanitize untrusted error/warning text in strict O(N) time."""
    if value is None:
        return ""
    if type(value) is bytes:
        text = value.decode("utf-8", errors="replace")
    elif type(value) is str:
        text = value
    else:
        text = str(value)
    if not text:
        return ""
    capped = _truncate_for_scan(text, MAX_ERROR_SCAN_CHARS)
    cleaned = _strip_ansi_and_controls(capped, allow_newlines=True)
    cleaned = _redact_pem_blocks(cleaned)
    cleaned = _redact_auth_and_kv(cleaned)
    cleaned = _redact_standalone_schemes(cleaned)
    cleaned = _redact_urls_and_tokens(cleaned, allow_newlines=allow_newlines)
    cleaned = _redact_jwt_and_known_keys(cleaned)
    if not allow_newlines:
        cleaned = " ".join(cleaned.split())
    if max_len >= 0 and len(cleaned) > max_len:
        if max_len <= 3:
            return cleaned[:max_len]
        return cleaned[: max_len - 3] + "..."
    return cleaned


def _validate_text_arg(value: str, label: str, *, max_len: int = MAX_PATH_LEN) -> None:
    if len(value) > max_len:
        raise ValueError(f"{label} exceeds maximum length ({max_len} chars)")
    if "\x00" in value:
        raise ValueError(f"{label} contains NUL byte")
    if _HAS_ANSI_RE.search(value) is not None or _has_control_or_unsafe_char(value):
        raise ValueError(f"{label} contains control or ANSI characters")


def _validate_environment() -> None:
    home = os.environ.get("HOME")
    if home is not None:
        _validate_text_arg(home, "HOME")


def _validate_filepath(filepath: str) -> tuple[str, str]:
    if not filepath:
        raise ValueError("file path must not be empty")
    _validate_text_arg(filepath, "file path")
    if filepath.endswith(os.sep):
        raise ValueError("file path must refer to a regular file, not a directory")
    basename = os.path.basename(filepath)
    if basename in ("", ".", ".."):
        raise ValueError("file path must refer to a regular file")
    parent = os.path.dirname(filepath) or "."
    return parent, basename


def _open_parent_dir(parent: str) -> int:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
    return os.open(parent, flags)


def _read_regular_file_bytes(
    basename: str, dir_fd: int, max_bytes: int
) -> tuple[bytes, os.stat_result]:
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    fd = os.open(basename, flags, dir_fd=dir_fd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("target is not a regular file")
        if st.st_size > max_bytes:
            raise ValueError(f"file exceeds maximum size ({max_bytes} bytes)")
        chunks: list[bytes] = []
        total = 0
        while True:
            to_read = min(_READ_CHUNK_BYTES, (max_bytes - total) + 1)
            chunk = os.read(fd, to_read)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"file exceeds maximum size ({max_bytes} bytes)")
            chunks.append(chunk)
        return b"".join(chunks), st
    finally:
        _safe_close(fd)


def _decode_strict_utf8(raw: bytes, label: str) -> str:
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ValueError(f"{label} is not valid UTF-8: {exc.reason}") from exc
    if "\x00" in text:
        raise ValueError(f"{label} contains NUL byte")
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _atomic_write_regular_file(
    basename: str, dir_fd: int, data: bytes, orig_st: os.stat_result
) -> None:
    if len(data) > MAX_OUTPUT_BYTES:
        raise ValueError(f"output exceeds maximum size ({MAX_OUTPUT_BYTES} bytes)")
    cur_st = os.lstat(basename, dir_fd=dir_fd)
    if (
        not stat.S_ISREG(cur_st.st_mode)
        or cur_st.st_dev != orig_st.st_dev
        or cur_st.st_ino != orig_st.st_ino
    ):
        raise ValueError("target file changed or became a symlink before write")

    orig_mode = stat.S_IMODE(orig_st.st_mode)
    create_flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    tmp_name = ""
    tmp_fd = -1
    for _ in range(_TEMP_CREATE_ATTEMPTS):
        candidate = f".reformat_citations.{secrets.token_hex(8)}.tmp"
        try:
            tmp_fd = os.open(candidate, create_flags, 0o600, dir_fd=dir_fd)
            tmp_name = candidate
            break
        except FileExistsError:
            continue
    if tmp_fd == -1:
        raise OSError(errno.EEXIST, "could not create unique temporary file")

    replaced = False
    try:
        view = memoryview(data)
        written = 0
        total = len(data)
        while written < total:
            count = os.write(tmp_fd, view[written:])
            if count <= 0:
                raise OSError("short write produced zero bytes")
            written += count
        os.fchmod(tmp_fd, orig_mode)
        os.fsync(tmp_fd)
        os.close(tmp_fd)
        tmp_fd = -1

        pre_st = os.lstat(basename, dir_fd=dir_fd)
        if (
            not stat.S_ISREG(pre_st.st_mode)
            or pre_st.st_dev != orig_st.st_dev
            or pre_st.st_ino != orig_st.st_ino
        ):
            raise ValueError("target file changed or became a symlink before replace")

        os.replace(tmp_name, basename, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        replaced = True
        try:
            os.fsync(dir_fd)
        except OSError as exc:
            if exc.errno not in _DIR_SYNC_IGNORED_ERRNOS:
                raise
    finally:
        if tmp_fd != -1:
            _safe_close(tmp_fd)
        if not replaced and tmp_name:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass


def _reject_json_constant(token: str) -> object:
    raise ValueError(f"non-standard JSON constant {token!r}")


def _parse_finite_float(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise ValueError(f"non-finite JSON float {token!r}")
    return value


def _parse_bounded_int(token: str) -> int:
    digits = token.removeprefix("-")
    if len(digits) > MAX_INT_DIGITS:
        raise ValueError("JSON integer exceeds digit limit")
    return int(token)


def _no_dup_object_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    obj: dict[str, object] = {}
    for key, val in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key {key!r}")
        obj[key] = val
    return obj


def _prescan_json_bounds(text: str) -> None:
    depth = 0
    nodes = 0
    in_string = False
    for match in _JSON_PRESCAN_RE.finditer(text):
        tok = match.group(0)
        if in_string:
            if tok == '"':
                in_string = False
        elif tok == '"':
            in_string = True
            nodes += 1
            if nodes > MAX_JSON_NODES:
                raise ValueError("JSON node count exceeds limit")
        elif tok in ("[", "{"):
            depth += 1
            if depth > MAX_JSON_DEPTH:
                raise ValueError("JSON nesting depth exceeds limit")
            nodes += 1
            if nodes > MAX_JSON_NODES:
                raise ValueError("JSON node count exceeds limit")
        elif tok in ("]", "}"):
            if depth > 0:
                depth -= 1
        elif not tok.startswith("\\"):
            nodes += 1
            if nodes > MAX_JSON_NODES:
                raise ValueError("JSON node count exceeds limit")


def _load_evidence_urls(dir_fd: int) -> dict[str, str]:
    try:
        raw_bytes, _st = _read_regular_file_bytes("evidence.jsonl", dir_fd, MAX_EVIDENCE_BYTES)
    except FileNotFoundError:
        return {}
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError("evidence.jsonl must not be a symlink") from exc
        raise ValueError(f"cannot read evidence.jsonl: {exc.strerror or exc}") from exc

    text = _decode_strict_utf8(raw_bytes, "evidence.jsonl")
    url_by_id: dict[str, str] = {}
    lines = text.split("\n")
    if len(lines) > MAX_EVIDENCE_LINES:
        raise ValueError(f"evidence.jsonl exceeds maximum line count ({MAX_EVIDENCE_LINES})")
    for raw in lines:
        raw = raw.strip()
        if not raw:
            continue
        if len(raw.encode("utf-8")) > MAX_EVIDENCE_LINE_BYTES:
            raise ValueError(
                f"evidence.jsonl line exceeds maximum length ({MAX_EVIDENCE_LINE_BYTES} bytes)"
            )
        try:
            _prescan_json_bounds(raw)
            row = json.loads(
                raw,
                parse_constant=_reject_json_constant,
                parse_float=_parse_finite_float,
                parse_int=_parse_bounded_int,
                object_pairs_hook=_no_dup_object_pairs,
            )
        except (json.JSONDecodeError, ValueError, RecursionError):
            continue
        if type(row) is not dict:
            continue
        raw_id = row.get("id")
        if type(raw_id) is not str or not raw_id:
            continue
        if _has_control_or_unsafe_char(raw_id):
            continue
        raw_url = row.get("url")
        if raw_url is None or raw_url == "":
            url_by_id[raw_id] = ""
        elif type(raw_url) is str:
            url_by_id[raw_id] = raw_url
    return url_by_id


def _is_evidence_id(value: str) -> bool:
    return value.startswith("E") and len(value) > 1 and value[1:].isascii() and value[1:].isdigit()


def _validate_evidence_url(id_cell: str, url: str) -> None:
    if "\n" in url or "\r" in url or _has_control_or_unsafe_char(url):
        raise ValueError(f"url for {id_cell} contains control characters")
    if " | " in url:
        raise ValueError(f"url for {id_cell} contains table cell delimiter")


def reformat_content(
    content: str,
    url_by_id: dict[str, str],
    emit: Callable[[str], None] = print,
) -> tuple[str | None, int]:
    """Transform report markdown text.

    Returns ``(new_content, exit_code)``; ``new_content`` is ``None`` when no
    rewrite should be performed (already reformatted or error).
    """
    if "\x00" in content:
        raise ValueError("report content contains NUL byte")
    if any(0xD800 <= ord(ch) <= 0xDFFF for ch in content):
        raise ValueError("report content contains lone surrogate")
    content = content.replace("\r\n", "\n").replace("\r", "\n")

    if "## Citation footnotes" in content:
        emit("Already reformatted (## Citation footnotes present); nothing to do")
        return None, 0

    hm = _EVIDENCE_HEADING_RE.search(content)
    if not hm:
        emit("Could not find evidence table heading (## [N.] Evidence table)")
        return None, 1
    ev_table_heading = hm.group(0)

    body, rest = content.split(ev_table_heading, 1)

    cited_ids: set[str] = set()
    before = 0

    def _replace_marker(match: re.Match[str]) -> str:
        nonlocal before
        eid = match.group(1)
        cited_ids.add(eid)
        before += 1
        return f"[^{eid}]"

    new_body = _CITATION_MARKER_RE.sub(_replace_marker, body)
    emit(f"Markers before pass in body: {before}")
    # Adjacent markers "[^A][^B]" parse as a reference link [text][label] in
    # MultiMarkdown/Marked 2 and swallow both citations; a comma keeps them apart.
    new_body = new_body.replace("][^E", "],[^E")

    lines = rest.split("\n")
    new_lines: list[str] = []
    header_found = False
    table_data: dict[str, tuple[str, str, str, str]] = {}

    for line in lines:
        if line.startswith("| ") and line.endswith(" |"):
            inner = line[2:-2]
            cells = inner.split(" | ")

            if (
                len(cells) == 5
                and cells[0] != "id"
                and _is_evidence_id(cells[0])
                and url_by_id
            ):
                # Five-column writer table: insert the url from evidence.jsonl.
                cells = cells[:4] + [url_by_id.get(cells[0], "")] + cells[4:]

            if len(cells) == 6:
                if cells[0] == "id":
                    new_lines.append("| id | claim | source (title, kind, family) | locator | tags |")
                else:
                    id_cell, claim, source, locator, url, tags = cells
                    if _is_evidence_id(id_cell):
                        _validate_evidence_url(id_cell, url)
                        table_data[id_cell] = (claim, source, locator, url)
                        new_first = f"[{id_cell}]({url})"
                        new_row = f"| {new_first} | {claim} | {source} | {locator} | {tags} |"
                        if len(new_row[2:-2].split(" | ")) != 5:
                            raise ValueError(
                                f"rewritten row for {id_cell} did not produce 5 cells"
                            )
                        new_lines.append(new_row)
                    else:
                        emit(f"Unexpected data row id format: {_sanitize_diagnostic(line)}")
                        new_lines.append(line)
            elif len(cells) == 5 and header_found:
                new_lines.append(line)
            else:
                new_lines.append(line)
        elif line.startswith("|") and "---" in line:
            new_lines.append("|---|---|---|---|---|")
            header_found = True
        else:
            new_lines.append(line)

    missing = cited_ids - set(table_data.keys())
    if missing:
        missing_text = _sanitize_diagnostic(sorted(missing))
        emit(f"Error: {len(missing)} cited ids missing from table: {missing_text}")
        return None, 1

    footnotes: list[str] = ["## Citation footnotes\n"]
    written_defs = 0
    for id_val in sorted(cited_ids):
        claim, source, locator, url = table_data[id_val]
        autolink_url = f"<{url}>" if url else ""
        if autolink_url:
            fn = f"[^{id_val}]: {claim} — {source}, {locator}. {autolink_url}"
        else:
            fn = f"[^{id_val}]: {claim} — {source}, {locator}."
        footnotes.append(fn)
        written_defs += 1

    emit(f"Cited ids: {len(cited_ids)}")
    emit(f"Definitions written: {written_defs}")
    emit(f"Table rows rewritten: {len(table_data)}")

    final_rest = "\n".join(new_lines).rstrip()
    final_content = (
        new_body + ev_table_heading + final_rest + "\n\n" + "\n\n".join(footnotes) + "\n"
    )
    return final_content, 0


def _print_error(message: object) -> None:
    print(f"Error: {_sanitize_diagnostic(message)}", file=sys.stderr)


def main(argv: Sequence[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else list(argv)
    if len(args) != 1:
        print("Usage: python reformat_citations.py <file>")
        return 1

    try:
        _validate_environment()
        parent, basename = _validate_filepath(args[0])
    except ValueError as exc:
        _print_error(exc)
        return 1

    dir_fd = -1
    try:
        try:
            dir_fd = _open_parent_dir(parent)
        except OSError as exc:
            _print_error(f"cannot open directory: {exc.strerror or exc}")
            return 1

        try:
            raw_bytes, orig_st = _read_regular_file_bytes(basename, dir_fd, MAX_REPORT_BYTES)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                _print_error("refusing symlink target")
            else:
                _print_error(f"cannot read target file: {exc.strerror or exc}")
            return 1

        content = _decode_strict_utf8(raw_bytes, "report file")
        url_by_id = _load_evidence_urls(dir_fd)
        final_content, rc = reformat_content(content, url_by_id, emit=print)
        if rc != 0 or final_content is None:
            return rc

        encoded = final_content.encode("utf-8")
        _atomic_write_regular_file(basename, dir_fd, encoded, orig_st)
        return 0
    except (ValueError, OSError) as exc:
        _print_error(exc)
        return 1
    finally:
        if dir_fd != -1:
            _safe_close(dir_fd)


if __name__ == "__main__":
    sys.exit(main())
