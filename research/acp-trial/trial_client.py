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
from collections.abc import Sequence
from typing import Any, Callable, TextIO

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

# Resource, timeout, and validation bounds.
INIT_TIMEOUT_S = 120.0
SESSION_TIMEOUT_S = 120.0
PROMPT_TIMEOUT_S = 600.0
TERMINATE_TIMEOUT_S = 10.0
KILL_TIMEOUT_S = 5.0
STDERR_DRAIN_TIMEOUT_S = 5.0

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

REDACTED = "[REDACTED]"


def _j(*parts: str) -> str:
    return "".join(parts)


# Compiled O(N) sanitization patterns (literal signatures split with _j).
_ANSI_CTRL_RE = re.compile(
    _j(
        r"(?:\x1b\]|\x9d)[^\x07\x1b\x9c\n]*(?:\x07|\x1b\\|\x9c)?",
        r"|(?:\x1b[PX^_]|[\x90\x98\x9e\x9f])[^\x1b\x9c\n]*(?:\x1b\\|\x9c)",
        r"|(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]?",
        r"|\x1b[ -/]*[0-~]",
        r"|[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]",
    )
)

_PEM_BEGIN_RE = re.compile(
    _j(r"-{5}", "BEGIN ", r"(?:[A-Z0-9]+ )*", "PRIVATE ", r"KEY(?: BLOCK)?-{5}")
)
_PEM_END_RE = re.compile(
    _j(r"-{5}", "END ", r"(?:[A-Z0-9]+ )*", "PRIVATE ", r"KEY(?: BLOCK)?-{5}")
)
_PPK_BEGIN_RE = re.compile(
    _j(r"(?i)", "PuTTY-", "User-", "Key-", "File-", r"[23]:")
)
_PPK_MAC_RE = re.compile(_j(r"(?i)", "Private-", "MAC:", r"[ \t]*[0-9a-fA-F]+"))
_PPK_LINE_RE = re.compile(
    _j(
        r"^(?:",
        "ssh-[a-z0-9-]+|",
        "ecdsa-[a-z0-9-]+|",
        "Encryption:|",
        "Comment:|",
        "Public-Lines:|",
        "Key-Derivation:|",
        "Argon2-[A-Za-z-]+:|",
        "Private-Lines:|",
        "Private-Hash:|",
        "Private-MAC:|",
        r"[A-Za-z0-9+/=]{1,256}|",
        r"[ \t]*",
        r")",
    ),
    re.IGNORECASE,
)

# Webhooks (Discord v10/v9/unversioned + Slack incl. short 12-char tokens).
_DISCORD_WEBHOOK_RE = re.compile(
    _j(
        r"(?i)(https?(?:://|%3a%2f%2f|%253a%252f%252f))?",
        r"((?:ptb\.|canary\.)?discord(?:app)?\.com",
        r"(?:/|%2f|%252f)api(?:(?:/|%2f|%252f)v\d{1,2})?(?:/|%2f|%252f)webhooks(?:/|%2f|%252f))",
        r"[0-9]{10,24}(?:/|%2f|%252f)[A-Za-z0-9._~%-]+",
    )
)
_SLACK_WEBHOOK_RE = re.compile(
    _j(
        r"(?i)(https?(?:://|%3a%2f%2f|%253a%252f%252f))?",
        r"(hooks\.slack(?:-gov)?\.com(?:/|%2f|%252f)(?:services|workflows|triggers)(?:/|%2f|%252f))",
        r"[A-Za-z0-9._~%-]+(?:/|%2f|%252f)[A-Za-z0-9._~%-]+(?:/|%2f|%252f)[A-Za-z0-9._~%-]+",
    )
)

# URI scheme prefixes (raw, 1x pct-encoded, 2x pct-encoded).
_SCHEME_SEP_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9+.-])([a-z][a-z0-9+.-]{1,20})(://|%3a%2f%2f|%253a%252f%252f)"
)
_ENCODED_AT_RE = re.compile(r"(?i)(?:@|%40|%2540)")
_ENCODED_COLON_RE = re.compile(r"(?i)(?::|%3a|%253a)")
_ENCODED_SLASH_RE = re.compile(r"(?i)(?:/|%2f|%252f)")
_URI_STOP_CHARS_RE = re.compile(r'(?i)[\s"\'<>?#]|%23|%3f|%2523|%253f')
_URI_USERINFO_ONLY_SLASH_RE = re.compile(
    r"(?i)(?:[^\s/?#@\"'<>%]|%(?!2[fF]|252[fF]|3[aA]|253[aA]|40|2540))*"
    r"(?::|%3a|%253a)(?:/|%2f|%252f)+$"
)
_PORT_PATH_PREFIX_RE = re.compile(r"(?i)^[a-z0-9.\[\]-]+(?::|%3a|%253a)\d+(?:/|%2f|%252f)")

# Bare userinfo (raw + 1x/2x pct-encoded, slash-only pw, spaced [REDACTED] <S>@host).
_BARE_EXCLUDED_SCHEMES = frozenset({"mailto", "sip", "sips", "xmpp", "tel", "acct", "urn", "http", "https", "ftp"})
_SPACED_REDACTED_USERINFO_RE = re.compile(
    r"(?i)(?:(\[+REDACTED\]+)(?:[ \t]+\[+REDACTED\]+)*[ \t]+([^\s/?#@\"'<>]+))(@|%40|%2540)(?=[A-Za-z0-9.\[\]-]|/|%2f|%252f|$)"
)
_BARE_USERINFO_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_.\-/])"
    r"("
    r"\[+REDACTED\]+(?:[ \t]+\[+REDACTED\]+)*[ \t]+[^\s/?#@\"'<>]+"
    r"|[^\s:/?#@\"'<>%]*(?::|%3a|%253a)(?:/|%2f|%252f)+"
    r"|[^\s:/?#@\"'<>%]*(?::|%3a|%253a)(?:[^\s/?#@\"'<>]|%(?!40|2540))+"
    r"|[^\s:/?#@\"'<>%]+(?::|%3a|%253a)"
    r")"
    r"(@|%40|%2540)"
    r"(?=[A-Za-z0-9.\[\]-]|/|%2f|%252f)"
)
_BARE_AT_SLASH_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_.])"
    r"(\[+REDACTED\]+(?:[ \t]+\[+REDACTED\]+)*[ \t]+[^\s/?#@\"'<>]+|[^\s/?#@\"'<>]+)"
    r"(@|%40|%2540)(?=/|%2f|%252f)"
)

# Auth schemes: Digest (RFC 7616), Bearer, Token, Basic.
_DIGEST_PARAMS = frozenset(
    {
        "username",
        "realm",
        "nonce",
        "uri",
        "response",
        "algorithm",
        "cnonce",
        "opaque",
        "qop",
        "nc",
        "userhash",
        "domain",
        "stale",
        "charset",
    }
)
_PROSE_STOPWORDS = frozenset(
    {
        "a", "an", "the", "of", "is", "was", "are", "were", "be", "been", "being",
        "has", "had", "have", "not", "no", "in", "on", "at", "to", "for", "from",
        "by", "with", "as", "or", "and", "if", "it", "its", "this", "that", "these",
        "those", "will", "would", "can", "could", "may", "might", "must", "should",
        "after", "before", "during", "when", "while", "where", "which", "who", "via",
        "token", "tokens", "bearer", "basic", "digest", "auth", "authentication",
        "authorization", "header", "headers", "value", "values", "expired", "expiry",
        "expiration", "missing", "invalid", "required", "provided", "received",
        "revoked", "rejected", "accepted", "denied", "granted", "failed", "failure",
        "error", "errors", "status", "code", "http", "ok", "none", "null", "empty",
        "unset", "blank", "unknown", "unexpected", "malformed", "corrupt", "truncated",
        "limit", "limits", "count", "usage", "format", "refresh", "rotation",
        "management", "validation", "verification", "signature", "scheme", "scope",
        "scopes", "prefix", "length", "size", "budget", "cost", "rate", "cache",
        "cached", "input", "output", "total", "prompt", "completion", "request",
        "response", "session", "access", "field", "string", "param", "parameter",
        "option", "flag", "arg", "argument", "mismatch", "present", "absent",
        "omitted", "sent", "passed", "used", "found", "here", "there", "please",
        "try", "again", "retry", "see", "line", "file", "got", "expected", "appreciation",
        "bucket", "buckets", "ring", "type", "configured", "enabled", "disabled",
        "rotated", "verified", "needed", "set", "check", "example", "mode", "algorithm",
    }
)

_AUTH_SCHEME_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])(Bearer|Token|Basic|Digest)([ \t]+)"
)
_URL_OR_FLAG_RE = re.compile(r"(?i)(?:[a-z][a-z0-9+.-]{1,15}://|-[a-zA-Z]|--[a-zA-Z])")
_HEADER_FAST_TOKENS = (
    "authorization",
    "api",
    "cookie",
    "x-",
    "stripe-signature",
    "cf-access",
    "ocp-apim",
    "private-token",
    "access-token",
    "auth-token",
    "private-mac",
)
_DIGEST_PARAM_START_RE = re.compile(r"(?i)^([a-z][a-z0-9_-]{0,20})=")
_HEADER_KEY_SCAN_RE = re.compile(
    r"(?<![A-Za-z0-9_.\-])([A-Za-z][A-Za-z0-9_\-]{1,48})([ \t]*[:=][ \t]*|[ \t]+)"
)

# Exact normalized sensitive keys (lowercase, hyphens mapped to underscores).
_SENSITIVE_EXACT_KEYS = frozenset(
    {
        "pw", "pwd", "pass", "passwd", "password", "passphrase",
        "tok", "token", "secret", "apikey", "api_key", "api_tok", "api_token",
        "auth", "authorization", "proxy_authorization", "bearer", "bearer_token",
        "cookie", "set_cookie", "x_api_key", "x_auth_token", "x_access_token",
        "x_secret_key", "x_goog_api_key", "x_github_token", "x_gitlab_token",
        "x_webhook_secret", "x_csrf_token", "x_session_token", "x_master_key",
        "x_amz_security_token", "x_slack_signature", "stripe_signature",
        "cf_access_client_secret", "ocp_apim_subscription_key", "private_token",
        "private_key", "private_mac", "client_secret", "access_token",
        "refresh_token", "id_token", "auth_token", "session_token", "session_id",
        "bot_token", "oauth_token", "csrf_token", "webhook_secret", "signing_key",
        "master_key", "encryption_key", "aws_secret_access_key", "aws_session_token",
        "aws_access_key_id", "db_pass", "db_pw", "db_pwd", "db_password",
        "database_password", "key_pem", "credentials", "credential", "cred", "creds",
        "basic_auth", "digest_auth", "proxy_user", "github_token", "github_pat",
        "gitlab_token", "hf_token", "openai_api_key", "anthropic_api_key",
        "slack_token", "discord_token", "webhook_url", "api_secret", "secret_key",
        "auth_key", "access_key", "x_fastly_key",
    }
)
_STRICT_NO_COLON_HEADERS = frozenset(
    {
        "authorization", "proxy-authorization", "apikey", "api-key", "cookie",
        "set-cookie", "x-api-key", "x-auth-token", "x-access-token", "x-secret-key",
        "x-goog-api-key", "x-github-token", "x-gitlab-token", "x-webhook-secret",
        "x-csrf-token", "x-session-token", "x-master-key", "x-amz-security-token",
        "x-slack-signature", "x-fastly-key", "stripe-signature",
        "cf-access-client-secret", "ocp-apim-subscription-key", "private-token",
        "access-token", "auth-token", "private-mac",
    }
)
_YAML_SPACE_KEYS = frozenset(
    {
        "api key", "api token", "api secret", "auth token", "access token",
        "refresh token", "id token", "client secret", "private key", "secret key",
        "db password", "db pass", "db pw", "database password", "webhook secret",
        "signing key", "master key", "encryption key", "session token",
        "bearer token", "bot token", "oauth token", "csrf token",
    }
)
_EXCLUDED_EXACT_KEYS = frozenset(
    {
        "token_type", "total_tokens", "input_tokens", "output_tokens",
        "cached_read_tokens", "cached_write_tokens", "thought_tokens",
        "token_count", "token_limit", "max_tokens", "min_tokens", "prompt_tokens",
        "completion_tokens", "cache_tokens", "reasoning_tokens",
    }
)
_SENSITIVE_SUFFIXES = (
    "_token", "_tok", "_password", "_passwd", "_pass", "_pwd", "_pw",
    "_secret", "_passphrase", "_api_key", "_apikey", "_private_key",
    "_access_key", "_auth_key", "_signing_key", "_master_key",
    "_encryption_key", "_subscription_key", "_client_key", "_session_id",
    "_credential", "_credentials", "_cred", "_creds", "_pat", "_cookie",
    "_authorization", "_bearer", "_webhook_secret",
)
_EXCLUDED_SUFFIXES = (
    "_count", "_counts", "_length", "_len", "_limit", "_limits", "_max", "_min",
    "_type", "_types", "_name", "_names", "_path", "_paths", "_file", "_files",
    "_expiry", "_expires", "_expires_in", "_ttl", "_header", "_headers",
    "_scheme", "_enabled", "_required", "_mode", "_format", "_status", "_hint",
    "_budget", "_cost", "_usage", "_rate", "_size", "_index",
)
_CAMEL_BOUNDARY_RE = re.compile(r"([a-z0-9])([A-Z])")
_NUMERIC_UID_RE = re.compile(r"^\d{1,5}$")

_CLI_SECRET_FLAGS = frozenset(
    {
        "token", "access-token", "refresh-token", "id-token", "auth-token",
        "api-token", "api-key", "apikey", "client-secret", "secret", "secret-key",
        "private-key", "password", "passwd", "pass", "pwd", "bearer",
        "bearer-token", "auth-bearer", "auth", "authorization",
        "proxy-authorization", "cookie", "set-cookie", "x-api-key", "oauth-token",
        "session-token", "session-id", "csrf-token", "webhook-secret",
        "signing-key", "master-key", "encryption-key", "proxy-user", "user",
        "basic-auth", "digest-auth",
    }
)
_CURL_LIKE_CMDS = frozenset(
    {
        "curl", "wget", "http", "https", "aria2c", "mysql", "mariadb", "psql",
        "redis-cli", "mongo", "mongosh", "sshpass", "gh", "git",
    }
)
_CLI_LONG_FLAG_RE = re.compile(
    r"(?<![A-Za-z0-9_-])--([a-z][a-z0-9-]{1,36})(=|[ \t]+)"
)
_CLI_SHORT_U_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(-[uU])([ \t]*)"
)
_QUOTED_KV_RE = re.compile(
    r"((?:\\){0,3}[\"'])([A-Za-z][A-Za-z0-9_.\- ]{1,64})\1([ \t]*:[ \t]*)((?:\\){0,3}[\"'])"
)
_PARAM_KV_RE = re.compile(
    r"(?i)(?:(?<![A-Za-z0-9_.\-])|(?<=%26)|(?<=%2526)|(?<=%3f)|(?<=%253f)|(?<=%3b)|(?<=%253b))"
    r"((?:export[ \t]+)?)"
    r"([A-Za-z_][A-Za-z0-9_.\-]{1,64})"
    r"((?:[ \t]*=[ \t]*)|%3d|%253d)"
)
_YAML_KV_RE = re.compile(
    r"(?m)^([ \t]*(?:-[ \t]+)?)([A-Za-z][A-Za-z0-9_.\- ]{1,64})([ \t]*:[ \t]+)"
)
_PREFIX_TOKEN_RE = re.compile(
    _j(
        r"(?<![A-Za-z0-9+/_=-])(?:",
        r"s", r"k-[A-Za-z0-9_-]{16,}|",
        r"s", r"k_(?:live|test)_[A-Za-z0-9]{12,}|",
        r"r", r"k_(?:live|test)_[A-Za-z0-9]{12,}|",
        r"p", r"k_(?:live|test)_[A-Za-z0-9]{12,}|",
        r"g", r"h[pousr]_[A-Za-z0-9]{16,}|",
        r"github", r"_pat_[A-Za-z0-9_]{20,}|",
        r"gl", r"pat-[A-Za-z0-9_-]{16,}|",
        r"x", r"ox[baprs]-[A-Za-z0-9-]{12,}|",
        r"A", r"KIA[0-9A-Z]{16}|",
        r"A", r"SIA[0-9A-Z]{16}|",
        r"A", r"Iza[0-9A-Za-z_-]{30,}|",
        r"y", r"a29\.[0-9A-Za-z._-]{20,}|",
        r"e", r"yJ[A-Za-z0-9_-]{8,}\.", r"e", r"yJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}|",
        r"(?:MII|MC4|MIGH|MIGT|MHcC)[A-Za-z0-9+/=_-]{44,}",
        r")(?![A-Za-z0-9+/_=-])",
    )
)
_BRACKET_COLLAPSE_RE = re.compile(r"\[{2,}REDACTED\]{2,}")
_REDACTED_MARKER_RE = re.compile(r"^\[+REDACTED\]+")
_ONLY_DIGITS_OR_EMPTY_RE = re.compile(r"^[0-9]*$")
_B64_CHARS_RE = re.compile(r"[0-9_./+=:-]")
_HAS_MIXED_CASE_RE = re.compile(r"(?=.*[a-z])(?=.*[A-Z])")
_PARAM_DELIM_RE = re.compile(r'(?i)(?:[&;,\"\'<>)\]}\s]|%26|%2526|%3b|%23|#|--[a-z])')


def _normalize_key(raw: str) -> str:
    s = _CAMEL_BOUNDARY_RE.sub(r"\1_\2", raw.strip())
    return s.lower().replace("-", "_").replace(".", "_").replace(" ", "_")


def _is_sensitive_key(raw: str) -> bool:
    norm = _normalize_key(raw)
    if not norm or norm in _EXCLUDED_EXACT_KEYS:
        return False
    if norm in _SENSITIVE_EXACT_KEYS:
        return True
    if norm.endswith(_EXCLUDED_SUFFIXES):
        return False
    return norm.endswith(_SENSITIVE_SUFFIXES)


def _clean_surrogates(text: str) -> str:
    if any(0xD800 <= ord(ch) <= 0xDFFF for ch in text):
        return text.encode("utf-8", "replace").decode("utf-8")
    return text


def _count_preceding_backslashes(text: str, idx: int) -> int:
    count = 0
    j = idx - 1
    while j >= 0 and text[j] == "\\":
        count += 1
        j -= 1
    return count


def _find_closing_quote(text: str, start: int, q_token: str) -> int:
    """Find matching closing quote token respecting backslash escape depth."""
    q_char = q_token[-1]
    bs_depth = len(q_token) - 1
    n = len(text)
    pos = start
    while pos < n:
        idx = text.find(q_char, pos)
        if idx < 0:
            return -1
        bs = _count_preceding_backslashes(text, idx)
        if bs_depth == 0:
            if bs % 2 == 0:
                return idx
        elif bs_depth == 1:
            if bs >= 1 and (bs - 1) % 4 == 0:
                return idx - 1
        elif bs == bs_depth:
            return idx - bs_depth
        pos = idx + 1
    return -1


def _find_enclosing_json_quote_end(text: str, marker_pos: int) -> int:
    """If marker appears inside a quoted/escaped string on the line, return close index."""
    line_start = text.rfind("\n", 0, marker_pos) + 1
    prefix = text[line_start:marker_pos]
    last_q = prefix.rfind('"')
    if last_q < 0:
        return -1
    bs = _count_preceding_backslashes(prefix, last_q)
    q_token = ("\\" * bs) + '"'
    if bs > 3:
        return -1
    end_idx = _find_closing_quote(text, marker_pos, q_token)
    line_end = text.find("\n", marker_pos)
    if line_end >= 0 and end_idx > line_end:
        return -1
    return end_idx


def _split_ppk_segments(chunk: str) -> list[tuple[int, int, str]]:
    """Split a PPK block by real newlines or JSON-escaped newlines with offsets."""
    segs: list[tuple[int, int, str]] = []
    n = len(chunk)
    pos = 0
    while pos < n:
        nl = chunk.find("\n", pos)
        esc_nl = chunk.find("\\n", pos)
        esc_rn = chunk.find("\\r\\n", pos)
        candidates: list[tuple[int, int]] = []
        if nl >= 0:
            candidates.append((nl, 1))
        if esc_rn >= 0:
            candidates.append((esc_rn, 4))
        if esc_nl >= 0 and (esc_rn < 0 or esc_nl < esc_rn):
            # Avoid matching the `\n` inside `\r\n`.
            candidates.append((esc_nl, 2))
        if not candidates:
            segs.append((pos, n, chunk[pos:n]))
            break
        sep_pos, sep_len = min(candidates, key=lambda pair: pair[0])
        # Handle double-escaped `\\r\\n` / `\\n` prefixes cleanly.
        seg_end = sep_pos
        while seg_end > pos and chunk[seg_end - 1] == "\\":
            seg_end -= 1
        segs.append((pos, seg_end, chunk[pos:seg_end]))
        pos = sep_pos + sep_len
    return segs


def _is_ppk_content(segment: str) -> bool:
    s = segment.strip()
    if not s:
        return True
    return _PPK_LINE_RE.match(s) is not None


def _redact_key_blocks(text: str) -> str:
    """O(N) redaction for PEM/OpenSSH/PGP and PuTTY PPK blocks (raw & JSON-escaped)."""
    if "BEGIN " in text and "KEY" in text:
        out: list[str] = []
        pos = 0
        n = len(text)
        while pos < n:
            m = _PEM_BEGIN_RE.search(text, pos)
            if m is None:
                out.append(text[pos:])
                break
            out.append(text[pos : m.start()])
            end_m = _PEM_END_RE.search(text, m.end())
            if end_m is not None:
                out.append(REDACTED)
                pos = end_m.end()
                continue
            q_end = _find_enclosing_json_quote_end(text, m.start())
            out.append(REDACTED)
            if q_end >= 0:
                pos = q_end
            else:
                pos = n
                break
        text = "".join(out)

    lower = text.lower()
    if "putty-" in lower and "key-file-" in lower:
        out = []
        pos = 0
        n = len(text)
        while pos < n:
            m = _PPK_BEGIN_RE.search(text, pos)
            if m is None:
                out.append(text[pos:])
                break
            out.append(text[pos : m.start()])
            q_end = _find_enclosing_json_quote_end(text, m.start())
            bound = min(q_end if q_end >= 0 else n, m.end() + 8192)
            mac_m = _PPK_MAC_RE.search(text, m.end(), bound)
            if mac_m is not None:
                between = text[m.end() : mac_m.start()]
                if all(_is_ppk_content(seg) for _, _, seg in _split_ppk_segments(between)):
                    out.append(REDACTED)
                    pos = mac_m.end()
                    continue
            # Truncated PPK block: consume contiguous PPK headers/base64 lines.
            tail = text[m.end() : bound]
            consume_end = m.end()
            for _, s_end, seg in _split_ppk_segments(tail):
                if not _is_ppk_content(seg):
                    break
                consume_end = m.end() + s_end
            out.append(REDACTED)
            pos = max(consume_end, m.end())
        text = "".join(out)
    return text


def _redact_webhooks(text: str) -> str:
    low = text.lower()
    if "discord" in low and "webhooks" in low:
        text = _DISCORD_WEBHOOK_RE.sub(
            lambda m: _j(m.group(1) or "", m.group(2), REDACTED),
            text,
        )
    if "hooks.slack" in low:
        text = _SLACK_WEBHOOK_RE.sub(
            lambda m: _j(m.group(1) or "", m.group(2), REDACTED),
            text,
        )
    return text


def _is_already_redacted_token(val: str) -> bool:
    return bool(re.fullmatch(r"\[+REDACTED\]+", val))


def _redact_uri_and_bare_userinfo(text: str) -> str:
    low = text.lower()
    if "@" not in text and "%40" not in low and "%2540" not in low:
        return text

    # 1. Scheme-qualified URIs (raw, 1x pct-encoded, 2x pct-encoded).
    if "://" in text or "%3a%2f%2f" in low or "%253a%252f%252f" in low:
        out: list[str] = []
        pos = 0
        n = len(text)
        while pos < n:
            m = _SCHEME_SEP_RE.search(text, pos)
            if m is None:
                out.append(text[pos:])
                break
            sep_end = m.end()
            out.append(text[pos:sep_end])
            # Bound lookahead window to stay strictly O(N).
            win_end = min(n, sep_end + 512)
            stop_m = _URI_STOP_CHARS_RE.search(text, sep_end, win_end)
            auth_end = stop_m.start() if stop_m is not None else win_end
            window = text[sep_end:auth_end]
            at_m = _ENCODED_AT_RE.search(window)
            if at_m is None:
                pos = sep_end
                continue
            # Also handle spaced `[REDACTED] <S>@host` before checking slashes.
            sp_m = _SPACED_REDACTED_USERINFO_RE.match(window)
            if sp_m is not None and sp_m.end(3) == at_m.end():
                out.append(REDACTED)
                out.append(sp_m.group(3))
                pos = sep_end + at_m.end()
                continue
            before_at = window[: at_m.start()]
            # Reject empty userinfo or benign path `/@handle` unless slash-only pw or user:p/w.
            if not before_at or _is_already_redacted_token(before_at):
                pos = sep_end
                continue
            has_slash = _ENCODED_SLASH_RE.search(before_at) is not None
            if has_slash:
                if _URI_USERINFO_ONLY_SLASH_RE.match(before_at):
                    pass
                elif (
                    _ENCODED_COLON_RE.search(before_at) is not None
                    and _PORT_PATH_PREFIX_RE.match(before_at) is None
                ):
                    after_at = text[sep_end + at_m.end() : min(n, sep_end + at_m.end() + 1)]
                    if not after_at or after_at == "/" or not (
                        after_at.isalnum() or after_at in ".[-"
                    ):
                        pos = sep_end
                        continue
                else:
                    pos = sep_end
                    continue
            out.append(REDACTED)
            out.append(at_m.group(0))
            pos = sep_end + at_m.end()
        text = "".join(out)

    # 2. Bare userinfo (user:pass@host, :pass@host, user:@host, slash-only pw, spaced [REDACTED] <S>@host).
    def _sub_bare(m: re.Match[str]) -> str:
        cred = m.group(1)
        at_tok = m.group(2)
        if _is_already_redacted_token(cred):
            return m.group(0)
        # Preserve mailto:user@host and similar non-credential schemes.
        c_m = _ENCODED_COLON_RE.search(cred)
        if c_m is not None:
            left = cred[: c_m.start()].lower()
            if left in _BARE_EXCLUDED_SCHEMES:
                return m.group(0)
        return _j(REDACTED, at_tok)

    text = _BARE_USERINFO_RE.sub(_sub_bare, text)

    # 3. Bare `@/` (e.g. `secret@/`, `[REDACTED] secret@/`).
    def _sub_at_slash(m: re.Match[str]) -> str:
        cred = m.group(1)
        at_tok = m.group(2)
        if _is_already_redacted_token(cred):
            return m.group(0)
        return _j(REDACTED, at_tok)

    text = _BARE_AT_SLASH_RE.sub(_sub_at_slash, text)
    return text


def _is_prose_word(word: str) -> bool:
    return word.strip(".,;:!?()[]\"'").lower() in _PROSE_STOPWORDS


def _consume_chained_secret_tail(rest: str, *, allow_slash_prefix: bool = False) -> tuple[int, bool]:
    """Consume chained `[REDACTED]`, optional `//`, and trailing secret token(s).

    Returns (chars_consumed, saw_redacted_marker).
    """
    n = len(rest)
    pos = 0
    saw_marker = False
    while pos < n:
        sp = pos
        while sp < n and rest[sp] in " \t":
            sp += 1
        if sp > pos and not saw_marker:
            break
        cur = sp
        if allow_slash_prefix:
            sl = cur
            while sl < n and rest[sl] == "/":
                sl += 1
            if sl > cur:
                cur = sl
                while cur < n and rest[cur] in " \t":
                    cur += 1
        rm = _REDACTED_MARKER_RE.match(rest[cur:])
        if rm is not None:
            saw_marker = True
            pos = cur + rm.end()
            continue
        break

    if not saw_marker:
        return (0, False)

    # Consume trailing smuggled secret token(s) after [REDACTED], stopping at prose/delims.
    while pos < n:
        sp = pos
        while sp < n and rest[sp] in " \t":
            sp += 1
        if sp == pos or sp >= n:
            break
        dm = _PARAM_DELIM_RE.match(rest, sp)
        if dm is not None:
            break
        tok_end = sp
        while tok_end < n and rest[tok_end] not in " \t\n&;,\"'<>)]}%":
            tok_end += 1
        if tok_end == sp:
            break
        tok = rest[sp:tok_end]
        if _is_already_redacted_token(tok):
            pos = tok_end
            continue
        if _is_prose_word(tok):
            break
        if _URL_OR_FLAG_RE.match(tok) is not None:
            break
        pos = tok_end
    return (pos, True)


def _consume_digest_params(rest: str) -> int:
    """Consume RFC 7616 Digest auth parameters (incl. dbl-bracket [REDACTED] prefix)."""
    n = len(rest)
    pos = 0
    saw_digest_content = False

    # Optional leading [[REDACTED]] / [REDACTED] markers (and bare non-param secrets after them).
    while pos < n:
        cur = pos
        while cur < n and rest[cur] in " \t,":
            cur += 1
        if cur >= n:
            break
        if rest[cur : cur + 1] == "[":
            rm = _REDACTED_MARKER_RE.match(rest[cur:])
            if rm is not None:
                saw_digest_content = True
                pos = cur + rm.end()
                continue
        pm = _DIGEST_PARAM_START_RE.match(rest[cur:])
        if pm is not None and pm.group(1).lower() in _DIGEST_PARAMS:
            saw_digest_content = True
            val_start = cur + pm.end()
            if val_start < n and rest[val_start] in "\"'":
                close = _find_closing_quote(rest, val_start + 1, rest[val_start])
                pos = close + 1 if close >= 0 else n
            else:
                ve = val_start
                while ve < n and rest[ve] not in " \t,;\n\"'<>)]}":
                    ve += 1
                pos = ve
            continue
        if saw_digest_content:
            # Consume trailing smuggled non-prose secret token after [REDACTED] / params.
            dm = _PARAM_DELIM_RE.match(rest, cur)
            if dm is not None:
                break
            ve = cur
            while ve < n and rest[ve] not in " \t,;\n\"'<>)]}":
                ve += 1
            tok = rest[cur:ve]
            if not tok or _is_prose_word(tok):
                break
            pos = ve
            continue
        break

    return pos if saw_digest_content else 0


_HEX_CHARS_RE = re.compile(r"^[0-9a-fA-F]{8,}$")


def _looks_like_secret_token(scheme: str, tok: str) -> bool:
    if _is_already_redacted_token(tok):
        return True
    cleaned = tok.strip(".,;:!?)")
    if not cleaned:
        return False
    low = cleaned.lower()
    if low in _PROSE_STOPWORDS:
        return False
    if scheme == "basic":
        if len(cleaned) >= 4 and (
            _B64_CHARS_RE.search(cleaned) is not None
            or _HAS_MIXED_CASE_RE.search(cleaned) is not None
        ):
            return True
        return len(cleaned) >= 8 and (cleaned.isupper() or _HEX_CHARS_RE.match(cleaned) is not None)
    if scheme == "token":
        if len(cleaned) >= 3 and (
            _B64_CHARS_RE.search(cleaned) is not None
            or _HAS_MIXED_CASE_RE.search(cleaned) is not None
        ):
            return True
        return (
            (len(cleaned) >= 6 and cleaned.isupper())
            or _HEX_CHARS_RE.match(cleaned) is not None
            or len(cleaned) >= 16
        )
    if len(cleaned) >= 3 and (
        _B64_CHARS_RE.search(cleaned) is not None
        or _HAS_MIXED_CASE_RE.search(cleaned) is not None
    ):
        return True
    return len(cleaned) >= 4 and low not in _PROSE_STOPWORDS


def _redact_auth_schemes(text: str) -> str:
    low = text.lower()
    if not ("bearer" in low or "token" in low or "basic" in low or "digest" in low):
        return text

    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        m = _AUTH_SCHEME_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        scheme = m.group(1)
        scheme_low = scheme.lower()
        sep = m.group(2)
        rest_start = m.end()
        nl_idx = text.find("\n", rest_start, min(n, rest_start + 4096))
        win_end = nl_idx if nl_idx >= 0 else min(n, rest_start + 4096)
        rest = text[rest_start:win_end]
        out.append(text[pos : m.start()])

        # Detect explicit header context right before scheme.
        prev = text[max(0, m.start() - 32) : m.start()].rstrip(" \t").lower()
        in_header_ctx = prev.endswith(("authorization:", "proxy-authorization:", "authorization=", "proxy-authorization=", "www-authenticate:", "proxy-authenticate:"))

        if scheme_low == "digest":
            consumed = _consume_digest_params(rest)
            if consumed > 0:
                out.append(scheme)
                out.append(sep)
                out.append(REDACTED)
                pos = rest_start + consumed
                continue
            if in_header_ctx:
                end_tok = 0
                while end_tok < len(rest) and rest[end_tok] not in "\n\"';":
                    end_tok += 1
                out.append(scheme)
                out.append(sep)
                out.append(REDACTED)
                pos = rest_start + end_tok
                continue
            out.append(text[m.start() : m.end(2)])
            pos = rest_start
            continue

        # Bearer / Token / Basic: handle chained [[REDACTED]] <S> and [REDACTED] <S>.
        c_len, saw_red = _consume_chained_secret_tail(rest)
        if saw_red:
            out.append(scheme)
            out.append(sep)
            out.append(REDACTED)
            pos = rest_start + c_len
            continue

        # Quoted value after scheme.
        if rest and rest[0] in "\"'":
            close = _find_closing_quote(rest, 1, rest[0])
            val_end = close + 1 if close >= 0 else len(rest)
            inner = rest[1:close] if close >= 0 else rest[1:]
            if in_header_ctx or _looks_like_secret_token(scheme_low, inner):
                out.append(scheme)
                out.append(sep)
                out.append(rest[0])
                out.append(REDACTED)
                if close >= 0:
                    out.append(rest[0])
                pos = rest_start + val_end
                continue

        # Single unquoted token.
        te = 0
        while te < len(rest) and rest[te] not in " \t\n,;\"'<>)]}":
            te += 1
        tok = rest[:te]
        if tok and (in_header_ctx or _looks_like_secret_token(scheme_low, tok)):
            out.append(scheme)
            out.append(sep)
            out.append(REDACTED)
            pos = rest_start + te
            continue

        out.append(text[m.start() : m.end(2)])
        pos = rest_start
    return "".join(out)


def _consume_header_value(rest: str, *, allow_spaces_until_delim: bool) -> int:
    """Consume a header/param value stopping at structural delimiters or prose."""
    n = len(rest)
    if n == 0:
        return 0
    if rest[0] in "\"'":
        close = _find_closing_quote(rest, 1, rest[0])
        return close + 1 if close >= 0 else n
    c_len, saw_red = _consume_chained_secret_tail(rest, allow_slash_prefix=True)
    if saw_red:
        return c_len
    if allow_spaces_until_delim:
        pos = 0
        while pos < n and rest[pos] not in "\n\"';,}]>":
            pos += 1
        while pos > 0 and rest[pos - 1] in " \t":
            pos -= 1
        return pos
    pos = 0
    while pos < n and rest[pos] not in " \t\n&;,\"'<>)]}":
        pos += 1
    return pos


def _redact_headers_and_no_colon(text: str) -> str:
    low = text.lower()
    if not any(tok in low for tok in _HEADER_FAST_TOKENS):
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        m = _HEADER_KEY_SCAN_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        key = m.group(1)
        sep = m.group(2)
        key_low = key.lower()
        has_delim = (":" in sep) or ("=" in sep)
        is_no_colon = not has_delim and key_low in _STRICT_NO_COLON_HEADERS
        is_colon = has_delim and key_low in _STRICT_NO_COLON_HEADERS
        if not (is_no_colon or is_colon):
            out.append(text[pos : m.end(1)])
            pos = m.end(1)
            continue

        rest = text[m.end() : min(n, m.end() + 4096)]
        # Preserve benign prose after no-colon header name.
        first_word_end = 0
        while first_word_end < len(rest) and rest[first_word_end] not in " \t\n,;\"'<>)]}":
            first_word_end += 1
        first_word = rest[:first_word_end]
        if not first_word:
            out.append(text[pos : m.end()])
            pos = m.end()
            continue
        if is_no_colon and _is_prose_word(first_word) and not _REDACT_PREFIX_CHECK(first_word):
            out.append(text[pos : m.end(1)])
            pos = m.end(1)
            continue
        if key_low in ("authorization", "proxy-authorization") and first_word.lower() in (
            "bearer", "token", "basic", "digest"
        ):
            # Already handled by _redact_auth_schemes; skip to avoid clobbering scheme label.
            out.append(text[pos : m.end()])
            pos = m.end()
            continue
        if is_no_colon and ":" not in sep and "=" not in sep:
            # Skip already-redacted value cleanly without eating following prose.
            c_len, saw_red = _consume_chained_secret_tail(rest)
            if saw_red:
                out.append(text[pos : m.end()])
                out.append(REDACTED)
                pos = m.end() + c_len
                continue
        allow_multi = has_delim and key_low in ("cookie", "set-cookie")
        consumed = _consume_header_value(rest, allow_spaces_until_delim=allow_multi)
        if consumed == 0:
            out.append(text[pos : m.end()])
            pos = m.end()
            continue
        out.append(text[pos : m.end()])
        if rest[0] in "\"'" and consumed >= 2 and rest[consumed - 1] == rest[0]:
            out.append(rest[0])
            out.append(REDACTED)
            out.append(rest[0])
        else:
            out.append(REDACTED)
        pos = m.end() + consumed
    return "".join(out)


def _REDACT_PREFIX_CHECK(word: str) -> bool:
    return _REDACTED_MARKER_RE.match(word) is not None


def _redact_cli_flags(text: str) -> str:
    if "-" not in text:
        return text

    # 1. Long secret flags: --token=..., --bearer ..., --bearer=[[REDACTED]] <S>, --user=...
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        m = _CLI_LONG_FLAG_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        flag = m.group(1).lower()
        sep = m.group(2)
        if flag not in _CLI_SECRET_FLAGS:
            out.append(text[pos : m.end(1)])
            pos = m.end(1)
            continue
        val_start = m.end()
        rest = text[val_start : min(n, val_start + 4096)]
        if not rest:
            out.append(text[pos : val_start])
            pos = val_start
            continue
        # Don't consume next long flag as a missing value.
        if sep != "=" and rest.startswith("--") and len(rest) > 2 and rest[2].isalpha():
            out.append(text[pos : val_start])
            pos = val_start
            continue
        # Quoted value (including --bearer="Bearer secret" and escaped quotes).
        if rest[0] in "\"'":
            close = _find_closing_quote(rest, 1, rest[0])
            val_end = close + 1 if close >= 0 else len(rest)
            out.append(text[pos:val_start])
            out.append(rest[0])
            out.append(REDACTED)
            if close >= 0:
                out.append(rest[0])
            pos = val_start + val_end
            continue
        # Chained [[REDACTED]] <S> / [REDACTED] <S>.
        c_len, saw_red = _consume_chained_secret_tail(rest)
        if saw_red:
            out.append(text[pos:val_start])
            out.append(REDACTED)
            pos = val_start + c_len
            continue
        ve = 0
        while ve < len(rest) and rest[ve] not in " \t\n&;,\"'<>)]}":
            ve += 1
        tok = rest[:ve]
        # Handle unquoted `--bearer Bearer <secret>` / `--auth Digest ...`.
        if flag in ("bearer", "bearer-token", "auth-bearer", "auth", "authorization", "proxy-authorization") and tok.lower() in ("bearer", "token", "basic", "digest"):
            sp = ve
            while sp < len(rest) and rest[sp] in " \t":
                sp += 1
            after_scheme = rest[sp:]
            if after_scheme:
                if tok.lower() == "digest":
                    d_len = _consume_digest_params(after_scheme)
                    if d_len > 0:
                        out.append(text[pos:val_start])
                        out.append(REDACTED)
                        pos = val_start + sp + d_len
                        continue
                sc_len, sc_red = _consume_chained_secret_tail(after_scheme)
                if sc_red:
                    out.append(text[pos:val_start])
                    out.append(REDACTED)
                    pos = val_start + sp + sc_len
                    continue
                if after_scheme[0] in "\"'":
                    close = _find_closing_quote(after_scheme, 1, after_scheme[0])
                    if close >= 0:
                        out.append(text[pos:val_start])
                        out.append(REDACTED)
                        pos = val_start + sp + close + 1
                        continue
                ve2 = sp
                while ve2 < len(rest) and rest[ve2] not in " \t\n&;,\"'<>)]}":
                    ve2 += 1
                if ve2 > sp:
                    out.append(text[pos:val_start])
                    out.append(REDACTED)
                    pos = val_start + ve2
                    continue
        # Preserve short unquoted numeric --user IDs (e.g. adb --user 0).
        if flag == "user" and _NUMERIC_UID_RE.match(tok):
            out.append(text[pos : val_start + ve])
            pos = val_start + ve
            continue
        if not tok:
            out.append(text[pos:val_start])
            pos = val_start
            continue
        out.append(text[pos:val_start])
        out.append(REDACTED)
        pos = val_start + ve
    text = "".join(out)

    # 2. Short -u / -U credentials (preserving `python -u script.py`, `diff -u a b`, `sort -u`).
    out = []
    pos = 0
    n = len(text)
    while pos < n:
        m = _CLI_SHORT_U_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        flag = m.group(1)
        sep = m.group(2)
        val_start = m.end()
        rest = text[val_start : min(n, val_start + 4096)]
        if not rest or rest[0] in "\n|;&" or (sep and rest.startswith("-")):
            out.append(text[pos : m.end()])
            pos = m.end()
            continue
        # Check whether the segment command is curl-like.
        seg_start = max(
            text.rfind("\n", 0, m.start()),
            text.rfind(";", 0, m.start()),
            text.rfind("|", 0, m.start()),
            text.rfind("&", 0, m.start()),
        ) + 1
        seg_tokens = text[seg_start : m.start()].strip().split()
        cmd_name = os.path.basename(seg_tokens[0]).lower() if seg_tokens else ""
        in_curl_like = cmd_name in _CURL_LIKE_CMDS

        if rest[0] in "\"'":
            close = _find_closing_quote(rest, 1, rest[0])
            inner = rest[1:close] if close >= 0 else rest[1:]
            if in_curl_like or ":" in inner or _REDACT_PREFIX_CHECK(inner):
                val_end = close + 1 if close >= 0 else len(rest)
                out.append(text[pos:val_start])
                out.append(rest[0])
                out.append(REDACTED)
                if close >= 0:
                    out.append(rest[0])
                pos = val_start + val_end
                continue
        c_len, saw_red = _consume_chained_secret_tail(rest)
        if saw_red:
            out.append(text[pos:val_start])
            out.append(REDACTED)
            pos = val_start + c_len
            continue
        ve = 0
        while ve < len(rest) and rest[ve] not in " \t\n&;,\"'<>)]}":
            ve += 1
        tok = rest[:ve]
        if tok and (":" in tok or (in_curl_like and not _NUMERIC_UID_RE.match(tok) and flag == "-u") or (in_curl_like and flag == "-U")):
            out.append(text[pos:val_start])
            out.append(REDACTED)
            pos = val_start + ve
            continue
        out.append(text[pos : m.end()])
        pos = m.end()
    return "".join(out)


def _redact_quoted_kv(text: str) -> str:
    """O(N) redaction for JSON and JSON-escaped quoted key/value pairs."""
    if ":" not in text or ('"' not in text and "'" not in text):
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        m = _QUOTED_KV_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        key = m.group(2)
        if not _is_sensitive_key(key):
            out.append(text[pos : m.end(2)])
            pos = m.end(2)
            continue
        vq = m.group(4)
        val_start = m.end()
        close = _find_closing_quote(text, val_start, vq)
        if close < 0:
            out.append(text[pos:val_start])
            out.append(REDACTED)
            pos = n
            break
        val_content = text[val_start:close]
        if not val_content:
            out.append(text[pos : close + len(vq)])
            pos = close + len(vq)
            continue
        out.append(text[pos:val_start])
        out.append(REDACTED)
        out.append(text[close : close + len(vq)])
        pos = close + len(vq)
    return "".join(out)


def _redact_params_and_env(text: str) -> str:
    low = text.lower()
    if "=" not in text and "%3d" not in low and "%253d" not in low:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        m = _PARAM_KV_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        prefix = m.group(1)
        key = m.group(2)
        sep = m.group(3)
        if not _is_sensitive_key(key):
            out.append(text[pos : m.end(2)])
            pos = m.end(2)
            continue
        val_start = m.end()
        rest = text[val_start : min(n, val_start + 4096)]
        if not rest:
            out.append(text[pos:val_start])
            pos = val_start
            continue
        # Normalize `key= [REDACTED] <S>` and `key=// [REDACTED] <S>` cleanly.
        clean_sep = sep.strip(" \t")
        if rest[0] in "\"'":
            close = _find_closing_quote(rest, 1, rest[0])
            if close < 0:
                out.append(text[pos : m.start()])
                out.append(prefix)
                out.append(key)
                out.append(clean_sep)
                out.append(rest[0])
                out.append(REDACTED)
                pos = n
                break
            if close == 1:
                out.append(text[pos : val_start + 2])
                pos = val_start + 2
                continue
            out.append(text[pos : m.start()])
            out.append(prefix)
            out.append(key)
            out.append(clean_sep)
            out.append(rest[0])
            out.append(REDACTED)
            out.append(rest[0])
            pos = val_start + close + 1
            continue

        c_len, saw_red = _consume_chained_secret_tail(rest, allow_slash_prefix=True)
        if saw_red:
            out.append(text[pos : m.start()])
            out.append(prefix)
            out.append(key)
            out.append(clean_sep)
            out.append(REDACTED)
            pos = val_start + c_len
            continue

        # Regular param/env value up to delimiter (handle pct-encoded `&`, `;`, `#`).
        if _normalize_key(key) in ("authorization", "proxy_authorization"):
            first_word = rest.split(None, 1)[0].lower() if rest.strip() else ""
            if first_word in ("bearer", "token", "basic", "digest"):
                out.append(text[pos:val_start])
                pos = val_start
                continue

        dm = _PARAM_DELIM_RE.search(rest)
        ve = dm.start() if dm is not None else len(rest)
        val = rest[:ve]
        if not val or val.lower() in ("null", "none", "true", "false"):
            out.append(text[pos : val_start + ve])
            pos = val_start + ve
            continue
        out.append(text[pos : m.start()])
        out.append(prefix)
        out.append(key)
        out.append(clean_sep)
        out.append(REDACTED)
        pos = val_start + ve
    return "".join(out)


def _redact_yaml_kv(text: str) -> str:
    if ":" not in text:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        m = _YAML_KV_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        key = m.group(2)
        key_space = key.strip().lower()
        if not (_is_sensitive_key(key) or key_space in _YAML_SPACE_KEYS):
            out.append(text[pos : m.end()])
            pos = m.end()
            continue
        val_start = m.end()
        line_end = text.find("\n", val_start)
        if line_end < 0:
            line_end = n
        rest = text[val_start:line_end]
        if not rest or rest.strip() in ("|", ">", "|-", ">-", "|+", ">+", "null", "~", "true", "false", '""', "''"):
            out.append(text[pos:line_end])
            pos = line_end
            continue
        if rest[0] in "\"'":
            close = _find_closing_quote(rest, 1, rest[0])
            if close >= 0:
                if close == 1:
                    out.append(text[pos : val_start + close + 1])
                    pos = val_start + close + 1
                    continue
                out.append(text[pos:val_start])
                out.append(rest[0])
                out.append(REDACTED)
                out.append(rest[0])
                pos = val_start + close + 1
                continue
        c_len, saw_red = _consume_chained_secret_tail(rest, allow_slash_prefix=True)
        if saw_red:
            out.append(text[pos:val_start])
            out.append(REDACTED)
            pos = val_start + c_len
            continue
        first_word = rest.split(None, 1)[0] if rest.strip() else ""
        if first_word and _is_prose_word(first_word) and _ONLY_DIGITS_OR_EMPTY_RE.match(first_word) is None:
            out.append(text[pos:line_end])
            pos = line_end
            continue
        # Strip inline secret up to `,`, `}`, or `;` (or full line).
        ve = len(rest)
        for ch_idx, ch in enumerate(rest):
            if ch in ",};":
                ve = ch_idx
                break
        out.append(text[pos:val_start])
        out.append(REDACTED)
        pos = val_start + ve
    return "".join(out)


def _redact_slash_smuggled_tail(text: str) -> str:
    if "//" not in text or "REDACTED" not in text:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        idx = text.find("//", pos)
        if idx < 0:
            out.append(text[pos:])
            break
        out.append(text[pos:idx])
        sp = idx + 2
        while sp < n and text[sp] in " \t":
            sp += 1
        c_len, saw_red = _consume_chained_secret_tail(text[sp : min(n, sp + 512)])
        if saw_red:
            out.append("//")
            out.append(REDACTED)
            pos = sp + c_len
            continue
        out.append("//")
        pos = idx + 2
    return "".join(out)


def sanitize_text(text: Any) -> str:
    """Redact credentials, keys, webhooks, URIs, and strip ANSI/C1/BiDi controls in O(N)."""
    if not isinstance(text, str):
        text = str(text)
    if not text:
        return ""
    text = _clean_surrogates(text)
    if len(text) > MAX_SANITIZE_INPUT_CHARS:
        text = text[:MAX_SANITIZE_INPUT_CHARS] + "\n...[truncated]..."

    # 1. Normalize CRLF/CR, then strip 7-bit + 8-bit C1 ANSI, ISO-2022, BiDi, and controls.
    if "\r" in text:
        text = text.replace("\r\n", "\n").replace("\r", "")
    text = _ANSI_CTRL_RE.sub("", text)
    # 2. Private key blocks (PEM/OpenSSH/PGP and PuTTY PPK, raw + JSON-escaped).
    text = _redact_key_blocks(text)
    # 3. Discord (v10/v9/unversioned) and Slack webhooks.
    text = _redact_webhooks(text)
    # 4. Raw + 1x/2x pct-encoded URI & bare userinfo (incl. @/, slash-only pw, spaced [REDACTED]).
    text = _redact_uri_and_bare_userinfo(text)
    # 5. CLI secret flags (-u/-U, --bearer, --token, --password, etc.).
    text = _redact_cli_flags(text)
    # 6. Authorization schemes (RFC 7616 Digest, Bearer, Token, Basic).
    text = _redact_auth_schemes(text)
    # 7. Colon and no-colon API-key/auth headers.
    text = _redact_headers_and_no_colon(text)
    # 8. JSON and JSON-escaped quoted KV secrets.
    text = _redact_quoted_kv(text)
    # 9. Query/param/env secrets (incl. token= [REDACTED] <S>, token=//[REDACTED] <S>).
    text = _redact_params_and_env(text)
    # 10. YAML secret keys (incl. spaced `api key:` and `password:`).
    text = _redact_yaml_kv(text)
    # 11. Standalone smuggled `// [REDACTED] <S>` tails.
    text = _redact_slash_smuggled_tail(text)
    # 12. Known prefix tokens, JWTs, and base64 DER PKCS#8 blobs.
    text = _PREFIX_TOKEN_RE.sub(REDACTED, text)
    # 13. Defer bracket-collapse to the very end.
    text = _BRACKET_COLLAPSE_RE.sub(REDACTED, text)
    return text


def _truncate_str(text: str, limit: int) -> str:
    if limit <= 0:
        return ""
    if len(text) <= limit:
        return text
    return text[:limit]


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
        fallback = {"error": _truncate_str(sanitize_text(f"{type(exc).__name__}: {exc}"), MAX_ERROR_CHARS)}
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
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        dir_fd = os.open(parent, dir_flags)
    except OSError:
        return
    try:
        os.fsync(dir_fd)
    except OSError as exc:
        if exc.errno not in (errno.EINVAL, errno.EBADF, errno.EROFS, getattr(errno, "EOPNOTSUPP", errno.EINVAL)):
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
    except Exception:
        os.close(fd)
        raise


def atomic_write_text(path: str, content: str, *, mode: int = 0o600, max_bytes: int = MAX_WRITE_BYTES) -> None:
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
    except Exception:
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
        except (asyncio.TimeoutError, OSError, RuntimeError):
            pass

    if proc.returncode is None:
        _signal_process_group(proc, signal.SIGTERM)
        try:
            await asyncio.wait_for(proc.wait(), TERMINATE_TIMEOUT_S)
        except asyncio.TimeoutError:
            if proc.returncode is None:
                _signal_process_group(proc, getattr(signal, "SIGKILL", signal.SIGTERM))
                try:
                    await asyncio.wait_for(proc.wait(), KILL_TIMEOUT_S)
                except (asyncio.TimeoutError, ProcessLookupError, OSError):
                    pass
        except (ProcessLookupError, OSError):
            pass


async def _drain_stderr(stream: asyncio.StreamReader | None, chunks: list[bytes], state: dict[str, Any]) -> None:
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
                sentinel = json_dumps_safe({"t": round(time.time(), 3), "kind": "truncated"}) + "\n"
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
            line = json_dumps_safe({"t": round(time.time(), 3), "kind": kind, "data": payload}) + "\n"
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
        self.text.append(clean)
        self._text_chars += len(clean)
        while self._text_chars > MAX_TEXT_BUFFER_CHARS and len(self.text) > 1:
            dropped = self.text.pop(0)
            self._text_chars -= len(dropped)
        if self._text_chars > MAX_TEXT_BUFFER_CHARS and self.text:
            self.text[0] = self.text[0][-MAX_TEXT_BUFFER_CHARS:]
            self._text_chars = len(self.text[0])

    async def request_permission(self, session_id: Any, tool_call: Any, options: Any, **kw: Any) -> Any:
        opts = list(options) if options is not None else []
        self._rec(
            "permission",
            {
                "tool_call": _dump_obj(tool_call, by_alias=True),
                "options": [
                    o.model_dump(mode="json", by_alias=True) if hasattr(o, "model_dump") else o
                    for o in opts
                ],
            },
        )
        pick = next((o for o in opts if getattr(o, "kind", None) in ("allow_once", "allow_always")), None)
        if len(self.perms) < MAX_PERMS:
            raw_title = getattr(tool_call, "title", None)
            title = sanitize_text(raw_title) if isinstance(raw_title, str) else raw_title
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
        if isinstance(update, AgentMessageChunk) and isinstance(update.content, TextContentBlock):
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
            if arg == "--" or (arg.startswith("--") and len(arg) > 2 and arg[2].isalpha()):
                sanitized.append(sanitize_text(arg))
                continue
            if was_user and _NUMERIC_UID_RE.match(arg):
                sanitized.append(arg)
                continue
            sanitized.append(REDACTED)
            if was_scheme and arg.lower() in ("bearer", "token", "basic", "digest"):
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
                redact_scheme_tail = flag in (
                    "bearer", "bearer-token", "auth-bearer", "auth",
                    "authorization", "proxy-authorization",
                )
        elif arg in ("-u", "-U"):
            next_arg = cmd[idx + 1] if idx + 1 < len(cmd) else ""
            if next_arg and (":" in next_arg or (in_curl_like and (arg == "-U" or not _NUMERIC_UID_RE.match(next_arg)))):
                redact_next = True
                redact_next_user = arg == "-u"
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
        out["error"] = _truncate_str(sanitize_text(f"{type(exc).__name__}: {exc}"), MAX_ERROR_CHARS)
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
        except (OSError, ValueError, asyncio.TimeoutError, subprocess.SubprocessError) as exc:
            spawn_failed = True
            out["error"] = _truncate_str(sanitize_text(f"{type(exc).__name__}: {exc}"), MAX_ERROR_CHARS)
        else:
            stderr_task = asyncio.create_task(_drain_stderr(proc.stderr, stderr_chunks, stderr_state))
            conn = connect_to_agent(client, proc.stdin, proc.stdout)
            try:
                init = await asyncio.wait_for(
                    conn.initialize(
                        protocol_version=PROTOCOL_VERSION,
                        client_capabilities=ClientCapabilities(),
                        client_info=Implementation(name="acp-trial", title="ACP trial", version="0.1"),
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
            except (
                RequestError,
                asyncio.TimeoutError,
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
                out["error"] = _truncate_str(
                    sanitize_text(f"{type(exc).__name__}: {exc}"),
                    MAX_ERROR_CHARS,
                )
    finally:
        if proc is not None:
            await _terminate_process_group(proc)
        if stderr_task is not None:
            try:
                await asyncio.wait_for(stderr_task, STDERR_DRAIN_TIMEOUT_S)
            except asyncio.TimeoutError:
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
                out["error"] = _truncate_str(
                    sanitize_text(f"{type(exc).__name__}: {exc}"),
                    MAX_ERROR_CHARS,
                )
        _close_log_safely(log, log_path)

    final_text = sanitize_text("".join(client.text))[-MAX_FINAL_TEXT_CHARS:]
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
        sys.stderr.write(f"error: {sanitize_text(str(exc))}\n")
        return 2
    code, out = await _run_trial(label, workdir, prompt, cmd)
    print(json_dumps_safe(out, indent=1))
    return code


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
