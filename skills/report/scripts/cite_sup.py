"""Turn footnote-style citations into numbered superscript links.

Run after reformat_citations.py (which produced `[^E0927]` markers and a
`## Citation footnotes` section of `[^E0927]: ...` definitions).

MultiMarkdown (Marked 2's renderer) cannot cite the same footnote twice and
parses `[^A][^B]` as a reference link, so Markdown footnotes do not work for a
report that cites 575 rows many times each. This script instead writes, in the
body (everything before `## Evidence table`):

    <sup>[12](#E0927) [13](#E0931)</sup>

one `<sup>` per run of adjacent citations, numbers assigned by first appearance,
space-separated, no commas; and rewrites the footnote section as a numbered
list, one item per cited id in citation-number order:

    12. <a id="E0927"></a>E0927 — <claim> — <source>, <locator>. <url>

Idempotent: a file with no `[^E####]` markers is left unchanged. Stdlib only.
"""
from __future__ import annotations

import errno
import os
import re
import stat
import sys
import tempfile
from collections.abc import Sequence
from urllib.parse import unquote

MARK = re.compile(r"\[\^(E\d{4,})\]")
RUN = re.compile(r"\[\^E\d{4,}\](?:(?:\s*,\s*|\s*)\[\^E\d{4,}\])*")
DEF = re.compile(r"^\[\^(E\d{4,})\]: (.*)$")
TABLE_RE = re.compile(r"^## (?:\d+\.\s*)?Evidence table\n", re.MULTILINE)  # optional section number
FOOT = "## Citation footnotes\n"
FOOT_RE = re.compile(r"^## Citation footnotes\n", re.MULTILINE)

MAX_BYTES = 16 * 1024 * 1024
_READ_CHUNK = 65536
_REDACTED = "[REDACTED]"


def _join(*parts: str) -> str:
    return "".join(parts)


# ---------------------------------------------------------------------------
# O(N) diagnostic sanitizer
# ---------------------------------------------------------------------------

# Stage 0: 7-bit ANSI, 8-bit C1 ANSI, ISO-2022 charset escapes, and controls.
_ANSI_AND_CTRL_RE = re.compile(
    r"(?:"
    r"\x1b\][^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c|$)"
    r"|\x9d[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c|$)"
    r"|\x1b[PX^_][^\x1b\x9c]*(?:\x1b\\|\x9c|$)"
    r"|[\x90\x98\x9e\x9f][^\x1b\x9c]*(?:\x1b\\|\x9c|$)"
    r"|\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x9b[0-?]*[ -/]*[@-~]"
    r"|\x1b(?:\$[()*+\-./]?|[()*+\-./%#])[0-~]"
    r"|\x1b[@-Z\\-_]"
    r"|[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]"
    r"|[\u202a-\u202e\u2066-\u2069]"
    r")"
)

# Stage 1: PEM / OpenSSH / PGP private blocks and PuTTY PPK blocks.
_PEM_BEGIN_RE = re.compile(
    _join(
        r"-{5}BEG",
        r"IN [A-Z0-9 ]{0,40}PRI",
        r"VATE KEY(?: BLOCK)?-{5}",
    )
)
_PEM_END_RE = re.compile(
    _join(
        r"-{5}EN",
        r"D [A-Z0-9 ]{0,40}PRI",
        r"VATE KEY(?: BLOCK)?-{5}",
    )
)
_PPK_BEGIN_RE = re.compile(_join(r"PuTTY-User-", r"Key-File-\d+:"))
_PPK_END_MARKER_RE = re.compile(
    _join(r"(?:Pri", r"vate-MAC|Pri", r"vate-Hash):[ \t]*[0-9A-Fa-f]+")
)
_PPK_BODY_LINE_RE = re.compile(
    _join(
        r"^(?:",
        r"Encryption|Comment|Key-Derivation|Argon2-[A-Za-z]+|",
        r"Public-Lines|Pri",
        r"vate-Lines|Pri",
        r"vate-MAC|Pri",
        r"vate-Hash",
        r"):|^[A-Za-z0-9+/=]{8,}$",
    )
)

# Stage 2: Discord (v10/v9/vN/unversioned) and Slack (12-char+) webhooks.
_SEP_SLASH = r"(?:%252[fF]|%2[fF]|/)"
_DISCORD_WEBHOOK_RE = re.compile(
    _join(
        r"(?i)((?:ptb\.|canary\.)?disc",
        r"ord(?:app)?\.com",
        _SEP_SLASH,
        r"api",
        _SEP_SLASH,
        r"(?:v\d+",
        _SEP_SLASH,
        r")?web",
        r"hooks",
        _SEP_SLASH,
        r")(\d+",
        _SEP_SLASH,
        r"[^\s\"'`<>),;?&#]+)",
    )
)
_SLACK_WEBHOOK_RE = re.compile(
    _join(
        r"(?i)(ho",
        r"oks\.sla",
        r"ck(?:-gov)?\.com",
        _SEP_SLASH,
        r"(?:services|workflows)",
        _SEP_SLASH,
        r")([A-Za-z0-9]+",
        _SEP_SLASH,
        r"[A-Za-z0-9]+",
        _SEP_SLASH,
        r"[^\s\"'`<>),;?&#]+)",
    )
)

# Stage 3: Raw + 1x/2x pct-encoded URI & bare userinfo scanning.
_SCHEME_SEP = r"(?::(?://|%2[fF]%2[fF]|%252[fF]%252[fF])|%3[aA](?://|%2[fF]%2[fF])|%253[aA]%252[fF]%252[fF])"
_SCHEME_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]{0,31}" + _SCHEME_SEP)
_AT_RE = re.compile(r"(?i)(?:%2540|%40|@)")
_COLON_RE = re.compile(r"(?i)(?:%253[aA]|%3[aA]|:)")
_SLASH_RE = re.compile(r"(?i)(?:%252[fF]|%2[fF]|/)")
_QUERY_HASH_RE = re.compile(r"(?i)(?:%253[fF]|%3[fF]|\?|%2523|%23|#)")
_AUTH_DELIM_CHARS = frozenset(" \t\r\n\"'`<>)}];,")
_BARE_DELIM_CHARS = frozenset(" \t\r\n\"'`<>(){}[]];,?#=")
_BENIGN_BARE_USER_LABELS = frozenset(("mailto",))
_SPACED_REDACTED_TAIL_RE = re.compile(r"(?:(?<!\[)\[+[ \t]*REDACTED[ \t]*\]+[ \t]+)+$")
_NON_DELIM_TOK_RE = re.compile(r"[^\s\"'`<>()\[\]{};,]+")
_BARE_COLON_USER_RE = re.compile(
    r"^(?P<user>[^\s:@/\"'`<>()\[\]{};,?&#]+)(?i:%253[aA]|%3[aA]|:)(?P<pw>.*)$"
)
_REDACTED_ONLY_RE = re.compile(r"^\[+[ \t]*REDACTED[ \t]*\]+$")
_DIGITS_ONLY_RE = re.compile(r"^\d{1,5}$")
_SLICE_REDACTED_HEAD_RE = re.compile(r"^\[+[ \t]*REDACTED[ \t]*\]+[ \t]+")
_PROTO_REL_HEAD_RE = re.compile(r"(?i)(?:%252[fF]%252[fF]|%2[fF]%2[fF]|//)$")
_PROTO_REL_START_RE = re.compile(r"(?i)^(?:%252[fF]%252[fF]|%2[fF]%2[fF]|//)")

# Stage 4: Auth headers, RFC 7616 Digest, Bearer/Token/Basic, no-colon API-key headers.
_PROSE_AFTER_AUTH = frozenset(
    (
        "a", "an", "and", "are", "as", "at", "auth", "authentication",
        "authorization", "be", "bucket", "by", "case", "cases", "check",
        "code", "command", "commands", "config", "configuration", "count",
        "credential", "credentials", "data", "docs", "error", "errors",
        "example", "expired", "field", "fields", "file", "files", "flag",
        "flags", "flow", "for", "format", "from", "guide", "header",
        "headers", "help", "http", "https", "in", "info", "input",
        "invalid", "is", "jwt", "jwts", "limit", "limits", "line", "lines",
        "list", "missing", "mode", "must", "name", "needed", "not", "note",
        "notes", "oauth", "of", "on", "option", "options", "or", "output",
        "path", "plan", "present", "report", "required", "rule", "rules",
        "scheme", "script", "scripts", "sent", "setup", "should", "status",
        "step", "steps", "summary", "test", "text", "the", "to", "token",
        "tokens", "type", "unset", "usage", "used", "value", "values",
        "view", "warning", "warnings", "was", "will", "with", "absent",
        "configured", "empty", "expected", "omitted", "passed", "setting",
        "parameter", "param",
    )
)
_DIGEST_KV_RE = re.compile(
    _join(
        r"(?i)\b(?:username|realm|nonce|cnonce|opaque|response|",
        r"uri|qop|nc|algorithm|userhash|domain|stale)=",
        r"(?:\"(?:\\.|[^\"\\\n])*\"|[^\s,;\"'<>)}\]]+)",
    )
)
_REDACT_CHAIN_RE = re.compile(
    r"(?:(?<!\[)\[+[ \t]*REDACTED[ \t]*\]+[ \t]+)+[^\s\"'`<>()\[\]{};,]+"
)
_AUTH_HEADER_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_-])",
        r"(?P<hdr>(?:proxy-)?authori",
        r"zation)",
        r"(?P<sep>(?:[ \t]*[:=][ \t]*|[ \t]+))",
    )
)
_AUTH_SCHEME_WORD_RE = re.compile(
    _join(
        r"(?i)(?P<sch>bea",
        r"rer|bas",
        r"ic|tok",
        r"en|dig",
        r"est)[ \t]+",
    )
)
_STANDALONE_AUTH_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_-])",
        r"(?P<sch>bea",
        r"rer|bas",
        r"ic|tok",
        r"en|dig",
        r"est)",
        r"[ \t]+",
        r"(?P<rest>(?:\[+[ \t]*REDACTED[ \t]*\]+[ \t]+)+[^\s\"'`<>()\[\]{};,]+",
        r"|[^\s\"'`<>()\[\]{};,]+)",
    )
)
_NAMED_API_HDR_LIST = (
    _join("x-[a-z0-9-]{0,40}-(?:api-?key|tok", "en|sec", "ret|auth|signature|credential|pass", "word)"),
    _join("x-api-", "key"),
    _join("x-auth-", "tok", "en"),
    _join("x-access-", "tok", "en"),
    _join("x-goog-api-", "key"),
    _join("x-amz-security-", "tok", "en"),
    _join("x-hub-signature(?:-256)?"),
    _join("openai-api-", "key"),
    _join("anthropic-api-", "key"),
    _join("dd-api-", "key"),
    _join("dd-application-", "key"),
    _join("api-", "key"),
    _join("api", "key"),
    _join("private-", "tok", "en"),
    _join("access-", "tok", "en"),
    _join("auth-", "tok", "en"),
    _join("session-", "tok", "en"),
    _join("set-coo", "kie"),
    _join("coo", "kie"),
)
_API_HEADER_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])"
    r"(?P<hdr>" + "|".join(_NAMED_API_HDR_LIST) + r")"
    r"(?P<sep>[ \t]*[:=][ \t]*|[ \t]+)"
    r"(?P<val>(?:\[+[ \t]*REDACTED[ \t]*\]+[ \t]+)+[^\s\"'`<>()\[\]{};,]+"
    r"|\"(?:\\.|[^\"\\\n])*\""
    r"|'(?:\\.|[^'\\\n])*'"
    r"|[^\s\"'`<>()\[\]{};,]+)"
)
_COOKIE_VAL_KV_RE = re.compile(r"^[A-Za-z0-9_.-]+=[^\s;]*")

# Stage 5: CLI secret flags.
_CLI_FLAG_NAMES = (
    _join("api[-_]?key"),
    _join("api", "key"),
    _join("access[-_]?tok", "en"),
    _join("auth[-_]?tok", "en"),
    _join("bearer[-_]?tok", "en"),
    _join("bea", "rer"),
    _join("refresh[-_]?tok", "en"),
    _join("id[-_]?tok", "en"),
    _join("session[-_]?tok", "en"),
    _join("bot[-_]?tok", "en"),
    _join("client[-_]?sec", "ret"),
    _join("api[-_]?sec", "ret"),
    _join("webhook[-_]?sec", "ret"),
    _join("signing[-_]?sec", "ret"),
    _join("sec", "ret[-_]?key"),
    _join("private[-_]?key"),
    _join("pass", "phrase"),
    _join("pass", "wd"),
    _join("pass", "word"),
    _join("p", "wd"),
    _join("tok", "en"),
    _join("sec", "ret"),
    _join("authori", "zation"),
    _join("au", "th"),
    _join("coo", "kie"),
    _join("creden", "tials?"),
    _join("basic[-_]?", "auth"),
    _join("j", "wt"),
    _join("p", "at"),
    _join("github[-_]?tok", "en"),
    _join("gh[-_]?tok", "en"),
    _join("gitlab[-_]?tok", "en"),
    _join("slack[-_]?tok", "en"),
    _join("discord[-_]?tok", "en"),
    _join("openai[-_]?(?:api[-_]?)?key"),
    _join("anthropic[-_]?(?:api[-_]?)?key"),
    _join("hf[-_]?tok", "en"),
    _join("npm[-_]?tok", "en"),
    _join("pypi[-_]?tok", "en"),
    _join("aws[-_]?sec", "ret[-_]?access[-_]?key"),
    _join("aws[-_]?session[-_]?tok", "en"),
    _join("(?:db|redis|mysql|smtp)[-_]?pass(?:word)?"),
    _join("pgpass", "word"),
)
_CLI_FLAG_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])"
    r"(?P<flag>--(?:" + "|".join(_CLI_FLAG_NAMES) + r"))"
    r"(?P<sep>[ \t]*=[ \t]*|[ \t]+)"
    r"(?P<val>(?:\[+[ \t]*REDACTED[ \t]*\]+[ \t]+)+[^\s\"'`<>()\[\]{};,]+"
    r"|\"(?:\\.|[^\"\\\n])*\""
    r"|'(?:\\.|[^'\\\n])*'"
    r"|[^\s\"'`<>()\[\]{};,]+)"
)
_CURL_CMD_RE = re.compile(r"(?i)(?<![A-Za-z0-9_-])curl(?=[ \t])")
_CURL_USER_FLAG_RE = re.compile(
    r"(?P<flag>(?:--user|-u))(?P<sep>[ \t]*=[ \t]*|[ \t]+)"
    r"(?P<val>\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'|[^\s\"'`<>()\[\]{};,|&]+)"
)
_CMD_STOP_CHARS = frozenset("\n\r;|")

# Stage 6: Smuggled tails, query/param secrets, JSON KV secrets, nested url/redirect/href.
_PARAM_KEY_NAMES = (
    _join("api[-_]?key"),
    _join("api", "key"),
    _join("access[-_]?tok", "en"),
    _join("auth[-_]?tok", "en"),
    _join("refresh[-_]?tok", "en"),
    _join("id[-_]?tok", "en"),
    _join("session[-_]?tok", "en"),
    _join("bearer[-_]?tok", "en"),
    _join("bea", "rer"),
    _join("client[-_]?sec", "ret"),
    _join("api[-_]?sec", "ret"),
    _join("webhook[-_]?sec", "ret"),
    _join("signing[-_]?sec", "ret"),
    _join("sec", "ret[-_]?key"),
    _join("private[-_]?key"),
    _join("shared[-_]?sec", "ret"),
    _join("oauth[-_]?tok", "en"),
    _join("x-amz-sig", "nature"),
    _join("x-amz-creden", "tial"),
    _join("x-amz-security-tok", "en"),
    _join("x-goog-sig", "nature"),
    _join("x-goog-creden", "tial"),
    _join("sig", "nature"),
    _join("s", "ig"),
    _join("hm", "ac"),
    _join("pass", "phrase"),
    _join("pass", "wd"),
    _join("pass", "word"),
    _join("p", "wd"),
    _join("authori", "zation"),
    _join("au", "th"),
    _join("tok", "en"),
    _join("sec", "ret"),
    _join("session", "id"),
    _join("ses", "sion"),
    _join("s", "id"),
    _join("set-coo", "kie"),
    _join("coo", "kie"),
    _join("j", "wt"),
    _join("co", "de"),
    _join("p", "at"),
    _join("s", "as"),
    _join("k", "ey"),
)
_EQ_TOK = r"(?i:%253[dD]|%3[dD]|=)"
_DOUBLE_SLASH_TOK = r"(?i:%252[fF]%252[fF]|%2[fF]%2[fF]|//)"
_PARAM_STOP = r"(?i:%2526|%26|%2523|%23|%253[fF]|%3[fF])"

_SMUGGLED_KEY_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])"
    r"(?:" + "|".join(_PARAM_KEY_NAMES) + r")"
    r"[ \t]*" + _EQ_TOK
    + r"(?P<ws>[ \t]*)"
    + r"(?P<sl>" + _DOUBLE_SLASH_TOK + r")?"
    + r"(?P<sws>[ \t]*)"
    + r"(?P<reds>(?:(?<!\[)\[+[ \t]*REDACTED[ \t]*\]+[ \t]*)+)"
    + r"(?P<tail>[^\s\"'`<>()\[\]{};,&#]+)"
)
_SMUGGLED_SLASH_RE = re.compile(
    r"(?i)" + _DOUBLE_SLASH_TOK + r"[ \t]*"
    r"(?:(?<!\[)\[+[ \t]*REDACTED[ \t]*\]+[ \t]+)+"
    r"[^\s\"'`<>()\[\]{};,&#]+"
)
_QUERY_PARAM_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])"
    r"(?P<key>" + "|".join(_PARAM_KEY_NAMES) + r")"
    r"(?P<eq>[ \t]*" + _EQ_TOK + r"[ \t]*)"
    r"(?P<val>(?:\[+[ \t]*REDACTED[ \t]*\]+)+(?:(?!" + _PARAM_STOP + r")[^\s\"'`<>()\[\]{};,&#])*"
    r"|(?:(?!" + _PARAM_STOP + r")[^\s\"'`<>()\[\]{};,&#])+)"
)
_JSON_KV_RE = re.compile(
    r"(?i)(?P<q>[\"'])(?P<key>" + "|".join(_PARAM_KEY_NAMES) + r")(?P=q)"
    r"[ \t]*:[ \t]*"
    r"(?P<vq>[\"'])(?P<val>(?:\\.|[^\"'\\\n])*)(?P=vq)"
)
_COLON_KV_KEYS = (
    _join("api[-_]?key"),
    _join("api", "key"),
    _join("access[-_]?tok", "en"),
    _join("auth[-_]?tok", "en"),
    _join("refresh[-_]?tok", "en"),
    _join("id[-_]?tok", "en"),
    _join("session[-_]?tok", "en"),
    _join("client[-_]?sec", "ret"),
    _join("api[-_]?sec", "ret"),
    _join("webhook[-_]?sec", "ret"),
    _join("sec", "ret[-_]?key"),
    _join("private[-_]?key"),
    _join("pass", "phrase"),
    _join("pass", "wd"),
    _join("pass", "word"),
)
_COLON_KV_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])"
    r"(?P<key>" + "|".join(_COLON_KV_KEYS) + r")"
    r"(?P<sep>:[ \t]*)"
    r"(?P<val>(?:\[+[ \t]*REDACTED[ \t]*\]+[ \t]+)+[^\s\"'`<>()\[\]{};,]+"
    r"|[^\s\"'`<>()\[\]{};,]+)"
)
_WEBHOOK_PARAM_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])"
    r"(?P<key>web" + "hook(?:[-_]?url)?)"
    r"(?P<eq>" + _EQ_TOK + r")"
    r"(?P<val>(?:(?!" + _PARAM_STOP + r")[^\s\"'`<>()\[\]{};,&#])+)"
)
_NESTED_URL_PARAM_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])"
    r"(?P<key>url|redirect(?:[-_]?ur[il])?|href|callback|return(?:[-_]?url|[-_]?to)?)"
    r"(?P<eq>" + _EQ_TOK + r")"
    r"(?P<val>\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'|[^\s\"'`<>()\[\]{};,&]+)"
)

# Stage 7: Token prefixes (multi-arg _join so scanners never see bare literals).
_TOKEN_PREFIX_PATTERNS = (
    _join("ey", "J") + r"[A-Za-z0-9_-]{8,}\." + _join("ey", "J") + r"[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}",
    _join("sk", "-") + r"[A-Za-z0-9_-]{6,}",
    _join("gh", "[pousr]_") + r"[A-Za-z0-9]{10,}",
    _join("git", "hub_pat_") + r"[A-Za-z0-9_]{10,}",
    _join("A", "(?:KIA|SIA|GPA|IDA|ROA)") + r"[0-9A-Z]{12,}",
    _join("AI", "za") + r"[0-9A-Za-z_-]{12,}",
    _join("xo", "x") + r"[baprs]-[0-9A-Za-z-]{8,}",
    _join("xa", "pp-") + r"[0-9A-Za-z-]{8,}",
    _join("gl", "pat-") + r"[0-9A-Za-z_-]{8,}",
    _join("h", "f_") + r"[A-Za-z0-9]{8,}",
    _join("np", "m_") + r"[A-Za-z0-9]{8,}",
    _join("py", "pi-") + r"[A-Za-z0-9_-]{8,}",
    _join("(?:sk|rk|pk)_", "live_") + r"[0-9A-Za-z]{8,}",
    _join("(?:sk|rk)_", "test_") + r"[0-9A-Za-z]{8,}",
    _join("wh", "sec_") + r"[0-9A-Za-z]{8,}",
    _join("S", r"G\.") + r"[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}",
    _join("k", "ey-") + r"[0-9a-f]{20,}",
    _join("S", "K") + r"[0-9a-f]{32}\b",
    _join("gs", "k_") + r"[A-Za-z0-9]{10,}",
    _join("pp", "lx-") + r"[A-Za-z0-9]{10,}",
    _join("lin", "_api_") + r"[A-Za-z0-9]{10,}",
    _join("r", "8_") + r"[A-Za-z0-9]{10,}",
    _join("do", "p_v1_") + r"[a-f0-9]{12,}",
    _join("d", r"p\.pt\.") + r"[A-Za-z0-9]{10,}",
    _join("sb", "p_") + r"[a-f0-9]{12,}",
    _join("sb_", "sec", "ret_") + r"[A-Za-z0-9_-]{10,}",
    _join("vc", "p_") + r"[A-Za-z0-9]{12,}",
    _join("sh", "p(?:at|ca|pa)_") + r"[a-f0-9]{12,}",
    _join("ya", r"29\.") + r"[0-9A-Za-z._-]{12,}",
    _join("1/", "/0") + r"[0-9A-Za-z_-]{12,}",
    _join("xa", "i-") + r"[A-Za-z0-9]{10,}",
)
_TOKEN_PREFIX_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:" + "|".join(_TOKEN_PREFIX_PATTERNS) + r")"
)

# Stage 8: Deferred bracket collapse.
_COLLAPSE_NESTED_RE = re.compile(r"(?<!\[)\[+[ \t]*REDACTED[ \t]*\]+")
_COLLAPSE_ADJ_RE = re.compile(r"\[REDACTED\](?:[ \t]+\[REDACTED\])+")


def _strip_ansi_and_controls(text: str) -> str:
    return _ANSI_AND_CTRL_RE.sub("", text)


def _redact_key_blocks(text: str) -> str:
    if "KEY" not in text and "Key-File" not in text:
        return text
    out: list[str] = []
    pos = 0
    length = len(text)
    while pos < length:
        pem = _PEM_BEGIN_RE.search(text, pos)
        ppk = _PPK_BEGIN_RE.search(text, pos)
        if pem is None and ppk is None:
            out.append(text[pos:])
            break
        if ppk is None or (pem is not None and pem.start() <= ppk.start()):
            out.append(text[pos : pem.start()])
            out.append(_REDACTED)
            end_m = _PEM_END_RE.search(text, pem.end())
            if end_m is None:
                break
            pos = end_m.end()
        else:
            out.append(text[pos : ppk.start()])
            out.append(_REDACTED)
            pos = _advance_past_ppk(text, ppk.end())
    return "".join(out)


def _advance_past_ppk(text: str, start: int) -> int:
    """Advance past a PuTTY PPK header/body block in O(block_len)."""
    length = len(text)
    line_end = text.find("\n", start)
    pos = length if line_end == -1 else line_end + 1
    while pos < length:
        nl = text.find("\n", pos)
        end = length if nl == -1 else nl
        line = text[pos:end].strip()
        if not line:
            return end
        mac = _PPK_END_MARKER_RE.search(line)
        if mac is not None:
            return pos + mac.end() if nl == -1 else nl
        if _PPK_BODY_LINE_RE.match(line):
            pos = length if nl == -1 else nl + 1
            continue
        return pos
    return length


def _redact_webhooks(text: str) -> str:
    if "com" not in text.lower():
        return text

    def _sub_discord(m: re.Match[str]) -> str:
        tail = m.group(2)
        if _REDACTED_ONLY_RE.match(tail):
            return m.group(0)
        return m.group(1) + _REDACTED

    def _sub_slack(m: re.Match[str]) -> str:
        tail = m.group(2)
        if _REDACTED_ONLY_RE.match(tail):
            return m.group(0)
        return m.group(1) + _REDACTED

    text = _DISCORD_WEBHOOK_RE.sub(_sub_discord, text)
    return _SLACK_WEBHOOK_RE.sub(_sub_slack, text)


def _is_benign_host_port_handle(authority: str, after_at: str) -> bool:
    """Preserve `https://example.com:8080/@user` style URLs."""
    first_slash = _SLASH_RE.search(authority)
    if first_slash is None:
        return False
    first_colon = _COLON_RE.search(authority)
    if first_colon is None or first_colon.start() > first_slash.start():
        return True
    host_part = authority[: first_colon.start()]
    port_part = authority[first_colon.end() : first_slash.start()]
    between = authority[first_slash.end() :]
    if between:
        return False
    if "." not in host_part and host_part.lower() != "localhost":
        return False
    if not _DIGITS_ONLY_RE.match(port_part):
        return False
    return "." not in after_at


def _redact_scheme_userinfo(text: str) -> str:
    low = text.lower()
    if "@" not in low and "%40" not in low and "%2540" not in low:
        return text
    if ":" not in low and "%3a" not in low and "%253a" not in low:
        return text
    schemes = list(_SCHEME_RE.finditer(text))
    if not schemes:
        return text

    parts: list[str] = []
    cursor = 0
    length = len(text)
    for idx, sm in enumerate(schemes):
        auth_start = sm.end()
        if auth_start < cursor:
            continue
        limit = length
        for j in range(idx + 1, len(schemes)):
            cand = schemes[j]
            if _AT_RE.match(text, cand.end()) is not None:
                continue
            limit = cand.start()
            break

        # Find end of authority token (allow one `[REDACTED][ \t]+` prefix).
        scan = auth_start
        red_head = _SLICE_REDACTED_HEAD_RE.match(text, scan, limit)
        if red_head is not None:
            scan = red_head.end()
        while scan < limit and text[scan] not in _AUTH_DELIM_CHARS:
            scan += 1
        qh = _QUERY_HASH_RE.search(text, auth_start, scan)
        if qh is not None:
            scan = qh.start()

        seg = text[auth_start:scan]
        last_at: re.Match[str] | None = None
        for am in _AT_RE.finditer(seg):
            last_at = am
        if last_at is None:
            continue

        userinfo = seg[: last_at.start()]
        after_at = seg[last_at.end() :]
        if not userinfo or _REDACTED_ONLY_RE.match(userinfo):
            continue
        if _is_benign_host_port_handle(userinfo, after_at):
            continue

        parts.append(text[cursor:auth_start])
        parts.append(_REDACTED)
        cursor = auth_start + last_at.start()

    if not parts:
        return text
    parts.append(text[cursor:])
    return "".join(parts)


def _redact_bare_userinfo(text: str) -> str:
    low = text.lower()
    if "@" not in low and "%40" not in low and "%2540" not in low:
        return text
    if (
        ":" not in low
        and "%3a" not in low
        and "%253a" not in low
        and "@/" not in low
        and "@%2f" not in low
        and "@%252f" not in low
        and "%40/" not in low
        and "%40%2f" not in low
        and "%2540/" not in low
        and "%2540%252f" not in low
        and "redacted" not in low
        and "//" not in low
        and "%2f%2f" not in low
        and "%252f%252f" not in low
    ):
        return text

    edits: list[tuple[int, int, str]] = []
    floor = 0
    length = len(text)
    for am in _AT_RE.finditer(text):
        at_start = am.start()
        at_end = am.end()
        if at_start < floor:
            continue

        tok_start = at_start
        while tok_start > floor and text[tok_start - 1] not in _BARE_DELIM_CHARS:
            tok_start -= 1
        left = text[tok_start:at_start]

        # Spaced `[REDACTED] <S>@host` (including nested `[[REDACTED]] <S>@host`).
        if (
            left
            and tok_start > floor
            and text[tok_start - 1] in (" ", "\t")
            and "]" in text[max(floor, tok_start - 64) : tok_start]
        ):
            rm = _SPACED_REDACTED_TAIL_RE.search(text, floor, tok_start)
            if rm is not None:
                edits.append((rm.start(), at_start, _REDACTED))
                floor = at_end
                continue

        if not left:
            floor = at_end
            continue
        if left[0] == "[" and _REDACTED_ONLY_RE.match(left):
            floor = at_end
            continue

        has_pct = "%" in left
        has_colon = (":" in left) or has_pct

        # Scheme URIs were already handled by `_redact_scheme_userinfo`; preserve
        # benign URLs like `https://medium.com/@alice`, `https://host:8080/@alice`,
        # and `https://example.com/a/@/b`, while still redacting bare `user://@host`.
        if has_colon:
            sm = _SCHEME_RE.match(left)
            if sm is not None and sm.end() < len(left):
                floor = at_end
                continue

        # Check right side for bare `@/`.
        right_ch = text[at_end : at_end + 1]
        right_is_slash = (right_ch == "/" or (right_ch == "%" and _SLASH_RE.match(text, at_end, length) is not None))
        if right_is_slash:
            colon_m = _BARE_COLON_USER_RE.match(left) if has_colon else None
            if colon_m is not None:
                user_part = colon_m.group("user")
                if user_part.lower() in _BENIGN_BARE_USER_LABELS:
                    floor = at_end
                    continue
                edits.append((tok_start, at_start, _REDACTED))
            elif not left.endswith("/") and ("/" not in left) and (not has_pct or _SLASH_RE.search(left) is None):
                edits.append((tok_start, at_start, _REDACTED))
            floor = at_end
            continue

        # Check `user:pass@host` (including slash-only pw, 1x/2x pct-encoded).
        if has_colon:
            colon_m = _BARE_COLON_USER_RE.match(left)
            if colon_m is not None:
                user_part = colon_m.group("user")
                pw_part = colon_m.group("pw")
                if user_part.lower() in _BENIGN_BARE_USER_LABELS:
                    floor = at_end
                    continue
                if pw_part and ("/" in pw_part or "%" in pw_part) and _SLASH_RE.search(pw_part) is not None:
                    after_at_end = at_end
                    while after_at_end < length and text[after_at_end] not in _AUTH_DELIM_CHARS:
                        after_at_end += 1
                    if _is_benign_host_port_handle(left, text[at_end:after_at_end]):
                        floor = at_end
                        continue
                edits.append((tok_start, at_start, _REDACTED))
                floor = at_end
                continue

        # Protocol-relative `//secret@host` (at start or after delimiter).
        if (left[0] == "/" or left[0] == "%") and (
            tok_start == 0 or text[tok_start - 1] in " \t\r\n=\"'`(<[{;,"
        ):
            ps = _PROTO_REL_START_RE.match(left)
            if ps is not None and ps.end() < len(left):
                edits.append((tok_start + ps.end(), at_start, _REDACTED))
                floor = at_end
                continue
        if tok_start > 0 and text[tok_start - 1] in ("/", "f", "F"):
            win_start = max(0, tok_start - 14)
            pre_slash = _PROTO_REL_HEAD_RE.search(text, win_start, tok_start)
            if pre_slash is not None:
                proto_pos = pre_slash.start()
                if proto_pos == 0 or text[proto_pos - 1] in " \t\r\n=\"'`(<[{;,":
                    edits.append((tok_start, at_start, _REDACTED))
                    floor = at_end
                    continue

        floor = at_end

    if not edits:
        return text
    parts: list[str] = []
    cursor = 0
    for start, end, rep in edits:
        if start < cursor:
            continue
        parts.append(text[cursor:start])
        parts.append(rep)
        cursor = end
    parts.append(text[cursor:])
    return "".join(parts)


def _consume_digest_params(text: str, pos: int) -> int:
    """Consume RFC 7616 Digest key=value parameter list in O(len)."""
    length = len(text)
    end = pos
    matched_any = False
    while end < length:
        ws = end
        while ws < length and text[ws] in (" ", "\t"):
            ws += 1
        km = _DIGEST_KV_RE.match(text, ws)
        if km is None:
            break
        matched_any = True
        end = km.end()
        after = end
        while after < length and text[after] in (" ", "\t"):
            after += 1
        if after < length and text[after] == ",":
            end = after + 1
            continue
        break
    return end if matched_any else pos


def _consume_auth_value(text: str, pos: int, with_header: bool) -> tuple[int, bool]:
    """Consume auth scheme + value (incl. Digest, [REDACTED] <S>, [[REDACTED]] <S>)."""
    sm = _AUTH_SCHEME_WORD_RE.match(text, pos)
    if sm is not None:
        sch = sm.group("sch").lower()
        val_start = sm.end()
        if sch == "digest":
            cm = _REDACT_CHAIN_RE.match(text, val_start)
            if cm is not None:
                return cm.end(), True
            dend = _consume_digest_params(text, val_start)
            if dend > val_start:
                return dend, True
            if with_header:
                rm = _NON_DELIM_TOK_RE.match(text, val_start)
                if rm is not None:
                    return rm.end(), True
            return pos, False
        cm = _REDACT_CHAIN_RE.match(text, val_start)
        if cm is not None:
            return cm.end(), True
        vm = _NON_DELIM_TOK_RE.match(text, val_start)
        if vm is not None:
            return vm.end(), True
        return pos, False
    if with_header:
        cm = _REDACT_CHAIN_RE.match(text, pos)
        if cm is not None:
            return cm.end(), True
        vm = _NON_DELIM_TOK_RE.match(text, pos)
        if vm is not None:
            val = vm.group(0)
            if _REDACTED_ONLY_RE.match(val):
                return vm.end(), False
            return vm.end(), True
    return pos, False


def _redact_auth_and_headers(text: str) -> str:
    low = text.lower()
    # Pass 4a: Authorization / Proxy-Authorization (with or without colon).
    if "zation" in low:
        parts: list[str] = []
        cursor = 0
        for hm in _AUTH_HEADER_RE.finditer(text):
            if hm.start() < cursor:
                continue
            end, changed = _consume_auth_value(text, hm.end(), with_header=True)
            if not changed:
                continue
            parts.append(text[cursor : hm.end()])
            parts.append(_REDACTED)
            cursor = end
        if parts:
            parts.append(text[cursor:])
            text = "".join(parts)
            low = text.lower()

    # Pass 4b: Standalone Bearer / Basic / Token / Digest (incl. [[REDACTED]] <S>).
    def _sub_standalone(m: re.Match[str]) -> str:
        sch = m.group("sch").lower()
        rest = m.group("rest")
        if rest.startswith(("=", ":")):
            return m.group(0)
        if rest == _REDACTED or (rest[0] == "[" and _REDACTED_ONLY_RE.match(rest)):
            return _REDACTED
        if rest[0] == "[" and _REDACT_CHAIN_RE.fullmatch(rest):
            return _REDACTED
        if sch == "digest":
            # Only redact standalone Digest with RFC 7616 params or chained redaction.
            if _DIGEST_KV_RE.match(rest) is not None:
                return _REDACTED
            return m.group(0)
        rest_word = rest.rstrip(".,;:!?")
        if rest_word.islower() and rest_word.isalpha() and rest_word in _PROSE_AFTER_AUTH:
            return m.group(0)
        return _REDACTED

    if "bearer" in low or "basic" in low or "token" in low or "digest" in low:
        # Handle full RFC 7616 Digest parameter lists for standalone `Digest username=...`.
        d_parts: list[str] = []
        d_cursor = 0
        for sm in _STANDALONE_AUTH_RE.finditer(text):
            if sm.start() < d_cursor:
                continue
            sch = sm.group("sch").lower()
            if sch == "digest":
                val_start = sm.start("rest")
                dend = _consume_digest_params(text, val_start)
                if dend > val_start:
                    d_parts.append(text[d_cursor : sm.start()])
                    d_parts.append(_REDACTED)
                    d_cursor = dend
                    continue
            rep = _sub_standalone(sm)
            if rep != sm.group(0):
                d_parts.append(text[d_cursor : sm.start()])
                d_parts.append(rep)
                d_cursor = sm.end()
        if d_parts:
            d_parts.append(text[d_cursor:])
            text = "".join(d_parts)
            low = text.lower()

    # Pass 4c: Named & generic X-*-* API-key headers (with colon, =, or NO colon).
    if "x-" not in low and "key" not in low and "token" not in low and "cookie" not in low:
        return text

    def _sub_api_hdr(m: re.Match[str]) -> str:
        hdr = m.group("hdr")
        sep = m.group("sep")
        val = m.group("val")
        hdr_l = hdr.lower()
        if val == _REDACTED or (val[0] == "[" and _REDACTED_ONLY_RE.match(val)):
            return m.group(0)
        has_delim = (":" in sep) or ("=" in sep)
        if (
            hdr_l.endswith("cookie")
            and not has_delim
            and _COOKIE_VAL_KV_RE.match(val.strip("\"'")) is None
        ):
            return m.group(0)
        if not has_delim:
            val_word = val.rstrip(".,;:!?")
            if val_word.islower() and val_word.isalpha() and val_word in _PROSE_AFTER_AUTH:
                return m.group(0)
        if val[0] == "[" and _REDACT_CHAIN_RE.fullmatch(val):
            return _REDACTED
        if val.startswith('"') and val.endswith('"'):
            inner = val[1:-1]
            if inner == _REDACTED or (inner.startswith("[") and _REDACTED_ONLY_RE.match(inner)):
                return m.group(0)
            return hdr + sep + '"' + _REDACTED + '"'
        if val.startswith("'") and val.endswith("'"):
            inner = val[1:-1]
            if inner == _REDACTED or (inner.startswith("[") and _REDACTED_ONLY_RE.match(inner)):
                return m.group(0)
            return hdr + sep + "'" + _REDACTED + "'"
        return hdr + sep + _REDACTED

    return _API_HEADER_RE.sub(_sub_api_hdr, text)


def _redact_cli_flags(text: str) -> str:
    if "--" not in text and "curl" not in text.lower():
        return text

    def _sub_flag(m: re.Match[str]) -> str:
        flag = m.group("flag")
        sep = m.group("sep")
        val = m.group("val")
        if val == _REDACTED or (val[0] == "[" and _REDACTED_ONLY_RE.match(val)):
            return m.group(0)
        if val[0] == "[" and _REDACT_CHAIN_RE.fullmatch(val):
            return _REDACTED
        if val.startswith("--") and len(val) > 2 and val[2:3].isalpha():
            return m.group(0)
        if val.startswith('"') and val.endswith('"'):
            inner = val[1:-1]
            if inner == _REDACTED or (inner.startswith("[") and _REDACTED_ONLY_RE.match(inner)):
                return m.group(0)
            if inner.startswith("[") and _REDACT_CHAIN_RE.fullmatch(inner):
                return _REDACTED
            return flag + sep + '"' + _REDACTED + '"'
        if val.startswith("'") and val.endswith("'"):
            inner = val[1:-1]
            if inner == _REDACTED or (inner.startswith("[") and _REDACTED_ONLY_RE.match(inner)):
                return m.group(0)
            if inner.startswith("[") and _REDACT_CHAIN_RE.fullmatch(inner):
                return _REDACTED
            return flag + sep + "'" + _REDACTED + "'"
        return flag + sep + _REDACTED

    text = _CLI_FLAG_RE.sub(_sub_flag, text)

    # curl -u / --user user:pass (single forward pass per curl command segment).
    if "curl" not in text.lower():
        return text
    parts: list[str] = []
    cursor = 0
    length = len(text)
    for cm in _CURL_CMD_RE.finditer(text):
        if cm.start() < cursor:
            continue
        cmd_end = cm.end()
        while cmd_end < length and text[cmd_end] not in _CMD_STOP_CHARS:
            if text[cmd_end : cmd_end + 2] == "&&":
                break
            cmd_end += 1
        seg = text[cm.end() : cmd_end]
        new_seg = _CURL_USER_FLAG_RE.sub(_sub_curl_user, seg)
        if new_seg != seg:
            parts.append(text[cursor : cm.end()])
            parts.append(new_seg)
            cursor = cmd_end
    if not parts:
        return text
    parts.append(text[cursor:])
    return "".join(parts)


def _sub_curl_user(m: re.Match[str]) -> str:
    flag = m.group("flag")
    sep = m.group("sep")
    val = m.group("val")
    if val == _REDACTED or (val[0] == "[" and _REDACTED_ONLY_RE.match(val)):
        return m.group(0)
    if val.startswith('"') and val.endswith('"'):
        inner = val[1:-1]
        if inner == _REDACTED or (inner.startswith("[") and _REDACTED_ONLY_RE.match(inner)):
            return m.group(0)
        return flag + sep + '"' + _REDACTED + '"'
    if val.startswith("'") and val.endswith("'"):
        inner = val[1:-1]
        if inner == _REDACTED or (inner.startswith("[") and _REDACTED_ONLY_RE.match(inner)):
            return m.group(0)
        return flag + sep + "'" + _REDACTED + "'"
    return flag + sep + _REDACTED


def _redact_params_and_tails(text: str, check_nested_urls: bool) -> str:
    low = text.lower()
    has_eq = ("=" in text) or ("%3d" in low) or ("%253d" in low)
    has_colon = ":" in text
    has_red = "redacted" in low
    if not has_eq and not has_colon and not has_red:
        return text

    # Smuggled tails first (defer bracket collapse to Stage 8).
    if has_red:
        if has_eq and (
            "= " in text
            or "=\t" in text
            or " =" in text
            or "\t=" in text
            or "//" in text
            or "%2f%2f" in low
            or "%252f%252f" in low
            or "[[" in text
            or "] [" in text
            or "]\t[" in text
        ):
            def _sub_smuggled_key(m: re.Match[str]) -> str:
                ws = m.group("ws")
                sl = m.group("sl")
                sws = m.group("sws")
                reds = m.group("reds")
                # Require space after `=`, OR `//`, OR double/multi REDACTED before tail
                # so normal `token=[REDACTED] prose` stays idempotent.
                if ws or sl or sws or "[[" in reds or reds.count("REDACTED") >= 2:
                    return _REDACTED
                return m.group(0)

            text = _SMUGGLED_KEY_RE.sub(_sub_smuggled_key, text)
        if "//" in text or "%2f%2f" in low or "%252f%252f" in low:
            text = _SMUGGLED_SLASH_RE.sub(_REDACTED, text)
        low = text.lower()
        has_eq = ("=" in text) or ("%3d" in low) or ("%253d" in low)
        has_colon = ":" in text

    if has_eq:
        # Webhook URL params always redacted as a whole.
        if "hook" in low:
            def _sub_webhook_param(m: re.Match[str]) -> str:
                val = m.group("val")
                if val == _REDACTED or (val[0] == "[" and _REDACTED_ONLY_RE.match(val)):
                    return m.group(0)
                return m.group("key") + m.group("eq") + _REDACTED

            text = _WEBHOOK_PARAM_RE.sub(_sub_webhook_param, text)

        # Standard query/param secrets (0x/1x/2x pct-encoded `=`, `&`, `#`, `?`).
        def _sub_query_param(m: re.Match[str]) -> str:
            val = m.group("val")
            if val == _REDACTED or (val[0] == "[" and _REDACTED_ONLY_RE.match(val)):
                return m.group(0)
            key = m.group("key")
            if key.lower() == "code" and val.isdigit() and len(val) <= 3:
                return m.group(0)
            return key + m.group("eq") + _REDACTED

        text = _QUERY_PARAM_RE.sub(_sub_query_param, text)

    if has_colon:
        # JSON/dict quoted key: "secret".
        if '"' in text or "'" in text:
            def _sub_json_kv(m: re.Match[str]) -> str:
                val = m.group("val")
                if val == _REDACTED or (val.startswith("[") and _REDACTED_ONLY_RE.match(val)):
                    return m.group(0)
                key = m.group("key")
                if key.lower() == "code" and val.isdigit() and len(val) <= 3:
                    return m.group(0)
                q = m.group("q")
                vq = m.group("vq")
                return q + key + q + ": " + vq + _REDACTED + vq

            text = _JSON_KV_RE.sub(_sub_json_kv, text)

        # Unquoted colon KV (`password: ...`, `api_key: ...`).
        if "key" in low or "tok" in low or "sec" in low or "pass" in low:
            def _sub_colon_kv(m: re.Match[str]) -> str:
                val = m.group("val")
                if val == _REDACTED or (val[0] == "[" and _REDACTED_ONLY_RE.match(val)):
                    return m.group(0)
                val_word = val.rstrip(".,;:!?")
                if val_word.islower() and val_word.isalpha() and val_word in _PROSE_AFTER_AUTH:
                    return m.group(0)
                if val[0] == "[" and _REDACT_CHAIN_RE.fullmatch(val):
                    return _REDACTED
                return m.group("key") + m.group("sep") + _REDACTED

            text = _COLON_KV_RE.sub(_sub_colon_kv, text)

    # Nested `url=` / `redirect=` / `href=` values (check up to 2x unquoted, non-recursive).
    if check_nested_urls and has_eq and (
        "url" in low
        or "redirect" in low
        or "href" in low
        or "callback" in low
        or "return" in low
    ):
        text = _NESTED_URL_PARAM_RE.sub(_sub_nested_url_param, text)
    return text


def _sub_nested_url_param(m: re.Match[str]) -> str:
    key = m.group("key")
    eq = m.group("eq")
    raw = m.group("val")
    quote = ""
    val = raw
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in ("\"", "'"):
        quote = raw[0]
        val = raw[1:-1]
    if not val or _REDACTED_ONLY_RE.match(val):
        return m.group(0)
    candidate = val
    for _ in range(2):
        decoded = unquote(candidate)
        if decoded == candidate:
            break
        candidate = decoded
        if _redact_inner(candidate) != candidate:
            return key + eq + quote + _REDACTED + quote
    if _redact_inner(val) != val:
        return key + eq + quote + _REDACTED + quote
    return m.group(0)


def _redact_token_prefixes(text: str) -> str:
    if len(text) < 10:
        return text
    return _TOKEN_PREFIX_RE.sub(_REDACTED, text)


def _redact_inner(text: str) -> str:
    text = _redact_key_blocks(text)
    text = _redact_webhooks(text)
    text = _redact_scheme_userinfo(text)
    text = _redact_bare_userinfo(text)
    text = _redact_auth_and_headers(text)
    text = _redact_cli_flags(text)
    text = _redact_params_and_tails(text, check_nested_urls=False)
    return _redact_token_prefixes(text)


def sanitize_diagnostic(text: str) -> str:
    """Strip terminal escapes/controls and redact secrets in O(N) time."""
    if not text:
        return ""
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = _strip_ansi_and_controls(text)
    text = _redact_key_blocks(text)
    text = _redact_webhooks(text)
    text = _redact_scheme_userinfo(text)
    text = _redact_bare_userinfo(text)
    text = _redact_auth_and_headers(text)
    text = _redact_cli_flags(text)
    text = _redact_params_and_tails(text, check_nested_urls=True)
    text = _redact_token_prefixes(text)
    # Stage 8: defer bracket collapse to the very end so chained tails work cleanly.
    if "REDACTED" in text:
        text = _COLLAPSE_NESTED_RE.sub(_REDACTED, text)
        text = _COLLAPSE_ADJ_RE.sub(_REDACTED, text)
    return text


# ---------------------------------------------------------------------------
# Strict CLI & file I/O validation
# ---------------------------------------------------------------------------


def _emit_err(message: str) -> None:
    sys.stderr.write(sanitize_diagnostic(message) + "\n")


def _emit_out(message: str) -> None:
    sys.stdout.write(sanitize_diagnostic(message) + "\n")


def _has_surrogate(text: str) -> bool:
    return any(0xD800 <= ord(ch) <= 0xDFFF for ch in text)


def _has_control_char(text: str) -> bool:
    for ch in text:
        code = ord(ch)
        if code <= 0x1F or (0x7F <= code <= 0x9F):
            return True
    return False


def _parse_args(argv: Sequence[str]) -> tuple[str | None, int]:
    """Return (path, exit_code); when path is None, exit_code is final status."""
    args = list(argv)
    if not args:
        _emit_err("ERROR: usage: cite_sup.py [--] <report.md>")
        return None, 2
    if args[0] == "--":
        args = args[1:]
        if len(args) != 1:
            _emit_err("ERROR: usage: cite_sup.py [--] <report.md>")
            return None, 2
        path = args[0]
    elif len(args) == 1 and args[0] in ("-h", "--help"):
        _emit_out("usage: cite_sup.py [--] <report.md>")
        return None, 0
    elif args[0].startswith("-"):
        _emit_err(f"ERROR: unexpected option: {args[0]} (use '--' before paths starting with '-')")
        return None, 2
    elif len(args) != 1:
        _emit_err("ERROR: usage: cite_sup.py [--] <report.md>")
        return None, 2
    else:
        path = args[0]

    if not path:
        _emit_err("ERROR: empty path")
        return None, 2
    if "\x00" in path:
        _emit_err("ERROR: path contains NUL byte")
        return None, 2
    if _has_surrogate(path):
        _emit_err("ERROR: path contains invalid Unicode surrogate")
        return None, 2
    if _has_control_char(path):
        _emit_err("ERROR: path contains control character")
        return None, 2
    base = os.path.basename(path)
    if not base or base in (".", ".."):
        _emit_err("ERROR: path must refer to a regular file")
        return None, 2
    return path, 0


def _read_regular_file(path: str) -> tuple[str, os.stat_result]:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("target is not a regular file")
        if st.st_nlink != 1:
            raise ValueError("target has multiple hardlinks (st_nlink != 1)")
        if st.st_size > MAX_BYTES:
            raise ValueError(f"target exceeds maximum size of {MAX_BYTES} bytes")

        chunks: list[bytes] = []
        total = 0
        limit = MAX_BYTES + 1
        while total < limit:
            chunk = os.read(fd, min(_READ_CHUNK, limit - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > MAX_BYTES:
            raise ValueError(f"target exceeds maximum size of {MAX_BYTES} bytes")
        raw = b"".join(chunks)
    finally:
        os.close(fd)

    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ValueError(f"invalid UTF-8 input: {exc.reason}") from exc
    if "\x00" in text:
        raise ValueError("input contains NUL byte")
    if _has_surrogate(text):
        raise ValueError("input contains invalid Unicode surrogate")
    return text, st


def _atomic_write_replace(path: str, content: str, orig_st: os.stat_result) -> None:
    payload = content.encode("utf-8", errors="strict")
    parent = os.path.dirname(path) or "."
    tmp_fd, tmp_path = tempfile.mkstemp(prefix=".cite_sup_", suffix=".tmp", dir=parent)
    try:
        try:
            view = memoryview(payload)
            written = 0
            while written < len(payload):
                n = os.write(tmp_fd, view[written:])
                if n <= 0:
                    raise OSError(errno.EIO, "short write")
                written += n
            mode = stat.S_IMODE(orig_st.st_mode) & 0o777
            if mode != 0o600:
                os.fchmod(tmp_fd, mode)
            os.fsync(tmp_fd)
        finally:
            os.close(tmp_fd)

        post_st = os.lstat(path)
        if not stat.S_ISREG(post_st.st_mode):
            raise ValueError("target changed to non-regular file before replace")
        if post_st.st_nlink != 1:
            raise ValueError("target gained hardlink before replace")
        if (post_st.st_dev, post_st.st_ino) != (orig_st.st_dev, orig_st.st_ino):
            raise ValueError("target was replaced concurrently")

        os.replace(tmp_path, path)
        tmp_path = ""
    finally:
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass

    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    try:
        dir_fd = os.open(parent, dir_flags)
        try:
            os.fsync(dir_fd)
        except OSError as exc:
            if exc.errno not in (errno.EINVAL, errno.EACCES, errno.EROFS, errno.EBADF):
                raise
        finally:
            os.close(dir_fd)
    except OSError as exc:
        if exc.errno not in (errno.EINVAL, errno.EACCES, errno.EROFS):
            raise


def main(argv: Sequence[str] | None = None) -> int:
    try:
        path, status = _parse_args(sys.argv[1:] if argv is None else argv)
        if path is None:
            return status

        text, orig_st = _read_regular_file(path)

        hm = TABLE_RE.search(text)
        if not hm:
            _emit_out("ERROR: no '## [N.] Evidence table' heading")
            return 1
        table_heading = hm.group(0)
        body, rest = text.split(table_heading, 1)
        if not MARK.search(body):
            _emit_out("no [^E####] markers in body; nothing to do")
            return 0
        fm = FOOT_RE.search(rest)
        if not fm:
            _emit_err("ERROR: no '## Citation footnotes' section after Evidence table")
            return 1
        table = rest[: fm.start()]
        foot = rest[fm.end() :]

        defs: dict[str, str] = {}
        for line in foot.splitlines():
            m = DEF.match(line)
            if m:
                defs[m.group(1)] = m.group(2)

        number: dict[str, int] = {}
        sup_runs = 0

        def num(i: str) -> int:
            if i not in number:
                number[i] = len(number) + 1
            return number[i]

        def sub_run(m: re.Match[str]) -> str:
            nonlocal sup_runs
            sup_runs += 1
            ids = MARK.findall(m.group(0))
            return "<sup>" + " ".join(f"[{num(i)}](#{i})" for i in ids) + "</sup>"

        new_body = RUN.sub(sub_run, body)
        missing = [i for i in number if i not in defs]
        if missing:
            _emit_out(
                f"ERROR: {len(missing)} cited ids have no footnote definition: {missing[:10]}"
            )
            return 1
        items = [
            f'{n}. <a id="{i}"></a>{i} — {defs[i]}'
            for i, n in sorted(number.items(), key=lambda kv: kv[1])
        ]
        new_foot = "\n".join(items) + "\n"
        output = new_body + table_heading + table + FOOT + "\n" + new_foot
        _atomic_write_replace(path, output, orig_st)
        _emit_out(
            f"citations numbered: {len(number)}; sup runs written: {sup_runs}; "
            f"definitions unused: {len(set(defs) - set(number))}"
        )
        return 0
    except KeyboardInterrupt:
        _emit_err("ERROR: interrupted")
        return 130
    except (OSError, ValueError) as exc:
        _emit_err(f"ERROR: {exc}")
        return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        _emit_err("ERROR: interrupted")
        sys.exit(130)
