#!/usr/bin/env -S uv run --quiet --script
# /// script
# requires-python = ">=3.11"
# dependencies = ["rapidfuzz>=3.9"]
# ///
"""Resolve a rough name to one directory in ~/src and print its path.

Used by shell-init.bash: inside ~/s, `just NAME` with a NAME that is not a
recipe runs this and changes to the result. The stages run in order and the
first one that finds anything wins:

  1. exact name (case-insensitive)             just herdr
  2. glob, when NAME has * ? or [              just 'physi*'
  3. partial: NAME is a substring              just chess
  4. near miss: one or two edits from a name   just hredr
  5. abbreviation: letters in order (fzf)      just stcf
  6. looser misspelling (rapidfuzz)            just telegrum-bot

One result is printed at once; several open an fzf list on the terminal.
Exit 0 with a path on stdout, 1 for no match, 130 when the list is cancelled.
"""

from __future__ import annotations

import argparse
import errno
import importlib
import math
import os
import pathlib
import pwd
import re
import selectors
import shutil
import stat
import subprocess
import sys
import time
import unicodedata
from collections.abc import Iterable
from pathlib import Path
from typing import Any

TYPO_CUTOFF = 70  # WRatio floor for a name to be offered as a misspelling
MAX_TYPO_CANDIDATES = 12

MAX_QUERY_LEN = 256
MAX_NAMES = 10000
MAX_NAME_LEN = 255
MAX_TOPICS_DEPTH = 64
MAX_TOPICS_ENTRIES = 20000
MAX_TOPICS_SYMLINKS = 20000
MAX_SUBPROCESS_BYTES = 1024 * 1024
MAX_SUBPROCESS_INPUT_BYTES = 1024 * 1024
MAX_SUBPROCESS_TIMEOUT = 600.0
FILTER_TIMEOUT = 10.0
CHOOSE_TIMEOUT = 300.0
MAX_ENV_VAL_LEN = 4096
MAX_DIAGNOSTIC_INPUT = 256 * 1024

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_DIR_OPEN_FLAGS = os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
_MACOS_ROOT_ALIASES = frozenset({"var", "tmp", "etc"})
_ALLOWED_ENV_KEYS = (
    "PATH",
    "TERM",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "COLORTERM",
    "NO_COLOR",
    "CLICOLOR",
    "CLICOLOR_FORCE",
)
_FORBIDDEN_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_EXACT_PATH_TYPES = (Path, pathlib.PosixPath)
_EXACT_SEQ_TYPES = (list, tuple)


# --- Shared diagnostic redactor delegation (with standalone O(N) fallback) ---

_FALLBACK_MAX_LEN = 512
_FALLBACK_REDACTED = "[REDACTED]"
_ELLIPSIS = "..."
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
    str(_RESOLVED_SCRIPT.parents[2] / "bin")
    if len(_RESOLVED_SCRIPT.parents) >= 3
    else ""
)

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
    r"|\x9d[^\x07\x1b\x9c\r\n]*(?:\x07|\x9c|\x1b\\)?"
    r"|\x9b[0-?]*[ -/]*[@-~]"
)
_FALLBACK_BEARER_RE = re.compile(rf"(?i)\b(Bearer[ \t\n]+)({_FALLBACK_BEARER_VAL})")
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
_FALLBACK_MASKED_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9_]{16,}|sk-[A-Za-z0-9_-]{16,})"
)
_FALLBACK_WS_RE = re.compile(r"\s+")
_FALLBACK_LINE_TRANSLATE = {
    0x0D: "\n",
    0x85: "\n",
    0x2028: "\n",
    0x2029: "\n",
    0x09: " ",
}

__all__ = [
    "DEFAULT_MAX_LEN",
    "REDACTED",
    "sanitize_diagnostic",
]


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
    """Cut text at ``cut`` without leaving half of a ``[REDACTED]`` marker."""
    if cut <= 0:
        return ""
    width = len(_FALLBACK_REDACTED)
    start = max(0, cut - width + 1)
    straddle = text.rfind(_FALLBACK_REDACTED, start, cut + width - 1)
    if straddle != -1 and straddle < cut < straddle + width:
        cut = straddle
    return text[:cut]


def _fallback_sanitize_diagnostic(
    value: Any,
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
    if type(value) in (bytes, bytearray, memoryview):
        s = bytes(value).decode("utf-8", errors="replace")
    else:
        try:
            s = str(value)
        except _UNPRINTABLE_ERRORS:
            s = "<unprintable>"
    s = s[:MAX_DIAGNOSTIC_INPUT]
    if "\x1b" in s or "\x9b" in s or "\x9d" in s:
        s = _FALLBACK_ANSI_RE.sub("", s)
    s = s.replace("\r\n", "\n").translate(_FALLBACK_LINE_TRANSLATE)
    category = unicodedata.category
    forbidden = _FORBIDDEN_UNICODE_CATEGORIES
    s = "".join(ch for ch in s if ch == "\n" or category(ch) not in forbidden)
    lower = s.lower()
    if "://" in s and "@" in s:
        s = _FALLBACK_URI_USERINFO_RE.sub(rf"\1{_FALLBACK_REDACTED}@", s)
    if "bearer" in lower:
        s = _FALLBACK_BEARER_RE.sub(_redact_fallback_val, s)
    if "gh" in s or "sk-" in s:
        s = _FALLBACK_MASKED_RE.sub(_FALLBACK_REDACTED, s)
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
            s = _cut_atomic_fallback_redacted(s, max_len - 3) + _ELLIPSIS
        else:
            s = s[:max_len]
    if max_bytes is not None:
        enc = s.encode("utf-8", errors="replace")
        if len(enc) > max_bytes:
            if max_bytes >= 3:
                cut = len(enc[: max_bytes - 3].decode("utf-8", errors="ignore"))
                s = _cut_atomic_fallback_redacted(s, cut) + _ELLIPSIS
            else:
                s = enc[:max_bytes].decode("utf-8", errors="ignore")
    return s


if _BIN_DIR and Path(_BIN_DIR, "diag_redact.py").is_file() and _BIN_DIR not in sys.path:
    sys.path.insert(0, _BIN_DIR)

try:
    from diag_redact import DEFAULT_MAX_LEN, REDACTED
    from diag_redact import sanitize_diagnostic as _shared_sanitize_diagnostic
except ImportError:
    DEFAULT_MAX_LEN = _FALLBACK_MAX_LEN
    REDACTED = _FALLBACK_REDACTED
    _shared_sanitize_diagnostic = _fallback_sanitize_diagnostic


def sanitize_diagnostic(value: Any, *, max_len: int | None = DEFAULT_MAX_LEN) -> str:
    """Scrub terminal escapes/controls and redact credentials via shared bin/diag_redact.py."""
    return _shared_sanitize_diagnostic(
        value, max_len=max_len, max_bytes=None, single_line=True
    )


def _has_forbidden_unicode(text: str) -> bool:
    """Return True if text contains any Unicode Cc, Cf, Cs, Zl, or Zp character."""
    _cat = unicodedata.category
    _cats = _FORBIDDEN_UNICODE_CATEGORIES
    for ch in text:
        code = ord(ch)
        if code < 0x20 or code == 0x7F or 0x80 <= code <= 0x9F:
            return True
        if code >= 0x80 and _cat(ch) in _cats:
            return True
    return False


def _validate_path_text(path: Any, label: str = "path") -> str:
    if type(path) is str:
        raw = path
    elif type(path) in _EXACT_PATH_TYPES:
        raw = os.fspath(path)
    else:
        raise ValueError(f"invalid {label}: expected exact path string")
    if type(raw) is not str or not raw:
        raise ValueError(f"invalid {label}: path must be non-empty text")
    if _has_forbidden_unicode(raw):
        raise ValueError(
            f"invalid {label}: path contains forbidden control or format characters"
        )
    return raw


def _validate_cli_path(path: Any, label: str = "path") -> str:
    raw = _validate_path_text(path, label)
    if raw != raw.strip():
        raise ValueError(
            f"invalid {label}: path must not have leading or trailing whitespace"
        )
    if raw.startswith("-"):
        raise ValueError(f"invalid {label}: path must not start with '-'")
    parts = [p for p in raw.split("/") if p and p != "."]
    if ".." in parts:
        raise ValueError(f"invalid {label}: path traversal '..' is not allowed")
    return raw


def _validate_home_str(home_str: Any) -> str:
    if type(home_str) is not str or not home_str:
        raise ValueError("HOME must be a non-empty absolute path")
    if home_str != home_str.strip():
        raise ValueError("HOME must not have leading or trailing whitespace")
    if _has_forbidden_unicode(home_str):
        raise ValueError("HOME contains forbidden control or format characters")
    if home_str.startswith("~"):
        raise ValueError("HOME must not contain an unexpanded tilde")
    if not home_str.startswith("/"):
        raise ValueError("HOME must be an absolute path")
    parts = [p for p in home_str.split("/") if p and p != "."]
    if ".." in parts:
        raise ValueError("HOME must not contain '..' components")
    return home_str


def _is_safe_root_dir_stat(st: os.stat_result) -> bool:
    if not stat.S_ISDIR(st.st_mode):
        return False
    if st.st_uid != 0:
        return False
    return not ((st.st_mode & 0o022) != 0 and not (st.st_mode & stat.S_ISVTX))


def _open_macos_root_alias(root_fd: int, part: str) -> int | None:
    if sys.platform != "darwin" or part not in _MACOS_ROOT_ALIASES:
        return None
    if not _is_safe_root_dir_stat(os.fstat(root_fd)):
        raise RuntimeError(f"unsafe root directory for alias '{part}'")
    try:
        link_st = os.lstat(part, dir_fd=root_fd)
    except OSError as exc:
        raise RuntimeError(
            f"cannot inspect root alias '{part}': {sanitize_diagnostic(str(exc))}"
        ) from exc
    if not stat.S_ISLNK(link_st.st_mode) or link_st.st_uid != 0:
        raise RuntimeError(f"unsafe root alias symlink '{part}'")
    try:
        target = os.readlink(part, dir_fd=root_fd)
    except OSError as exc:
        raise RuntimeError(
            f"cannot read root alias '{part}': {sanitize_diagnostic(str(exc))}"
        ) from exc
    if target not in (f"private/{part}", f"/private/{part}"):
        raise RuntimeError(f"unexpected root alias target for '{part}'")
    private_fd = os.open("private", _DIR_OPEN_FLAGS, dir_fd=root_fd)
    try:
        if not _is_safe_root_dir_stat(os.fstat(private_fd)):
            raise RuntimeError("unsafe /private directory metadata")
        target_fd = os.open(part, _DIR_OPEN_FLAGS, dir_fd=private_fd)
        if not _is_safe_root_dir_stat(os.fstat(target_fd)):
            os.close(target_fd)
            raise RuntimeError(f"unsafe /private/{part} directory metadata")
        return target_fd
    finally:
        os.close(private_fd)


def _is_symlink_at(dir_fd: int, name: str) -> bool:
    try:
        return stat.S_ISLNK(os.lstat(name, dir_fd=dir_fd).st_mode)
    except OSError:
        return False


def _open_dir_fd_with_path(path: Any, label: str = "path") -> tuple[int, str]:
    raw = _validate_cli_path(path, label)
    is_abs = raw.startswith("/")
    parts = [p for p in raw.split("/") if p and p != "."]
    if is_abs:
        cur_fd = os.open("/", _DIR_OPEN_FLAGS)
        resolved: list[str] = []
    else:
        cur_fd = os.open(".", _DIR_OPEN_FLAGS)
        resolved = []
    try:
        if not stat.S_ISDIR(os.fstat(cur_fd).st_mode):
            raise RuntimeError(f"not a directory: {sanitize_diagnostic(raw)}")
        for idx, part in enumerate(parts):
            try:
                next_fd = os.open(part, _DIR_OPEN_FLAGS, dir_fd=cur_fd)
            except OSError as exc:
                if exc.errno == errno.ELOOP or (
                    exc.errno == errno.ENOTDIR and _is_symlink_at(cur_fd, part)
                ):
                    if is_abs and idx == 0:
                        alias_fd = _open_macos_root_alias(cur_fd, part)
                        if alias_fd is not None:
                            os.close(cur_fd)
                            cur_fd = alias_fd
                            resolved = ["private", part]
                            continue
                    raise RuntimeError(
                        f"symlink or symlink loop rejected in {label}: {sanitize_diagnostic(raw)}"
                    ) from exc
                raise
            if not stat.S_ISDIR(os.fstat(next_fd).st_mode):
                os.close(next_fd)
                raise RuntimeError(f"not a directory: {sanitize_diagnostic(raw)}")
            os.close(cur_fd)
            cur_fd = next_fd
            resolved.append(part)
        if is_abs:
            norm = "/" + "/".join(resolved)
        else:
            norm = "/".join(resolved) if resolved else "."
        return cur_fd, norm
    except BaseException:
        os.close(cur_fd)
        raise


def _open_rel_dir_fd(root_fd: int, parts: list[str]) -> int:
    cur_fd = os.dup(root_fd)
    try:
        for part in parts:
            if not _is_safe_entry_name(part, reject_leading_dash=False):
                raise RuntimeError(
                    f"invalid directory segment: {sanitize_diagnostic(part)}"
                )
            try:
                next_fd = os.open(part, _DIR_OPEN_FLAGS, dir_fd=cur_fd)
            except OSError as exc:
                if exc.errno == errno.ELOOP or (
                    exc.errno == errno.ENOTDIR and _is_symlink_at(cur_fd, part)
                ):
                    raise RuntimeError(
                        f"symlink rejected in directory path: {sanitize_diagnostic(part)}"
                    ) from exc
                raise
            if not stat.S_ISDIR(os.fstat(next_fd).st_mode):
                os.close(next_fd)
                raise RuntimeError(f"not a directory: {sanitize_diagnostic(part)}")
            os.close(cur_fd)
            cur_fd = next_fd
        return cur_fd
    except BaseException:
        os.close(cur_fd)
        raise


def _validated_home(env: dict[str, str] | None = None) -> Path:
    mapping: Any = os.environ if env is None else env
    if "HOME" not in mapping:
        try:
            home_str = pwd.getpwuid(os.getuid()).pw_dir
        except (KeyError, OSError) as exc:
            raise RuntimeError("HOME is unset and passwd lookup failed") from exc
    else:
        home_str = mapping["HOME"]
    clean = _validate_home_str(home_str)
    try:
        fd, norm = _open_dir_fd_with_path(clean, "HOME")
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise RuntimeError("HOME contains a symlink or symlink loop") from exc
        raise RuntimeError(
            f"HOME is not an accessible directory: {sanitize_diagnostic(str(exc))}"
        ) from exc
    os.close(fd)
    return Path(norm)


def _is_safe_entry_name(name: Any, *, reject_leading_dash: bool = True) -> bool:
    if type(name) is not str or not name or len(name) > MAX_NAME_LEN:
        return False
    if name in (".", "..") or "/" in name or "\\" in name:
        return False
    if reject_leading_dash and name.startswith("-"):
        return False
    return not _has_forbidden_unicode(name)


def _validate_entry_name(name: Any, label: str = "directory name") -> str:
    if not _is_safe_entry_name(name, reject_leading_dash=True):
        raise ValueError(f"invalid {label}: {sanitize_diagnostic(name)}")
    return name


def _validate_query(query: Any) -> str:
    if type(query) is not str:
        raise ValueError("invalid query: expected exact str")
    if not query:
        raise ValueError("invalid query: must not be empty")
    if len(query) > MAX_QUERY_LEN:
        raise ValueError(f"invalid query: exceeds {MAX_QUERY_LEN} characters")
    if _has_forbidden_unicode(query):
        raise ValueError(
            "invalid query: contains forbidden control or format characters"
        )
    if query.startswith("-"):
        raise ValueError("invalid query: must not start with '-'")
    return query


def _validate_names(names: Iterable[str]) -> list[str]:
    out: list[str] = []
    for item in names:
        if len(out) >= MAX_NAMES:
            raise ValueError(f"too many candidate names (max {MAX_NAMES})")
        if type(item) is not str:
            raise ValueError("candidate name must be exact str")
        if not _is_safe_entry_name(item, reject_leading_dash=True):
            raise ValueError(f"invalid candidate name: {sanitize_diagnostic(item)}")
        out.append(item)
    return out


def _validate_timeout(timeout: Any) -> float:
    if type(timeout) is bool or type(timeout) not in (int, float):
        raise ValueError("timeout must be a positive finite number")
    try:
        val = float(timeout)
    except OverflowError as exc:
        raise ValueError("timeout overflows float") from exc
    if not math.isfinite(val) or val <= 0.0:
        raise ValueError("timeout must be a positive finite number")
    return min(val, MAX_SUBPROCESS_TIMEOUT)


def _parse_class(
    pattern: str, start: int
) -> tuple[bool, set[str], list[tuple[str, str]], int] | None:
    m = len(pattern)
    j = start + 1
    if j >= m:
        return None
    neg = False
    if pattern[j] == "!":
        neg = True
        j += 1
    if j >= m:
        return None
    body_start = j
    if pattern[j] == "]":
        j += 1
    while j < m and pattern[j] != "]":
        j += 1
    if j >= m:
        return None
    body = pattern[body_start:j]
    chars: set[str] = set()
    ranges: list[tuple[str, str]] = []
    k = 0
    blen = len(body)
    while k < blen:
        if k + 2 < blen and body[k + 1] == "-":
            ranges.append((body[k], body[k + 2]))
            k += 3
        else:
            chars.add(body[k])
            k += 1
    return neg, chars, ranges, j + 1


def _compile_glob(pattern: str) -> list[tuple[str, Any]]:
    tokens: list[tuple[str, Any]] = []
    lit_buf: list[str] = []
    i = 0
    m = len(pattern)

    def flush_lit() -> None:
        if lit_buf:
            tokens.append(("lits", "".join(lit_buf)))
            lit_buf.clear()

    while i < m:
        ch = pattern[i]
        if ch == "*":
            flush_lit()
            if not tokens or tokens[-1][0] != "star":
                tokens.append(("star", None))
            i += 1
        elif ch == "?":
            flush_lit()
            tokens.append(("any", None))
            i += 1
        elif ch == "[":
            parsed = _parse_class(pattern, i)
            if parsed is None:
                lit_buf.append(ch)
                i += 1
            else:
                flush_lit()
                neg, chars, ranges, nxt = parsed
                tokens.append(("class", (neg, chars, ranges)))
                i = nxt
        else:
            lit_buf.append(ch)
            i += 1
    flush_lit()
    return tokens


def _char_in_class(ch: str, spec: tuple[bool, set[str], list[tuple[str, str]]]) -> bool:
    neg, chars, ranges = spec
    matched = ch in chars
    if not matched:
        for lo, hi in ranges:
            if lo <= ch <= hi:
                matched = True
                break
    return (not matched) if neg else matched


def _glob_match_tokens(name: str, tokens: list[tuple[str, Any]]) -> bool:
    """Iterative glob matcher preventing catastrophic regex backtracking."""
    sn = len(name)
    pn = len(tokens)
    si = 0
    pi = 0
    star_pi = -1
    star_si = -1
    while si < sn:
        if pi < pn:
            kind, val = tokens[pi]
            if kind == "star":
                star_pi = pi
                star_si = si
                pi += 1
                continue
            if kind == "lits":
                lit = val
                if si + len(lit) <= sn and name.startswith(lit, si):
                    si += len(lit)
                    pi += 1
                    continue
                if star_pi != -1 and star_pi == pi - 1:
                    found = name.find(lit, star_si + 1)
                    if found == -1:
                        return False
                    star_si = found
                    si = found + len(lit)
                    pi += 1
                    continue
            elif kind == "any" or (kind == "class" and _char_in_class(name[si], val)):
                si += 1
                pi += 1
                continue
        if star_pi != -1:
            star_si += 1
            if star_si > sn:
                return False
            si = star_si
            pi = star_pi + 1
            continue
        return False
    while pi < pn and tokens[pi][0] == "star":
        pi += 1
    return pi == pn


def _glob_match(name: str, pattern: str) -> bool:
    return _glob_match_tokens(name, _compile_glob(pattern))


def _load_rapidfuzz() -> tuple[Any, Any, Any, Any]:
    rapidfuzz_mod: Any = importlib.import_module("rapidfuzz")
    distance_mod: Any = importlib.import_module("rapidfuzz.distance")
    return (
        rapidfuzz_mod.fuzz,
        rapidfuzz_mod.process,
        rapidfuzz_mod.utils,
        distance_mod.DamerauLevenshtein,
    )


def _find_fzf() -> str | None:
    raw = shutil.which("fzf")
    if raw is None:
        return None
    clean = _validate_cli_path(raw, "fzf executable")
    if not os.path.isabs(clean):
        raise RuntimeError(
            f"refusing non-absolute fzf path: {sanitize_diagnostic(clean)}"
        )
    st = os.stat(clean)
    if not stat.S_ISREG(st.st_mode) or not os.access(clean, os.X_OK):
        raise RuntimeError(
            f"fzf path is not an executable regular file: {sanitize_diagnostic(clean)}"
        )
    return clean


def _safe_subprocess_env() -> dict[str, str]:
    env: dict[str, str] = {}
    for key in _ALLOWED_ENV_KEYS:
        val = os.environ.get(key)
        if (
            type(val) is str
            and len(val) <= MAX_ENV_VAL_LEN
            and not _has_forbidden_unicode(val)
        ):
            env[key] = val
    home_val = os.environ.get("HOME")
    if type(home_val) is str:
        try:
            env["HOME"] = _validate_home_str(home_val)
        except ValueError:
            pass
    return env


def _close_fileobj(fileobj: Any) -> None:
    try:
        fileobj.close()
    except OSError:
        pass


def _run_fzf(
    argv: list[str],
    stdin_text: str,
    *,
    timeout: float,
    max_bytes: int = MAX_SUBPROCESS_BYTES,
    max_input_bytes: int = MAX_SUBPROCESS_INPUT_BYTES,
    capture_stderr: bool = True,
) -> tuple[int, str, str]:
    eff_timeout = _validate_timeout(timeout)
    if type(max_bytes) is not int or max_bytes <= 0 or max_bytes > MAX_SUBPROCESS_BYTES:
        raise ValueError("max_bytes must be a positive int within MAX_SUBPROCESS_BYTES")
    if (
        type(max_input_bytes) is not int
        or max_input_bytes <= 0
        or max_input_bytes > MAX_SUBPROCESS_INPUT_BYTES
    ):
        raise ValueError(
            "max_input_bytes must be a positive int within MAX_SUBPROCESS_INPUT_BYTES"
        )
    if type(argv) is not list or not argv:
        raise ValueError("subprocess argv must be a non-empty list")
    for arg in argv:
        if type(arg) is not str or _has_forbidden_unicode(arg):
            raise ValueError("subprocess argv contains invalid argument")
    _validate_cli_path(argv[0], "subprocess executable")
    if not os.path.isabs(argv[0]):
        raise ValueError("subprocess executable must be an absolute path")
    if type(stdin_text) is not str:
        raise ValueError("subprocess input must be exact str")
    input_bytes = stdin_text.encode("utf-8", errors="replace")
    if len(input_bytes) > max_input_bytes:
        raise RuntimeError(f"subprocess input exceeded {max_input_bytes} bytes")

    deadline = time.monotonic() + eff_timeout
    env = _safe_subprocess_env()
    try:
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE if capture_stderr else None,
            bufsize=0,
            close_fds=True,
            env=env,
        )
    except OSError as exc:
        raise RuntimeError(
            f"failed to run {sanitize_diagnostic(argv[0])}: {sanitize_diagnostic(str(exc))}"
        ) from exc

    out_buf: list[bytes] = []
    err_buf: list[bytes] = []
    total_read = 0
    write_view = memoryview(input_bytes)
    written = 0
    sel = selectors.DefaultSelector()
    try:
        if proc.stdin is not None:
            if len(input_bytes) == 0:
                try:
                    proc.stdin.close()
                except OSError:
                    pass
            else:
                try:
                    os.set_blocking(proc.stdin.fileno(), False)
                except OSError:
                    pass
                sel.register(proc.stdin, selectors.EVENT_WRITE, data="stdin")
        if proc.stdout is not None:
            try:
                os.set_blocking(proc.stdout.fileno(), False)
            except OSError:
                pass
            sel.register(proc.stdout, selectors.EVENT_READ, data=out_buf)
        if capture_stderr and proc.stderr is not None:
            try:
                os.set_blocking(proc.stderr.fileno(), False)
            except OSError:
                pass
            sel.register(proc.stderr, selectors.EVENT_READ, data=err_buf)
        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                proc.kill()
                raise RuntimeError(
                    f"subprocess timed out: {sanitize_diagnostic(argv[0])}"
                )
            events = sel.select(timeout=remaining)
            if not events:
                continue
            for key, _ in events:
                if key.data == "stdin":
                    try:
                        chunk_end = min(written + 65536, len(write_view))
                        sent = os.write(key.fd, write_view[written:chunk_end])
                    except BlockingIOError:
                        continue
                    except (BrokenPipeError, OSError):
                        sel.unregister(key.fileobj)
                        _close_fileobj(key.fileobj)
                        continue
                    if sent <= 0:
                        continue
                    written += sent
                    if written >= len(write_view):
                        sel.unregister(key.fileobj)
                        _close_fileobj(key.fileobj)
                    continue
                try:
                    chunk = os.read(key.fd, 65536)
                except BlockingIOError:
                    continue
                if not chunk:
                    sel.unregister(key.fileobj)
                    _close_fileobj(key.fileobj)
                    continue
                total_read += len(chunk)
                if total_read > max_bytes:
                    proc.kill()
                    raise RuntimeError(
                        f"subprocess output exceeded limit: {sanitize_diagnostic(argv[0])}"
                    )
                key.data.append(chunk)
        wait_rem = max(0.1, deadline - time.monotonic())
        try:
            rc = proc.wait(timeout=wait_rem)
        except subprocess.TimeoutExpired as exc:
            proc.kill()
            raise RuntimeError(
                f"subprocess timed out: {sanitize_diagnostic(argv[0])}"
            ) from exc
    finally:
        for key in list(sel.get_map().values()):
            try:
                sel.unregister(key.fileobj)
            except (KeyError, OSError):
                pass
            _close_fileobj(key.fileobj)
        sel.close()
        if proc.poll() is None:
            try:
                proc.kill()
            except OSError:
                pass
            try:
                proc.wait(timeout=1.0)
            except (OSError, subprocess.TimeoutExpired):
                pass
    if type(rc) is not int:
        raise RuntimeError(
            f"invalid subprocess exit code for {sanitize_diagnostic(argv[0])}"
        )
    stdout_text = b"".join(out_buf).decode("utf-8", errors="replace")
    stderr_text = b"".join(err_buf).decode("utf-8", errors="replace")
    return rc, stdout_text, stderr_text


def find(query: str, names: Iterable[str]) -> list[str]:
    """Return the names matching query, best first."""
    clean_query = _validate_query(query)
    clean_names = _validate_names(names)
    if not clean_names:
        return []
    q = clean_query.lower()
    exact = [n for n in clean_names if n.lower() == q]
    if exact:
        return exact
    if any(c in clean_query for c in "*?["):
        tokens = _compile_glob(q)
        return [n for n in clean_names if _glob_match_tokens(n.lower(), tokens)]
    partial = [n for n in clean_names if q in n.lower()]
    if partial:
        return sorted(
            partial, key=lambda n: (not n.lower().startswith(q), len(n), n.lower())
        )
    return (
        near_miss(q, clean_names)
        or abbreviation(clean_query, clean_names)
        or typo(clean_query, clean_names)
    )


def abbreviation(query: str, names: Iterable[str]) -> list[str]:
    """fzf's own matcher in filter mode: query letters in order, ranked."""
    clean_query = _validate_query(query)
    clean_names = _validate_names(names)
    if not clean_names:
        return []
    try:
        fzf_bin = _find_fzf()
        if fzf_bin is None:
            return []
        rc, stdout_text, _ = _run_fzf(
            [fzf_bin, "--ignore-case", f"--filter={clean_query}"],
            "\n".join(clean_names),
            timeout=FILTER_TIMEOUT,
            capture_stderr=True,
        )
    except (OSError, RuntimeError):
        # fzf missing, hung, oversized or failed: let find() fall through to typo().
        return []
    if rc != 0:
        return []
    allowed = set(clean_names)
    raw_lines = stdout_text.split("\n")
    if raw_lines and raw_lines[-1] == "":
        raw_lines.pop()
    return [line for line in raw_lines if line in allowed]


def near_miss(q: str, names: Iterable[str]) -> list[str]:
    """The one name within a keystroke or two of q (swaps count as one), if it stands alone."""
    clean_q = _validate_query(q).lower()
    clean_names = _validate_names(names)
    if len(clean_q) < 3 or not clean_names:
        return []
    _, _, _, damerau = _load_rapidfuzz()
    allowed = 1 if len(clean_q) < 8 else 2
    dist = sorted((damerau.distance(clean_q, n.lower()), n) for n in clean_names)
    best = dist[0][0]
    if best > allowed or (len(dist) > 1 and dist[1][0] <= best + 1):
        return []
    return [dist[0][1]]


def typo(query: str, names: Iterable[str]) -> list[str]:
    """Looser misspellings, best first."""
    clean_query = _validate_query(query)
    clean_names = _validate_names(names)
    if not clean_names:
        return []
    fuzz, process, utils, _ = _load_rapidfuzz()
    scored = process.extract(
        clean_query,
        clean_names,
        scorer=fuzz.WRatio,
        processor=utils.default_process,
        score_cutoff=TYPO_CUTOFF,
        limit=MAX_TYPO_CANDIDATES,
    )
    return [name for name, _, _ in scored]


def topics(farm: str | Path) -> dict[str, str]:
    """Map each ~/src name to the topic directory that holds its link in the farm."""
    try:
        farm_fd, _ = _open_dir_fd_with_path(farm, "farm")
    except FileNotFoundError:
        return {}
    out: dict[str, str] = {}
    visited: set[tuple[int, int]] = set()
    entries_seen = 0
    try:
        root_st = os.fstat(farm_fd)
        if not stat.S_ISDIR(root_st.st_mode):
            raise RuntimeError("farm is not a directory")
        visited.add((root_st.st_dev, root_st.st_ino))
        stack: list[list[str]] = [[]]
        while stack:
            rel_parts = stack.pop()
            depth = len(rel_parts)
            if depth > MAX_TOPICS_DEPTH:
                continue
            cur_fd = (
                os.dup(farm_fd) if depth == 0 else _open_rel_dir_fd(farm_fd, rel_parts)
            )
            try:
                cur_st = os.fstat(cur_fd)
                if not stat.S_ISDIR(cur_st.st_mode):
                    continue
                if depth > 0:
                    key = (cur_st.st_dev, cur_st.st_ino)
                    if key in visited:
                        continue
                    visited.add(key)
                names = sorted(os.listdir(cur_fd))
                entries_seen += len(names)
                if entries_seen > MAX_TOPICS_ENTRIES:
                    raise RuntimeError(f"farm exceeds {MAX_TOPICS_ENTRIES} entries")
                subdirs: list[list[str]] = []
                rel_str = "/".join(rel_parts)
                for name in names:
                    if not _is_safe_entry_name(name, reject_leading_dash=False):
                        continue
                    try:
                        st = os.lstat(name, dir_fd=cur_fd)
                    except OSError:
                        continue
                    if depth == 0:
                        if stat.S_ISDIR(st.st_mode) and not name.startswith("by-"):
                            subdirs.append([name])
                        continue
                    if stat.S_ISLNK(st.st_mode):
                        if len(out) >= MAX_TOPICS_SYMLINKS:
                            raise RuntimeError(
                                f"farm exceeds {MAX_TOPICS_SYMLINKS} symlinks"
                            )
                        out[name] = rel_str
                    elif stat.S_ISDIR(st.st_mode) and depth < MAX_TOPICS_DEPTH:
                        subdirs.append(rel_parts + [name])
                stack.extend(reversed(subdirs))
            finally:
                os.close(cur_fd)
    finally:
        os.close(farm_fd)
    return out


def scan_src_dirs(src: str | Path) -> tuple[str, list[str]]:
    """Open src safely without following symlinks and return (normalized_path, sorted_dir_names)."""
    src_fd, norm_src = _open_dir_fd_with_path(src, "src")
    names: list[str] = []
    try:
        entries = sorted(os.listdir(src_fd), key=str.lower)
        for name in entries:
            if name.startswith("."):
                continue
            if not _is_safe_entry_name(name, reject_leading_dash=True):
                continue
            try:
                child_fd = os.open(name, _DIR_OPEN_FLAGS, dir_fd=src_fd)
            except OSError:
                continue
            try:
                if stat.S_ISDIR(os.fstat(child_fd).st_mode):
                    if len(names) >= MAX_NAMES:
                        raise RuntimeError(
                            f"source directory exceeds {MAX_NAMES} subdirectories"
                        )
                    names.append(name)
            finally:
                os.close(child_fd)
    finally:
        os.close(src_fd)
    return norm_src, names


def choose(query: str, found: Iterable[str], farm: str | Path) -> str:
    """Let the user pick one of several names with the arrow keys."""
    clean_query = _validate_query(query)
    clean_found = _validate_names(found)
    if not clean_found:
        sys.exit(1)
    fzf_bin = _find_fzf()
    if fzf_bin is None:
        print(
            f"{len(clean_found)} matches for '{sanitize_diagnostic(clean_query)}' "
            "(install fzf to pick from a list):",
            file=sys.stderr,
        )
        print("\n".join(f"  {n}" for n in clean_found), file=sys.stderr)
        sys.exit(1)
    topic = topics(farm)
    width = max(len(n) for n in clean_found)
    lines = [f"{n}\t{n.ljust(width)}  {topic.get(n, '')}" for n in clean_found]
    rc, stdout_text, _ = _run_fzf(
        [
            fzf_bin,
            r"--delimiter=\t",
            "--with-nth=2",
            "--no-sort",
            "--reverse",
            "--cycle",
            "--height=~50%",
            "--prompt=~/src> ",
            f"--header={len(clean_found)} matches for '{clean_query}'",
        ],
        "\n".join(lines),
        timeout=CHOOSE_TIMEOUT,
        capture_stderr=False,
    )
    if rc != 0 or not stdout_text.strip():
        sys.exit(130)
    chosen = stdout_text.splitlines()[0].split("\t", 1)[0]
    _validate_entry_name(chosen, "selected directory")
    if chosen not in set(clean_found):
        raise RuntimeError("selected entry is not in candidate list")
    return chosen


def main(argv: list[str] | None = None) -> None:
    try:
        raw_argv = sys.argv[1:] if argv is None else argv
        if type(raw_argv) not in _EXACT_SEQ_TYPES:
            raise ValueError("invalid argv sequence")
        for arg in raw_argv:
            if type(arg) is not str or _has_forbidden_unicode(arg):
                raise ValueError("invalid CLI argument")
        ap = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
        ap.add_argument("query")
        ap.add_argument("--src", type=str, default=None)
        ap.add_argument("--farm", type=str, default=None)
        ap.add_argument(
            "--list",
            action="store_true",
            help="print every match and exit; never prompt",
        )
        a = ap.parse_args(list(raw_argv))
        query = _validate_query(a.query)
        home: Path | None = None
        if a.src is None or a.farm is None:
            home = _validated_home()
        src_path = (
            (home / "src")
            if a.src is None and home is not None
            else _validate_cli_path(a.src, "--src")
        )
        farm_path = (
            (home / "s")
            if a.farm is None and home is not None
            else _validate_cli_path(a.farm, "--farm")
        )
        norm_src, names = scan_src_dirs(src_path)
        found = find(query, names)
        if a.list:
            print("\n".join(found))
            sys.exit(0 if found else 1)
        if not found:
            print(
                f"just: no recipe and no directory in {sanitize_diagnostic(norm_src)} "
                f"matches '{sanitize_diagnostic(query)}'",
                file=sys.stderr,
            )
            sys.exit(1)
        name = found[0] if len(found) == 1 else choose(query, found, farm_path)
        _validate_entry_name(name, "selected directory")
        if name not in set(found):
            raise RuntimeError("selected entry is not in candidate list")
        print(os.path.join(norm_src, name))
    except ValueError as exc:
        print(f"just: {sanitize_diagnostic(str(exc))}", file=sys.stderr)
        sys.exit(2)
    except (RuntimeError, OSError) as exc:
        print(f"just: {sanitize_diagnostic(str(exc))}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
