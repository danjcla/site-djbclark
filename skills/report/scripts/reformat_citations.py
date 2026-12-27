"""Reformat bare ``[E0927]`` citation markers into Markdown footnotes.

Preserves exact CLI invocation and output format documented in
``skills/report/SKILL.md`` while enforcing safe bounded I/O, symlink and
regular-file checks, strict UTF-8 decoding, atomic writes, linear-time
regexes, input/environment validation, and diagnostic redaction via
shared ``bin/diag_redact.py``.
"""

from __future__ import annotations

import errno
import json
import math
import os
import re
import secrets
import stat
import sys
import unicodedata
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path

MAX_PATH_LEN = 4096
MAX_REPORT_BYTES = 16 * 1024 * 1024
MAX_OUTPUT_BYTES = 32 * 1024 * 1024
MAX_EVIDENCE_BYTES = 64 * 1024 * 1024
MAX_EVIDENCE_LINE_BYTES = 1 * 1024 * 1024
MAX_EVIDENCE_LINES = 100_000
MAX_JSON_DEPTH = 64
MAX_JSON_NODES = 100_000
MAX_INT_DIGITS = 4300
MAX_DIAGNOSTIC_LEN = 1024
_READ_CHUNK_BYTES = 65_536
_TEMP_CREATE_ATTEMPTS = 16
_DIR_SYNC_IGNORED_ERRNOS = frozenset(
    code
    for code in (
        errno.EINVAL,
        getattr(errno, "ENOTSUP", None),
        getattr(errno, "EOPNOTSUPP", None),
    )
    if code is not None
)

_DROP_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_EVIDENCE_HEADING_RE = re.compile(
    r"^## (?:\d+\.[ \t]*)?Evidence table\n", re.MULTILINE | re.ASCII
)
_CITATION_MARKER_RE = re.compile(r"\[(E\d{4,})\]", re.ASCII)
_JSON_PRESCAN_RE = re.compile(r'\\.|"|[\[\]{}]|[^\s\[\]{}:,"\\]+', re.DOTALL)
_HAS_ANSI_RE = re.compile(r"[\x1b\x80-\x9f]")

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
    "MAX_DIAGNOSTIC_LEN",
    "REDACTED",
    "main",
    "reformat_content",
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
    r"\x1b(?:\][^\x07\x1b\r\n]*(?:\x07|\x1b\\)?|\[[0-?]*[ -/]*[@-~]|[PX^_][^\x1b\r\n]*(?:\x1b\\)?)"
)
_FALLBACK_CTRL_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069\ud800-\udfff]"
)
_FALLBACK_BEARER_RE = re.compile(rf"(?i)\b(Bearer[ \t\r\n]+)({_FALLBACK_BEARER_VAL})")
_FALLBACK_KV_RE = re.compile(
    rf"""(?i)((?:token|secret|password|api[-_]?key)(?:\\"|["'])?[ \t]*[:=][ \t\r\n]*)({_FALLBACK_QUOTED_OR_RAW})"""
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
    rlen = len(_FALLBACK_REDACTED)
    idx = text.rfind(
        _FALLBACK_REDACTED,
        max(0, cut - rlen + 1),
        min(len(text), cut + rlen - 1),
    )
    if idx != -1 and idx < cut < idx + rlen:
        return text[:idx]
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


def _sanitize_diagnostic(
    value: object,
    *,
    max_len: int = MAX_DIAGNOSTIC_LEN,
    allow_newlines: bool = False,
) -> str:
    """Sanitize untrusted error/warning text via shared bin/diag_redact.py."""
    if value is None:
        return ""
    return sanitize_diagnostic(
        value,
        max_len=None if max_len < 0 else max_len,
        single_line=not allow_newlines,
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


def _validate_text_arg(value: str, label: str, *, max_len: int = MAX_PATH_LEN) -> None:
    if len(value) > max_len:
        raise ValueError(f"{label} exceeds maximum length ({max_len} chars)")
    if "\x00" in value:
        raise ValueError(f"{label} contains NUL byte")
    if _HAS_ANSI_RE.search(value) is not None or _has_control_or_unsafe_char(value):
        raise ValueError(f"{label} contains control or ANSI characters")


def _validate_environment(env: Mapping[str, object] | None = None) -> None:
    environ: Mapping[str, object] = os.environ if env is None else env
    if "HOME" not in environ:
        return
    home = environ["HOME"]
    if type(home) is not str:
        raise ValueError("HOME must be an exact str")
    if not home:
        raise ValueError("HOME must not be empty")
    _validate_text_arg(home, "HOME")
    if not os.path.isabs(home):
        raise ValueError("HOME must be an absolute path")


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
        raw_bytes, _st = _read_regular_file_bytes(
            "evidence.jsonl", dir_fd, MAX_EVIDENCE_BYTES
        )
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
        raise ValueError(
            f"evidence.jsonl exceeds maximum line count ({MAX_EVIDENCE_LINES})"
        )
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
    return (
        value.startswith("E")
        and len(value) > 1
        and value[1:].isascii()
        and value[1:].isdigit()
    )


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
                    new_lines.append(
                        "| id | claim | source (title, kind, family) | locator | tags |"
                    )
                else:
                    id_cell, claim, source, locator, url, tags = cells
                    if _is_evidence_id(id_cell):
                        _validate_evidence_url(id_cell, url)
                        table_data[id_cell] = (claim, source, locator, url)
                        new_first = f"[{id_cell}]({url})"
                        new_row = (
                            f"| {new_first} | {claim} | {source} | {locator} | {tags} |"
                        )
                        if len(new_row[2:-2].split(" | ")) != 5:
                            raise ValueError(
                                f"rewritten row for {id_cell} did not produce 5 cells"
                            )
                        new_lines.append(new_row)
                    else:
                        emit(
                            f"Unexpected data row id format: {_sanitize_diagnostic(line)}"
                        )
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
        new_body
        + ev_table_heading
        + final_rest
        + "\n\n"
        + "\n\n".join(footnotes)
        + "\n"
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
            raw_bytes, orig_st = _read_regular_file_bytes(
                basename, dir_fd, MAX_REPORT_BYTES
            )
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
