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
from pathlib import Path

MARK = re.compile(r"\[\^(E\d{4,})\]")
RUN = re.compile(r"\[\^E\d{4,}\](?:(?:\s*,\s*|\s*)\[\^E\d{4,}\])*")
DEF = re.compile(r"^\[\^(E\d{4,})\]: (.*)$")
TABLE_RE = re.compile(
    r"^## (?:\d+\.\s*)?Evidence table\n", re.MULTILINE
)  # optional section number
FOOT = "## Citation footnotes\n"
FOOT_RE = re.compile(r"^## Citation footnotes\n", re.MULTILINE)

MAX_BYTES = 16 * 1024 * 1024
_READ_CHUNK = 65536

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
    "MAX_BYTES",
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
                    if src_raw:
                        src_resolved = Path(src_raw).resolve()
                        if len(src_resolved.parents) >= 2:
                            dirs.append(str(src_resolved.parents[1] / "bin"))
        except OSError:
            pass
    return dirs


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
    s = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", s)
    s = s.replace("\r\n", "\n").replace("\r", "\n")
    s = re.sub(
        r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069\ud800-\udfff]",
        "",
        s,
    )
    s = re.sub(r"(?i)([a-z][a-z0-9+.-]*://)[^/\s@]+@", rf"\1{_FALLBACK_REDACTED}@", s)
    s = re.sub(r"(?i)(Bearer\s+)[^\s\"']+", rf"\1{_FALLBACK_REDACTED}", s)
    s = re.sub(
        r"(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{16,}|sk-[A-Za-z0-9_-]{16,})",
        _FALLBACK_REDACTED,
        s,
    )
    s = re.sub(
        r"(?i)((?:token|secret|password|api[-_]?key)\s*[:=]\s*)[^\s,;\"']+",
        rf"\1{_FALLBACK_REDACTED}",
        s,
    )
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
        _emit_err(
            f"ERROR: unexpected option: {args[0]} (use '--' before paths starting with '-')"
        )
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
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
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
    text = text.replace("\r\n", "\n").replace("\r", "\n")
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

    dir_flags = (
        os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
    )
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
