#!/usr/bin/env python3
"""Search the S1 archive with ugrep (design: docs/plans/s1-archive-ugrep.md, sections 3 and 6).

The archive is `ROOT/sessions/<producer>/<h2>/<slug>-<h12>.jsonl.zst`: one zstd
file (possibly several concatenated frames) per source, one JSON record per
line. This module is a thin driver around two external programs and keeps no
database and no copy of the text:

- `ugrep -z` searches the compressed files; `ugrep-indexer -z` builds the
  optional `._UG#_Store` index files that let `ugrep --index` skip files.
- Python decodes only the lines ugrep reports, to cut a snippet from the
  decoded `raw` and to check the match on the decoded text.

Subcommands: `search`, `neighbours`, `index`, `stats`, `check`.

How a search runs
-----------------
1. ugrep lists the files whose bytes contain the needle (`-l`). The needle is
   JSON-escaped first, because the files hold JSON: a phrase with a quote,
   backslash or newline appears in the file as `\\"`, `\\\\` or `\\n`.
2. Candidate files are ordered newest mtime first; sixteen at a time, ugrep
   prints their matching lines (`--format`), Python parses them, re-checks the
   needle on the decoded `raw`, applies `--producer/--since`, and cuts the
   snippet. Within one file the newest record comes first. It stops at
   `--limit` rows.
3. A record whose bytes are not UTF-8 is stored base64 (`raw_b64`), so ugrep
   cannot see its text. Every file that holds one is decoded and scanned in
   Python instead, so those events stay searchable.

Modes: `trigram` is a literal substring; `fts` needs every whitespace-separated
word somewhere in the same record's `raw`, in any order (ugrep `--and`, then the
same check in Python). Both are case-insensitive unless `--case-sensitive`: a
case-insensitive pattern makes ugrep-indexer's index nearly useless (measured in
the NOTES of the slice that wrote this), so `--case-sensitive` is the fast path
when an index exists. A needle without letters that have case (hex, digits) is
searched case-sensitively automatically.

Everything user- or archive-derived reaches ugrep as an argv element only, a
pattern always right after `-e`, a path always after `--`; no shell is involved.
The only text from archive content that ever appears in an argv is the event id
`neighbours` searches for, validated as 64 hex characters first.

Known ugrep-indexer behaviour: a file appended in the same second as an index
run can be missed by `--index` until the next run. `search --no-index` searches
without the index; the 15 minute cycle (append, then index) makes a miss
need an append within one second after the index pass.

Exit codes: 0 hits, 1 no hits, 2 usage, 3 ugrep missing or failed.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import collections
import json
import os
import re
import shutil
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from compression import zstd

PROJECTION_CHARS = 8192

# SQLite up to 3.53 decodes the noncharacters U+FFFE and U+FFFF as U+FFFD;
# 3.54.0 (2026-10-09) keeps them. The same text then tokenizes differently
# under the two, and an FTS5 integrity-check written by one fails under the
# other. Indexed text stores them as U+FFFD, the way the older builds read it.
_NONCHARACTERS = str.maketrans({0xFFFE: 0xFFFD, 0xFFFF: 0xFFFD})

ENV_ROOT = "S1_ARCHIVE_ROOT"
DEFAULT_ROOT = "~/.local/share/s1-archive"
ENV_UGREP = "S1_UGREP"
ENV_INDEXER = "S1_UGREP_INDEXER"
FILE_SUFFIX = ".jsonl.zst"
SNIPPET_CHARS = 240
CHUNK_FILES = 16
DEFAULT_ACCURACY = 1
INDEX_REPAIR_ROUNDS = 3
_EVENT_ID = re.compile(r"[0-9a-f]{64}")
_PRODUCER = re.compile(r"[A-Za-z0-9._-]+")
_TYPE_TAG = re.compile(rb'"t":"([a-z]+)"')
_B64_MARK = '"raw_b64":"'
# Flags every ugrep run shares: decompress, treat as text (a stray invalid byte
# must not turn a record into "Binary file matches"), ignore .ugrep config
# files in cwd/home, never colour, literal strings.
_UGREP_BASE = ("-z", "-a", "-F", "--no-config", "--color=never")


class ToolError(RuntimeError):
    """ugrep or ugrep-indexer is missing or failed: exit code 3."""


class UsageError(ValueError):
    """A bad flag or argument: exit code 2."""


def project(payload: bytes) -> str:
    """The searchable head of an event, as text.

    JSON payloads are flattened to their scalar values: indexing raw JSON
    means indexing keys and punctuation, which pollutes every query with
    structural noise. Non-JSON falls back to decoded text.
    """
    return _project(payload).translate(_NONCHARACTERS)


def _project(payload: bytes) -> str:
    # Lossless row envelopes may be much larger than the projection window.
    # Their canonical JSON puts this key first, so decode just its JSON string
    # instead of parsing a deliberately truncated document or indexing base64.
    projection_prefix = b'{"_s1_search_text":'
    if payload.startswith(projection_prefix):
        try:
            projected, _ = json.JSONDecoder().raw_decode(
                payload[len(projection_prefix) :].decode("utf-8")
            )
        except (UnicodeDecodeError, ValueError):
            projected = None
        if isinstance(projected, str):
            return projected[:PROJECTION_CHARS]

    head = payload[: PROJECTION_CHARS * 2]
    try:
        obj = json.loads(head.decode("utf-8", errors="replace"))
    except (ValueError, UnicodeDecodeError):
        return head.decode("utf-8", errors="replace")[:PROJECTION_CHARS]

    parts: list[str] = []

    def walk(node: Any) -> None:
        if len(" ".join(parts)) > PROJECTION_CHARS:
            return
        if isinstance(node, dict):
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)
        elif isinstance(node, str):
            parts.append(node)
        elif node is not None:
            parts.append(str(node))

    walk(obj)
    return " ".join(parts)[:PROJECTION_CHARS]


# ---------------------------------------------------------------- tools and paths


def _find_tool(env_name: str, name: str, fallbacks: tuple[str, ...]) -> str:
    """Absolute path of an executable: env override, PATH, then known install dirs."""
    override = os.environ.get(env_name)
    if override:
        candidates = [override]
    else:
        found = shutil.which(name)
        candidates = ([found] if found else []) + [os.path.expanduser(p) for p in fallbacks]
    for candidate in candidates:
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    raise ToolError(f"{name} not found or not executable (tried: {', '.join(candidates) or 'PATH'})")


def ugrep_path() -> str:
    return _find_tool(ENV_UGREP, "ugrep", ("/opt/homebrew/bin/ugrep", "/usr/local/bin/ugrep"))


def indexer_path() -> str:
    return _find_tool(ENV_INDEXER, "ugrep-indexer",
                      ("~/.local/bin/ugrep-indexer", "/opt/homebrew/bin/ugrep-indexer",
                       "/usr/local/bin/ugrep-indexer"))


def resolve_root(flag: str | None) -> Path:
    """The archive root: flag, else $S1_ARCHIVE_ROOT, else the default. Must exist."""
    raw = flag or os.environ.get(ENV_ROOT) or DEFAULT_ROOT
    root = Path(raw).expanduser().resolve()
    if not root.is_dir():
        raise UsageError(f"archive root does not exist: {root}")
    return root


def _run(argv: list[str], *, cwd: Path | None = None) -> subprocess.CompletedProcess[bytes]:
    try:
        return subprocess.run(argv, capture_output=True, cwd=cwd, check=False)
    except OSError as exc:
        raise ToolError(f"cannot run {argv[0]}: {exc}") from exc


def _stderr_text(proc: subprocess.CompletedProcess[bytes]) -> str:
    return proc.stderr.decode("utf-8", errors="replace").strip()


def _ugrep(argv: list[str]) -> subprocess.CompletedProcess[bytes]:
    """Run ugrep. rc 0/1 are hits/no hits; any other rc without stdout is a failure.

    A corrupt file makes ugrep print an error and carry on with the rest, so a run
    with output is accepted and its stderr is passed on as a warning.
    """
    proc = _run([ugrep_path(), *argv])
    if proc.returncode not in (0, 1) and not proc.stdout:
        raise ToolError(f"ugrep failed (rc={proc.returncode}): {_stderr_text(proc)[:500]}")
    if proc.stderr.strip():
        print(f"ugrep: {_stderr_text(proc)[:500]}", file=sys.stderr)
    return proc


# ---------------------------------------------------------------- query building


def _json_escape(text: str) -> str:
    """How `text` appears inside a JSON string in an archive line."""
    return json.dumps(text, ensure_ascii=False)[1:-1]


def _has_case(text: str) -> bool:
    return text.lower() != text.upper()


def _check_encodable(text: str, what: str) -> None:
    try:
        text.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise UsageError(f"{what} is not valid UTF-8") from exc


def _needles(phrase: str, mode: str) -> list[str]:
    """The strings that must all occur in a record's raw text."""
    if not phrase.strip():
        raise UsageError("empty search phrase")
    _check_encodable(phrase, "search phrase")
    if mode == "trigram":
        return [phrase]
    words = list(dict.fromkeys(phrase.split()))
    return words


def _fragment(needle: str, case_sensitive: bool) -> str | None:
    """The part of `needle` ugrep is asked to find (a superset filter; Python re-checks the whole).

    `ugrep -F -i` folds ASCII case only. When the search folds case, the longest run of the
    needle without a non-ASCII cased letter is used, and None if there is none (then every
    file is scanned in Python).
    """
    if case_sensitive:
        return needle
    # NUL cannot occur in an argv string, so it marks where a non-ASCII cased letter was.
    marked = "".join("\0" if (not c.isascii() and _has_case(c)) else c for c in needle)
    return max(marked.split("\0"), key=len) or None


def _all_files(paths: list[Path]) -> list[Path]:
    found: list[Path] = []
    for base in paths:
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames.sort()
            for name in filenames:
                path = Path(dirpath, name)
                if name.endswith(FILE_SUFFIX) and not path.is_symlink():
                    found.append(path)
    return found


def _pattern_args(needles: list[str]) -> list[str]:
    """`-e N1 --and -e N2 ...`: every escaped needle on one line (one record)."""
    args: list[str] = []
    for i, needle in enumerate(needles):
        if i:
            args.append("--and")
        args += ["-e", _json_escape(needle)]
    return args


def _parse_since(value: str | None) -> datetime | None:
    if value is None:
        return None
    parsed = _parse_ts(value)
    if parsed is None:
        raise UsageError(f"--since is not an ISO timestamp: {value!r}")
    return parsed


def _parse_ts(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


# ---------------------------------------------------------------- records


def _raw_text(rec: dict[str, Any]) -> str | None:
    """The decoded `raw` of an event record (`raw_b64` is decoded, undecodable bytes become U+FFFD)."""
    raw = rec.get("raw")
    if isinstance(raw, str):
        return raw
    b64 = rec.get("raw_b64")
    if isinstance(b64, str):
        try:
            return base64.b64decode(b64, validate=True).decode("utf-8", errors="replace")
        except (binascii.Error, ValueError):
            return None
    return None


def _snippet(text: str, match: re.Match[str] | None) -> str:
    if match is None:
        return text[:SNIPPET_CHARS]
    spare = max(0, (SNIPPET_CHARS - (match.end() - match.start())) // 2)
    start = max(0, match.start() - spare)
    return text[start : start + SNIPPET_CHARS]


def _row(rec: dict[str, Any], snippet: str) -> dict[str, str]:
    return {
        "event_id": str(rec.get("id") or ""),
        "producer": str(rec.get("producer") or ""),
        "ts": str(rec.get("ts") or ""),
        "role": str(rec.get("role") or ""),
        "source_uri": str(rec.get("source_uri") or ""),
        "snippet": snippet,
    }


def _load(line: bytes) -> dict[str, Any] | None:
    try:
        rec = json.loads(line)
    except ValueError:
        return None
    return rec if isinstance(rec, dict) else None


def _line_type(line: bytes) -> str | None:
    """`ev`, `conv`, ... from the record's `"t"` tag without parsing the whole line."""
    m = _TYPE_TAG.search(line, 0, 64)
    if m:
        return m.group(1).decode("ascii")
    rec = _load(line)
    return rec.get("t") if rec else None


class _Filter:
    """What a decoded event must satisfy; the second half of every search."""

    def __init__(self, needles: list[str], case_sensitive: bool,
                 producers: list[str], since: datetime | None):
        flags = 0 if case_sensitive else re.IGNORECASE
        self.patterns = [re.compile(re.escape(n), flags) for n in needles]
        self.producers = set(producers)
        self.since = since

    def row(self, line: bytes) -> dict[str, str] | None:
        rec = _load(line)
        if rec is None or rec.get("t") != "ev":
            return None
        if self.producers and rec.get("producer") not in self.producers:
            return None
        text = _raw_text(rec)
        if text is None:
            return None
        first = None
        for i, pattern in enumerate(self.patterns):
            m = pattern.search(text)
            if m is None:
                return None
            if i == 0:
                first = m
        if self.since is not None:
            ts = _parse_ts(rec.get("ts"))
            if ts is None or ts < self.since:
                return None
        return _row(rec, _snippet(text, first))


def _iter_lines(path: Path, warnings: list[str]):
    """Lines of a (multi-frame) zstd file; a damaged file yields what was readable."""
    try:
        with zstd.ZstdFile(path) as handle:
            yield from handle
    except (zstd.ZstdError, EOFError, OSError, ValueError) as exc:
        warnings.append(f"{path.name}: unreadable after this point ({exc})")


# ---------------------------------------------------------------- discovery


def _session_dirs(root: Path, producers: list[str]) -> list[Path]:
    sessions = root / "sessions"
    if not producers:
        return [sessions] if sessions.is_dir() else []
    return [sessions / p for p in producers if (sessions / p).is_dir()]


def _list_files(paths: list[Path], pattern_args: list[str], *, ignore_case: bool,
                use_index: bool) -> list[Path]:
    """Archive files whose bytes match the patterns (ugrep -l)."""
    if not paths:
        return []
    argv = [*_UGREP_BASE, "-r", "-l", "--null", f"--include=*{FILE_SUFFIX}"]
    if ignore_case:
        argv.append("-i")
    if use_index:
        argv.append("--index")
    argv += [*pattern_args, "--", *map(str, paths)]
    proc = _ugrep(argv)
    found: list[Path] = []
    for item in proc.stdout.split(b"\0"):
        if not item:
            continue
        path = Path(os.fsdecode(item))
        # -r does not follow symlinks; this also drops anything that is not a plain archive file.
        try:
            if path.name.endswith(FILE_SUFFIX) and path.is_file() and not path.is_symlink():
                found.append(path)
        except OSError:
            continue
    return found


def _newest_first(files: set[Path]) -> list[Path]:
    keyed = []
    for path in files:
        try:
            keyed.append((-path.stat().st_mtime_ns, str(path), path))
        except OSError:
            continue
    keyed.sort(key=lambda k: (k[0], k[1]))
    return [k[2] for k in keyed]


def _matching_lines(files: list[Path], pattern_args: list[str],
                    *, ignore_case: bool) -> dict[str, list[bytes]]:
    """Per file (as passed), the lines ugrep reports as matching, in file order."""
    # %u: print once per matching line, not once per match on it.
    argv = [*_UGREP_BASE, "--format=%u%f%t%O%~"]
    if ignore_case:
        argv.append("-i")
    argv += [*pattern_args, "--", *map(str, files)]
    proc = _ugrep(argv)
    out: dict[str, list[bytes]] = collections.defaultdict(list)
    for item in proc.stdout.split(b"\n"):
        name, sep, line = item.partition(b"\t")
        if sep:
            out[os.fsdecode(name)].append(line)
    return out


def search(root: Path, phrase: str, *, mode: str = "fts", producers: list[str] | None = None,
           since: datetime | None = None, limit: int = 20, case_sensitive: bool = False,
           use_index: bool = True, warnings: list[str] | None = None) -> list[dict[str, str]]:
    """Rows for events whose `raw` contains the phrase, newest file first (limit 0: all)."""
    warnings = warnings if warnings is not None else []
    producers = producers or []
    for producer in producers:
        if not _PRODUCER.fullmatch(producer) or producer in (".", ".."):
            raise UsageError(f"bad --producer: {producer!r}")
    needles = _needles(phrase, mode)
    fragments = [f for f in (_fragment(n, case_sensitive) for n in needles) if f]
    ignore_case = not case_sensitive and any(_has_case(f) for f in fragments)
    check = _Filter(needles, case_sensitive, producers, since)
    pattern_args = _pattern_args(fragments)

    paths = _session_dirs(root, producers)
    # Files Python must decode itself: those holding a raw_b64 record (ugrep cannot see their
    # text), and every file when no part of the needle is usable as an ugrep pattern.
    with ThreadPoolExecutor(max_workers=2) as pool:
        b64_job = pool.submit(_list_files, paths, ["-e", _B64_MARK], ignore_case=False, use_index=use_index)
        if fragments:
            text_job = pool.submit(_list_files, paths, pattern_args, ignore_case=ignore_case, use_index=use_index)
            candidates_found = set(text_job.result())
        else:
            candidates_found = set(_all_files(paths))
        scan = set(b64_job.result())
    if not fragments:
        scan |= candidates_found
    ordered = _newest_first(candidates_found | scan)

    rows: list[dict[str, str]] = []
    for start in range(0, len(ordered), CHUNK_FILES):
        chunk = ordered[start : start + CHUNK_FILES]
        plain = [p for p in chunk if p not in scan]
        lines = (_matching_lines(plain, pattern_args, ignore_case=ignore_case) if plain else {})
        for path in chunk:
            if path in scan:
                candidates = _iter_lines(path, warnings)
            else:
                candidates = iter(lines.get(str(path), ()))
            found = [r for r in map(check.row, candidates) if r is not None]
            rows.extend(reversed(found))
        if limit and len(rows) >= limit:
            break
    return rows[:limit] if limit else rows


def neighbours(root: Path, event_id: str, *, window: int = 3, use_index: bool = True,
               warnings: list[str] | None = None) -> list[dict[str, str]] | None:
    """The event and `window` events either side of it in its file, in file order; None if unknown."""
    warnings = warnings if warnings is not None else []
    if not _EVENT_ID.fullmatch(event_id):
        raise UsageError("event id must be 64 hex characters")
    needle = event_id.encode("ascii")
    for path in _newest_first(set(_list_files(_session_dirs(root, []), ["-e", event_id],
                                              ignore_case=False, use_index=use_index))):
        before: collections.deque[bytes] = collections.deque(maxlen=window)
        after: list[bytes] = []
        target: bytes | None = None
        for line in _iter_lines(path, warnings):
            if _line_type(line) != "ev":
                continue
            if target is None:
                if needle in line and (_load(line) or {}).get("id") == event_id:
                    target = line
                    if window == 0:
                        break
                else:
                    before.append(line)
            else:
                after.append(line)
                if len(after) >= window:
                    break
        if target is None:
            continue
        out = []
        for line in [*before, target, *after]:
            rec = _load(line)
            if rec is not None:
                out.append(_row(rec, (_raw_text(rec) or "")[:SNIPPET_CHARS]))
        return out
    return None


# ---------------------------------------------------------------- index, stats, check


def _run_indexer(args: list[str], root: Path) -> str:
    # cwd = root: ugrep-indexer reads a .ugrep-indexer file from cwd, and the root is owner-only.
    proc = _run([indexer_path(), *args], cwd=root)
    text = proc.stdout.decode("utf-8", errors="replace")
    if proc.returncode != 0:
        raise ToolError(f"ugrep-indexer failed (rc={proc.returncode}): "
                        f"{(_stderr_text(proc) or text.strip())[-500:]}")
    return text


def _modified_since(sessions: Path, since_ns: int) -> set[Path]:
    """Directories holding an archive file modified at or after `since_ns`."""
    dirs: set[Path] = set()
    for dirpath, _, filenames in os.walk(sessions):
        for name in filenames:
            if name.endswith(FILE_SUFFIX):
                try:
                    if os.lstat(os.path.join(dirpath, name)).st_mtime_ns >= since_ns:
                        dirs.add(Path(dirpath))
                except OSError:
                    continue
    return dirs


def build_index(root: Path, accuracy: int = DEFAULT_ACCURACY) -> list[str]:
    """Run ugrep-indexer over ROOT/sessions; return its summary lines.

    ugrep-indexer treats a file whose mtime second equals the second its index was written as
    already indexed, and a later run does not fix that (measured with 7.5.0: "0 modified files
    indexed" while `ugrep --index` keeps missing the appended frame). So a file appended while
    the run was going is invisible to `--index` until it changes again. After the run, every
    directory with a file modified since the run started is re-indexed with `-f` once the clock
    has moved to a new second. An append after `index` returns is not covered: use `--no-index`.
    """
    sessions = root / "sessions"
    if not sessions.is_dir():
        raise UsageError(f"no sessions directory under {root}")
    base = [f"-{accuracy}", "-z", "-I", "-v"]
    started = time.time_ns()
    text = _run_indexer([*base, str(sessions)], root)
    lines = [ln for ln in text.splitlines() if ln.strip()][-12:]
    for _ in range(INDEX_REPAIR_ROUNDS):
        racy = _modified_since(sessions, started)
        if not racy:
            break
        time.sleep(1.05 - time.time() % 1.0)
        started = time.time_ns()
        for directory in sorted(racy):
            _run_indexer([*base, "-f", str(directory)], root)
        lines.append(f"re-indexed {len(racy)} director{'y' if len(racy) == 1 else 'ies'} "
                     "modified while indexing")
    else:
        if _modified_since(sessions, started):
            lines.append("warning: files are still being modified; search --no-index sees them")
    return lines


def archive_stats(root: Path) -> dict[str, Any]:
    files = size = index_files = index_bytes = 0
    newest = 0.0
    producers: dict[str, int] = {}
    sessions = root / "sessions"
    for dirpath, dirnames, filenames in os.walk(sessions):
        dirnames.sort()
        for name in filenames:
            path = Path(dirpath, name)
            try:
                st = path.lstat()
            except OSError:
                continue
            if name.startswith("._UG#_Store"):
                index_files += 1
                index_bytes += st.st_size
            elif name.endswith(FILE_SUFFIX):
                files += 1
                size += st.st_size
                newest = max(newest, st.st_mtime)
                producer = path.relative_to(sessions).parts[0]
                producers[producer] = producers.get(producer, 0) + 1
    return {
        "root": str(root),
        "files": files,
        "compressed_bytes": size,
        "index_files": index_files,
        "index_bytes": index_bytes,
        "newest_mtime": (datetime.fromtimestamp(newest, UTC).isoformat() if newest else None),
        "producers": producers,
    }


def check_tools(root_flag: str | None) -> tuple[int, list[str]]:
    lines: list[str] = []
    code = 0
    for label, finder in (("ugrep", ugrep_path), ("ugrep-indexer", indexer_path)):
        try:
            path = finder()
            first = (_run([path, "--version"]).stdout.decode("utf-8", errors="replace").splitlines() or [""])[0]
            lines.append(f"ok   {label}: {path} ({first})")
        except ToolError as exc:
            lines.append(f"FAIL {label}: {exc}")
            code = 3
    try:
        lines.append(f"ok   root: {resolve_root(root_flag)}")
    except UsageError as exc:
        lines.append(f"FAIL root: {exc}")
        code = code or 2
    return code, lines


# ---------------------------------------------------------------- CLI


def _flat(text: str) -> str:
    return re.sub(r"\s+", " ", text)


def _print_rows(rows: list[dict[str, str]], as_json: bool) -> None:
    for r in rows:
        if as_json:
            print(json.dumps(r, ensure_ascii=False))
        else:
            print("\t".join([_flat(r["event_id"]), _flat(r["producer"]), _flat(r["ts"]),
                             _flat(r["role"]), _flat(r["source_uri"]), _flat(r["snippet"])]))


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="s1_search.py",
        description="Search the S1 archive (zstd JSONL files) with ugrep. "
                    "Exit codes: 0 hits, 1 no hits, 2 usage, 3 ugrep missing or failed.")
    root = argparse.ArgumentParser(add_help=False)
    root.add_argument("--root", default=None, metavar="DIR",
                      help=f"archive root (default: ${ENV_ROOT}, else {DEFAULT_ROOT})")
    sub = parser.add_subparsers(dest="command", required=True)

    s = sub.add_parser("search", parents=[root], help="find events by phrase, newest file first")
    s.add_argument("phrase", help="text to find; write `--` before a phrase that starts with `-`")
    s.add_argument("--mode", choices=("fts", "trigram"), default="fts",
                   help="fts: every whitespace-separated word in the same record, any order; "
                        "trigram: literal substring (default: fts)")
    s.add_argument("--producer", action="append", default=[], metavar="P",
                   help="only this producer (repeatable)")
    s.add_argument("--since", default=None, metavar="ISO", help="only events with ts >= this ISO timestamp")
    s.add_argument("--limit", type=int, default=20, help="rows to print, 0 = all (default: 20)")
    s.add_argument("--json", action="store_true", help="one JSON object per line")
    s.add_argument("--case-sensitive", action="store_true",
                   help="exact case (lets the index skip files; the default folds case)")
    s.add_argument("--no-index", action="store_true",
                   help="ignore ._UG#_Store index files (finds a file appended in the same second as an index run)")

    n = sub.add_parser("neighbours", parents=[root], help="the events around one event, in file order")
    n.add_argument("event_id", help="64 hex characters")
    n.add_argument("--window", type=int, default=3, help="events either side (default: 3)")
    n.add_argument("--json", action="store_true", help="one JSON object per line")
    n.add_argument("--no-index", action="store_true", help="ignore index files")

    i = sub.add_parser("index", parents=[root], help="run ugrep-indexer over ROOT/sessions")
    i.add_argument("--accuracy", type=int, default=DEFAULT_ACCURACY, choices=range(10), metavar="0-9",
                   help=f"ugrep-indexer accuracy (default: {DEFAULT_ACCURACY})")
    sub.add_parser("stats", parents=[root], help="file count, compressed bytes, index bytes, newest mtime")
    sub.add_parser("check", parents=[root], help="ugrep and ugrep-indexer present, root exists")
    return parser


def main(argv: list[str] | None = None) -> int:
    try:
        args = _parser().parse_args(argv)
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else 2
    try:
        return _dispatch(args)
    except UsageError as exc:
        print(f"s1_search.py {args.command}: {exc}", file=sys.stderr)
        return 2
    except ToolError as exc:
        print(f"s1_search.py {args.command}: {exc}", file=sys.stderr)
        return 3


def _dispatch(args: argparse.Namespace) -> int:
    if args.command == "check":
        code, lines = check_tools(args.root)
        print("\n".join(lines))
        return code
    root = resolve_root(args.root)
    warnings: list[str] = []
    try:
        if args.command == "search":
            if args.limit < 0:
                raise UsageError("--limit must be >= 0")
            rows = search(root, args.phrase, mode=args.mode, producers=args.producer,
                          since=_parse_since(args.since), limit=args.limit,
                          case_sensitive=args.case_sensitive, use_index=not args.no_index,
                          warnings=warnings)
            _print_rows(rows, args.json)
            return 0 if rows else 1
        if args.command == "neighbours":
            if args.window < 0:
                raise UsageError("--window must be >= 0")
            found = neighbours(root, args.event_id.lower(), window=args.window,
                               use_index=not args.no_index, warnings=warnings)
            if found is None:
                print(f"event {args.event_id} not found", file=sys.stderr)
                return 1
            _print_rows(found, args.json)
            return 0
        if args.command == "index":
            print("\n".join(build_index(root, args.accuracy)))
            return 0
        print(json.dumps(archive_stats(root), indent=2))
        return 0
    finally:
        for warning in warnings:
            print(f"warning: {warning}", file=sys.stderr)


if __name__ == "__main__":
    raise SystemExit(main())
