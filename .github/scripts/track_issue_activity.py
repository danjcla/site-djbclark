#!/usr/bin/env python3
"""Batched GraphQL checker for third-party GitHub issues and Discussions.

Replaces the per-issue GitHub Actions matrix (which broke once tracked issues
exceeded GitHub's 256-job matrix cap and used unauthenticated curl) with a
single-job batched GraphQL sweep (~50 entries per request).

Reads `.github/tracked-issues.json` and an optional previous state JSON file,
writes the updated state JSON (preserving prior state for any entry whose fetch
failed so transient errors never poison the baseline), and optionally emits
HTML notification chunks suitable for `.github/actions/inbox-send`.
"""

from __future__ import annotations

import argparse
import html
import json
import math
import os
import re
import secrets
import stat
import subprocess
import sys
import unicodedata
from pathlib import Path

REPO_RE = re.compile(r"\A[A-Za-z0-9._-]+/[A-Za-z0-9._-]+\Z")
_ASCII_DIGITS_RE = re.compile(r"\A[0-9]+\Z")
_LONE_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_JSON_STRUCT_RE = re.compile(r'\\.|"|[\[\]{}]', re.DOTALL)
_ANSI_RE = re.compile(
    r"(?:"
    r"(?:\x1b\]|\x9d)[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c|\Z)"
    r"|(?:\x1b[PX^_]|[\x90\x98\x9e\x9f])[^\x1b\x9c]*(?:\x1b\\|\x9c|\Z)"
    r"|(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]"
    r"|\x1b[ -/]*[@-~]"
    r"|\x1b"
    r"|[\x80-\x9f]"
    r")"
)
_URL_RE = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*://)([^\s?#]+)")
_DROP_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_DARWIN_ROOT_SYMLINKS = frozenset({"var", "tmp", "etc"})

BATCH_SIZE = 50
TELEGRAM_CHUNK_LIMIT = 3800
DEFAULT_TIMEOUT_SECONDS = 60.0
MAX_JSON_BYTES = 8 * 1024 * 1024
MAX_JSON_DEPTH = 64
MAX_JSON_NODES = 100_000
MAX_INT_DIGITS = 4300
MAX_INT_BITS = 14284
MAX_ISSUE_NUMBER = 2_147_483_647
MAX_REPO_SEGMENT_LEN = 100
MAX_STDERR_LEN = 500
_READ_CHUNK_BYTES = 65536
_TEMP_CREATE_ATTEMPTS = 16


def _safe_close(fd: int) -> None:
    try:
        os.close(fd)
    except OSError:
        pass


def _validate_positive_int(value: object, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"{name} must be a positive non-bool int, got {value!r}")
    return value


def _validate_timeout(timeout: object) -> float:
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(float(timeout))
        or float(timeout) <= 0
    ):
        raise ValueError(f"timeout must be positive and finite, got {timeout!r}")
    return float(timeout)


def _validate_repo(value: object) -> tuple[str, str, str]:
    if not isinstance(value, str) or not REPO_RE.fullmatch(value):
        raise ValueError(f"invalid repo {value!r}")
    owner, name = value.split("/", 1)
    if (
        owner in ("", ".", "..")
        or name in ("", ".", "..")
        or len(owner) > MAX_REPO_SEGMENT_LEN
        or len(name) > MAX_REPO_SEGMENT_LEN
    ):
        raise ValueError(f"invalid repo {value!r}")
    return value, owner, name


def _validate_number(value: object) -> int:
    if isinstance(value, int) and not isinstance(value, bool):
        number = value
    elif (
        isinstance(value, str)
        and 0 < len(value) <= 10
        and _ASCII_DIGITS_RE.fullmatch(value)
    ):
        # `.github/tracked-issues.json` (written by sync_tracked_issues.py) stores
        # issue numbers as strict ASCII decimal strings like "54".
        number = int(value)
    else:
        raise ValueError(f"invalid issue number {value!r}")
    if number <= 0 or number > MAX_ISSUE_NUMBER:
        raise ValueError(f"invalid issue number {value!r}")
    return number


def _validate_kind(entry: dict) -> str:
    raw_kind = entry.get("type")
    if raw_kind is None:
        return "issue"
    if not isinstance(raw_kind, str) or raw_kind != raw_kind.strip():
        raise ValueError(f"invalid entry type {raw_kind!r}")
    kind = raw_kind.lower()
    if kind not in ("issue", "discussion"):
        raise ValueError(f"invalid entry type {raw_kind!r}")
    return kind


def _validate_entry(entry: object) -> tuple[str, str, str, int, str]:
    if not isinstance(entry, dict) or not entry:
        raise ValueError("entry must be a non-empty dict")
    repo, owner, name = _validate_repo(entry.get("repo"))
    number = _validate_number(entry.get("number"))
    kind = _validate_kind(entry)
    return repo, owner, name, number, kind


def _entry_key(entry: dict) -> str:
    repo, _owner, _name, number, kind = _validate_entry(entry)
    return f"{kind}:{repo}#{number}"


def _clean_rendered_text(value: object, *, preserve_newlines: bool = False) -> str:
    text = "" if value is None else str(value)
    text = _ANSI_RE.sub("", text)
    out: list[str] = []
    for ch in text:
        if preserve_newlines and ch == "\n":
            out.append(ch)
            continue
        if ch == "\x00" or unicodedata.category(ch) in _DROP_CATEGORIES:
            continue
        out.append(ch)
    return "".join(out)


def _redact_url_creds(text: str) -> str:
    def _sub(match: re.Match[str]) -> str:
        scheme = match.group(1)
        rest = match.group(2)
        if "@" not in rest:
            return match.group(0)
        slash_idx = rest.find("/")
        authority = rest if slash_idx == -1 else rest[:slash_idx]
        if "@" in authority:
            at_idx = authority.rfind("@")
            return f"{scheme}[REDACTED]@{rest[at_idx + 1:]}"
        # Non-RFC passwords containing '/' require a ':' before the first '/'.
        if ":" not in authority:
            return match.group(0)
        # Preserve '/@user' path segments (e.g., profiles/scopes/Mastodon paths).
        at_path_idx = rest.find("/@", slash_idx)
        search_end = len(rest) if at_path_idx == -1 else at_path_idx
        cand_at = rest.rfind("@", slash_idx + 1, search_end)
        if cand_at == -1:
            return match.group(0)
        return f"{scheme}[REDACTED]@{rest[cand_at + 1:]}"

    return _URL_RE.sub(_sub, text)


def _sanitize_stderr(text: object, max_len: int = MAX_STDERR_LEN) -> str:
    if not isinstance(text, str) or not text:
        return ""
    cleaned = _ANSI_RE.sub("", text)
    chars: list[str] = []
    for ch in cleaned:
        if ch in ("\r", "\n", "\t", "\u2028", "\u2029"):
            chars.append(" ")
            continue
        if ch == "\x00" or unicodedata.category(ch) in _DROP_CATEGORIES:
            continue
        chars.append(ch)
    collapsed = _redact_url_creds(" ".join("".join(chars).split()))
    if len(collapsed) > max_len:
        if max_len <= 3:
            return collapsed[: max(0, max_len)]
        return collapsed[: max_len - 3] + "..."
    return collapsed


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


def _check_json_depth(text: str, max_depth: int = MAX_JSON_DEPTH) -> None:
    depth = 0
    in_string = False
    for match in _JSON_STRUCT_RE.finditer(text):
        tok = match.group(0)
        if in_string:
            if tok == '"':
                in_string = False
        elif tok == '"':
            in_string = True
        elif tok in ("[", "{"):
            depth += 1
            if depth > max_depth:
                raise ValueError(f"JSON nesting depth exceeds {max_depth}")
        elif tok in ("]", "}") and depth > 0:
            depth -= 1


def _validate_json_tree(
    root: object,
    *,
    max_depth: int = MAX_JSON_DEPTH,
    max_nodes: int = MAX_JSON_NODES,
    check_cycles: bool = False,
) -> None:
    nodes = 0
    stack: list[tuple[object, int, bool]] = [(root, 0, False)]
    active_ids: set[int] = set()

    while stack:
        value, depth, is_exit = stack.pop()
        if is_exit:
            active_ids.discard(id(value))
            continue

        nodes += 1
        if nodes > max_nodes:
            raise ValueError(f"JSON node count exceeds {max_nodes}")

        if isinstance(value, str):
            if _LONE_SURROGATE_RE.search(value):
                raise ValueError("JSON contains lone surrogate code point")
        elif isinstance(value, float):
            if not math.isfinite(value):
                raise ValueError(f"JSON contains non-finite float {value!r}")
        elif isinstance(value, dict):
            if depth >= max_depth:
                raise ValueError(f"JSON nesting depth exceeds {max_depth}")
            if check_cycles:
                obj_id = id(value)
                if obj_id in active_ids:
                    raise ValueError("JSON contains circular reference")
                active_ids.add(obj_id)
                stack.append((value, depth, True))
            for k, v in value.items():
                if not isinstance(k, str) or _LONE_SURROGATE_RE.search(k):
                    raise ValueError("JSON object key must be a valid str")
                nodes += 1
                if nodes > max_nodes:
                    raise ValueError(f"JSON node count exceeds {max_nodes}")
                stack.append((v, depth + 1, False))
        elif isinstance(value, list):
            if depth >= max_depth:
                raise ValueError(f"JSON nesting depth exceeds {max_depth}")
            if check_cycles:
                obj_id = id(value)
                if obj_id in active_ids:
                    raise ValueError("JSON contains circular reference")
                active_ids.add(obj_id)
                stack.append((value, depth, True))
            for item in value:
                stack.append((item, depth + 1, False))
        elif isinstance(value, tuple):
            if not check_cycles:
                raise ValueError("unexpected JSON tuple value")
            if depth >= max_depth:
                raise ValueError(f"JSON nesting depth exceeds {max_depth}")
            obj_id = id(value)
            if obj_id in active_ids:
                raise ValueError("JSON contains circular reference")
            active_ids.add(obj_id)
            stack.append((value, depth, True))
            for item in value:
                stack.append((item, depth + 1, False))
        elif value is None or isinstance(value, bool):
            continue
        elif isinstance(value, int):
            if value.bit_length() > MAX_INT_BITS:
                raise ValueError("JSON integer exceeds digit limit")
        else:
            raise ValueError(f"unsupported JSON value type {type(value).__name__}")


def _loads_strict_json_text(
    raw_text: str,
    *,
    max_bytes: int = MAX_JSON_BYTES,
    max_depth: int = MAX_JSON_DEPTH,
    max_nodes: int = MAX_JSON_NODES,
    require_dict: bool = False,
) -> object:
    if not isinstance(raw_text, str) or len(raw_text) > max_bytes:
        raise ValueError(f"JSON input must be text <= {max_bytes} bytes")
    try:
        encoded = raw_text.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise ValueError("JSON text contains invalid Unicode") from exc
    if len(encoded) > max_bytes:
        raise ValueError(f"JSON payload exceeds {max_bytes} bytes")
    _check_json_depth(raw_text, max_depth=max_depth)
    try:
        parsed = json.loads(
            raw_text,
            object_pairs_hook=_no_dup_object_pairs,
            parse_constant=_reject_json_constant,
            parse_float=_parse_finite_float,
            parse_int=_parse_bounded_int,
        )
    except (ValueError, RecursionError) as exc:
        raise ValueError(f"invalid JSON: {exc}") from exc
    _validate_json_tree(
        parsed, max_depth=max_depth, max_nodes=max_nodes, check_cycles=False
    )
    if require_dict and not isinstance(parsed, dict):
        raise ValueError("JSON root must be an object")
    return parsed


def _loads_strict_json_bytes(
    raw_bytes: bytes,
    *,
    max_bytes: int = MAX_JSON_BYTES,
    max_depth: int = MAX_JSON_DEPTH,
    max_nodes: int = MAX_JSON_NODES,
    require_dict: bool = False,
) -> object:
    if len(raw_bytes) > max_bytes:
        raise ValueError(f"JSON payload exceeds {max_bytes} bytes")
    try:
        raw_text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ValueError("JSON bytes are not valid UTF-8") from exc
    return _loads_strict_json_text(
        raw_text,
        max_bytes=max_bytes,
        max_depth=max_depth,
        max_nodes=max_nodes,
        require_dict=require_dict,
    )


def _dumps_strict_json_bytes(
    data: object,
    *,
    sort_keys: bool = False,
    indent: int | None = None,
    ensure_ascii: bool = True,
) -> bytes:
    _validate_json_tree(
        data,
        max_depth=MAX_JSON_DEPTH,
        max_nodes=MAX_JSON_NODES,
        check_cycles=True,
    )
    serialized = (
        json.dumps(
            data,
            sort_keys=sort_keys,
            indent=indent,
            ensure_ascii=ensure_ascii,
            allow_nan=False,
        )
        + "\n"
    )
    try:
        return serialized.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise ValueError("serialized JSON contains invalid Unicode") from exc


def _validate_file_path_str(path: str | os.PathLike[str]) -> tuple[str, str]:
    path_str = os.fspath(path)
    if not isinstance(path_str, str) or not path_str:
        raise ValueError(f"invalid file path {path_str!r}")
    if "\x00" in path_str:
        raise ValueError("file path contains NUL byte")
    if path_str.endswith(os.sep):
        raise ValueError(f"file path must not end with separator: {path_str!r}")
    parent_str, leaf = os.path.split(path_str)
    if leaf in ("", ".", ".."):
        raise ValueError(f"invalid file name in path {path_str!r}")
    return parent_str, leaf


def _open_parent_dir_pinned(
    path: str | os.PathLike[str], *, create: bool = False
) -> tuple[int, str]:
    parent_str, leaf = _validate_file_path_str(path)
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    root_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
    is_abs = os.path.isabs(parent_str)
    start = os.sep if is_abs else "."
    parts = [p for p in parent_str.split(os.sep) if p not in ("", ".")]

    dir_fd = os.open(start, root_flags)
    try:
        for idx, part in enumerate(parts):
            if (
                is_abs
                and idx == 0
                and sys.platform == "darwin"
                and part in _DARWIN_ROOT_SYMLINKS
            ):
                lstat_res = os.lstat(part, dir_fd=dir_fd)
                if stat.S_ISLNK(lstat_res.st_mode):
                    expected_rel = f"private{os.sep}{part}"
                    expected_abs = f"{os.sep}{expected_rel}"
                    target = os.readlink(part, dir_fd=dir_fd)
                    if lstat_res.st_uid != 0 or target not in (
                        expected_rel,
                        expected_abs,
                    ):
                        raise OSError(f"refusing symlinked system directory {part!r}")
                    priv_fd = os.open("private", dir_flags, dir_fd=dir_fd)
                    old_fd = dir_fd
                    dir_fd = priv_fd
                    _safe_close(old_fd)
                    next_fd = os.open(part, dir_flags, dir_fd=dir_fd)
                    old_fd = dir_fd
                    dir_fd = next_fd
                    _safe_close(old_fd)
                    continue
            try:
                next_fd = os.open(part, dir_flags, dir_fd=dir_fd)
            except FileNotFoundError:
                if not create:
                    raise
                try:
                    os.mkdir(part, 0o755, dir_fd=dir_fd)
                except FileExistsError:
                    pass
                next_fd = os.open(part, dir_flags, dir_fd=dir_fd)
            old_fd = dir_fd
            dir_fd = next_fd
            _safe_close(old_fd)
    except BaseException:
        _safe_close(dir_fd)
        raise
    return dir_fd, leaf


def _read_regular_file_bytes(
    path: str | os.PathLike[str], *, max_bytes: int = MAX_JSON_BYTES
) -> bytes:
    dir_fd = -1
    fd = -1
    try:
        dir_fd, leaf = _open_parent_dir_pinned(path, create=False)
        leaf_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        fd = os.open(leaf, leaf_flags, dir_fd=dir_fd)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"refusing non-regular file {os.fspath(path)!r}")
        if st.st_size > max_bytes:
            raise ValueError(
                f"file exceeds {max_bytes} bytes: {os.fspath(path)!r}"
            )
        chunks: list[bytes] = []
        total = 0
        while True:
            remaining = max_bytes - total + 1
            read_size = min(_READ_CHUNK_BYTES, remaining)
            try:
                chunk = os.read(fd, read_size)
            except InterruptedError:
                continue
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(
                    f"file exceeds {max_bytes} bytes: {os.fspath(path)!r}"
                )
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        if fd >= 0:
            _safe_close(fd)
        if dir_fd >= 0:
            _safe_close(dir_fd)


def _atomic_write_json(
    path: str | os.PathLike[str],
    data: object,
    *,
    sort_keys: bool = False,
    indent: int | None = None,
    ensure_ascii: bool = True,
) -> None:
    payload = _dumps_strict_json_bytes(
        data, sort_keys=sort_keys, indent=indent, ensure_ascii=ensure_ascii
    )
    dir_fd = -1
    fd = -1
    tmp_name: str | None = None
    try:
        dir_fd, leaf = _open_parent_dir_pinned(path, create=True)
        try:
            existing_st = os.lstat(leaf, dir_fd=dir_fd)
        except FileNotFoundError:
            mode = 0o644
        else:
            if stat.S_ISLNK(existing_st.st_mode):
                raise ValueError(f"refusing to overwrite symlink {os.fspath(path)!r}")
            if not stat.S_ISREG(existing_st.st_mode):
                raise ValueError(
                    f"refusing to overwrite non-regular file {os.fspath(path)!r}"
                )
            mode = existing_st.st_mode & 0o644

        tmp_flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC
        prefix = leaf[:64]
        for _ in range(_TEMP_CREATE_ATTEMPTS):
            candidate = f".{prefix}.{secrets.token_hex(8)}.tmp"
            try:
                fd = os.open(candidate, tmp_flags, 0o600, dir_fd=dir_fd)
                tmp_name = candidate
                break
            except FileExistsError:
                continue
        if tmp_name is None or fd < 0:
            raise OSError(f"could not create unique temp file for {os.fspath(path)!r}")

        os.fchmod(fd, mode)
        view = memoryview(payload)
        written = 0
        while written < len(view):
            try:
                n = os.write(fd, view[written:])
            except InterruptedError:
                continue
            if n <= 0:
                raise OSError("short write made no progress")
            written += n

        os.fsync(fd)
        close_fd = fd
        fd = -1
        os.close(close_fd)
        os.replace(tmp_name, leaf, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        tmp_name = None
        os.fsync(dir_fd)
    except BaseException:
        if fd >= 0:
            _safe_close(fd)
            fd = -1
        if tmp_name is not None and dir_fd >= 0:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
        raise
    finally:
        if fd >= 0:
            _safe_close(fd)
        if dir_fd >= 0:
            _safe_close(dir_fd)


def _log_gh_failure(returncode: int, stderr: str) -> None:
    safe_err = _sanitize_stderr(stderr)
    if safe_err:
        print(
            f"track-issue-activity: gh api graphql exit {returncode}: {safe_err}",
            file=sys.stderr,
        )
    else:
        print(
            f"track-issue-activity: gh api graphql exit {returncode}",
            file=sys.stderr,
        )


def build_graphql_query(batch: list[dict]) -> tuple[str, dict[str, object]]:
    """Build one batched GraphQL query + variable map for up to BATCH_SIZE items."""
    if not isinstance(batch, (list, tuple)) or not batch or len(batch) > BATCH_SIZE:
        raise ValueError(f"batch must be a sequence of 1..{BATCH_SIZE} entry dicts")

    var_decls: list[str] = []
    fields: list[str] = []
    variables: dict[str, object] = {}

    for idx, entry in enumerate(batch):
        _repo, owner, name, number, kind = _validate_entry(entry)

        var_decls.append(f"$o{idx}: String!, $r{idx}: String!, $n{idx}: Int!")
        variables[f"o{idx}"] = owner
        variables[f"r{idx}"] = name
        variables[f"n{idx}"] = number

        if kind == "discussion":
            fields.append(
                f"i{idx}: repository(owner: $o{idx}, name: $r{idx}) {{"
                f" item: discussion(number: $n{idx}) {{"
                f" title closed updatedAt comments {{ totalCount }} }}"
                f" }}"
            )
        else:
            fields.append(
                f"i{idx}: repository(owner: $o{idx}, name: $r{idx}) {{"
                f" item: issueOrPullRequest(number: $n{idx}) {{"
                f" ... on Issue {{ title state updatedAt comments {{ totalCount }} }}"
                f" ... on PullRequest {{"
                f" title state updatedAt comments {{ totalCount }} }}"
                f" }}"
                f" }}"
            )

    query = f"query({', '.join(var_decls)}) {{ {' '.join(fields)} }}"
    return query, variables


def fetch_batch_graphql(
    batch: list[dict], *, timeout: float = DEFAULT_TIMEOUT_SECONDS
) -> dict[str, dict]:
    """Run one `gh api graphql` call and return {entry_key: normalized_state}."""
    timeout_s = _validate_timeout(timeout)
    if not isinstance(batch, (list, tuple)) or len(batch) > BATCH_SIZE:
        raise ValueError(f"batch must be a sequence of 0..{BATCH_SIZE} entry dicts")
    if not batch:
        return {}

    query, variables = build_graphql_query(batch)
    cmd = ["gh", "api", "graphql", "-f", f"query={query}"]
    for k, v in variables.items():
        if isinstance(v, int) and not isinstance(v, bool):
            cmd.extend(["-F", f"{k}={v}"])
        else:
            cmd.extend(["-f", f"{k}={v}"])

    proc = subprocess.run(
        cmd,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_s,
        check=False,
    )
    stdout = proc.stdout if isinstance(proc.stdout, str) else ""
    stderr = proc.stderr if isinstance(proc.stderr, str) else ""
    if not stdout or len(stdout) > MAX_JSON_BYTES or not stdout.strip():
        if proc.returncode != 0:
            _log_gh_failure(proc.returncode, stderr)
        return {}
    try:
        payload = _loads_strict_json_text(
            stdout, max_bytes=MAX_JSON_BYTES, require_dict=True
        )
    except ValueError:
        if proc.returncode != 0:
            _log_gh_failure(proc.returncode, stderr)
        return {}

    if not isinstance(payload, dict):
        if proc.returncode != 0:
            _log_gh_failure(proc.returncode, stderr)
        return {}
    data = payload.get("data")
    if not isinstance(data, dict):
        if proc.returncode != 0:
            _log_gh_failure(proc.returncode, stderr)
        return {}

    results: dict[str, dict] = {}
    for idx, entry in enumerate(batch):
        repo_obj = data.get(f"i{idx}")
        if not isinstance(repo_obj, dict):
            continue
        item = repo_obj.get("item")
        if not isinstance(item, dict) or not item:
            continue
        repo, _owner, _name, number, kind = _validate_entry(entry)
        if kind == "discussion":
            closed = item.get("closed")
            if isinstance(closed, bool):
                state = "closed" if closed else "open"
            else:
                state = "unknown"
        else:
            raw_state = item.get("state")
            raw_state_str = (
                raw_state.lower() if isinstance(raw_state, str) and raw_state else "unknown"
            )
            state = "closed" if raw_state_str in ("closed", "merged") else raw_state_str
        comments_obj = item.get("comments")
        if not isinstance(comments_obj, dict):
            continue
        total_count = comments_obj.get("totalCount")
        if isinstance(total_count, bool) or not isinstance(total_count, int):
            continue
        if total_count < 0:
            continue
        raw_updated = item.get("updatedAt")
        raw_title = item.get("title")
        results[f"{kind}:{repo}#{number}"] = {
            "state": state,
            "comment_count": total_count,
            "updated_at": raw_updated if isinstance(raw_updated, str) else "",
            "title": raw_title if isinstance(raw_title, str) else "",
        }
    return results


def format_entry_html(
    entry: dict, current: dict, note: str, state_change_note: str
) -> str:
    repo, _owner, _name, number, kind = _validate_entry(entry)
    if not isinstance(current, dict):
        raise TypeError("current state must be a dict")
    seg = "discussions" if kind == "discussion" else "issues"
    url = f"https://github.com/{repo}/{seg}/{number}"
    repo_esc = html.escape(repo)
    num_esc = html.escape(str(number))
    raw_title = _clean_rendered_text(current.get("title") or "")
    if len(raw_title) > 200:
        raw_title = raw_title[:197] + "..."
    title_esc = html.escape(raw_title)
    state_esc = html.escape(_clean_rendered_text(current.get("state") or "unknown"))
    clean_note = _clean_rendered_text(note or "")
    clean_state_note = _clean_rendered_text(state_change_note or "")
    lines = [
        f"🔔 <b>{repo_esc}#{num_esc}</b>",
        f"<b>{title_esc}</b>",
        f"Status: <b>{state_esc}</b>",
    ]
    if clean_note:
        lines.append(f"Comments: {html.escape(clean_note)}")
    if clean_state_note:
        lines.append(html.escape(clean_state_note))
    lines.append(f'<a href="{html.escape(url, quote=True)}">Open on GitHub</a>')
    return "\n".join(lines)


def pack_messages(blocks: list[str], limit: int = TELEGRAM_CHUNK_LIMIT) -> list[str]:
    """Pack formatted HTML blocks into Telegram-sized messages (<= limit chars)."""
    limit_i = _validate_positive_int(limit, "limit")
    if isinstance(blocks, (str, bytes)):
        raise TypeError("blocks must be a sequence of strings")
    chunks: list[str] = []
    cur = ""
    sep = "\n\n"
    for raw_block in blocks:
        block = _clean_rendered_text(raw_block, preserve_newlines=True)
        if not cur:
            cur = block
        elif len(cur) + len(sep) + len(block) <= limit_i:
            cur = cur + sep + block
        else:
            chunks.append(cur)
            cur = block
    if cur:
        chunks.append(cur)
    return chunks


def run_sweep(
    issues: list[dict],
    prev_state: dict[str, dict],
    *,
    notify_even_if_unchanged: bool = False,
    fetcher=fetch_batch_graphql,
    batch_size: int = BATCH_SIZE,
) -> tuple[dict[str, dict], list[str], bool]:
    """Return (new_state, html_message_chunks, cache_dirty)."""
    batch_size_i = _validate_positive_int(batch_size, "batch_size")
    if not isinstance(issues, (list, tuple)):
        raise TypeError("issues must be a sequence of entry dicts")
    if not isinstance(prev_state, dict):
        raise TypeError("prev_state must be a dict")
    validated_entries = [_validate_entry(entry) for entry in issues]

    fetched: dict[str, dict] = {}
    for i in range(0, len(issues), batch_size_i):
        batch = list(issues[i : i + batch_size_i])
        batch_result = fetcher(batch)
        if isinstance(batch_result, dict):
            fetched.update(batch_result)

    new_state: dict[str, dict] = {}
    blocks: list[str] = []
    cache_dirty = False

    for entry, (repo, _owner, _name, number, kind) in zip(issues, validated_entries):
        key = f"{kind}:{repo}#{number}"
        raw_prev = prev_state.get(key)
        prev = raw_prev if isinstance(raw_prev, dict) else None
        raw_cur = fetched.get(key)
        cur = raw_cur if isinstance(raw_cur, dict) else None
        if cur is not None:
            raw_count = cur.get("comment_count")
            if (
                isinstance(raw_count, bool)
                or not isinstance(raw_count, int)
                or raw_count < 0
            ):
                cur = None
        if cur is None:
            # Preserve prior good state on transient fetch error.
            if prev is not None:
                new_state[key] = prev
            continue

        cur_state = _clean_rendered_text(cur.get("state") or "unknown")
        cur_updated_at = _clean_rendered_text(cur.get("updated_at") or "")
        cur_count = cur["comment_count"]
        new_state[key] = {
            "comment_count": cur_count,
            "state": cur_state,
            "updated_at": cur_updated_at,
        }

        has_changed = False
        note = ""
        state_change_note = ""
        if prev is None:
            # Cold start: seed baseline without alerting.
            cache_dirty = True
        else:
            old_state = _clean_rendered_text(prev.get("state") or "")
            raw_old_count = prev.get("comment_count", -1)
            if (
                not isinstance(raw_old_count, bool)
                and isinstance(raw_old_count, int)
                and raw_old_count >= 0
            ):
                old_count = raw_old_count
            else:
                old_count = -1
            if old_state and cur_state != old_state:
                has_changed = True
                state_change_note = f"State changed: {old_state} → {cur_state}"
            if old_count >= 0 and cur_count > old_count:
                has_changed = True
                note = f"{cur_count - old_count} new comment(s)"
            if has_changed:
                cache_dirty = True

        if has_changed or notify_even_if_unchanged:
            clean_cur = {
                "state": cur_state,
                "comment_count": cur_count,
                "updated_at": cur_updated_at,
                "title": cur.get("title") or "",
            }
            blocks.append(format_entry_html(entry, clean_cur, note, state_change_note))

    return new_state, pack_messages(blocks), cache_dirty


def main(argv: list[str]) -> int:
    try:
        parser = argparse.ArgumentParser(
            description="Check tracked third-party GitHub issues in GraphQL batches."
        )
        parser.add_argument(
            "--tracked", required=True, help="Path to tracked-issues.json"
        )
        parser.add_argument(
            "--state", required=True, help="Path to cached state JSON"
        )
        parser.add_argument(
            "--messages-out",
            required=True,
            help="Path to write JSON array of HTML notification chunks",
        )
        parser.add_argument(
            "--notify-even-if-unchanged",
            action="store_true",
            help="Emit notifications even when no state/comment change occurred",
        )
        args = parser.parse_args(argv)

        _validate_file_path_str(args.tracked)
        _validate_file_path_str(args.state)
        _validate_file_path_str(args.messages_out)

        tracked_bytes = _read_regular_file_bytes(args.tracked, max_bytes=MAX_JSON_BYTES)
        tracked_data = _loads_strict_json_bytes(
            tracked_bytes, max_bytes=MAX_JSON_BYTES, require_dict=True
        )
        if not isinstance(tracked_data, dict) or not isinstance(
            tracked_data.get("issue", []), list
        ):
            raise TypeError("tracked JSON must be an object with an 'issue' list")
        issues = tracked_data.get("issue", [])

        state_path = Path(args.state)
        prev_state: dict[str, dict] = {}
        try:
            raw_state = _read_regular_file_bytes(state_path, max_bytes=MAX_JSON_BYTES)
        except FileNotFoundError:
            raw_state = None
        if raw_state is not None:
            try:
                loaded = _loads_strict_json_bytes(raw_state, max_bytes=MAX_JSON_BYTES)
                if isinstance(loaded, dict):
                    prev_state = loaded
            except ValueError:
                print(
                    "track-issue-activity: ignoring invalid state JSON",
                    file=sys.stderr,
                )
                prev_state = {}

        new_state, chunks, cache_dirty = run_sweep(
            issues,
            prev_state,
            notify_even_if_unchanged=args.notify_even_if_unchanged,
        )
        _atomic_write_json(state_path, new_state, sort_keys=True, indent=2)
        messages_path = Path(args.messages_out)
        _atomic_write_json(messages_path, chunks, ensure_ascii=False)
        print(
            f"track-issue-activity: checked {len(issues)} entries, "
            f"cached {len(new_state)}, notifications={len(chunks)}, dirty={cache_dirty}"
        )
        out_env = messages_path.with_suffix(".meta.json")
        _atomic_write_json(
            out_env, {"cache_dirty": cache_dirty, "message_count": len(chunks)}
        )
        return 0
    except KeyboardInterrupt:
        print("track-issue-activity: interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
