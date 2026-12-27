#!/usr/bin/env -S uv run --quiet --with pyyaml python3
"""Render /etc/mac-dns.allow from inventory/group_vars/all.yml.

One fact per line, exact-match checked by mac-dns-apply:
  resolver <tailnet_magicdns_suffix>
  nameserver <each tailnet_magicdns_nameservers>
  search <each tailnet_search_domains>
Sorted, so the file is byte-stable for the drift comparison.
"""

from __future__ import annotations

import errno
import io
import ipaddress
import os
import re
import stat
import sys
import unicodedata
from pathlib import Path
from typing import Any

import yaml

_SCRIPT_PARENTS = Path(__file__).resolve().parents
_REPO_BIN = (_SCRIPT_PARENTS[3] / "bin") if len(_SCRIPT_PARENTS) > 3 else None
if _REPO_BIN is not None and (_REPO_BIN / "diag_redact.py").is_file():
    _repo_bin_str = str(_REPO_BIN)
    if _repo_bin_str not in sys.path:
        sys.path.insert(0, _repo_bin_str)

from diag_redact import REDACTED
from diag_redact import sanitize_diagnostic as _shared_sanitize_diagnostic

__all__ = ["REDACTED", "main", "render"]

_MAX_YAML_BYTES = 1024 * 1024
_MAX_YAML_DEPTH = 64
_MAX_YAML_NODES = 10000
_MAX_YAML_ALIASES = 64
_MAX_YAML_CONSTRUCT_VISITS = 20000
_MAX_YAML_MERGED_PAIRS = 4096
_MAX_LIST_ITEMS = 1024
_MAX_DOMAIN_LEN = 253
_MAX_LABEL_LEN = 63
_MAX_IP_LEN = 64
_MAX_STDERR_LEN = 200
_READ_CHUNK_BYTES = 65536

_EX_OK = 0
_EX_ERROR = 1
_EX_USAGE = 2
_EX_SIGINT = 130
_EX_PIPE = 141

_KEY_SUFFIX = "tailnet_magicdns_suffix"
_KEY_NAMESERVERS = "tailnet_magicdns_nameservers"
_KEY_SEARCH = "tailnet_search_domains"
_ALLOW_KEYS = frozenset((_KEY_SUFFIX, _KEY_NAMESERVERS, _KEY_SEARCH))

_USAGE_LINE = "usage: render-allow-list.py inventory/group_vars/all.yml\n"

_DOMAIN_LABEL_RE = re.compile(r"[a-z0-9-]+\Z", re.ASCII)
_IP_CHARS_RE = re.compile(r"[0-9a-fA-F.:]+\Z", re.ASCII)


class _AllowListError(ValueError):
    """Structured domain error carrying a CLI exit code."""

    def __init__(self, message: str, code: int = _EX_ERROR) -> None:
        super().__init__(message)
        self.code = code


def _sanitize_text(value: object, max_len: int = _MAX_STDERR_LEN) -> str:
    """Delegate diagnostic redaction and sanitization to bin/diag_redact.py."""
    return _shared_sanitize_diagnostic(value, max_len=max_len, single_line=True)


def _write_stderr(message: str) -> None:
    try:
        sys.stderr.write(f"render-allow-list.py: {message}\n")
        sys.stderr.flush()
    except (OSError, ValueError):
        pass


def _validate_cli_path(path: str) -> None:
    if not isinstance(path, str) or not path:
        raise _AllowListError("path argument must be non-empty", code=_EX_USAGE)
    for ch in path:
        cp = ord(ch)
        if cp == 0 or 0xD800 <= cp <= 0xDFFF:
            raise _AllowListError(
                "path argument contains invalid character", code=_EX_USAGE
            )
        if unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Zl", "Zp"):
            raise _AllowListError(
                "path argument contains control character", code=_EX_USAGE
            )


def _read_yaml_file(path: str) -> str:
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_NONBLOCK"):
        flags |= os.O_NONBLOCK
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC

    safe_path = _sanitize_text(path)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise _AllowListError(
                f"input path must not be a symlink: {safe_path}"
            ) from exc
        detail = _sanitize_text(exc.strerror or type(exc).__name__)
        raise _AllowListError(f"cannot open {safe_path}: {detail}") from exc

    try:
        try:
            st = os.fstat(fd)
        except OSError as exc:
            detail = _sanitize_text(exc.strerror or type(exc).__name__)
            raise _AllowListError(f"cannot stat {safe_path}: {detail}") from exc

        if not stat.S_ISREG(st.st_mode):
            raise _AllowListError(f"input path is not a regular file: {safe_path}")
        if st.st_size > _MAX_YAML_BYTES:
            raise _AllowListError(
                f"input file exceeds {_MAX_YAML_BYTES} byte limit: {safe_path}"
            )

        chunks: list[bytes] = []
        total = 0
        limit = _MAX_YAML_BYTES + 1
        while total < limit:
            want = min(_READ_CHUNK_BYTES, limit - total)
            try:
                chunk = os.read(fd, want)
            except OSError as exc:
                detail = _sanitize_text(exc.strerror or type(exc).__name__)
                raise _AllowListError(f"cannot read {safe_path}: {detail}") from exc
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)

        if total > _MAX_YAML_BYTES:
            raise _AllowListError(
                f"input file exceeds {_MAX_YAML_BYTES} byte limit: {safe_path}"
            )
    finally:
        try:
            os.close(fd)
        except OSError:
            pass

    raw = b"".join(chunks)
    if b"\x00" in raw:
        raise _AllowListError(f"input file contains NUL byte: {safe_path}")
    try:
        return raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise _AllowListError(f"input file is not valid UTF-8: {safe_path}") from exc


class _BoundedSafeLoader(yaml.SafeLoader):
    """SafeLoader enforcing depth, node, alias, merge, and visit caps."""

    def __init__(self, stream: str) -> None:
        super().__init__(stream)
        self._depth = 0
        self._nodes = 0
        self._aliases = 0
        self._visits = 0
        self._merged_pairs = 0
        self._root_node: yaml.Node | None = None
        self._flattened_ids: set[int] = set()
        self._flattening_ids: set[int] = set()

    def compose_node(self, parent: yaml.Node | None, index: Any) -> yaml.Node:
        if self.check_event(yaml.AliasEvent):
            self._aliases += 1
            if self._aliases > _MAX_YAML_ALIASES:
                raise _AllowListError("YAML alias limit exceeded")
            return super().compose_node(parent, index)

        self._nodes += 1
        if self._nodes > _MAX_YAML_NODES:
            raise _AllowListError("YAML node limit exceeded")
        self._depth += 1
        if self._depth > _MAX_YAML_DEPTH:
            raise _AllowListError("YAML nesting depth exceeded")
        try:
            return super().compose_node(parent, index)
        finally:
            self._depth -= 1

    def construct_document(self, node: yaml.Node) -> Any:
        self._root_node = node
        return super().construct_document(node)

    def construct_object(self, node: yaml.Node, deep: bool = False) -> Any:
        self._visits += 1
        if self._visits > _MAX_YAML_CONSTRUCT_VISITS:
            raise _AllowListError("YAML construction limit exceeded")
        return super().construct_object(node, deep=deep)

    def flatten_mapping(self, node: yaml.MappingNode) -> None:
        node_id = id(node)
        if node_id in self._flattened_ids:
            return
        if node_id in self._flattening_ids:
            raise _AllowListError("cyclic YAML merge detected")
        self._depth += 1
        if self._depth > _MAX_YAML_DEPTH:
            self._depth -= 1
            raise _AllowListError("YAML nesting depth exceeded")
        self._flattening_ids.add(node_id)
        try:
            merge: list[tuple[yaml.Node, yaml.Node]] = []
            index = 0
            while index < len(node.value):
                key_node, value_node = node.value[index]
                if key_node.tag == "tag:yaml.org,2002:merge":
                    del node.value[index]
                    if isinstance(value_node, yaml.MappingNode):
                        self.flatten_mapping(value_node)
                        added = len(value_node.value)
                        if self._merged_pairs + added > _MAX_YAML_MERGED_PAIRS:
                            raise _AllowListError("YAML merge expansion limit exceeded")
                        self._merged_pairs += added
                        merge.extend(value_node.value)
                    elif isinstance(value_node, yaml.SequenceNode):
                        submerge: list[list[tuple[yaml.Node, yaml.Node]]] = []
                        for subnode in value_node.value:
                            if not isinstance(subnode, yaml.MappingNode):
                                raise yaml.constructor.ConstructorError(
                                    "while constructing a mapping",
                                    node.start_mark,
                                    f"expected a mapping for merging, but found {subnode.id}",
                                    subnode.start_mark,
                                )
                            self.flatten_mapping(subnode)
                            submerge.append(subnode.value)
                        submerge.reverse()
                        for entries in submerge:
                            added = len(entries)
                            if self._merged_pairs + added > _MAX_YAML_MERGED_PAIRS:
                                raise _AllowListError(
                                    "YAML merge expansion limit exceeded"
                                )
                            self._merged_pairs += added
                            merge.extend(entries)
                    else:
                        raise yaml.constructor.ConstructorError(
                            "while constructing a mapping",
                            node.start_mark,
                            f"expected a mapping or list of mappings for merging, but found {value_node.id}",
                            value_node.start_mark,
                        )
                elif key_node.tag == "tag:yaml.org,2002:value":
                    key_node.tag = "tag:yaml.org,2002:str"
                    index += 1
                else:
                    index += 1
            if merge:
                node.value = merge + node.value
                if len(node.value) > _MAX_YAML_NODES:
                    raise _AllowListError("YAML mapping size limit exceeded")
            self._flattened_ids.add(node_id)
        finally:
            self._flattening_ids.discard(node_id)
            self._depth -= 1

    def construct_mapping(
        self, node: yaml.MappingNode, deep: bool = False
    ) -> dict[Any, Any]:
        if isinstance(node, yaml.MappingNode):
            self.flatten_mapping(node)
            if node is self._root_node:
                seen_allow_keys: set[str] = set()
                for key_node, _ in node.value:
                    key = self.construct_object(key_node, deep=True)
                    if isinstance(key, str) and key in _ALLOW_KEYS:
                        if key in seen_allow_keys:
                            raise _AllowListError(f"duplicate YAML key: {key}")
                        seen_allow_keys.add(key)
        return super().construct_mapping(node, deep=deep)


def _load_yaml(text: str, path: str) -> dict[str, Any]:
    safe_path = _sanitize_text(path)
    try:
        data = yaml.load(text, Loader=_BoundedSafeLoader)
    except _AllowListError:
        raise
    except RecursionError as exc:
        raise _AllowListError("YAML nesting depth exceeded") from exc
    except MemoryError as exc:
        raise _AllowListError("YAML file exceeded memory limit") from exc
    except yaml.YAMLError as exc:
        loc = ""
        mark = getattr(exc, "problem_mark", None)
        line = getattr(mark, "line", None)
        column = getattr(mark, "column", None)
        if (
            isinstance(line, int)
            and isinstance(column, int)
            and not isinstance(line, bool)
            and not isinstance(column, bool)
        ):
            loc = f" at line {line + 1}, column {column + 1}"
        problem = getattr(exc, "problem", None)
        detail = (
            _sanitize_text(problem)
            if isinstance(problem, str) and problem
            else _sanitize_text(type(exc).__name__)
        )
        raise _AllowListError(f"invalid YAML in {safe_path}{loc}: {detail}") from exc

    if data is None:
        raise _AllowListError(f"YAML file is empty or null: {safe_path}")
    if not isinstance(data, dict):
        raise _AllowListError(
            f"YAML root must be a mapping, got {_sanitize_text(type(data).__name__)}"
        )
    return data


def _validate_domain(value: object, field: str) -> str:
    if not isinstance(value, str):
        raise _AllowListError(
            f"{field} must contain strings, got {_sanitize_text(type(value).__name__)}"
        )
    if not value:
        raise _AllowListError(f"{field} must not contain empty domains")
    if len(value) > _MAX_DOMAIN_LEN:
        raise _AllowListError(
            f"{field} exceeds {_MAX_DOMAIN_LEN} characters: {_sanitize_text(value, 80)}"
        )
    labels = value.split(".")
    if len(labels) < 2:
        raise _AllowListError(
            f"{field} must be a lowercase DNS name with at least 2 labels: {_sanitize_text(value, 80)}"
        )
    for label in labels:
        if not (1 <= len(label) <= _MAX_LABEL_LEN):
            raise _AllowListError(
                f"{field} has invalid label length: {_sanitize_text(value, 80)}"
            )
        if label[0] == "-" or label[-1] == "-":
            raise _AllowListError(
                f"{field} has label starting or ending with hyphen: {_sanitize_text(value, 80)}"
            )
        if not _DOMAIN_LABEL_RE.fullmatch(label):
            raise _AllowListError(
                f"{field} contains invalid DNS characters: {_sanitize_text(value, 80)}"
            )
    return value


def _validate_nameserver(value: object, field: str) -> str:
    if not isinstance(value, str):
        raise _AllowListError(
            f"{field} must contain IP strings, got {_sanitize_text(type(value).__name__)}"
        )
    if not value or len(value) > _MAX_IP_LEN or not _IP_CHARS_RE.fullmatch(value):
        raise _AllowListError(
            f"{field} contains invalid IP address: {_sanitize_text(value, 80)}"
        )
    try:
        addr = ipaddress.ip_address(value)
    except ValueError as exc:
        raise _AllowListError(
            f"{field} contains invalid IP address: {_sanitize_text(value, 80)}"
        ) from exc
    if getattr(addr, "scope_id", None) is not None:
        raise _AllowListError(
            f"{field} must not include IPv6 zone id: {_sanitize_text(value, 80)}"
        )
    return value


def _validate_str_list(value: object, field: str, allow_empty: bool) -> list[Any]:
    if not isinstance(value, list):
        raise _AllowListError(
            f"{field} must be a list, got {_sanitize_text(type(value).__name__)}"
        )
    if not allow_empty and not value:
        raise _AllowListError(f"{field} must not be empty")
    if len(value) > _MAX_LIST_ITEMS:
        raise _AllowListError(f"{field} exceeds {_MAX_LIST_ITEMS} entries")
    return value


def render(group_vars: dict[str, Any]) -> str:
    if not isinstance(group_vars, dict):
        raise _AllowListError(
            f"group_vars must be a mapping, got {_sanitize_text(type(group_vars).__name__)}"
        )
    if _KEY_SUFFIX not in group_vars:
        raise _AllowListError(f"missing required key: {_KEY_SUFFIX}")
    if _KEY_NAMESERVERS not in group_vars:
        raise _AllowListError(f"missing required key: {_KEY_NAMESERVERS}")

    suffix = _validate_domain(group_vars[_KEY_SUFFIX], _KEY_SUFFIX)
    nameservers = _validate_str_list(
        group_vars[_KEY_NAMESERVERS], _KEY_NAMESERVERS, allow_empty=False
    )
    validated_ns = [_validate_nameserver(ns, _KEY_NAMESERVERS) for ns in nameservers]

    if _KEY_SEARCH in group_vars:
        search_raw = _validate_str_list(
            group_vars[_KEY_SEARCH],
            _KEY_SEARCH,
            allow_empty=True,
        )
    else:
        search_raw = []
    validated_search = [_validate_domain(d, _KEY_SEARCH) for d in search_raw]

    lines = [f"resolver {suffix}"]
    lines.extend(f"nameserver {ns}" for ns in validated_ns)
    lines.extend(f"search {d}" for d in validated_search)
    return "".join(f"{line}\n" for line in sorted(set(lines)))


def _silence_broken_stdout() -> None:
    if sys.stdout is not sys.__stdout__:
        return
    try:
        devnull = os.open(os.devnull, os.O_WRONLY)
    except OSError:
        return
    try:
        os.dup2(devnull, sys.stdout.fileno())
    except (OSError, ValueError, AttributeError, io.UnsupportedOperation):
        pass
    finally:
        try:
            os.close(devnull)
        except OSError:
            pass


def main(argv: list[str]) -> int:
    try:
        if not isinstance(argv, (list, tuple)) or len(argv) != 2:
            try:
                sys.stderr.write(_USAGE_LINE)
                sys.stderr.flush()
            except (OSError, ValueError):
                pass
            return _EX_USAGE

        path = argv[1]
        _validate_cli_path(path)
        text = _read_yaml_file(path)
        data = _load_yaml(text, path)
        output = render(data)

        try:
            sys.stdout.write(output)
            sys.stdout.flush()
        except BrokenPipeError:
            _silence_broken_stdout()
            return _EX_PIPE
        except OSError as exc:
            detail = _sanitize_text(exc.strerror or type(exc).__name__)
            _write_stderr(f"write failed: {detail}")
            return _EX_ERROR
        return _EX_OK
    except _AllowListError as exc:
        _write_stderr(_sanitize_text(str(exc)))
        return exc.code
    except KeyboardInterrupt:
        return _EX_SIGINT
    except MemoryError:
        try:
            sys.stderr.write("render-allow-list.py: out of memory\n")
            sys.stderr.flush()
        except (OSError, ValueError, MemoryError):
            pass
        return _EX_ERROR
    except RecursionError:
        _write_stderr("recursion depth exceeded")
        return _EX_ERROR


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv))
    except KeyboardInterrupt:
        raise SystemExit(_EX_SIGINT) from None
