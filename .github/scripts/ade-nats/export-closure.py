"""Export CI-built paths unavailable in the hub baseline or public binary cache.

The hub copies signed public-cache paths, then imports this small custom NAR.
Neither operation builds on the deployment host. Inputs contain no credentials.
"""

from __future__ import annotations

import base64
import binascii
import gzip
import hashlib
import http.client
import json
import os
import re
import selectors
import signal
import ssl
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

_SCRIPT_PARENTS = Path(__file__).resolve().parents
_REPO_BIN = (_SCRIPT_PARENTS[3] / "bin") if len(_SCRIPT_PARENTS) > 3 else None
if _REPO_BIN is not None and (_REPO_BIN / "diag_redact.py").is_file():
    _repo_bin_str = str(_REPO_BIN)
    if _repo_bin_str not in sys.path:
        sys.path.insert(0, _repo_bin_str)

from diag_redact import REDACTED, sanitize_diagnostic

__all__ = [
    "REDACTED",
    "main",
    "open_regular_nofollow_read",
    "public_cache",
    "sanitize_diagnostic",
    "sanitize_text",
    "store_path",
]

TARGET_HOST_ALLOWED = "vps-hub"
CACHE_HOST = "cache.nixos.org"
CACHE_TIMEOUT_SECONDS = 20
CACHE_MAX_ATTEMPTS = 3
CACHE_MAX_REDIRECTS = 3
CACHE_MAX_WORKERS = 12
CACHE_BACKOFF_BASE_SECONDS = 1.0
CACHE_BACKOFF_MAX_SECONDS = 4.0

GIT_TIMEOUT_SECONDS = 30
NIX_QUERY_TIMEOUT_SECONDS = 120
NIX_EXPORT_TIMEOUT_SECONDS = 600
PROCESS_TERMINATE_TIMEOUT_SECONDS = 5

MAX_STORE_PATH_LEN = 512
MAX_STORE_NAME_LEN = 211
MAX_STORE_PATHS = 200_000
MAX_PATH_LEN = 4096
MAX_URL_LEN = 512
MAX_NARINFO_BODY_BYTES = 64 * 1024
MAX_BASELINE_B64_BYTES = 16 * 1024 * 1024
MAX_BASELINE_JSON_BYTES = 32 * 1024 * 1024
MAX_JSON_DEPTH = 16
MAX_GIT_OUTPUT_BYTES = 4096
MAX_SUBPROCESS_OUTPUT_BYTES = 32 * 1024 * 1024
MAX_STDERR_BYTES = 64 * 1024
MAX_NAR_BYTES = 4 * 1024 * 1024 * 1024
MAX_SANITIZED_LEN = 512

_STORE_HASH_RE = re.compile(r"[a-z0-9]{32}", re.ASCII)
_STORE_PATH_RE = re.compile(
    r"/nix/store/[a-z0-9]{32}-[A-Za-z0-9+_?=][A-Za-z0-9+._?=-]{0,210}",
    re.ASCII,
)
_COMMIT_SHA_RE = re.compile(r"[0-9a-f]{40}", re.ASCII)
_CACHE_PATH_RE = re.compile(r"/[a-z0-9]{32}\.narinfo", re.ASCII)
_BASE64_ASCII_RE = re.compile(r"[A-Za-z0-9+/=]+", re.ASCII)
_CONTROL_OR_SURROGATE_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\ud800-\udfff]")
_JSON_DISALLOWED_CONTROL_OR_SURROGATE_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\ud800-\udfff]"
)


class _HashingWriter:
    """File wrapper computing SHA-256 and byte count of written bytes."""

    def __init__(self, target) -> None:
        self._target = target
        self._hasher = hashlib.sha256()
        self.total_bytes = 0

    def write(self, data: bytes) -> int:
        view = memoryview(data)
        self._hasher.update(view)
        written = self._target.write(data)
        if written is None:
            written = len(data)
        self.total_bytes += written
        return written

    def flush(self) -> None:
        self._target.flush()

    def tell(self) -> int:
        return self.total_bytes

    def hexdigest(self) -> str:
        return self._hasher.hexdigest()


def sanitize_text(value: object, max_len: int | None = MAX_SANITIZED_LEN) -> str:
    """Redact credentials and strip ANSI/control characters via shared diag_redact."""
    return sanitize_diagnostic(value, max_len=max_len, single_line=True)


def _reject_control_and_surrogates(value: object, label: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"invalid {label}")
    if _CONTROL_OR_SURROGATE_RE.search(value) is not None:
        raise ValueError(f"invalid {label}")
    return value


def store_path(value: object) -> str:
    """Validate a strict Nix store path without traversal or control chars."""
    if not isinstance(value, str) or len(value) > MAX_STORE_PATH_LEN:
        raise ValueError("invalid store path")
    if _CONTROL_OR_SURROGATE_RE.search(value) is not None:
        raise ValueError("invalid store path")
    if _STORE_PATH_RE.fullmatch(value) is None:
        raise ValueError("invalid store path")
    name = value.split("-", 1)[1]
    if len(name) > MAX_STORE_NAME_LEN or ".." in name:
        raise ValueError("invalid store path")
    return value


def _validate_dir_path(raw: str, label: str) -> Path:
    value = _reject_control_and_surrogates(raw, label)
    if len(value) > MAX_PATH_LEN or value.startswith("-"):
        raise ValueError(f"invalid {label}")
    path = Path(value)
    if ".." in path.parts:
        raise ValueError(f"invalid {label}")
    try:
        st = os.lstat(path)
    except OSError:
        raise ValueError(f"invalid {label}") from None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise ValueError(f"invalid {label}")
    try:
        return path.resolve(strict=True)
    except (OSError, RuntimeError):
        raise ValueError(f"invalid {label}") from None


def _resolve_system_path(runner_temp: Path, target_host: str) -> str:
    link = runner_temp / "hub-system"
    try:
        os.lstat(link)
    except OSError:
        raise ValueError("built system path is missing") from None
    try:
        resolved = str(link.resolve(strict=False))
    except (OSError, RuntimeError):
        raise ValueError("built system path could not be resolved") from None
    system = store_path(resolved)
    if f"-nixos-system-{target_host}-" not in Path(system).name:
        raise ValueError("built system does not match deployment host")
    return system


def open_regular_nofollow_read(path: Path) -> int:
    """Open a regular file without following symlinks or blocking, rejecting hardlinks."""
    raw = _reject_control_and_surrogates(str(path), "file path")
    if len(raw) > MAX_PATH_LEN or ".." in Path(raw).parts:
        raise ValueError("invalid file path")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(raw, flags)
    except OSError:
        raise ValueError("refusing to open unsafe file path") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise ValueError("target path must be a single-link regular file")
    except Exception:
        os.close(fd)
        raise
    return fd


def _check_json_depth(text: str, max_depth: int) -> None:
    depth = 0
    in_string = False
    escape = False
    for ch in text:
        if in_string:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
            elif ch in "\t\r\n":
                raise ValueError("baseline JSON contains disallowed control characters")
            continue
        if ch == '"':
            in_string = True
        elif ch in "{[":
            depth += 1
            if depth > max_depth:
                raise ValueError("baseline JSON nesting too deep")
        elif ch in "}]":
            depth -= 1
            if depth < 0:
                raise ValueError("baseline JSON structure is invalid")


def _reject_json_constant(token: str) -> object:
    raise ValueError(f"invalid JSON constant: {sanitize_text(token, max_len=32)}")


def _decompress_gzip_bounded(compressed: bytes, max_bytes: int) -> bytes:
    decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
    chunks: list[bytes] = []
    total = 0
    chunk_size = 65536
    try:
        for offset in range(0, len(compressed), chunk_size):
            pending = compressed[offset : offset + chunk_size]
            while pending:
                part = decompressor.decompress(pending, max_bytes - total + 1)
                total += len(part)
                if total > max_bytes:
                    raise ValueError("baseline JSON exceeds size limit")
                if part:
                    chunks.append(part)
                pending = decompressor.unconsumed_tail
        tail = decompressor.flush(max_bytes - total + 1)
    except zlib.error:
        raise ValueError("invalid baseline gzip data") from None
    total += len(tail)
    if total > max_bytes:
        raise ValueError("baseline JSON exceeds size limit")
    if tail:
        chunks.append(tail)
    if not decompressor.eof:
        raise ValueError("baseline gzip stream is truncated")
    if decompressor.unused_data:
        raise ValueError("unexpected trailing data after baseline gzip stream")
    return b"".join(chunks)


def _validate_parsed_json_strings(root: object) -> None:
    stack: list[object] = [root]
    seen = 0
    max_nodes = MAX_STORE_PATHS * 2 + 1024
    while stack:
        current = stack.pop()
        seen += 1
        if seen > max_nodes:
            raise ValueError("baseline JSON exceeds node limit")
        if isinstance(current, str):
            if _CONTROL_OR_SURROGATE_RE.search(current) is not None:
                raise ValueError("baseline JSON contains disallowed characters")
        elif isinstance(current, dict):
            for key, value in current.items():
                stack.append(key)
                stack.append(value)
        elif isinstance(current, list):
            stack.extend(current)


def _parse_baseline(raw_b64: str) -> tuple[str, set[str]]:
    if not isinstance(raw_b64, str) or not raw_b64:
        raise ValueError("baseline payload is required")
    if len(raw_b64) > MAX_BASELINE_B64_BYTES:
        raise ValueError("baseline payload exceeds size limit")
    if _BASE64_ASCII_RE.fullmatch(raw_b64) is None:
        raise ValueError("invalid baseline base64 encoding")
    try:
        compressed = base64.b64decode(raw_b64, validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("invalid baseline base64 encoding") from None
    raw_json = _decompress_gzip_bounded(compressed, MAX_BASELINE_JSON_BYTES)
    try:
        text = raw_json.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise ValueError("baseline JSON must be valid UTF-8") from None
    if _JSON_DISALLOWED_CONTROL_OR_SURROGATE_RE.search(text) is not None:
        raise ValueError("baseline JSON contains disallowed control characters")
    _check_json_depth(text, MAX_JSON_DEPTH)
    try:
        baseline = json.loads(text, strict=True, parse_constant=_reject_json_constant)
    except (json.JSONDecodeError, RecursionError, ValueError):
        raise ValueError("invalid baseline JSON") from None
    _validate_parsed_json_strings(baseline)
    if type(baseline) is not dict:
        raise ValueError("baseline JSON must be an object")
    if "system" not in baseline or "paths" not in baseline:
        raise ValueError("baseline JSON missing required fields")
    baseline_system = store_path(baseline["system"])
    raw_paths = baseline["paths"]
    if not isinstance(raw_paths, list) or len(raw_paths) > MAX_STORE_PATHS:
        raise ValueError("baseline paths must be a bounded list")
    present = {store_path(value) for value in raw_paths}
    if baseline_system not in present:
        raise ValueError("baseline does not include running system")
    return baseline_system, present


def _validate_cache_url(url: str, expected_path: str | None = None) -> str:
    if not isinstance(url, str) or not url or len(url) > MAX_URL_LEN:
        raise ValueError("invalid cache URL")
    if _CONTROL_OR_SURROGATE_RE.search(url) is not None or "\\" in url:
        raise ValueError("invalid cache URL")
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        raise ValueError("invalid cache URL") from None
    if parts.scheme != "https":
        raise ValueError("cache URL must use HTTPS")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise ValueError("cache URL must not include userinfo")
    if parts.hostname != CACHE_HOST:
        raise ValueError("cache URL host is not allowed")
    try:
        port = parts.port
    except ValueError:
        raise ValueError("invalid cache URL port") from None
    if port not in (None, 443):
        raise ValueError("cache URL port is not allowed")
    if parts.netloc not in (CACHE_HOST, f"{CACHE_HOST}:443"):
        raise ValueError("cache URL authority is not allowed")
    if parts.query or parts.fragment:
        raise ValueError("cache URL must not contain query or fragment")
    if _CACHE_PATH_RE.fullmatch(parts.path) is None:
        raise ValueError("cache URL path is not allowed")
    if expected_path is not None and parts.path != expected_path:
        raise ValueError("cache redirect path is not allowed")
    return url


class _CacheRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Allow only bounded same-host HTTPS redirects for the exact narinfo path."""

    max_redirections = CACHE_MAX_REDIRECTS
    max_repeats = 1

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if code not in (301, 302, 303, 307, 308):
            raise urllib.error.HTTPError(
                req.full_url, code, "disallowed cache redirect", headers, fp
            )
        if (
            not isinstance(newurl, str)
            or not newurl
            or len(newurl) > MAX_URL_LEN
            or _CONTROL_OR_SURROGATE_RE.search(newurl) is not None
            or "\\" in newurl
        ):
            raise urllib.error.HTTPError(
                req.full_url, code, "disallowed cache redirect", headers, fp
            )
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        expected_path = urllib.parse.urlsplit(req.full_url).path
        try:
            _validate_cache_url(resolved, expected_path=expected_path)
        except ValueError:
            raise urllib.error.HTTPError(
                req.full_url, code, "disallowed cache redirect", headers, fp
            ) from None
        return urllib.request.Request(resolved, method="HEAD")


def _build_cache_opener() -> urllib.request.OpenerDirector:
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    opener = urllib.request.OpenerDirector()
    opener.add_handler(urllib.request.UnknownHandler())
    opener.add_handler(urllib.request.HTTPSHandler(context=ctx))
    opener.add_handler(urllib.request.HTTPDefaultErrorHandler())
    opener.add_handler(_CacheRedirectHandler())
    opener.add_handler(urllib.request.HTTPErrorProcessor())
    return opener


def _read_bounded(stream, limit: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = stream.read(min(65536, limit - total + 1))
        if not chunk:
            break
        total += len(chunk)
        if total > limit:
            raise ValueError("response body exceeds size limit")
        chunks.append(chunk)
    return b"".join(chunks)


def _backoff_seconds(attempt: int) -> float:
    return min(CACHE_BACKOFF_BASE_SECONDS * (2**attempt), CACHE_BACKOFF_MAX_SECONDS)


def _is_non_retryable_ssl(error: BaseException) -> bool:
    if isinstance(error, ssl.SSLCertVerificationError):
        return True
    return isinstance(error, urllib.error.URLError) and isinstance(
        error.reason, ssl.SSLCertVerificationError
    )


def public_cache(
    path: str,
    *,
    opener: urllib.request.OpenerDirector | None = None,
) -> bool:
    """Check whether a validated Nix store path exists in cache.nixos.org."""
    validated = store_path(path)
    digest = Path(validated).name.split("-", 1)[0]
    if _STORE_HASH_RE.fullmatch(digest) is None:
        raise ValueError("invalid store path digest")
    expected_path = f"/{digest}.narinfo"
    url = _validate_cache_url(f"https://{CACHE_HOST}{expected_path}", expected_path)
    active_opener = opener if opener is not None else _build_cache_opener()
    for attempt in range(CACHE_MAX_ATTEMPTS):
        request = urllib.request.Request(url, method="HEAD")
        try:
            with active_opener.open(request, timeout=CACHE_TIMEOUT_SECONDS) as response:
                final_url = response.geturl()
                _validate_cache_url(final_url, expected_path=expected_path)
                _read_bounded(response, MAX_NARINFO_BODY_BYTES)
                status = getattr(response, "status", None)
                if status == 200:
                    return True
                raise RuntimeError("unexpected cache status")
        except urllib.error.HTTPError as error:
            code = error.code
            reason = sanitize_text(str(error), max_len=256)
            error.close()
            if code == 404:
                return False
            if code == 429 or 500 <= code <= 599:
                if attempt == CACHE_MAX_ATTEMPTS - 1:
                    raise RuntimeError(f"cache check failed: {reason}") from None
            else:
                raise RuntimeError(f"cache check rejected: {reason}") from None
        except (
            http.client.HTTPException,
            urllib.error.URLError,
            OSError,
            TimeoutError,
        ) as error:
            if _is_non_retryable_ssl(error):
                raise RuntimeError(
                    f"cache TLS verification failed: {sanitize_text(str(error))}"
                ) from None
            if attempt == CACHE_MAX_ATTEMPTS - 1:
                raise RuntimeError(
                    f"cache check failed: {sanitize_text(str(error))}"
                ) from None
        except ValueError as error:
            raise RuntimeError(
                f"cache response invalid: {sanitize_text(str(error))}"
            ) from None
        time.sleep(_backoff_seconds(attempt))
    raise RuntimeError("cache inspection did not finish")


def _signal_child_group(child: subprocess.Popen, sig: int) -> None:
    if hasattr(os, "killpg") and hasattr(os, "getpgid"):
        try:
            pgid = os.getpgid(child.pid)
        except OSError:
            return
        if pgid == child.pid:
            try:
                os.killpg(pgid, sig)
            except ProcessLookupError:
                return
            except OSError:
                pass
            else:
                return
    try:
        if sig == signal.SIGTERM:
            child.terminate()
        else:
            child.kill()
    except OSError:
        return


def _terminate_child(child: subprocess.Popen) -> None:
    if child.poll() is not None:
        return
    _signal_child_group(child, signal.SIGTERM)
    try:
        child.wait(timeout=PROCESS_TERMINATE_TIMEOUT_SECONDS)
        return
    except subprocess.TimeoutExpired:
        pass
    except OSError:
        return
    _signal_child_group(child, signal.SIGKILL)
    try:
        child.wait(timeout=PROCESS_TERMINATE_TIMEOUT_SECONDS)
    except (subprocess.TimeoutExpired, OSError):
        return


def _child_env() -> dict[str, str]:
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    return env


def _drain_stream_and_stderr(
    child: subprocess.Popen,
    *,
    timeout: float,
    on_stdout: Callable[[bytes], None],
    max_stderr: int = MAX_STDERR_BYTES,
) -> bytes:
    stdout = child.stdout
    stderr = child.stderr
    if stdout is None or stderr is None:
        raise RuntimeError("subprocess pipes were not initialized")
    os.set_blocking(stdout.fileno(), False)
    os.set_blocking(stderr.fileno(), False)
    deadline = time.monotonic() + timeout
    stderr_buf = bytearray()
    selector = selectors.DefaultSelector()
    try:
        selector.register(stdout, selectors.EVENT_READ, "stdout")
        selector.register(stderr, selectors.EVENT_READ, "stderr")
        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise RuntimeError("command timed out")
            events = selector.select(timeout=remaining)
            if not events:
                continue
            for key, _ in events:
                stream = key.fileobj
                tag = key.data
                try:
                    chunk = os.read(stream.fileno(), 65536)
                except BlockingIOError:
                    continue
                if not chunk:
                    selector.unregister(stream)
                    continue
                if tag == "stdout":
                    on_stdout(chunk)
                elif len(stderr_buf) < max_stderr:
                    keep = max_stderr - len(stderr_buf)
                    stderr_buf.extend(chunk[:keep])
        remaining = max(0.0, deadline - time.monotonic())
        child.wait(timeout=remaining)
    except subprocess.TimeoutExpired:
        _terminate_child(child)
        raise RuntimeError("command timed out") from None
    except Exception:
        _terminate_child(child)
        raise
    finally:
        selector.close()
        stdout.close()
        stderr.close()
        _terminate_child(child)
    return bytes(stderr_buf)


def _run_bounded_command(
    cmd: list[str],
    *,
    timeout: float,
    max_stdout: int,
    max_stderr: int = MAX_STDERR_BYTES,
    label: str = "command",
) -> str:
    try:
        child = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            env=_child_env(),
            start_new_session=True,
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise RuntimeError(
            f"{label} failed to start: {sanitize_text(str(error))}"
        ) from None
    chunks: list[bytes] = []
    stdout_bytes = 0

    def _collect(chunk: bytes) -> None:
        nonlocal stdout_bytes
        stdout_bytes += len(chunk)
        if stdout_bytes > max_stdout:
            raise ValueError(f"{label} output exceeds size limit")
        chunks.append(chunk)

    try:
        stderr_raw = _drain_stream_and_stderr(
            child, timeout=timeout, on_stdout=_collect, max_stderr=max_stderr
        )
    except (OSError, subprocess.SubprocessError, ValueError) as error:
        raise RuntimeError(f"{label} failed: {sanitize_text(str(error))}") from None
    except RuntimeError as error:
        raise RuntimeError(f"{label} failed: {sanitize_text(str(error))}") from None
    if child.returncode != 0:
        detail = sanitize_text(stderr_raw.decode("utf-8", errors="replace"))
        if detail:
            raise RuntimeError(f"{label} exited with {child.returncode}: {detail}")
        raise RuntimeError(f"{label} exited with {child.returncode}")
    return b"".join(chunks).decode("utf-8", errors="replace")


def _open_output_dir(output: Path) -> tuple[int, os.stat_result]:
    output.mkdir(mode=0o700, exist_ok=False)
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    dir_fd = os.open(str(output), flags)
    dir_stat = os.fstat(dir_fd)
    if not stat.S_ISDIR(dir_stat.st_mode):
        os.close(dir_fd)
        raise ValueError("output path is not a directory")
    return dir_fd, dir_stat


def _verify_dir_matches(output: Path, expected: os.stat_result) -> None:
    st = os.lstat(output)
    if (
        stat.S_ISLNK(st.st_mode)
        or not stat.S_ISDIR(st.st_mode)
        or st.st_dev != expected.st_dev
        or st.st_ino != expected.st_ino
    ):
        raise ValueError("output directory changed during export")


def _atomic_write_with_callback(
    output: Path,
    dir_fd: int,
    dir_stat: os.stat_result,
    dest_name: str,
    writer_fn: Callable[[object], None],
) -> None:
    _verify_dir_matches(output, dir_stat)
    fd, tmp_path = tempfile.mkstemp(
        dir=str(output), prefix=f".{dest_name}.", suffix=".tmp"
    )
    tmp_name = os.path.basename(tmp_path)
    replaced = False
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise ValueError("temporary output file is unsafe")
        dir_st = os.stat(tmp_name, dir_fd=dir_fd, follow_symlinks=False)
        if dir_st.st_dev != st.st_dev or dir_st.st_ino != st.st_ino:
            raise ValueError("temporary output file mismatch")
        with os.fdopen(fd, "wb") as handle:
            fd = -1
            os.fchmod(handle.fileno(), 0o600)
            writer_fn(handle)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, dest_name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        replaced = True
        os.fsync(dir_fd)
    finally:
        if fd != -1:
            os.close(fd)
        if not replaced:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass


def _export_custom_nar(
    output: Path,
    dir_fd: int,
    dir_stat: os.stat_result,
    custom: list[str],
) -> tuple[str, int, int]:
    for path in custom:
        store_path(path)
    result = {"checksum": "", "nar_bytes": 0, "compressed_bytes": 0}

    def _write_archive(raw_handle) -> None:
        hasher = _HashingWriter(raw_handle)
        exported = 0
        try:
            child = subprocess.Popen(
                ["nix-store", "--export", *custom],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                shell=False,
                env=_child_env(),
                start_new_session=True,
            )
        except (OSError, subprocess.SubprocessError) as error:
            raise RuntimeError(
                f"NAR export failed to start: {sanitize_text(str(error))}"
            ) from None
        with gzip.GzipFile(
            filename="", mode="wb", compresslevel=6, fileobj=hasher
        ) as gz:

            def _on_chunk(chunk: bytes) -> None:
                nonlocal exported
                exported += len(chunk)
                if exported > MAX_NAR_BYTES:
                    raise ValueError("NAR export exceeded size limit")
                gz.write(chunk)

            try:
                stderr_raw = _drain_stream_and_stderr(
                    child,
                    timeout=NIX_EXPORT_TIMEOUT_SECONDS,
                    on_stdout=_on_chunk,
                    max_stderr=MAX_STDERR_BYTES,
                )
            except (OSError, subprocess.SubprocessError, ValueError) as error:
                raise RuntimeError(
                    f"NAR export failed: {sanitize_text(str(error))}"
                ) from None
            except RuntimeError as error:
                raise RuntimeError(
                    f"NAR export failed: {sanitize_text(str(error))}"
                ) from None
        if child.returncode != 0:
            detail = sanitize_text(stderr_raw.decode("utf-8", errors="replace"))
            if detail:
                raise RuntimeError(f"NAR export failed: {detail}")
            raise RuntimeError("NAR export failed")
        hasher.flush()
        raw_handle.flush()
        if os.fstat(raw_handle.fileno()).st_size != hasher.total_bytes:
            raise RuntimeError("NAR archive size mismatch")
        result["checksum"] = hasher.hexdigest()
        result["nar_bytes"] = exported
        result["compressed_bytes"] = hasher.total_bytes

    _atomic_write_with_callback(
        output, dir_fd, dir_stat, "custom.nar.gz", _write_archive
    )
    return result["checksum"], result["nar_bytes"], result["compressed_bytes"]


def main() -> None:
    target_host = os.environ.get("TARGET_HOST", TARGET_HOST_ALLOWED)
    if target_host != TARGET_HOST_ALLOWED:
        raise ValueError("unsupported deployment host")
    head = os.environ["PUBLISHED_MASTER"]
    if _COMMIT_SHA_RE.fullmatch(head) is None:
        raise ValueError("published source revision required")
    source = _validate_dir_path(os.environ["BUILD_SOURCE"], "build source path")
    actual = _run_bounded_command(
        ["git", "-C", str(source), "rev-parse", "HEAD"],
        timeout=GIT_TIMEOUT_SECONDS,
        max_stdout=MAX_GIT_OUTPUT_BYTES,
        label="git rev-parse",
    ).strip()
    if actual != head:
        raise ValueError("build source is not requested published revision")
    baseline_system, present = _parse_baseline(os.environ["BASELINE_GZIP64"])
    runner_temp = _validate_dir_path(os.environ["RUNNER_TEMP"], "RUNNER_TEMP")
    system = _resolve_system_path(runner_temp, target_host)
    closure_output = _run_bounded_command(
        ["nix-store", "--query", "--requisites", system],
        timeout=NIX_QUERY_TIMEOUT_SECONDS,
        max_stdout=MAX_SUBPROCESS_OUTPUT_BYTES,
        label="nix-store query",
    )
    closure_lines = closure_output.splitlines()
    if len(closure_lines) > MAX_STORE_PATHS:
        raise ValueError("closure exceeds maximum store path count")
    closure = {store_path(value) for value in closure_lines}
    if not closure:
        raise ValueError("closure output is empty")
    missing = sorted(closure - present)
    if missing:
        workers = min(CACHE_MAX_WORKERS, len(missing))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            available = list(pool.map(public_cache, missing))
    else:
        available = []
    substitutes = [path for path, cached in zip(missing, available) if cached]
    custom = [path for path, cached in zip(missing, available) if not cached]
    output = runner_temp / "hub-closure"
    dir_fd, dir_stat = _open_output_dir(output)
    try:
        checksum, exported, compressed_bytes = _export_custom_nar(
            output, dir_fd, dir_stat, custom
        )
        manifest = {
            "schema": 1,
            "target_host": target_host,
            "source_head": head,
            "system": system,
            "baseline_system": baseline_system,
            "closure": sorted(closure),
            "substitutes": substitutes,
            "custom": custom,
            "archive_sha256": checksum,
            "nar_bytes": exported,
            "compressed_bytes": compressed_bytes,
            "authority": "build provenance only; deployment still requires reviewed published head",
        }
        manifest_bytes = json.dumps(manifest, sort_keys=True, allow_nan=False).encode(
            "utf-8"
        )
        _atomic_write_with_callback(
            output,
            dir_fd,
            dir_stat,
            "manifest.json",
            lambda handle: handle.write(manifest_bytes),
        )
    finally:
        os.close(dir_fd)
    print(
        json.dumps(
            {
                "source_head": head,
                "closure_paths": len(closure),
                "substitutes": len(substitutes),
                "custom_paths": len(custom),
                "compressed_bytes": compressed_bytes,
                "system": system,
            },
            allow_nan=False,
        )
    )


if __name__ == "__main__":
    try:
        main()
    except (
        OSError,
        ValueError,
        RuntimeError,
        KeyError,
        LookupError,
        TypeError,
        subprocess.SubprocessError,
        urllib.error.URLError,
        http.client.HTTPException,
    ) as error:
        sys.stderr.write(f"export-closure error: {sanitize_text(str(error))}\n")
        sys.exit(1)
