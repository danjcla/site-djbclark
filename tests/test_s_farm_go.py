from __future__ import annotations

import ast
import importlib.util
import os
import re
import stat
import sys
import time
import types
import unicodedata
from pathlib import Path
from typing import Any, cast

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
GO_PATH = REPO_ROOT / "tools" / "s-farm" / "go.py"

_SPEC = importlib.util.spec_from_file_location("s_farm_go", GO_PATH)
assert _SPEC is not None and _SPEC.loader is not None
go = importlib.util.module_from_spec(_SPEC)
sys.modules["s_farm_go"] = go
_SPEC.loader.exec_module(go)


class StrSub(str):
    """Subclass of str used to verify exact type(x) is str guards."""


def _join(*parts: str) -> str:
    return "".join(parts)


def _install_fake_rapidfuzz(monkeypatch: pytest.MonkeyPatch) -> None:
    def _damerau(a: str, b: str) -> int:
        la, lb = len(a), len(b)
        dp = [[0] * (lb + 1) for _ in range(la + 1)]
        for i in range(la + 1):
            dp[i][0] = i
        for j in range(lb + 1):
            dp[0][j] = j
        for i in range(1, la + 1):
            for j in range(1, lb + 1):
                cost = 0 if a[i - 1] == b[j - 1] else 1
                val = min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost)
                if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                    val = min(val, dp[i - 2][j - 2] + 1)
                dp[i][j] = val
        return dp[la][lb]

    def _wratio(a: str, b: str) -> float:
        if not a or not b:
            return 0.0
        dist = _damerau(a, b)
        return max(0.0, 100.0 * (1.0 - dist / max(len(a), len(b))))

    def _extract(
        query: str,
        choices: list[str],
        *,
        scorer: Any,
        processor: Any,
        score_cutoff: float,
        limit: int,
    ) -> list[tuple[str, float, int]]:
        pq = processor(query)
        rows = []
        for idx, item in enumerate(choices):
            score = scorer(pq, processor(item))
            if score >= score_cutoff:
                rows.append((item, score, idx))
        rows.sort(key=lambda r: (-r[1], r[2]))
        return rows[:limit]

    rf_mod: Any = types.ModuleType("rapidfuzz")
    rf_mod.fuzz = types.SimpleNamespace(WRatio=_wratio)
    rf_mod.process = types.SimpleNamespace(extract=_extract)
    rf_mod.utils = types.SimpleNamespace(
        default_process=lambda s: s.lower().replace("-", " ")
    )
    dist_mod: Any = types.ModuleType("rapidfuzz.distance")
    dist_mod.DamerauLevenshtein = types.SimpleNamespace(distance=_damerau)
    monkeypatch.setitem(sys.modules, "rapidfuzz", rf_mod)
    monkeypatch.setitem(sys.modules, "rapidfuzz.distance", dist_mod)


def _install_fake_fzf_script(tmp_path: Path, body: str) -> Path:
    bin_dir = tmp_path / "fakebin"
    bin_dir.mkdir(exist_ok=True)
    script = bin_dir / "fzf"
    script.write_text(f"#!{sys.executable}\n{body}\n", encoding="utf-8")
    os.chmod(script, 0o755)
    return bin_dir


# --- Matching stages ---


def test_find_exact_glob_and_partial(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(go, "_find_fzf", lambda: None)
    names = ["herdr", "physiboard", "physiboard-spec", "my-chess", "chess-api", "chess"]
    assert go.find("HERDR", names) == ["herdr"]
    assert go.find("physi*", names) == ["physiboard", "physiboard-spec"]
    assert go.find("physiboard?", names) == []
    assert go.find("ches[!x]", names) == ["chess"]
    assert go.find("chess", names) == ["chess"]
    assert go.find("ches", names) == ["chess", "chess-api", "my-chess"]
    assert go.find("x", []) == []


def test_near_miss_typo_and_abbreviation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_fake_rapidfuzz(monkeypatch)
    names = ["herdr", "physiboard", "telegrum-service", "site-djbclark"]

    # Empty list must not raise IndexError.
    assert go.near_miss("hredr", []) == []
    # Too short (< 3).
    assert go.near_miss("he", names) == []
    # Single transposition stands alone.
    assert go.near_miss("hredr", names) == ["herdr"]
    # Tie rejected (diff <= 1).
    assert go.near_miss("abx", ["aba", "abb"]) == []
    # Length >= 8 allows distance 2.
    assert go.near_miss("physibaord", names) == ["physiboard"]
    # Typo stage via find().
    assert go.typo("telegrum-servise", names)[0] == "telegrum-service"

    # Abbreviation via fake fzf on PATH, filtering untrusted output.
    fake_bin = _install_fake_fzf_script(
        tmp_path,
        "import sys\n"
        "args = sys.argv[1:]\n"
        "assert '--filter=sdj' in args, args\n"
        "sys.stdout.write('site-djbclark\\n../../etc/passwd\\n')\n",
    )
    monkeypatch.setenv("PATH", str(fake_bin))
    assert go.abbreviation("sdj", names) == ["site-djbclark"]

    # Non-zero exit from fzf returns [].
    fake_bin_miss = _install_fake_fzf_script(
        tmp_path,
        "import sys\nsys.exit(1)\n",
    )
    monkeypatch.setenv("PATH", str(fake_bin_miss))
    assert go.abbreviation("zzz", names) == []

    # Option injection query rejected.
    with pytest.raises(ValueError, match="'-'"):
        go.abbreviation("-exec", names)


def test_glob_linear_against_backtracking() -> None:
    t0 = time.perf_counter()
    assert go._glob_match("a" * 50000, "*a" * 50 + "b") is False
    assert (time.perf_counter() - t0) < 0.1
    t1 = time.perf_counter()
    assert go._glob_match("a" * 50000, "*" + "a" * 500 + "b") is False
    assert (time.perf_counter() - t1) < 0.1
    assert go._glob_match("physiboard", "[a-z]*[!0-9]") is True
    assert go._glob_match("unclosed[", "unclosed[") is True


# --- Validation, HOME, dir_fd, topics, scan_src_dirs ---


def test_home_and_path_validation_rejects_unicode_strsub_and_symlinks(
    tmp_path: Path,
) -> None:
    real_home = tmp_path / "real_home"
    real_home.mkdir()
    sym_home = tmp_path / "sym_home"
    sym_home.symlink_to(real_home)

    assert go._validated_home({"HOME": str(real_home)}) == real_home

    bad_chars = [
        "\x00",
        "\x07",
        "\x0a",
        "\x0d",
        "\x1b",
        "\x7f",
        "\x85",
        "\u00ad",
        "\u200b",
        "\u202e",
        "\ufeff",
        "\u2028",
        "\u2029",
        "\ud800",
        "\u2066",
        "\u2069",
    ]
    for ch in bad_chars:
        assert go._has_forbidden_unicode(ch) is True
        with pytest.raises(ValueError):
            go._validated_home({"HOME": f"{real_home}{ch}"})
        with pytest.raises(ValueError):
            go._validate_cli_path(f"{real_home}{ch}", "--src")
        with pytest.raises(ValueError):
            go._validate_query(f"abc{ch}")

    # StrSub and non-str rejected everywhere.
    with pytest.raises(ValueError):
        go._validated_home({"HOME": StrSub(str(real_home))})
    with pytest.raises(ValueError):
        go._validate_cli_path(StrSub(str(real_home)), "--src")
    with pytest.raises(ValueError):
        go._validate_query(StrSub("herdr"))
    with pytest.raises(ValueError):
        go._validate_names([StrSub("herdr")])

    # Empty, whitespace-padded, relative, tilde, traversal, leading dash, symlink.
    for bad_home in (
        "",
        f" {real_home}",
        f"{real_home} ",
        "rel/dir",
        "~/x",
        f"{real_home}/../x",
    ):
        with pytest.raises(ValueError):
            go._validated_home({"HOME": bad_home})
    with pytest.raises(RuntimeError, match="symlink"):
        go._validated_home({"HOME": str(sym_home)})
    with pytest.raises(ValueError):
        go._validate_cli_path("-evil", "--src")
    with pytest.raises(ValueError):
        go._validate_cli_path(f"{real_home}/../escape", "--src")


def test_scan_src_dirs_and_topics_safety(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    (src / "alpha").mkdir()
    (src / "Beta").mkdir()
    (src / ".hidden").mkdir()
    (src / "-flagdir").mkdir()
    (src / "plain.txt").write_text("hi\n", encoding="utf-8")
    (src / "sym_dir").symlink_to(src / "alpha")
    os.mkfifo(src / "fifo_entry")

    norm, names = go.scan_src_dirs(src)
    assert norm == str(src)
    assert names == ["alpha", "Beta"]

    sym_src = tmp_path / "sym_src"
    sym_src.symlink_to(src)
    with pytest.raises(RuntimeError, match="symlink"):
        go.scan_src_dirs(sym_src)

    # Farm topics traversal: skips by-*, skips root links, records nested links without following.
    farm = tmp_path / "farm"
    (farm / "by-owner" / "alice").mkdir(parents=True)
    (farm / "by-owner" / "alice" / "alpha").symlink_to(src / "alpha")
    (farm / "ai" / "agents").mkdir(parents=True)
    (farm / "ai" / "agents" / "alpha").symlink_to(src / "alpha")
    (farm / "ai" / "agents" / "dangling").symlink_to(tmp_path / "missing_target")
    (farm / "ai" / "agents" / "bad\tname").symlink_to(src / "alpha")
    (farm / "root_link").symlink_to(src / "alpha")
    (farm / "ai" / "loop").symlink_to(farm)

    mapping = go.topics(farm)
    assert mapping == {"alpha": "ai/agents", "dangling": "ai/agents", "loop": "ai"}
    assert go.topics(tmp_path / "absent_farm") == {}

    sym_farm = tmp_path / "sym_farm"
    sym_farm.symlink_to(farm)
    with pytest.raises(RuntimeError, match="symlink"):
        go.topics(sym_farm)

    not_dir_farm = tmp_path / "file_farm"
    not_dir_farm.write_text("x\n", encoding="utf-8")
    with pytest.raises((OSError, RuntimeError)):
        go.topics(not_dir_farm)


# --- Subprocess _run_fzf and choose ---


def test_run_fzf_bounds_replace_large_stdin_broken_pipe_and_env(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("FZF_DEFAULT_OPTS", "--bind=enter:execute(echo pwned)")
    monkeypatch.setenv("FZF_DEFAULT_COMMAND", "id")
    monkeypatch.setenv("SHELL", "/bin/sh")
    monkeypatch.setenv("LD_PRELOAD", "/tmp/evil.so")
    monkeypatch.setenv("HOME", "bad\u202evalue")
    env = go._safe_subprocess_env()
    for blocked in (
        "FZF_DEFAULT_OPTS",
        "FZF_DEFAULT_COMMAND",
        "SHELL",
        "LD_PRELOAD",
        "HOME",
    ):
        assert blocked not in env

    # errors="replace" on invalid UTF-8
    rc, out, err = go._run_fzf(
        [
            sys.executable,
            "-c",
            "import sys; sys.stdout.buffer.write(b'ok\\xff'); sys.stderr.buffer.write(b'er\\xfe')",
        ],
        "",
        timeout=5.0,
    )
    assert rc == 0
    assert out == "ok\ufffd"
    assert err == "er\ufffd"

    # Large stdin (> 100 KiB) writes without deadlock.
    big = "line\n" * 25000
    rc, out, _ = go._run_fzf(
        [sys.executable, "-c", "import sys; print(len(sys.stdin.read()))"],
        big,
        timeout=5.0,
    )
    assert rc == 0 and int(out.strip()) == len(big)

    # Child exiting early before draining stdin must not crash with BrokenPipeError.
    rc, out, _ = go._run_fzf(
        [sys.executable, "-c", "print('done')"],
        big,
        timeout=5.0,
    )
    assert rc == 0 and out.strip() == "done"

    # Timeout kills child.
    with pytest.raises(RuntimeError, match="timed out"):
        go._run_fzf(
            [sys.executable, "-c", "import time; time.sleep(5)"], "", timeout=0.15
        )

    # Output overflow kills child.
    with pytest.raises(RuntimeError, match="output exceeded"):
        go._run_fzf(
            [sys.executable, "-c", "print('a' * 50000)"],
            "",
            timeout=5.0,
            max_bytes=1024,
        )

    # Input overflow rejected before spawn.
    with pytest.raises(RuntimeError, match="input exceeded"):
        go._run_fzf(
            [sys.executable, "-c", "pass"],
            "a" * 2048,
            timeout=5.0,
            max_input_bytes=1024,
        )

    # Bad timeout / argv / executable checks.
    for bad_to in (
        True,
        False,
        0,
        0.0,
        -1,
        float("nan"),
        float("inf"),
        float("-inf"),
        10**400,
        "5",
    ):
        with pytest.raises(ValueError):
            go._validate_timeout(bad_to)
    with pytest.raises(ValueError):
        go._run_fzf(["relative_bin"], "", timeout=1.0)
    with pytest.raises(ValueError):
        go._run_fzf(["-flag"], "", timeout=1.0)
    with pytest.raises(ValueError):
        go._run_fzf([sys.executable, StrSub("-c"), "pass"], "", timeout=1.0)
    with pytest.raises(ValueError):
        go._run_fzf([sys.executable, "-c", "pass"], StrSub("hi"), timeout=1.0)

    # _find_fzf rejects relative or non-regular executables.
    monkeypatch.setattr(go.shutil, "which", lambda _name: "fzf")
    with pytest.raises(RuntimeError):
        go._find_fzf()
    monkeypatch.setattr(go.shutil, "which", lambda _name: "-fzf")
    with pytest.raises(ValueError):
        go._find_fzf()


def test_choose_and_main_contracts(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    src = tmp_path / "src"
    farm = tmp_path / "farm"
    (src / "chess").mkdir(parents=True)
    (src / "chess-api").mkdir(parents=True)
    (farm / "games").mkdir(parents=True)
    (farm / "games" / "chess").symlink_to(src / "chess")

    # Missing fzf -> prints candidates to stderr and exits 1.
    monkeypatch.setattr(go, "_find_fzf", lambda: None)
    with pytest.raises(SystemExit) as exc:
        go.choose("ches", ["chess", "chess-api"], farm)
    assert exc.value.code == 1
    assert "2 matches for 'ches'" in capsys.readouterr().err

    # Valid selection via fake fzf script; confirms FZF_DEFAULT_OPTS stripped.
    monkeypatch.setenv("FZF_DEFAULT_OPTS", "--bad")
    fake_bin = _install_fake_fzf_script(
        tmp_path,
        "import os, sys\n"
        "assert 'FZF_DEFAULT_OPTS' not in os.environ\n"
        "assert '--delimiter=\\\\t' in sys.argv, sys.argv\n"
        "lines = sys.stdin.read().splitlines()\n"
        "assert any('games' in ln for ln in lines), lines\n"
        "sys.stdout.write(lines[0] + '\\n')\n",
    )
    monkeypatch.setenv("PATH", str(fake_bin))
    monkeypatch.setattr(go, "_find_fzf", lambda: str(fake_bin / "fzf"))
    assert go.choose("ches", ["chess", "chess-api"], farm) == "chess"

    # Cancelled fzf -> exit 130.
    cancel_bin = _install_fake_fzf_script(tmp_path, "import sys\nsys.exit(130)\n")
    monkeypatch.setattr(go, "_find_fzf", lambda: str(cancel_bin / "fzf"))
    with pytest.raises(SystemExit) as exc2:
        go.choose("ches", ["chess", "chess-api"], farm)
    assert exc2.value.code == 130

    # Tampered stdout not in candidate list -> RuntimeError.
    tamper_bin = _install_fake_fzf_script(tmp_path, "print('evil_escape\\tfoo')\n")
    monkeypatch.setattr(go, "_find_fzf", lambda: str(tamper_bin / "fzf"))
    with pytest.raises(RuntimeError, match="candidate list"):
        go.choose("ches", ["chess", "chess-api"], farm)

    # main() exact match -> exit 0, prints path.
    go.main(["--src", str(src), "--farm", str(farm), "chess"])
    assert capsys.readouterr().out.strip() == str(src / "chess")

    # main() --list -> exit 0 with matches, exit 1 on no match.
    with pytest.raises(SystemExit) as exc3:
        go.main(["--src", str(src), "--farm", str(farm), "--list", "ches"])
    assert exc3.value.code == 0
    assert capsys.readouterr().out.splitlines() == ["chess", "chess-api"]

    monkeypatch.setattr(go, "_find_fzf", lambda: None)
    _install_fake_rapidfuzz(monkeypatch)
    with pytest.raises(SystemExit) as exc4:
        go.main(["--src", str(src), "--farm", str(farm), "--list", "zzzzzz"])
    assert exc4.value.code == 1

    with pytest.raises(SystemExit) as exc5:
        go.main(["--src", str(src), "--farm", str(farm), "zzzzzz"])
    assert exc5.value.code == 1
    assert "no recipe and no directory" in capsys.readouterr().err

    # Invalid query / option injection / StrSub -> exit 2.
    with pytest.raises(SystemExit) as exc6:
        go.main(["--src", str(src), "--farm", str(farm), "--", "-evil"])
    assert exc6.value.code == 2
    with pytest.raises(SystemExit) as exc7:
        go.main([StrSub("chess")])
    assert exc7.value.code == 2


def test_abbreviation_returns_empty_on_fzf_timeout_and_find_falls_through(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    names = ["alpha-beta-charlie", "telegrum-bot"]

    def _timed_out(*_args: Any, **_kwargs: Any) -> tuple[int, str, str]:
        raise RuntimeError("subprocess timed out: fzf")

    monkeypatch.setattr(go, "_find_fzf", lambda: "/usr/bin/fzf")
    monkeypatch.setattr(go, "_run_fzf", _timed_out)
    assert go.abbreviation("abc", names) == []

    monkeypatch.setattr(go, "near_miss", lambda *_a, **_k: [])
    monkeypatch.setattr(go, "typo", lambda *_a, **_k: ["telegrum-bot"])
    assert go.find("tgrb", names) == ["telegrum-bot"]

    def _spawn_failed(*_args: Any, **_kwargs: Any) -> tuple[int, str, str]:
        raise OSError("exec failed")

    monkeypatch.setattr(go, "_run_fzf", _spawn_failed)
    assert go.abbreviation("abc", names) == []


# --- Diagnostic sanitizer: delegation to shared bin/diag_redact.py + standalone fallback ---

_REDACTED_MARK = "[REDACTED]"
_FORBIDDEN_CATS = {"Cc", "Cf", "Cs", "Zl", "Zp"}
_SCHEME_HTTPS = _join("ht", "tps", "://")


def _no_forbidden_chars(text: str) -> bool:
    return all(unicodedata.category(ch) not in _FORBIDDEN_CATS for ch in text)


def test_sanitize_diagnostic_delegates_to_shared_redactor(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    bin_dir = REPO_ROOT / "bin"
    assert (bin_dir / "diag_redact.py").is_file()
    monkeypatch.syspath_prepend(str(bin_dir))
    import diag_redact

    assert go._shared_sanitize_diagnostic is diag_redact.sanitize_diagnostic
    assert go.DEFAULT_MAX_LEN == diag_redact.DEFAULT_MAX_LEN
    assert go.REDACTED == diag_redact.REDACTED

    calls: list[tuple[object, dict[str, Any]]] = []

    def _spy(value: object, **kwargs: Any) -> str:
        calls.append((value, kwargs))
        return "spy-result"

    monkeypatch.setattr(go, "_shared_sanitize_diagnostic", _spy)
    assert go.sanitize_diagnostic("abc") == "spy-result"
    assert go.sanitize_diagnostic("abc", max_len=None) == "spy-result"
    assert go.sanitize_diagnostic("abc", max_len=7) == "spy-result"
    assert calls == [
        (
            "abc",
            {"max_len": go.DEFAULT_MAX_LEN, "max_bytes": None, "single_line": True},
        ),
        ("abc", {"max_len": None, "max_bytes": None, "single_line": True}),
        ("abc", {"max_len": 7, "max_bytes": None, "single_line": True}),
    ]


def test_sanitize_diagnostic_shared_secret_classes_and_idempotence() -> None:
    ev = "EvadedTok123"
    userinfo = _join(_SCHEME_HTTPS, "alice:", ev, "@example.com/r")
    samples = [
        userinfo,
        _join("Author", "ization: Bea", "rer ", ev),
        _join('{\\"Author', 'ization\\": \\"Bea', "rer ", ev, '\\"}'),
        _join("to", "ken=", ev),
        _join('{"pass', 'word": "', ev, '"}'),
        _join("curl -u alice:", ev, " https://example.com/"),
        _join("curl --us", "er alice:", ev),
        _join("tool --to", "ken ", ev),
        _join("tool --pass", "word=", ev),
        _join("ok\x1b[31m to\x1b[0mken=", ev),
        _join("to\u200bken=", ev),
        _join("ok\u2028Author", "ization: Bea", "rer ", ev),
    ]
    for raw in samples:
        out = go.sanitize_diagnostic(raw)
        assert ev not in out, raw
        assert go.sanitize_diagnostic(out) == out, raw

    benign = [
        _join(_SCHEME_HTTPS, "example.com/@alice/post"),
        _join(_SCHEME_HTTPS, "example.com/p#alice@example.org"),
        "file:///srv/alice@example.com/doc",
        "contact support@example.com for details",
        "git@github.com:org/repo.git",
        "Unauthorized: bad",
        "?page=2&sort=asc",
    ]
    for sample in benign:
        assert go.sanitize_diagnostic(sample) == sample, sample


def test_sanitize_diagnostic_strips_terminal_escapes_and_truncates_atomically() -> None:
    sequences = [
        "ok\x1b[31;1mred\x1b[0m",
        "ok\x9b31mred",
        "ok\x1b]0;title\x07done",
        "ok\x1b]0;evil",
        "ok\x1bPpayload\x1b\\done",
        "c0\x00\x07\x08\x0b\x0cdone",
        "a\r\nb\rc",
        "ok\x7f\x80\x84\x9cdone",
        "a\x85b",
        "a\u2028b\u2029c",
        "a\u202e\u200b\ufeff\ud800\u2066\u2069b",
    ]
    for raw in sequences:
        out = go.sanitize_diagnostic(raw)
        assert _no_forbidden_chars(out), repr(raw)
        assert go.sanitize_diagnostic(out) == out, repr(raw)

    secret_tail = _join("to", "ken=", "A" * 40)
    out = go.sanitize_diagnostic("x" * 10 + secret_tail, max_len=18)
    assert len(out) <= 18
    assert "AAAA" not in out
    assert "[REDACTED" not in out.replace(_REDACTED_MARK, "")


def test_sanitize_diagnostic_shared_redactor_is_linear_time() -> None:
    inputs = [
        "\x1b[31;" * 15000,
        "\x1b]0;" + "a" * 60000,
        _SCHEME_HTTPS + "a:" * 30000,
        _SCHEME_HTTPS + "a" * 60000 + "@h",
        "://" * 20000,
        "%3A%2F%2F" * 7000,
        _join("Author", "ization: Bea", "rer ") + "a" * 60000,
        "?token=a&" * 6500,
        "a: " * 16667,
        "token=" + "[" * 50000,
        (_SCHEME_HTTPS + "@") * 11111,
    ]
    for idx, sample in enumerate(inputs):
        t0 = time.perf_counter()
        out = go.sanitize_diagnostic(sample)
        dt = time.perf_counter() - t0
        assert dt < 1.5, f"input #{idx} took {dt:.3f}s"
        assert go.sanitize_diagnostic(out) == out, f"input #{idx} not idempotent"


def test_fallback_sanitizer_secret_classes_none_and_idempotence() -> None:
    fb = go._fallback_sanitize_diagnostic
    ev = "EvadedTok123"
    assert fb(None) == ""
    assert fb(b"abc") == "abc"
    assert fb("abc", max_len=0) == ""
    with pytest.raises(TypeError):
        fb("abc", max_len=cast(Any, True))
    samples = [
        _join(_SCHEME_HTTPS, "alice:", ev, "@example.com/r"),
        _join("a" * 16, "://alice:", ev, "@example.com/r"),
        _join("Author", "ization: Bea", "rer ", ev),
        _join('{\\"Author', 'ization\\": \\"Bea', "rer ", ev, '\\"}'),
        _join("Bea", "rer 'a b ", ev, "'"),
        _join("Bea", "rer\n", ev),
        _join("to", "ken=", ev),
        _join('{"pass', 'word": "', ev, '"}'),
        _join('{\\"api_', 'key\\": \\"', ev, '\\"}'),
        _join("pass", "word: '", ev, " more'"),
        _join("curl -u alice:", ev, " https://example.com/"),
        _join("curl --us", "er=alice:", ev),
        _join("tool --to", "ken ", ev),
        _join("tool --pass", "word=", ev),
        _join("x ghp_", "A" * 20, " y"),
        _join("ok\x1b[31m to\x1b[0mken=", ev),
        _join("ok\x1b]0;title\x07 to", "ken=", ev),
        _join("ok\x9d0;title\x9c to", "ken=", ev),
        _join("ok\u2028to", "ken=", ev),
    ]
    for raw in samples:
        out = fb(raw)
        assert ev not in out, raw
        assert "A" * 20 not in out, raw
        assert _REDACTED_MARK in out, raw
        assert fb(out) == out, raw
        assert _no_forbidden_chars(out.replace("\n", ""))
    unclosed = _join("to", 'ken="', ev, "\nnext=ok")
    unclosed_out = fb(unclosed, single_line=False)
    assert ev not in unclosed_out
    assert unclosed_out.endswith("\nnext=ok")
    assert fb(_join("Bea", "rer\n  ", ev), single_line=False) == _join(
        "Bea", "rer\n  ", _REDACTED_MARK
    )


def test_fallback_sanitizer_url_scheme_bound_benign_and_newlines() -> None:
    fb = go._fallback_sanitize_diagnostic
    ev = "EvadedTok123"
    # A scheme longer than 16 chars is not treated as a URL scheme.
    long_scheme = _join("a" * 17, "://alice:", ev, "@example.com")
    assert ev in fb(long_scheme)
    for benign in (
        _join(_SCHEME_HTTPS, "example.com/@alice/post"),
        "contact support@example.com for details",
        "Unauthorized: bad",
    ):
        assert fb(benign) == benign
    assert fb("a\r\nb\rc\td", single_line=False) == "a\nb\nc d"
    assert fb("a\n\n b\t") == "a b"


def test_fallback_sanitizer_atomic_truncation_and_byte_limit() -> None:
    fb = go._fallback_sanitize_diagnostic
    width = len(_REDACTED_MARK)
    text = "ab" + _REDACTED_MARK + "cd"
    for cut in range(len(text) + 1):
        out = go._cut_atomic_fallback_redacted(text, cut)
        assert out in ("", text[:cut], "ab")
        assert "[REDACT" not in out.replace(_REDACTED_MARK, "")
        assert not out.endswith(_REDACTED_MARK[: width - 1])
    raw = _join("to", "ken=", "A" * 80)
    for max_len in range(3, 19):
        out = fb("xx " + raw, max_len=max_len)
        assert len(out) <= max_len
        assert out.endswith("...")
        assert "AAAA" not in out
        assert "[REDACT" not in out.replace(_REDACTED_MARK, "")
    for max_bytes in range(3, 40):
        out = fb("é" * 30 + raw, max_bytes=max_bytes)
        assert len(out.encode("utf-8")) <= max_bytes
        assert "[REDACT" not in out.replace(_REDACTED_MARK, "")


def test_fallback_sanitizer_is_linear_time() -> None:
    fb = go._fallback_sanitize_diagnostic
    inputs = [
        "\x1b[31;" * 15000,
        "\x1b]0;" + "a" * 60000,
        "\x1b" * 60000,
        _SCHEME_HTTPS + "a:" * 30000,
        _SCHEME_HTTPS + "a" * 60000 + "@h",
        "://" * 20000,
        "@" * 60000,
        _join("Bea", "rer ") * 10000,
        _join("Bea", "rer") + " " * 60000,
        _join("Bea", "rer 'x ") * 8000,
        _join("Author", "ization: Bea", "rer ") + "a" * 60000,
        "token=" + "[" * 50000,
        "token=" * 10000,
        '"' * 60000 + "token=" + '"' * 60000,
        "-u " * 20000,
        "--user " * 8000,
        "a: " * 16667,
        "\u200b\u202e\ud800\u2028\u2029\x85" * 10000,
        "M" * 300000,
    ]
    for idx, sample in enumerate(inputs):
        t0 = time.perf_counter()
        out = fb(sample)
        dt = time.perf_counter() - t0
        assert dt < 1.5, f"input #{idx} took {dt:.3f}s"
        assert fb(out) == out, f"input #{idx} not idempotent"


def test_module_falls_back_when_shared_redactor_is_unavailable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    standalone = tmp_path / "a" / "b" / "go.py"
    standalone.parent.mkdir(parents=True)
    standalone.write_text(GO_PATH.read_text(encoding="utf-8"), encoding="utf-8")
    monkeypatch.setitem(sys.modules, "diag_redact", None)
    spec = importlib.util.spec_from_file_location("s_farm_go_standalone", standalone)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, spec.name, mod)
    spec.loader.exec_module(mod)
    assert mod._shared_sanitize_diagnostic is mod._fallback_sanitize_diagnostic
    assert mod.DEFAULT_MAX_LEN == 512
    assert mod.REDACTED == _REDACTED_MARK
    out = mod.sanitize_diagnostic(_join("to", "ken=", "EvadedTok123"))
    assert out == _join("to", "ken=", _REDACTED_MARK)
    assert len(mod.sanitize_diagnostic("x" * 2000)) == 512


# --- Static hygiene and Python 3.9 AST invariants ---


def test_static_hygiene_and_py39_ast() -> None:
    go_src = GO_PATH.read_text(encoding="utf-8")
    test_src = Path(__file__).read_text(encoding="utf-8")

    go_tree = ast.parse(go_src, filename=str(GO_PATH), feature_version=(3, 9))
    ast.parse(test_src, filename=__file__, feature_version=(3, 9))

    assert not [n for n in ast.walk(go_tree) if isinstance(n, ast.Assert)]
    assert not [
        n
        for n in ast.walk(go_tree)
        if isinstance(n, ast.Call)
        and isinstance(n.func, ast.Name)
        and n.func.id == "isinstance"
    ]

    banned_tokens = [
        _join("# type", ": ignore"),
        _join("# no", "sec"),
        _join("adversary-", "verdict"),
        _join("/", "ho", "me/"),
        _join("/", "Us", "ers/"),
    ]
    id_re = re.compile(r"\b[pb][0-9]+-")
    for label, src in (("go.py", go_src), ("test_s_farm_go.py", test_src)):
        assert src.endswith("\n") and not src.endswith("\n\n"), (
            f"{label}: EOF newline violation"
        )
        for tok in banned_tokens:
            assert tok not in src, f"{label}: contains banned token {tok!r}"
        assert id_re.search(src) is None, f"{label}: contains stray tracking ID"
    assert stat.S_IMODE(os.stat(GO_PATH).st_mode) & 0o111
