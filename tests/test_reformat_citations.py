"""Tests for skills/report/scripts/reformat_citations.py."""

from __future__ import annotations

import ast
import importlib.util
import json
import os
import pathlib
import shutil
import stat
import subprocess
import sys
import time
import types

import pytest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
SCRIPT_PATH = REPO_ROOT / "skills" / "report" / "scripts" / "reformat_citations.py"
CITE_SUP_PATH = REPO_ROOT / "skills" / "report" / "scripts" / "cite_sup.py"


def _join(*parts: str) -> str:
    return "".join(parts)


def _load_module():
    spec = importlib.util.spec_from_file_location("reformat_citations_mod", SCRIPT_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError("could not load reformat_citations.py module spec")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


rc_mod = _load_module()


def _sample_six_col_report() -> str:
    return (
        "# Sample Report\n\n"
        "First claim [E0001][E0002] and repeated claim [E0001].\n\n"
        "## Evidence table\n"
        "| id | claim | source | locator | url | tags |\n"
        "|---|---|---|---|---|---|\n"
        "| E0001 | Alpha claim | Alpha Source | p. 1 | https://example.com/a?id=1&ref=2 | tag1 |\n"
        "| E0002 | Beta claim | Beta Source | p. 2 | https://example.com/b | tag2 |\n"
        "| E0003 | Unused claim | Unused Source | p. 3 |  | tag3 |\n"
    )


def _sample_five_col_report() -> str:
    return (
        "# Writer Report\n\n"
        "Finding one [E0927] and two [E0928][E0927].\n\n"
        "## 12. Evidence table\n"
        "| id | claim | source | locator | tags |\n"
        "|---|---|---|---|---|\n"
        "| E0927 | Claim A | Source A | sec 1 | core |\n"
        "| E0928 | Claim B | Source B | sec 2 | aux |\n"
    )


def test_python39_ast_and_no_prod_assert():
    for path in (SCRIPT_PATH, pathlib.Path(__file__)):
        src = path.read_text(encoding="utf-8")
        tree = ast.parse(src, filename=path.name, feature_version=(3, 9))
        if path == SCRIPT_PATH:
            assert not any(isinstance(node, ast.Assert) for node in ast.walk(tree))
            assert "from __future__ import annotations" in src


def test_usage_and_extra_args(capsys):
    assert rc_mod.main([]) == 1
    assert "Usage: python reformat_citations.py <file>" in capsys.readouterr().out
    assert rc_mod.main(["a.md", "b.md"]) == 1
    assert "Usage: python reformat_citations.py <file>" in capsys.readouterr().out


def test_six_column_reformat_and_idempotency(tmp_path, capsys):
    report = tmp_path / "sample-report.md"
    report.write_text(_sample_six_col_report(), encoding="utf-8")

    assert rc_mod.main([str(report)]) == 0
    out = capsys.readouterr().out
    assert "Markers before pass in body: 3" in out
    assert "Cited ids: 2" in out
    assert "Definitions written: 2" in out
    assert "Table rows rewritten: 3" in out

    result = report.read_text(encoding="utf-8")
    assert "[^E0001],[^E0002]" in result
    assert "repeated claim [^E0001]." in result
    assert "| id | claim | source (title, kind, family) | locator | tags |" in result
    assert (
        "| [E0001](https://example.com/a?id=1&ref=2) | Alpha claim | Alpha Source | p. 1 | tag1 |"
        in result
    )
    assert "| [E0003]() | Unused claim | Unused Source | p. 3 | tag3 |" in result
    assert "## Citation footnotes\n\n\n[^E0001]: Alpha claim" in result
    assert "<https://example.com/a?id=1&ref=2>" in result
    assert "[^E0003]:" not in result

    # Idempotent second run leaves file bytes identical.
    before_bytes = report.read_bytes()
    assert rc_mod.main([str(report)]) == 0
    assert "Already reformatted" in capsys.readouterr().out
    assert report.read_bytes() == before_bytes


def test_five_column_with_evidence_jsonl_and_malformed_lines(tmp_path, capsys):
    report = tmp_path / "writer-report.md"
    report.write_text(_sample_five_col_report(), encoding="utf-8")
    ev = tmp_path / "evidence.jsonl"
    lines = [
        "",
        "{not-json",
        json.dumps(["not-a-dict"]),
        json.dumps({"id": 123, "url": "https://ignored.example"}),
        json.dumps({"id": "E0927", "url": "https://example.com/927?x=1"}),
        json.dumps({"id": "E0928", "url": ""}),
        "[" * 100 + "]" * 100,
        '{"id":"E0999","url":"https://dup1.example","url":"https://dup2.example"}',
        '{"id":"E0998","x":NaN}',
        '{"id":"E0997","n":' + ("9" * 4400) + "}",
    ]
    ev.write_text("\n".join(lines) + "\n", encoding="utf-8")

    assert rc_mod.main([str(report)]) == 0
    capsys.readouterr()
    result = report.read_text(encoding="utf-8")
    assert "## 12. Evidence table\n" in result
    assert "[^E0928],[^E0927]" in result
    assert (
        "| [E0927](https://example.com/927?x=1) | Claim A | Source A | sec 1 | core |"
        in result
    )
    assert "| [E0928]() | Claim B | Source B | sec 2 | aux |" in result
    assert (
        "[^E0927]: Claim A \u2014 Source A, sec 1. <https://example.com/927?x=1>"
        in result
    )
    assert "[^E0928]: Claim B \u2014 Source B, sec 2." in result
    assert "<>" not in result


def test_preserves_valid_url_query_params_in_output_file(tmp_path):
    report = tmp_path / "query-report.md"
    tok_val = _join("sig", "Val", "12345")
    url = _join("https://example.com/paper?doc=42&to", "ken=", tok_val)
    report.write_text(
        "# Query Report\n\n"
        "See [E0001].\n\n"
        "## Evidence table\n"
        "| id | claim | source | locator | url | tags |\n"
        "|---|---|---|---|---|---|\n"
        f"| E0001 | C | S | L | {url} | t |\n",
        encoding="utf-8",
    )
    assert rc_mod.main([str(report)]) == 0
    result = report.read_text(encoding="utf-8")
    assert url in result
    assert "[REDACTED]" not in result


def test_missing_heading_missing_id_and_crlf(tmp_path, capsys):
    no_heading = tmp_path / "no-heading.md"
    no_heading.write_text("# No table here\n\nText [E0001].\n", encoding="utf-8")
    assert rc_mod.main([str(no_heading)]) == 1
    assert "Could not find evidence table heading" in capsys.readouterr().out

    missing_id = tmp_path / "missing-id.md"
    original = (
        "# Missing\n\nText [E0001] [E0009].\n\n"
        "## Evidence table\n"
        "| id | claim | source | locator | url | tags |\n"
        "|---|---|---|---|---|---|\n"
        "| E0001 | C | S | L | https://example.com | t |\n"
    )
    missing_id.write_text(original, encoding="utf-8")
    assert rc_mod.main([str(missing_id)]) == 1
    out = capsys.readouterr().out
    assert "Error: 1 cited ids missing from table: ['E0009']" in out
    assert missing_id.read_text(encoding="utf-8") == original

    crlf_report = tmp_path / "crlf.md"
    crlf_report.write_bytes(
        _sample_six_col_report().replace("\n", "\r\n").encode("utf-8")
    )
    assert rc_mod.main([str(crlf_report)]) == 0
    assert "\r" not in crlf_report.read_text(encoding="utf-8")


def test_unicode_digits_not_matched_as_ascii_evidence_id():
    arabic_id = "E\u0660\u0661\u0662\u0663"
    content = (
        f"# Unicode\n\nText [{arabic_id}].\n\n"
        "## Evidence table\n"
        "| id | claim | source | locator | url | tags |\n"
        "|---|---|---|---|---|---|\n"
        f"| {arabic_id} | C | S | L | https://example.com | t |\n"
    )
    events = []
    out, rc = rc_mod.reformat_content(content, {}, emit=events.append)
    assert rc == 0
    assert out is not None
    assert "Markers before pass in body: 0" in events
    assert any("Unexpected data row id format:" in msg for msg in events)


def test_cli_isolated_and_cite_sup_compatibility(tmp_path):
    report = tmp_path / "combo-report.md"
    report.write_text(_sample_six_col_report(), encoding="utf-8")

    proc1 = subprocess.run(
        [sys.executable, "-I", str(SCRIPT_PATH), str(report)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc1.returncode == 0, proc1.stderr
    assert "Definitions written: 2" in proc1.stdout

    proc2 = subprocess.run(
        [sys.executable, "-I", str(CITE_SUP_PATH), str(report)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc2.returncode == 0, proc2.stderr
    final = report.read_text(encoding="utf-8")
    assert "<sup>[1](#E0001) [2](#E0002)</sup>" in final
    assert '1. <a id="E0001"></a>E0001' in final


@pytest.mark.parametrize(
    "bad_path",
    [
        "",
        "a\x00b.md",
        "a\x1b[31mb.md",
        "a\nb.md",
        "a\rb.md",
        "a\tb.md",
        "a\x7fb.md",
        "a\x85b.md",
        "a\u202eb.md",
        "a\u2028b.md",
        "a\u2029b.md",
        "a\ud800b.md",
        "x" * 4097,
        "dir/",
        ".",
        "..",
    ],
)
def test_invalid_paths_rejected(bad_path, capsys):
    assert rc_mod.main([bad_path]) == 1
    err = capsys.readouterr().err
    assert "Error:" in err
    assert "\x1b" not in err
    assert "\x00" not in err


@pytest.mark.parametrize(
    "bad_home",
    [
        "",
        "relative/home",
        ".",
        "a\x00b",
        "a\x1b[31mb",
        "a\nb",
        "a\u202eb",
        "a\ud800b",
    ],
)
def test_invalid_home_env_rejected(tmp_path, monkeypatch, bad_home, capsys):
    report = tmp_path / "r.md"
    report.write_text(_sample_six_col_report(), encoding="utf-8")
    if "\x00" in bad_home or any(0xD800 <= ord(ch) <= 0xDFFF for ch in bad_home):
        monkeypatch.setattr(os, "environ", {"HOME": bad_home})
    else:
        monkeypatch.setenv("HOME", bad_home)
    assert rc_mod.main([str(report)]) == 1
    assert "HOME" in capsys.readouterr().err


def test_validate_environment_strict_types_and_absent_allowed(tmp_path, monkeypatch):
    class _StrSub(str):
        pass

    rc_mod._validate_environment({})
    rc_mod._validate_environment({"HOME": str(tmp_path)})

    for bad_val in ("", "relative/dir", ".", _StrSub(str(tmp_path)), b"/tmp", None, 42):
        with pytest.raises(ValueError, match="HOME"):
            rc_mod._validate_environment({"HOME": bad_val})

    report = tmp_path / "r.md"
    report.write_text(_sample_six_col_report(), encoding="utf-8")
    monkeypatch.setattr(os, "environ", {})
    assert rc_mod.main([str(report)]) == 0
    monkeypatch.setattr(os, "environ", {"HOME": _StrSub(str(tmp_path))})
    assert rc_mod.main([str(report)]) == 1


def test_symlink_dir_and_fifo_rejected(tmp_path, capsys):
    real_report = tmp_path / "real.md"
    real_report.write_text(_sample_six_col_report(), encoding="utf-8")
    link = tmp_path / "link.md"
    os.symlink(real_report, link)
    assert rc_mod.main([str(link)]) == 1
    assert "symlink" in capsys.readouterr().err.lower()
    assert "## Citation footnotes" not in real_report.read_text(encoding="utf-8")

    # Symlink evidence.jsonl rejected too.
    real_ev = tmp_path / "real-evidence.jsonl"
    real_ev.write_text('{"id":"E0001","url":"https://example.com"}\n', encoding="utf-8")
    ev_link = tmp_path / "evidence.jsonl"
    os.symlink(real_ev, ev_link)
    assert rc_mod.main([str(real_report)]) == 1
    assert "evidence.jsonl" in capsys.readouterr().err
    ev_link.unlink()

    # Directory target rejected.
    subdir = tmp_path / "subdir"
    subdir.mkdir()
    assert rc_mod.main([str(subdir)]) == 1
    assert "regular file" in capsys.readouterr().err.lower()

    # FIFO target rejected without blocking.
    fifo = tmp_path / "pipe.md"
    os.mkfifo(fifo)
    assert rc_mod.main([str(fifo)]) == 1
    assert "regular file" in capsys.readouterr().err.lower()


def test_size_line_utf8_and_nul_limits(tmp_path, monkeypatch, capsys):
    report = tmp_path / "r.md"
    report.write_text(_sample_six_col_report(), encoding="utf-8")

    monkeypatch.setattr(rc_mod, "MAX_REPORT_BYTES", 32)
    assert rc_mod.main([str(report)]) == 1
    assert "maximum size" in capsys.readouterr().err
    monkeypatch.setattr(rc_mod, "MAX_REPORT_BYTES", 16 * 1024 * 1024)

    bad_utf8 = tmp_path / "bad-utf8.md"
    bad_utf8.write_bytes(b"hello \xff\xfe world")
    assert rc_mod.main([str(bad_utf8)]) == 1
    assert "UTF-8" in capsys.readouterr().err

    surr_utf8 = tmp_path / "surr.md"
    surr_utf8.write_bytes(b"hello \xed\xa0\x80 world")
    assert rc_mod.main([str(surr_utf8)]) == 1
    assert "UTF-8" in capsys.readouterr().err

    nul_file = tmp_path / "nul.md"
    nul_file.write_bytes(b"hello\x00world")
    assert rc_mod.main([str(nul_file)]) == 1
    assert "NUL" in capsys.readouterr().err

    ev = tmp_path / "evidence.jsonl"
    ev.write_bytes(b"\xff\xfe")
    assert rc_mod.main([str(report)]) == 1
    assert "UTF-8" in capsys.readouterr().err

    ev.write_text('{"id":"E0001","url":"https://example.com"}\n', encoding="utf-8")
    monkeypatch.setattr(rc_mod, "MAX_EVIDENCE_BYTES", 10)
    assert rc_mod.main([str(report)]) == 1
    assert "maximum size" in capsys.readouterr().err
    monkeypatch.setattr(rc_mod, "MAX_EVIDENCE_BYTES", 64 * 1024 * 1024)

    monkeypatch.setattr(rc_mod, "MAX_EVIDENCE_LINE_BYTES", 10)
    assert rc_mod.main([str(report)]) == 1
    assert "maximum length" in capsys.readouterr().err
    monkeypatch.setattr(rc_mod, "MAX_EVIDENCE_LINE_BYTES", 1024 * 1024)

    monkeypatch.setattr(rc_mod, "MAX_EVIDENCE_LINES", 1)
    assert rc_mod.main([str(report)]) == 1
    assert "maximum line count" in capsys.readouterr().err


def test_table_delimiter_and_control_url_rejected_without_assert(tmp_path, capsys):
    report = tmp_path / "writer.md"
    orig = _sample_five_col_report()
    report.write_text(orig, encoding="utf-8")
    ev = tmp_path / "evidence.jsonl"
    ev.write_text(
        json.dumps({"id": "E0927", "url": "https://example.com/a | injected"}) + "\n",
        encoding="utf-8",
    )
    assert rc_mod.main([str(report)]) == 1
    assert "delimiter" in capsys.readouterr().err
    assert report.read_text(encoding="utf-8") == orig

    ev.write_text(
        json.dumps({"id": "E0927", "url": "https://example.com/a\nbad"}) + "\n",
        encoding="utf-8",
    )
    assert rc_mod.main([str(report)]) == 1
    assert "control" in capsys.readouterr().err
    assert report.read_text(encoding="utf-8") == orig


def test_atomic_write_preserves_mode_and_cleans_up_on_error(
    tmp_path, monkeypatch, capsys
):
    report = tmp_path / "perm.md"
    orig = _sample_six_col_report()
    report.write_text(orig, encoding="utf-8")
    os.chmod(report, 0o640)

    def _boom(*_args, **_kwargs):
        raise OSError("simulated replace failure")

    real_replace = os.replace
    monkeypatch.setattr(os, "replace", _boom)
    assert rc_mod.main([str(report)]) == 1
    assert "simulated replace failure" in capsys.readouterr().err
    assert report.read_text(encoding="utf-8") == orig
    leftovers = [
        p for p in tmp_path.iterdir() if p.name.startswith(".reformat_citations.")
    ]
    assert leftovers == []

    monkeypatch.setattr(os, "replace", real_replace)
    assert rc_mod.main([str(report)]) == 0
    assert stat.S_IMODE(report.stat().st_mode) == 0o640
    leftovers = [
        p for p in tmp_path.iterdir() if p.name.startswith(".reformat_citations.")
    ]
    assert leftovers == []


def test_atomic_write_detects_symlink_swap_before_replace(tmp_path):
    report = tmp_path / "swap.md"
    report.write_text("orig", encoding="utf-8")
    decoy = tmp_path / "decoy.md"
    decoy.write_text("decoy", encoding="utf-8")
    dir_fd = os.open(tmp_path, os.O_RDONLY)
    try:
        orig_st = os.lstat("swap.md", dir_fd=dir_fd)
        report.unlink()
        os.symlink(decoy, report)
        with pytest.raises(ValueError, match="symlink"):
            rc_mod._atomic_write_regular_file("swap.md", dir_fd, b"new", orig_st)
        assert decoy.read_text(encoding="utf-8") == "decoy"
    finally:
        os.close(dir_fd)


def test_sanitizer_delegates_to_shared_diag_redact():
    expected_path = (REPO_ROOT / "bin" / "diag_redact.py").resolve()
    assert (
        pathlib.Path(rc_mod._shared_sanitize_diagnostic.__code__.co_filename).resolve()
        == expected_path
    )
    assert rc_mod.sanitize_diagnostic("hello") == "hello"
    assert rc_mod._sanitize_diagnostic(None) == ""
    assert rc_mod._sanitize_diagnostic("hello", max_len=0) == ""
    assert rc_mod._sanitize_diagnostic("abcdef", max_len=-1) == "abcdef"


def test_sanitizer_redacts_common_vectors_and_controls():
    s_bearer = _join("br", "Tok", "98765", "xyz")
    s_basic = _join("dXNlc", "jpwYX", "NzMTIz")
    s_cookie = _join("sess", "Cook", "val777")
    s_smug_br = _join("smug", "Brk", "8765")
    s_at_pw = _join("at", "Slash", "pw1")
    s_eq_tok = _join("eq", "Tok", "9999")
    s_esc_pw = _join("esc", "Json", "pw3")
    s_aws = _join("AK", "IA", "IOSFODNN7EXAMPLE")
    s_ghp = _join("gh", "p_", "A" * 24)
    s_ghpat = _join("github", "_pat_", "B" * 24)
    s_sk = _join("sk", "-", "C" * 24)
    s_stripe = _join("sk_", "live_", "FAKE1234", "567890", "abcdef")
    s_stripe_t = _join("sk_", "test_", "FAKE1234", "567890", "abcdef")
    s_rk = _join("rk_", "live_", "FAKE1234", "567890", "abcdef")
    s_xox = _join("xox", "b-", "12345-67890-abcdef")
    s_aiza = _join("AI", "za", "D" * 35)
    s_slack_tail = _join("T000", "/B000/", "SLACKSEC")
    s_jwt = _join(
        "eyJ", "hbGciOiJub25lIn0", ".eyJ", "zdWIiOiIxMjM0NTY3ODkwIn0", ".sigpart123"
    )
    pem_hdr = _join("-----", "BEGIN ", "PRIVATE", " KEY", "-----")
    pem_ftr = _join("-----", "END ", "PRIVATE", " KEY", "-----")
    pem_body = _join("MI", "IE", "FAKE", "KEYBODYDATA")
    s_unclosed = _join("uncl", "Val", "2222")
    s_ml = _join("ml", "Tok", "5002")
    s_crlf = _join("crlf", "Tok", "5003")
    s_cli_t = _join("cli", "Tok", "4001")
    s_cli_k = _join("cli", "Key", "4002")

    raw = "\n".join(
        [
            _join("Au", "\u200b", "thorization: ", "Bea", "\x1b[31m", "rer ", s_bearer),
            _join("Proxy-Authorization: ", "Bas", "ic ", s_basic),
            _join("Authorization: ", "Ha", 'wk id="id1", mac="', s_cli_t, '"'),
            _join("Cookie: sid=", s_cookie, "; path=/"),
            _join('Authorization: "Bearer ', s_bearer, '"'),
            _join('{"Authorization": "Bearer ', s_esc_pw, '"}'),
            _join('\\"Authorization\\": \\"Bearer ', s_esc_pw, '\\"'),
            _join('Authorization: Bearer \\"', s_esc_pw, '\\"'),
            _join("Authorization: Bearer ", '"part1\\"part2', s_smug_br, '"'),
            _join("Authorization: Bearer [[", s_smug_br, "]]"),
            _join("to", "ken=[[", s_smug_br, "]]"),
            _join("[[https://u:", s_at_pw, "@host.example/p]]"),
            _join("https://u:", s_at_pw, "@[[::1]]:8080/p"),
            _join("https://u:", s_at_pw, "@/path"),
            _join(
                "https:\\/\\/u:", s_esc_pw, "@json.example\\/cb?to", "ken=", s_eq_tok
            ),
            _join("https://api.example.com/v1/items?page=2&to", "ken=", s_eq_tok),
            _join(
                "https://api.example.com/v1/items?page=2#access_", "token=", s_eq_tok
            ),
            _join("curl --to", "ken ", s_cli_t),
            _join("curl --api-", "key ", s_cli_t),
            _join("tool --to", 'ken="', s_cli_t, '"'),
            _join("curl --api-", "key=", s_cli_k),
            _join("Authorization:\n  Bearer ", s_ml),
            _join("Authorization:\r\n  Bearer ", s_crlf),
            _join("Authorization:\r\n\tBasic ", s_crlf),
            s_aws,
            s_ghp,
            s_ghpat,
            s_sk,
            s_stripe,
            s_stripe_t,
            s_rk,
            s_xox,
            s_aiza,
            _join("https://hooks.", "slack.com/ser", "vices/", s_slack_tail),
            s_jwt,
            _join(pem_hdr, "\n", pem_body, "\n", pem_ftr),
            _join('Authorization: Bearer "', s_unclosed),
            "\x1b[31mred\x1b[0m",
            "\x1b(B",
            "\x1b#8",
            "\x1b/def",
            "\x1b]0;title\x07ok1",
            "\x1bP1$q\x1b\\ok2",
            "\x9d0;osc\x9cok3",
            "\x90dcs\x9cok4",
            "\x98sos\x9cok5",
            "\x9epm\x9cok6",
            "\x9fapc\x9cok7",
            "\x00\x07\x0d\x7f\x85\u202e",
        ]
    )

    cleaned = rc_mod._sanitize_diagnostic(raw, max_len=100_000)
    for needle in (
        s_bearer,
        s_basic,
        s_cookie,
        s_smug_br,
        s_at_pw,
        s_eq_tok,
        s_esc_pw,
        s_aws,
        s_ghp,
        s_ghpat,
        s_sk,
        "567890",
        s_xox,
        s_aiza,
        "SLACKSEC",
        "zdWIiOiIxMjM0NTY3ODkwIn0",
        pem_body,
        s_unclosed,
        s_ml,
        s_crlf,
        s_cli_t,
        s_cli_k,
    ):
        assert needle not in cleaned, f"leaked {needle!r} in {cleaned!r}"
    for ctrl in (
        "\x1b",
        "\x00",
        "\x07",
        "\x7f",
        "\x85",
        "\x90",
        "\x98",
        "\x9d",
        "\x9e",
        "\x9f",
        "\u202e",
    ):
        assert ctrl not in cleaned
    assert "red" in cleaned and "ef" in cleaned
    assert "ok1" in cleaned and "ok7" in cleaned
    assert rc_mod._sanitize_diagnostic(cleaned, max_len=100_000) == cleaned


def test_sanitizer_preserves_clean_diagnostics_and_handles_bad_row_output():
    clean_msgs = [
        "Usage: python reformat_citations.py <file>",
        "Error: 2 cited ids missing from table: ['E0001', 'E0002']",
        "https://api.example.com/v1/items?page=2&limit=50",
        "https://example.com/@alice/repo",
        "https://example.com/doc#section-2",
        "git@github.com:org/repo.git",
        "hello%20a=b",
        "digest this paper",
        "cache dir hf_hub_download_cache ok",
        "env npm_config_prefix=/usr/local ok",
        "tool --token-file /etc/app/tok --verbose",
        "tool --token --verbose",
        "tool --code 404",
    ]
    for msg in clean_msgs:
        out1 = rc_mod._sanitize_diagnostic(msg)
        assert out1 == msg
        assert rc_mod._sanitize_diagnostic(out1) == out1

    # Unexpected bad row diagnostic redacts embedded credentials.
    pw = _join("row", "Val", "4455")
    bad_url = _join("https://user:", pw, "@example.com/doc?to", "ken=", pw)
    content = (
        "# Bad Row\n\n\n"
        "## Evidence table\n"
        "| id | claim | source | locator | url | tags |\n"
        "|---|---|---|---|---|---|\n"
        f"| BADID | claim | src | loc | {bad_url} | tag |\n"
    )
    events: list[str] = []
    out, rc = rc_mod.reformat_content(content, {}, emit=events.append)
    assert rc == 0 and out is not None
    diag = " ".join(events)
    assert pw not in diag
    assert "[REDACTED]" in diag
    # Original markdown row remains untouched in output content.
    assert bad_url in out

    # Selective query redaction keeps non-secret parameters intact.
    q_val = _join("qVal", "2001")
    mixed = _join(
        "https://api.example.com/v1/items?page=2&to", "ken=", q_val, "&limit=50"
    )
    assert (
        rc_mod._sanitize_diagnostic(mixed)
        == "https://api.example.com/v1/items?page=2&token=[REDACTED]&limit=50"
    )


def _load_isolated_reformat(
    script_path: pathlib.Path, mod_name: str
) -> types.ModuleType:
    saved_path = list(sys.path)
    saved_mod = sys.modules.pop("diag_redact", None)
    bin_dir = (REPO_ROOT / "bin").resolve()
    try:
        sys.path[:] = [
            p for p in sys.path if pathlib.Path(p or ".").resolve() != bin_dir
        ]
        spec = importlib.util.spec_from_file_location(mod_name, script_path)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    finally:
        sys.path[:] = saved_path
        sys.modules.pop("diag_redact", None)
        if saved_mod is not None:
            sys.modules["diag_redact"] = saved_mod


def test_isolated_fallback_quoted_secrets_and_skill_everywhere_resolution(
    tmp_path: pathlib.Path,
):
    copied_script = tmp_path / "isolated" / "scripts" / "reformat_citations.py"
    copied_script.parent.mkdir(parents=True)
    shutil.copy2(SCRIPT_PATH, copied_script)

    iso = _load_isolated_reformat(copied_script, "reformat_isolated_fallback")
    assert iso._shared_sanitize_diagnostic is iso._fallback_sanitize_diagnostic

    class _HostileStr:
        def __str__(self) -> str:
            raise RuntimeError("boom")

    assert iso.sanitize_diagnostic(None) == ""
    assert iso.sanitize_diagnostic(_HostileStr()) == "<unprintable>"
    assert iso.sanitize_diagnostic(b"hello\nworld") == "hello world"
    assert iso.sanitize_diagnostic("hello", max_len=0) == ""
    assert iso.sanitize_diagnostic("hello", max_bytes=0) == ""
    with pytest.raises(TypeError):
        iso.sanitize_diagnostic("hello", max_len=True)
    with pytest.raises(TypeError):
        iso.sanitize_diagnostic("hello", max_bytes=False)

    sec_val = _join("demo", "val", "0000")
    gh_tok = _join("gh", "p_", "0" * 24)
    sk_tok = _join("sk", "-", "a" * 24)
    user_pw = _join("alice", ":", sec_val)
    cli_short_u = _join("cur", "l ", "-", "u ", user_pw, " https://example.com")
    cli_long_user = _join("--", "us", "er ", user_pw)
    cli_eq_user = _join("--", "us", "er=", '"', user_pw, '"')
    cli_tok = _join("tool ", "--", "tok", "en ", sec_val)
    cli_tok_eq = _join("tool ", "--", "tok", "en=", "'", sec_val, "'")
    cli_pw = _join("tool ", "--", "pass", "word ", sec_val)
    cli_pw_esc = _join("tool ", "--", "pass", "word ", '\\"', sec_val, '\\"')
    cases = [
        (_join("Bea", "rer ", '"', sec_val, '"'), sec_val),
        (_join("Bea", "rer ", "'", sec_val, "'"), sec_val),
        (_join("Bea", "rer ", '\\"', sec_val, '\\"'), sec_val),
        (_join("Bea", "rer ", '"', sec_val), sec_val),
        (_join("Bea", "rer ", "'", sec_val), sec_val),
        (_join("Bea", "rer ", '\\"', sec_val), sec_val),
        (_join("Bea", "rer\n  ", sec_val), sec_val),
        (_join("Bea", "rer\r\n\t", sec_val), sec_val),
        (_join("tok", "en=", '"', sec_val, '"'), sec_val),
        (_join("tok", "en=", "'", sec_val, "'"), sec_val),
        (_join("tok", "en=", '"', sec_val), sec_val),
        (_join("tok", "en=", "'", sec_val), sec_val),
        (_join("tok", "en=\n  ", sec_val), sec_val),
        (_join("tok", "en:\r\n\t", sec_val), sec_val),
        (_join('{\\"', "tok", "en", '\\": \\"', sec_val, '\\"}'), sec_val),
        (_join('{\\"', "tok", "en", '\\": \\"', sec_val), sec_val),
        (_join('{"', "api_key", '": "', sec_val, '"}'), sec_val),
        (_join("https://", "alice:", sec_val, "@example.com/path"), sec_val),
        (cli_short_u, sec_val),
        (cli_long_user, sec_val),
        (cli_eq_user, sec_val),
        (cli_tok, sec_val),
        (cli_tok_eq, sec_val),
        (cli_pw, sec_val),
        (cli_pw_esc, sec_val),
        (_join("\x1b[31m", gh_tok, "\x1b[0m"), gh_tok),
        (_join("\x1bP1$q\x1b\\", sk_tok), sk_tok),
    ]
    for raw, needle in cases:
        cleaned = iso.sanitize_diagnostic(raw)
        assert needle not in cleaned, (
            f"fallback leaked {needle!r} in {cleaned!r} from {raw!r}"
        )
        assert "[REDACTED]" in cleaned
        assert iso.sanitize_diagnostic(cleaned) == cleaned

    # single_line=False preserves newline structure and idempotency.
    for raw in (
        _join("Bea", "rer\n  ", sec_val),
        _join("tok", "en=\n  ", sec_val),
    ):
        ml1 = iso.sanitize_diagnostic(raw, single_line=False)
        assert sec_val not in ml1
        assert "\n" in ml1
        assert iso.sanitize_diagnostic(ml1, single_line=False) == ml1

    assert "alice:[REDACTED]" in iso.sanitize_diagnostic(cli_short_u)
    assert "alice:[REDACTED]" in iso.sanitize_diagnostic(cli_long_user)
    assert '"alice:[REDACTED]"' in iso.sanitize_diagnostic(cli_eq_user)
    assert (
        iso.sanitize_diagnostic("https://example.com/@alice/post")
        == "https://example.com/@alice/post"
    )
    assert iso.sanitize_diagnostic("exit code=0 status=ok") == "exit code=0 status=ok"
    assert iso.sanitize_diagnostic("python -u script.py") == "python -u script.py"
    assert iso.sanitize_diagnostic("adb --user 0") == "adb --user 0"
    assert iso.sanitize_diagnostic("cmd -U alice:pw") == "cmd -U alice:pw"
    empty_pw_cmd = _join("cur", "l ", "-", "u alice: https://example.com")
    assert iso.sanitize_diagnostic(empty_pw_cmd) == empty_pw_cmd

    # Atomic [REDACTED] truncation when cut falls inside [REDACTED] (both max_len and max_bytes).
    trunc_len = iso.sanitize_diagnostic("hello " + gh_tok, max_len=13)
    assert len(trunc_len) <= 13
    assert gh_tok not in trunc_len
    assert "[RED" not in trunc_len
    assert trunc_len == "hello ..."

    trunc_bytes = iso.sanitize_diagnostic("é " + gh_tok, max_bytes=10)
    assert len(trunc_bytes.encode("utf-8")) <= 10
    assert gh_tok not in trunc_bytes
    assert "[RED" not in trunc_bytes

    trunc = iso.sanitize_diagnostic("x" * 16 + " " + gh_tok, max_len=24)
    assert len(trunc) <= 24
    assert gh_tok not in trunc
    assert not trunc.endswith("[REDA...")

    # Bounded URL scheme / Bearer / KV / CLI flag regexes stay linear on adversarial inputs.
    for payload in (
        "a" * 50_000 + "://x",
        "https://" * 4_000 + "@",
        "Bearer " + "x" * 50_000,
        "Bearer" + "\n" * 50_000,
        "token=" + "\n" * 50_000,
        _join("-", "u ") * 20_000,
        _join("--", "us", "er ") * 20_000,
        _join("--", "tok", "en ") + "x" * 50_000,
        _join("--", "pass", "word=") + "x" * 50_000,
        "\x1bP" * 10_000,
    ):
        t0 = time.perf_counter()
        out = iso.sanitize_diagnostic(payload, max_len=128)
        assert time.perf_counter() - t0 < 0.25
        assert len(out) <= 128

    # Relative .skill-everywhere source= must be rejected.
    marker = copied_script.parents[1] / ".skill-everywhere"
    marker.write_text("source=relative/skills/report\n", encoding="utf-8")
    iso_rel = _load_isolated_reformat(copied_script, "reformat_isolated_rel_marker")
    assert iso_rel._shared_sanitize_diagnostic is iso_rel._fallback_sanitize_diagnostic

    # Symlink .skill-everywhere marker must be rejected.
    real_marker = tmp_path / "real_marker"
    real_marker.write_text(
        f"source={REPO_ROOT / 'skills' / 'report'}\n", encoding="utf-8"
    )
    marker.unlink()
    marker.symlink_to(real_marker)
    iso_sym = _load_isolated_reformat(copied_script, "reformat_isolated_sym_marker")
    assert iso_sym._shared_sanitize_diagnostic is iso_sym._fallback_sanitize_diagnostic

    # Valid absolute .skill-everywhere source= resolves bin/diag_redact.py.
    marker.unlink()
    marker.write_text(f"source={REPO_ROOT / 'skills' / 'report'}\n", encoding="utf-8")
    iso_abs = _load_isolated_reformat(copied_script, "reformat_isolated_abs_marker")
    expected_path = (REPO_ROOT / "bin" / "diag_redact.py").resolve()
    assert (
        pathlib.Path(iso_abs._shared_sanitize_diagnostic.__code__.co_filename).resolve()
        == expected_path
    )


@pytest.mark.parametrize(
    "case_name,payload",
    [
        ("heading_nl_50k", "## 1.\n" * 8500),
        ("heading_nl_100k", "## 1.\n" * 17_000),
        ("heading_sp_50k", "## 1." + (" " * 50_000)),
        ("heading_sp_100k", "## 1." + (" " * 100_000)),
        ("cite_unclosed_50k", "[E" + ("0" * 50_000)),
        ("cite_unclosed_100k", "[E" + ("0" * 100_000)),
        ("cite_repeat_50k", "[E0001]" * 7200),
        ("cite_repeat_100k", "[E0001]" * 14_400),
    ],
)
def test_markdown_regexes_linear_time_under_100ms(case_name, payload):
    t0 = time.perf_counter()
    rc_mod._EVIDENCE_HEADING_RE.search(payload)
    rc_mod._CITATION_MARKER_RE.sub(lambda m: m.group(0), payload)
    elapsed = time.perf_counter() - t0
    assert elapsed < 0.1, f"{case_name} took {elapsed:.4f}s"
