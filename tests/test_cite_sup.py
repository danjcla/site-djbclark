"""Tests for skills/report/scripts/cite_sup.py."""

from __future__ import annotations

import ast
import importlib.util
import io
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

SCRIPT = (
    Path(__file__).resolve().parents[1]
    / "skills"
    / "report"
    / "scripts"
    / "cite_sup.py"
)


def _join(*parts: str) -> str:
    return "".join(parts)


def _load_module():
    spec = importlib.util.spec_from_file_location("cite_sup_mod", str(SCRIPT))
    if spec is None or spec.loader is None:
        raise RuntimeError("unable to load cite_sup module")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


CITE = _load_module()


def _sample_report(
    body: str = "Claim one[^E0927] and pair[^E0927][^E0931].\n",
    heading: str = "## Evidence table\n",
    table: str = "| [E0927](https://example.com) | c1 | s1 | l1 | t1 |\n\n",
    foot: str = (
        "## Citation footnotes\n\n"
        "[^E0927]: Claim 1 — Source 1, p.1. <https://example.com/1>\n\n"
        "[^E0931]: Claim 2 — Source 2, p.2. <https://example.com/2>\n\n"
        "[^E0999]: Unused — Source 3, p.3. <https://example.com/3>\n"
    ),
) -> str:
    return body + heading + table + foot


def _run_main(argv: list[str]) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = CITE.main(argv)
    return rc, out.getvalue(), err.getvalue()


class CiteSupFunctionalTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_converts_runs_and_is_idempotent(self) -> None:
        report = self.dir / "sample-report.md"
        report.write_text(
            _sample_report(
                body=(
                    "First[^E0927], comma[^E0931],[^E0927], "
                    "space comma[^E0931] , [^E0927], "
                    "newline[^E0927]\n[^E0931]. Long[^E12345].\n"
                ),
                foot=(
                    "## Citation footnotes\n\n"
                    "[^E0927]: Claim 1 — S1, p.1.\n"
                    "[^E0931]: Claim 2 — S2, p.2.\n"
                    "[^E12345]: Claim 3 — S3, p.3.\n"
                    "[^E9999]: Unused — S4, p.4.\n"
                ),
            ),
            encoding="utf-8",
        )
        rc, out, err = _run_main([str(report)])
        self.assertEqual(rc, 0)
        self.assertEqual(err, "")
        self.assertEqual(
            out.strip(),
            "citations numbered: 3; sup runs written: 5; definitions unused: 1",
        )
        result = report.read_text(encoding="utf-8")
        self.assertIn("First<sup>[1](#E0927)</sup>", result)
        self.assertIn("comma<sup>[2](#E0931) [1](#E0927)</sup>", result)
        self.assertIn("space comma<sup>[2](#E0931) [1](#E0927)</sup>", result)
        self.assertIn("newline<sup>[1](#E0927) [2](#E0931)</sup>", result)
        self.assertIn("Long<sup>[3](#E12345)</sup>", result)
        self.assertIn('1. <a id="E0927"></a>E0927 — Claim 1 — S1, p.1.\n', result)
        self.assertIn('2. <a id="E0931"></a>E0931 — Claim 2 — S2, p.2.\n', result)
        self.assertIn('3. <a id="E12345"></a>E12345 — Claim 3 — S3, p.3.\n', result)
        self.assertNotIn("E9999", result)

        rc2, out2, err2 = _run_main([str(report)])
        self.assertEqual(rc2, 0)
        self.assertEqual(err2, "")
        self.assertEqual(out2.strip(), "no [^E####] markers in body; nothing to do")
        self.assertEqual(report.read_text(encoding="utf-8"), result)

    def test_numbered_evidence_table_heading(self) -> None:
        report = self.dir / "numbered.md"
        report.write_text(
            _sample_report(heading="## 12. Evidence table\n"), encoding="utf-8"
        )
        rc, out, err = _run_main([str(report)])
        self.assertEqual(rc, 0)
        self.assertEqual(err, "")
        self.assertIn(
            "citations numbered: 2; sup runs written: 2; definitions unused: 1", out
        )
        self.assertIn("## 12. Evidence table\n", report.read_text(encoding="utf-8"))

    def test_normalizes_crlf_and_cr_line_endings(self) -> None:
        base = _sample_report(heading="## 12. Evidence table\n")
        for label, eol in (("crlf", "\r\n"), ("cr", "\r")):
            report = self.dir / f"{label}.md"
            report.write_bytes(base.replace("\n", eol).encode("utf-8"))
            rc, out, err = _run_main([str(report)])
            self.assertEqual(rc, 0, f"{label}: stdout={out!r} stderr={err!r}")
            self.assertEqual(err, "")
            self.assertEqual(
                out.strip(),
                "citations numbered: 2; sup runs written: 2; definitions unused: 1",
            )
            raw_out = report.read_bytes()
            self.assertNotIn(b"\r", raw_out)
            text_out = raw_out.decode("utf-8")
            self.assertIn("<sup>[1](#E0927)</sup>", text_out)
            self.assertIn("<sup>[1](#E0927) [2](#E0931)</sup>", text_out)
            self.assertIn("## 12. Evidence table\n", text_out)
            self.assertIn(
                '1. <a id="E0927"></a>E0927 — Claim 1 — Source 1, p.1. <https://example.com/1>\n',
                text_out,
            )
            self.assertIn(
                '2. <a id="E0931"></a>E0931 — Claim 2 — Source 2, p.2. <https://example.com/2>\n',
                text_out,
            )
            self.assertNotIn("E0999", text_out)

    def test_missing_evidence_heading_leaves_file_unchanged(self) -> None:
        report = self.dir / "no-table.md"
        orig = "Body with [^E0927].\n"
        report.write_text(orig, encoding="utf-8")
        rc, out, err = _run_main([str(report)])
        self.assertEqual(rc, 1)
        self.assertEqual(err, "")
        self.assertEqual(out.strip(), "ERROR: no '## [N.] Evidence table' heading")
        self.assertEqual(report.read_text(encoding="utf-8"), orig)

    def test_missing_footnotes_section_returns_clean_error(self) -> None:
        report = self.dir / "no-foot.md"
        orig = "Body[^E0927].\n## Evidence table\n| a | b |\n"
        report.write_text(orig, encoding="utf-8")
        rc, out, err = _run_main([str(report)])
        self.assertEqual(rc, 1)
        self.assertEqual(out, "")
        self.assertIn("Citation footnotes", err)
        self.assertEqual(report.read_text(encoding="utf-8"), orig)

    def test_missing_footnote_definitions_leaves_file_unchanged(self) -> None:
        report = self.dir / "missing-def.md"
        orig = _sample_report(
            body="Body[^E0927][^E0931].\n",
            foot="## Citation footnotes\n\n[^E0927]: Only one.\n",
        )
        report.write_text(orig, encoding="utf-8")
        rc, out, err = _run_main([str(report)])
        self.assertEqual(rc, 1)
        self.assertEqual(err, "")
        self.assertEqual(
            out.strip(),
            "ERROR: 1 cited ids have no footnote definition: ['E0931']",
        )
        self.assertEqual(report.read_text(encoding="utf-8"), orig)

    def test_inline_heading_mention_does_not_split_table(self) -> None:
        report = self.dir / "inline-mention.md"
        report.write_text(
            _sample_report(
                table="| E0927 | mentions ## Citation footnotes\n| row | 2 |\n\n"
            ),
            encoding="utf-8",
        )
        rc, _out, err = _run_main([str(report)])
        self.assertEqual(rc, 0)
        self.assertEqual(err, "")
        content = report.read_text(encoding="utf-8")
        self.assertIn("| row | 2 |", content)

    def test_preserves_file_mode_0600_and_0644(self) -> None:
        for mode in (0o600, 0o644):
            report = self.dir / f"mode-{oct(mode)}.md"
            report.write_text(_sample_report(), encoding="utf-8")
            os.chmod(report, mode)
            rc, _out, err = _run_main([str(report)])
            self.assertEqual(rc, 0)
            self.assertEqual(err, "")
            self.assertEqual(stat.S_IMODE(os.lstat(report).st_mode), mode)

    def test_isolated_subprocess_invocation_and_double_dash_path(self) -> None:
        report = self.dir / "-leading-dash.md"
        report.write_text(_sample_report(), encoding="utf-8")
        proc = subprocess.run(
            [sys.executable, "-I", str(SCRIPT), "--", str(report)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("citations numbered: 2", proc.stdout)
        self.assertIn("<sup>[1](#E0927)</sup>", report.read_text(encoding="utf-8"))

    def test_python39_ast_parse(self) -> None:
        source = SCRIPT.read_text(encoding="utf-8")
        ast.parse(source, filename=str(SCRIPT), feature_version=(3, 9))
        test_source = Path(__file__).read_text(encoding="utf-8")
        ast.parse(test_source, filename=__file__, feature_version=(3, 9))


class CiteSupIOAndCLIGuardTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_cli_usage_help_and_flag_injection(self) -> None:
        rc, out, err = _run_main([])
        self.assertEqual(rc, 2)
        self.assertEqual(out, "")
        self.assertIn("usage:", err)

        rc, out, err = _run_main(["a.md", "b.md"])
        self.assertEqual(rc, 2)
        self.assertIn("usage:", err)

        rc, out, err = _run_main(["--help"])
        self.assertEqual(rc, 0)
        self.assertIn("usage:", out)
        self.assertEqual(err, "")

        rc, out, err = _run_main(["-h"])
        self.assertEqual(rc, 0)
        self.assertIn("usage:", out)

        bad_flag = _join("-", "\x1b[31m", "bogus")
        rc, out, err = _run_main([bad_flag])
        self.assertEqual(rc, 2)
        self.assertEqual(out, "")
        self.assertNotIn("\x1b", err)
        self.assertIn("unexpected option", err)

    def test_cli_rejects_empty_nul_surrogate_controls_and_dirs(self) -> None:
        cases = [
            "",
            "bad\x00.md",
            "bad\ud800.md",
            "bad\x1b[31m.md",
            "bad\x9b31m.md",
            "bad\n.md",
            ".",
            "..",
            str(self.dir) + "/",
        ]
        for arg in cases:
            rc, _out, err = _run_main(["--", arg])
            self.assertEqual(rc, 2, f"expected rc=2 for {arg!r}")
            self.assertNotIn("\x1b", err)
            self.assertNotIn("\x9b", err)

    def test_rejects_symlink(self) -> None:
        real = self.dir / "real.md"
        real.write_text(_sample_report(), encoding="utf-8")
        link = self.dir / "link.md"
        link.symlink_to(real)
        rc, _out, err = _run_main([str(link)])
        self.assertEqual(rc, 1)
        self.assertIn("ERROR:", err)
        self.assertIn("[^E0927]", real.read_text(encoding="utf-8"))

    def test_rejects_hardlink(self) -> None:
        first = self.dir / "first.md"
        first.write_text(_sample_report(), encoding="utf-8")
        second = self.dir / "second.md"
        os.link(first, second)
        rc, _out, err = _run_main([str(first)])
        self.assertEqual(rc, 1)
        self.assertIn("hardlink", err)
        self.assertIn("[^E0927]", first.read_text(encoding="utf-8"))
        self.assertIn("[^E0927]", second.read_text(encoding="utf-8"))

    def test_rejects_directory_and_fifo_without_blocking(self) -> None:
        rc, _out, err = _run_main([str(self.dir)])
        self.assertEqual(rc, 1)
        self.assertIn("not a regular file", err)

        fifo = self.dir / "pipe.md"
        os.mkfifo(fifo)
        start = time.monotonic()
        rc, _out, err = _run_main([str(fifo)])
        elapsed = time.monotonic() - start
        self.assertEqual(rc, 1)
        self.assertLess(elapsed, 2.0)
        self.assertIn("not a regular file", err)

    def test_bounded_read_rejects_oversized_file(self) -> None:
        report = self.dir / "big.md"
        payload = _sample_report()
        report.write_text(payload, encoding="utf-8")
        with mock.patch.object(CITE, "MAX_BYTES", len(payload.encode("utf-8")) - 1):
            rc, _out, err = _run_main([str(report)])
        self.assertEqual(rc, 1)
        self.assertIn("exceeds maximum size", err)
        self.assertEqual(report.read_text(encoding="utf-8"), payload)

    def test_rejects_invalid_utf8_and_nul_in_file(self) -> None:
        bad_utf8 = self.dir / "bad-utf8.md"
        bad_utf8.write_bytes(b"\xff\xfeinvalid")
        rc, _out, err = _run_main([str(bad_utf8)])
        self.assertEqual(rc, 1)
        self.assertIn("UTF-8", err)

        has_nul = self.dir / "has-nul.md"
        has_nul.write_bytes(b"hello\x00world")
        rc, _out, err = _run_main([str(has_nul)])
        self.assertEqual(rc, 1)
        self.assertIn("NUL", err)

    def test_rejects_surrogate_in_decoded_content(self) -> None:
        raw_surrogate = self.dir / "surrogate-bytes.md"
        raw_surrogate.write_bytes(b"hello \xed\xa0\x80 world\n")
        rc, _out, err = _run_main([str(raw_surrogate)])
        self.assertEqual(rc, 1)
        self.assertIn("UTF-8", err)

        report = self.dir / "surrogate.md"
        report.write_text(_sample_report(), encoding="utf-8")
        orig_read = CITE._read_regular_file

        def _fake_read(_path: str):
            text, st = orig_read(_path)
            return text.replace("Claim 1", "Claim\ud800 1"), st

        with mock.patch.object(CITE, "_read_regular_file", side_effect=_fake_read):
            rc2, _out2, err2 = _run_main([str(report)])
        self.assertEqual(rc2, 1)
        self.assertIn("ERROR:", err2)

    def test_temp_cleanup_on_replace_error(self) -> None:
        report = self.dir / "replace-fail.md"
        orig = _sample_report()
        report.write_text(orig, encoding="utf-8")
        with mock.patch.object(os, "replace", side_effect=OSError("disk full")):
            rc, _out, err = _run_main([str(report)])
        self.assertEqual(rc, 1)
        self.assertIn("disk full", err)
        self.assertEqual(report.read_text(encoding="utf-8"), orig)
        leftovers = [
            p.name for p in self.dir.iterdir() if p.name.startswith(".cite_sup_")
        ]
        self.assertEqual(leftovers, [])

    def test_concurrent_replace_detected_and_temp_cleaned(self) -> None:
        report = self.dir / "swap.md"
        report.write_text(_sample_report(), encoding="utf-8")
        real_fchmod = os.fchmod
        real_fsync = os.fsync

        def _swap_during_fsync(fd: int) -> None:
            real_fsync(fd)
            other = self.dir / "other.md"
            other.write_text("external\n", encoding="utf-8")
            os.replace(other, report)

        with (
            mock.patch.object(os, "fsync", side_effect=_swap_during_fsync),
            mock.patch.object(os, "fchmod", side_effect=real_fchmod),
        ):
            rc, _out, err = _run_main([str(report)])
        self.assertEqual(rc, 1)
        self.assertIn("replaced concurrently", err)
        self.assertEqual(report.read_text(encoding="utf-8"), "external\n")
        leftovers = [
            p.name for p in self.dir.iterdir() if p.name.startswith(".cite_sup_")
        ]
        self.assertEqual(leftovers, [])

    def test_keyboard_interrupt_exits_130_and_cleans_temp(self) -> None:
        report = self.dir / "intr.md"
        orig = _sample_report()
        report.write_text(orig, encoding="utf-8")
        with mock.patch.object(os, "fsync", side_effect=KeyboardInterrupt):
            rc, _out, err = _run_main([str(report)])
        self.assertEqual(rc, 130)
        self.assertIn("interrupted", err)
        self.assertEqual(report.read_text(encoding="utf-8"), orig)
        leftovers = [
            p.name for p in self.dir.iterdir() if p.name.startswith(".cite_sup_")
        ]
        self.assertEqual(leftovers, [])

    def test_error_output_sanitizes_ansi_and_secret(self) -> None:
        secret = "aaaa1111bbbb2222"
        bad_err = _join(
            "\x1b[31m\x9b1m\x1b(B",
            "failed opening ",
            "ht",
            "tps://",
            "alice:",
            secret,
            "@192.0.2.55/main",
        )
        with mock.patch.object(
            CITE, "_read_regular_file", side_effect=OSError(bad_err)
        ):
            rc, _out, err = _run_main([str(self.dir / "x.md")])
        self.assertEqual(rc, 1)
        self.assertNotIn(secret, err)
        self.assertNotIn("\x1b", err)
        self.assertNotIn("\x9b", err)
        self.assertIn(CITE.REDACTED, err)

    def test_read_and_dir_open_use_cloexec(self) -> None:
        cloexec = getattr(os, "O_CLOEXEC", 0)
        if cloexec == 0:
            self.skipTest("O_CLOEXEC unavailable on this platform")
        report = self.dir / "cloexec.md"
        report.write_text(_sample_report(), encoding="utf-8")
        seen_opens: list[tuple[str, int]] = []
        real_open = os.open

        def _spy_open(path: str, flags: int, *args: int, **kwargs: int) -> int:
            if path in (str(report), str(self.dir)):
                seen_opens.append((path, flags))
            return real_open(path, flags, *args, **kwargs)

        with mock.patch.object(os, "open", side_effect=_spy_open):
            rc, _out, err = _run_main([str(report)])
        self.assertEqual(rc, 0, err)
        self.assertEqual({p for p, _f in seen_opens}, {str(report), str(self.dir)})
        for path, flags in seen_opens:
            self.assertTrue(
                flags & cloexec, f"missing O_CLOEXEC for {path} flags={flags:#x}"
            )


class CiteSupSanitizerDelegationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_sanitize_diagnostic_delegates_to_shared_diag_redact(self) -> None:
        bin_dir = str(SCRIPT.parents[3] / "bin")
        if bin_dir not in sys.path:
            sys.path.insert(0, bin_dir)
        import diag_redact

        self.assertEqual(CITE.REDACTED, diag_redact.REDACTED)
        self.assertEqual(CITE.DEFAULT_MAX_LEN, diag_redact.DEFAULT_MAX_LEN)
        self.assertIs(CITE._shared_sanitize_diagnostic, diag_redact.sanitize_diagnostic)

        with mock.patch.object(
            CITE,
            "_shared_sanitize_diagnostic",
            wraps=diag_redact.sanitize_diagnostic,
        ) as spy:
            out = CITE.sanitize_diagnostic("hello", max_len=64, single_line=True)
            self.assertEqual(out, "hello")
            spy.assert_called_once_with(
                "hello", max_len=64, max_bytes=None, single_line=True
            )

        with mock.patch.object(
            CITE, "_shared_sanitize_diagnostic", return_value="scrubbed"
        ) as spy:
            err_buf = io.StringIO()
            out_buf = io.StringIO()
            with redirect_stderr(err_buf), redirect_stdout(out_buf):
                CITE._emit_err("raw err")
                CITE._emit_out("raw out")
            self.assertEqual(err_buf.getvalue(), "scrubbed\n")
            self.assertEqual(out_buf.getvalue(), "scrubbed\n")
            self.assertEqual(spy.call_count, 2)

    def test_sanitize_diagnostic_integration_redaction_and_preservation(self) -> None:
        secret = "aaaa1111bbbb2222"
        gh_tok = _join("gh", "p_", "aaaa1111bbbb2222cccc3333")
        cases = [
            (
                _join("\x1b[31merr\x1b[0m ht", "tps://alice:", secret, "@192.0.2.55/r"),
                [secret, "\x1b"],
            ),
            (_join("Authori", "zation: Bea", "rer ", secret), [secret]),
            (_join("tok=", gh_tok), [gh_tok]),
            (
                _join(
                    "cu", "rl", " -", "u ", "alice:", secret, " https://192.0.2.55/a"
                ),
                [secret],
            ),
            (
                _join(
                    "cu",
                    "rl",
                    " --",
                    "us",
                    "er=",
                    "alice:",
                    secret,
                    " https://192.0.2.55/a",
                ),
                [secret],
            ),
        ]
        for sample, forbidden in cases:
            once = CITE.sanitize_diagnostic(sample)
            twice = CITE.sanitize_diagnostic(once)
            self.assertEqual(once, twice)
            self.assertIn(CITE.REDACTED, once)
            for item in forbidden:
                self.assertNotIn(item, once)

        benign = [
            "citations numbered: 3; sup runs written: 5; definitions unused: 1",
            "no [^E####] markers in body; nothing to do",
            '12. <a id="E0927"></a>E0927 — Claim — Source, p.1.',
            "https://example.com/docs?page=2&lang=en#section-1",
        ]
        for item in benign:
            self.assertEqual(CITE.sanitize_diagnostic(item), item)

    def test_sys_path_idempotent_symlink_and_copied_skill_fallback(self) -> None:
        clean_path = [p for p in sys.path if p != CITE._BIN_DIR]
        with mock.patch.object(sys, "path", clean_path):
            for name in ("cite_sup_reload_1", "cite_sup_reload_2"):
                try:
                    spec = importlib.util.spec_from_file_location(name, str(SCRIPT))
                    self.assertIsNotNone(spec)
                    assert spec is not None and spec.loader is not None
                    mod = importlib.util.module_from_spec(spec)
                    sys.modules[name] = mod
                    spec.loader.exec_module(mod)
                    self.assertEqual(sys.path.count(CITE._BIN_DIR), 1)
                finally:
                    sys.modules.pop(name, None)

        link_path = self.dir / "cite_sup_link.py"
        link_path.symlink_to(SCRIPT)
        report = self.dir / "linked.md"
        report.write_text(_sample_report(), encoding="utf-8")
        proc = subprocess.run(
            [sys.executable, "-I", str(link_path), str(report)],
            cwd=self.dir,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn("ModuleNotFoundError", proc.stderr)

        # 1. Completely isolated skill copy without repo bin/ or .skill-everywhere marker.
        iso_skill = self.dir / "isolated" / "report"
        shutil.copytree(SCRIPT.parents[1], iso_skill)
        iso_report = self.dir / "iso.md"
        iso_report.write_text(_sample_report(), encoding="utf-8")
        iso_script = iso_skill / "scripts" / "cite_sup.py"
        iso_proc = subprocess.run(
            [sys.executable, "-I", str(iso_script), str(iso_report)],
            cwd=self.dir,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        self.assertEqual(iso_proc.returncode, 0, iso_proc.stderr)
        self.assertNotIn("ModuleNotFoundError", iso_proc.stderr)
        self.assertIn("<sup>[1](#E0927)</sup>", iso_report.read_text(encoding="utf-8"))

        # 2. Copied skill install with .skill-everywhere marker resolves shared bin/diag_redact.py.
        marked_skill = self.dir / "marked" / "report"
        shutil.copytree(SCRIPT.parents[1], marked_skill)
        (marked_skill / ".skill-everywhere").write_text(
            f"source={SCRIPT.parents[1]}\n", encoding="utf-8"
        )
        marked_script = marked_skill / "scripts" / "cite_sup.py"
        probe = subprocess.run(
            [
                sys.executable,
                "-I",
                "-c",
                (
                    "import importlib.util; "
                    f"sp = importlib.util.spec_from_file_location('cs_m', {str(marked_script)!r}); "
                    "m = importlib.util.module_from_spec(sp); sp.loader.exec_module(m); "
                    "assert m._shared_sanitize_diagnostic is not m._fallback_sanitize_diagnostic; "
                    "u = 'ht' + 'tps://alice:' + 'aaaa1111bbbb2222' + '@192.0.2.55'; "
                    "assert 'aaaa1111bbbb2222' not in m.sanitize_diagnostic(u); "
                    "print('SHARED_OK')"
                ),
            ],
            cwd=self.dir,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        self.assertEqual(probe.returncode, 0, probe.stderr)
        self.assertIn("SHARED_OK", probe.stdout)


if __name__ == "__main__":
    unittest.main()
