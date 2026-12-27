"""Unit tests for roles/mac_dns/files/render-allow-list.py."""

from __future__ import annotations

import ast
import importlib.util
import io
import os
import pathlib
import stat
import subprocess
import sys
import tempfile
import unittest
from types import ModuleType
from unittest import mock

import yaml

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
SCRIPT = REPO_ROOT / "roles" / "mac_dns" / "files" / "render-allow-list.py"
GROUP_VARS = REPO_ROOT / "inventory" / "group_vars" / "all.yml"

_REPO_BIN = str(REPO_ROOT / "bin")
if _REPO_BIN not in sys.path:
    sys.path.insert(0, _REPO_BIN)

import diag_redact

_PLACEHOLDER = "aaaa1111"
_PLACEHOLDER2 = "bbbb1111"
_TOK_TAIL = "00001111222233334444"


def _join(*parts: str) -> str:
    return "".join(parts)


def _load_module() -> ModuleType:
    spec = importlib.util.spec_from_file_location("render_allow_list_mod", SCRIPT)
    if spec is None or spec.loader is None:
        raise RuntimeError("unable to load render-allow-list.py module spec")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


MOD = _load_module()


def _valid_vars(**overrides: object) -> dict[str, object]:
    data: dict[str, object] = {
        "tailnet_magicdns_suffix": "example.ts.net",
        "tailnet_magicdns_nameservers": ["100.100.100.100", "fd7a:115c:a1e0::53"],
        "tailnet_search_domains": ["example.ts.net", "example.org"],
    }
    data.update(overrides)
    return data


def _run_cli(*args: str) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        capture_output=True,
        check=False,
    )


def _write_temp(dirpath: str, name: str, content: bytes | str) -> pathlib.Path:
    target = pathlib.Path(dirpath) / name
    if isinstance(content, bytes):
        target.write_bytes(content)
    else:
        target.write_text(content, encoding="utf-8")
    return target


class RenderAllowListMetadataTests(unittest.TestCase):
    def test_script_is_executable_and_py39_ast_valid(self) -> None:
        mode = SCRIPT.stat().st_mode
        self.assertTrue(bool(mode & stat.S_IXUSR))
        src = SCRIPT.read_text(encoding="utf-8")
        self.assertTrue(
            src.startswith("#!/usr/bin/env -S uv run --quiet --with pyyaml python3\n")
        )
        tree = ast.parse(src, filename=str(SCRIPT), feature_version=(3, 9))
        for node in ast.walk(tree):
            self.assertNotIsInstance(
                node, ast.Assert, "production code must not use assert"
            )

    def test_real_group_vars_renders_sorted_allow_list(self) -> None:
        if not GROUP_VARS.is_file():
            self.skipTest("inventory/group_vars/all.yml not present")
        proc = _run_cli(str(GROUP_VARS))
        self.assertEqual(
            proc.returncode, 0, proc.stderr.decode("utf-8", errors="replace")
        )
        lines = proc.stdout.decode("utf-8").splitlines()
        self.assertIn("resolver greyhound-sidemirror.ts.net", lines)
        self.assertIn("nameserver 100.100.100.100", lines)
        self.assertIn("nameserver fd7a:115c:a1e0::53", lines)
        self.assertEqual(lines, sorted(set(lines)))


class RenderFunctionTests(unittest.TestCase):
    def test_valid_render_sorts_and_deduplicates(self) -> None:
        gv = _valid_vars(
            tailnet_magicdns_nameservers=[
                "fd7a:115c:a1e0::53",
                "100.100.100.100",
                "100.100.100.100",
            ],
            tailnet_search_domains=["z.example.org", "a.example.org", "z.example.org"],
        )
        expected = (
            "nameserver 100.100.100.100\n"
            "nameserver fd7a:115c:a1e0::53\n"
            "resolver example.ts.net\n"
            "search a.example.org\n"
            "search z.example.org\n"
        )
        self.assertEqual(MOD.render(gv), expected)

    def test_optional_search_domains_defaults_to_empty(self) -> None:
        gv = _valid_vars()
        del gv["tailnet_search_domains"]
        expected = (
            "nameserver 100.100.100.100\n"
            "nameserver fd7a:115c:a1e0::53\n"
            "resolver example.ts.net\n"
        )
        self.assertEqual(MOD.render(gv), expected)

    def test_empty_search_domains_list_allowed(self) -> None:
        gv = _valid_vars(tailnet_search_domains=[])
        expected = (
            "nameserver 100.100.100.100\n"
            "nameserver fd7a:115c:a1e0::53\n"
            "resolver example.ts.net\n"
        )
        self.assertEqual(MOD.render(gv), expected)

    def test_ipv4_and_ipv6_variants_accepted(self) -> None:
        gv = _valid_vars(
            tailnet_magicdns_nameservers=[
                "192.0.2.1",
                "198.51.100.53",
                "2001:db8::53",
                "::1",
                "::ffff:192.0.2.1",
            ],
            tailnet_search_domains=[],
        )
        out = MOD.render(gv)
        self.assertIn("nameserver 192.0.2.1\n", out)
        self.assertIn("nameserver 2001:db8::53\n", out)
        self.assertIn("nameserver ::ffff:192.0.2.1\n", out)

    def test_domain_boundary_lengths_accepted(self) -> None:
        label63 = "a" * 63
        # 63 + 1 + 63 + 1 + 63 + 1 + 61 = 253
        domain253 = f"{label63}.{label63}.{label63}.{'b' * 61}"
        self.assertEqual(len(domain253), 253)
        gv = _valid_vars(
            tailnet_magicdns_suffix=domain253,
            tailnet_search_domains=["a1-b2.c3.example"],
        )
        out = MOD.render(gv)
        self.assertIn(f"resolver {domain253}\n", out)
        self.assertIn("search a1-b2.c3.example\n", out)

    def test_rejects_non_mapping_root(self) -> None:
        for bad in (None, [], "str", 123, True, 1.5, ("a",)):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                MOD.render(bad)

    def test_rejects_bad_suffix(self) -> None:
        cases = [
            None,
            True,
            False,
            42,
            ["example.ts.net"],
            {"name": "example.ts.net"},
            "",
            "singlelabel",
            "Example.ts.net",
            "example.ts.net.",
            ".example.ts.net",
            "a..b.ts.net",
            "-bad.ts.net",
            "bad-.ts.net",
            "a" * 64 + ".ts.net",
            f"{'a' * 63}.{'b' * 63}.{'c' * 63}.{'d' * 62}",  # 254 chars
            "example.ts.net\nresolver evil.example",
            "example.ts.net\r\nresolver evil.example",
            "example.ts.net\r",
            "example.ts.net\t",
            "example.ts.net ",
            " example.ts.net",
            "example.ts.net\x00",
            "example.ts.net\x1b[31m",
            "example.\u202ets.net",
            "example.\ud800.net",
            "../../etc/passwd",
            "a/b.ts.net",
            "a_b.ts.net",
            "ex\u00e1mple.ts.net",
        ]
        for bad in cases:
            with self.subTest(bad=repr(bad)), self.assertRaises(ValueError):
                MOD.render(_valid_vars(tailnet_magicdns_suffix=bad))

    def test_rejects_missing_suffix(self) -> None:
        gv = _valid_vars()
        del gv["tailnet_magicdns_suffix"]
        with self.assertRaises(ValueError):
            MOD.render(gv)

    def test_rejects_missing_or_invalid_nameservers_container(self) -> None:
        gv = _valid_vars()
        del gv["tailnet_magicdns_nameservers"]
        with self.assertRaises(ValueError):
            MOD.render(gv)

        for bad in (
            None,
            [],
            "100.100.100.100",
            b"100.100.100.100",
            {},
            ("100.100.100.100",),
            True,
            123,
        ):
            with self.subTest(bad=repr(bad)), self.assertRaises(ValueError):
                MOD.render(_valid_vars(tailnet_magicdns_nameservers=bad))

    def test_rejects_invalid_nameserver_entries(self) -> None:
        cases = [
            None,
            True,
            False,
            12345,
            1.2,
            ["100.100.100.100"],
            "",
            "example.com",
            "1.2.3",
            "999.999.999.999",
            "100.100.100.100/32",
            "100.100.100.100:53",
            "100.100.100.100;id",
            "100.100.100.100\nnameserver 192.0.2.9",
            "100.100.100.100\r\n",
            "100.100.100.100 ",
            " 100.100.100.100",
            "100.100.100.100\x00",
            "100.100.100.100\x1b[0m",
            "fe80::1%en0",
            "::g",
            "01.02.03.04",
            "\u0661.\u0662.\u0663.\u0664",
            "\u202e100.100.100.100",
            "100.100.100.100\ud800",
            "0" * 65,
        ]
        for bad in cases:
            with self.subTest(bad=repr(bad)), self.assertRaises(ValueError):
                MOD.render(_valid_vars(tailnet_magicdns_nameservers=[bad]))

    def test_rejects_invalid_search_domains_container_and_entries(self) -> None:
        for bad_container in (
            None,
            "example.ts.net",
            b"example.ts.net",
            {},
            ("example.ts.net",),
            True,
            99,
        ):
            with (
                self.subTest(bad_container=repr(bad_container)),
                self.assertRaises(ValueError),
            ):
                MOD.render(_valid_vars(tailnet_search_domains=bad_container))

        for bad_entry in (
            None,
            True,
            123,
            "",
            "singlelabel",
            "Upper.ts.net",
            "example.ts.net\nnameserver 192.0.2.99",
            "example.ts.net\r",
            "example.ts.net\x00",
            "example.\u2066ts.net",
            "example.\ud800.net",
            "bad.example.",
            "-bad.example",
        ):
            with self.subTest(bad_entry=repr(bad_entry)), self.assertRaises(ValueError):
                MOD.render(_valid_vars(tailnet_search_domains=[bad_entry]))

    def test_rejects_excessive_list_lengths(self) -> None:
        too_many_ns = ["192.0.2.1"] * (MOD._MAX_LIST_ITEMS + 1)
        with self.assertRaises(ValueError):
            MOD.render(_valid_vars(tailnet_magicdns_nameservers=too_many_ns))

        too_many_search = ["a.example"] * (MOD._MAX_LIST_ITEMS + 1)
        with self.assertRaises(ValueError):
            MOD.render(_valid_vars(tailnet_search_domains=too_many_search))


class FileAndYamlGuardsTests(unittest.TestCase):
    def test_valid_yaml_file_cli(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            yml = _write_temp(
                td,
                "all.yml",
                "tailnet_magicdns_suffix: example.ts.net\n"
                "tailnet_magicdns_nameservers:\n"
                "  - 100.100.100.100\n"
                '  - "fd7a:115c:a1e0::53"\n',
            )
            proc = _run_cli(str(yml))
            self.assertEqual(
                proc.returncode, 0, proc.stderr.decode("utf-8", errors="replace")
            )
            self.assertEqual(
                proc.stdout.decode("utf-8"),
                "nameserver 100.100.100.100\nnameserver fd7a:115c:a1e0::53\nresolver example.ts.net\n",
            )

    def test_rejects_symlink_directory_fifo_and_missing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            real = _write_temp(
                td,
                "real.yml",
                "tailnet_magicdns_suffix: example.ts.net\n"
                "tailnet_magicdns_nameservers:\n  - 100.100.100.100\n",
            )
            link = pathlib.Path(td) / "link.yml"
            link.symlink_to(real)
            proc_sym = _run_cli(str(link))
            self.assertEqual(proc_sym.returncode, 1)
            self.assertIn(b"symlink", proc_sym.stderr)

            proc_dir = _run_cli(td)
            self.assertEqual(proc_dir.returncode, 1)
            self.assertIn(b"not a regular file", proc_dir.stderr)

            fifo = pathlib.Path(td) / "pipe.yml"
            os.mkfifo(fifo)
            proc_fifo = subprocess.run(
                [sys.executable, str(SCRIPT), str(fifo)],
                capture_output=True,
                timeout=3,
                check=False,
            )
            self.assertEqual(proc_fifo.returncode, 1)
            self.assertIn(b"not a regular file", proc_fifo.stderr)

            proc_missing = _run_cli(str(pathlib.Path(td) / "missing.yml"))
            self.assertEqual(proc_missing.returncode, 1)
            self.assertIn(b"cannot open", proc_missing.stderr)

    def test_rejects_oversize_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            big = pathlib.Path(td) / "big.yml"
            big.write_bytes(b"a: " + b"x" * MOD._MAX_YAML_BYTES)
            proc = _run_cli(str(big))
            self.assertEqual(proc.returncode, 1)
            self.assertIn(b"byte limit", proc.stderr)

    def test_rejects_non_utf8_and_nul_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bad_utf8 = _write_temp(
                td, "bad.yml", b"tailnet_magicdns_suffix: \xff\xfe\n"
            )
            proc_utf8 = _run_cli(str(bad_utf8))
            self.assertEqual(proc_utf8.returncode, 1)
            self.assertIn(b"UTF-8", proc_utf8.stderr)

            nul_file = _write_temp(
                td, "nul.yml", b"tailnet_magicdns_suffix: example.ts.net\x00\n"
            )
            proc_nul = _run_cli(str(nul_file))
            self.assertEqual(proc_nul.returncode, 1)
            self.assertIn(b"NUL", proc_nul.stderr)

    def test_rejects_empty_null_non_mapping_and_multi_doc_yaml(self) -> None:
        cases = {
            "empty.yml": "",
            "comment.yml": "# just a comment\n",
            "null.yml": "null\n",
            "list.yml": "- a\n- b\n",
            "scalar.yml": "hello\n",
            "bool.yml": "true\n",
            "multidoc.yml": "---\ntailnet_magicdns_suffix: a.example\n---\nb: 1\n",
        }
        with tempfile.TemporaryDirectory() as td:
            for name, content in cases.items():
                with self.subTest(name=name):
                    path = _write_temp(td, name, content)
                    proc = _run_cli(str(path))
                    self.assertEqual(proc.returncode, 1, f"{name}: {proc.stderr!r}")
                    self.assertEqual(proc.stdout, b"")

    def test_rejects_malformed_yaml_without_leaking_content(self) -> None:
        marker_val = _join("sk", "-", _TOK_TAIL)
        content = f"tailnet_magicdns_suffix: [unclosed {marker_val}\n"
        with tempfile.TemporaryDirectory() as td:
            path = _write_temp(td, "bad.yml", content)
            proc = _run_cli(str(path))
            self.assertEqual(proc.returncode, 1)
            stderr = proc.stderr.decode("utf-8", errors="replace")
            self.assertIn("invalid YAML", stderr)
            self.assertNotIn(marker_val, stderr)

    def test_rejects_duplicate_allow_list_keys(self) -> None:
        content = (
            "tailnet_magicdns_suffix: first.example\n"
            "tailnet_magicdns_suffix: second.example\n"
            "tailnet_magicdns_nameservers:\n  - 100.100.100.100\n"
        )
        with tempfile.TemporaryDirectory() as td:
            path = _write_temp(td, "dup.yml", content)
            proc = _run_cli(str(path))
            self.assertEqual(proc.returncode, 1)
            self.assertIn(b"duplicate YAML key", proc.stderr)

    def test_rejects_yaml_bool_in_suffix(self) -> None:
        content = (
            "tailnet_magicdns_suffix: yes\n"
            "tailnet_magicdns_nameservers:\n  - 100.100.100.100\n"
        )
        with tempfile.TemporaryDirectory() as td:
            path = _write_temp(td, "bool_suffix.yml", content)
            proc = _run_cli(str(path))
            self.assertEqual(proc.returncode, 1)
            self.assertIn(b"bool", proc.stderr)

    def test_rejects_deeply_nested_yaml(self) -> None:
        depth = MOD._MAX_YAML_DEPTH + 10
        content = ("[" * depth) + "1" + ("]" * depth)
        with tempfile.TemporaryDirectory() as td:
            path = _write_temp(td, "deep.yml", content)
            proc = _run_cli(str(path))
            self.assertEqual(proc.returncode, 1)
            self.assertIn(b"nesting depth", proc.stderr)

    def test_rejects_alias_and_merge_bombs_and_cyclic_merge(self) -> None:
        alias_lines = ["a: &a [x, x]"]
        prev = "a"
        for idx in range(12):
            cur = f"b{idx}"
            alias_lines.append(
                f"{cur}: &{cur} [*{prev}, *{prev}, *{prev}, *{prev}, *{prev}, *{prev}]"
            )
            prev = cur
        alias_bomb = "\n".join(alias_lines) + "\n"

        # Fan-out merge bomb
        fan_lines = ["f0: &f0 {a: 1, b: 2, c: 3, d: 4}"]
        prev_f = "f0"
        for idx in range(1, 14):
            cur_f = f"f{idx}"
            fan_lines.append(f"{cur_f}: &{cur_f}\n  <<: [*{prev_f}, *{prev_f}]")
            prev_f = cur_f
        fan_bomb = "\n".join(fan_lines) + "\n"

        cyclic_merge = "a: &a\n  <<: *a\n  x: 1\n"

        with tempfile.TemporaryDirectory() as td:
            for name, body in (
                ("alias.yml", alias_bomb),
                ("fan.yml", fan_bomb),
                ("cyclic.yml", cyclic_merge),
            ):
                with self.subTest(name=name):
                    path = _write_temp(td, name, body)
                    proc = _run_cli(str(path))
                    self.assertEqual(
                        proc.returncode,
                        1,
                        proc.stderr.decode("utf-8", errors="replace"),
                    )
                    self.assertIn(b"YAML", proc.stderr)

    def test_rejects_python_tag(self) -> None:
        content = "x: !!python/object/apply:os.system ['echo hi']\n"
        with tempfile.TemporaryDirectory() as td:
            path = _write_temp(td, "tag.yml", content)
            proc = _run_cli(str(path))
            self.assertEqual(proc.returncode, 1)
            self.assertIn(b"invalid YAML", proc.stderr)

    def test_handles_recursion_and_memory_errors_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = _write_temp(
                td,
                "ok.yml",
                "tailnet_magicdns_suffix: example.ts.net\n"
                "tailnet_magicdns_nameservers:\n  - 100.100.100.100\n",
            )
            for exc_cls, expected in (
                (RecursionError, "nesting depth"),
                (MemoryError, "memory limit"),
            ):
                with self.subTest(exc_cls=exc_cls.__name__):
                    err = io.StringIO()
                    with (
                        mock.patch.object(yaml, "load", side_effect=exc_cls("boom")),
                        mock.patch.object(sys, "stderr", err),
                    ):
                        rc = MOD.main(["render-allow-list.py", str(path)])
                    self.assertEqual(rc, 1)
                    self.assertIn(expected, err.getvalue())


class CliAndPipeTests(unittest.TestCase):
    def test_argv_count_and_invalid_path_args(self) -> None:
        self.assertEqual(_run_cli().returncode, 2)
        self.assertEqual(_run_cli("a.yml", "b.yml").returncode, 2)

        for bad_arg in (
            "",
            "bad\npath.yml",
            "bad\rpath.yml",
            "bad\tpath.yml",
            "bad\x1b[31mpath.yml",
            "bad\u202epath.yml",
            "bad\u2066path.yml",
        ):
            with self.subTest(bad_arg=repr(bad_arg)):
                err = io.StringIO()
                with mock.patch.object(sys, "stderr", err):
                    rc = MOD.main(["render-allow-list.py", bad_arg])
                self.assertEqual(rc, 2)
                self.assertNotIn("\x1b", err.getvalue())
                self.assertNotIn("\u202e", err.getvalue())

        # NUL and lone surrogate via direct main() call (OS exec rejects NUL)
        for bad_arg in ("bad\x00path.yml", "bad\ud800path.yml"):
            with self.subTest(bad_arg=repr(bad_arg)):
                err = io.StringIO()
                with mock.patch.object(sys, "stderr", err):
                    rc = MOD.main(["render-allow-list.py", bad_arg])
                self.assertEqual(rc, 2)

    def test_keyboard_interrupt_exits_130(self) -> None:
        err = io.StringIO()
        with (
            mock.patch.object(MOD, "_read_yaml_file", side_effect=KeyboardInterrupt),
            mock.patch.object(sys, "stderr", err),
        ):
            rc = MOD.main(["render-allow-list.py", "dummy.yml"])
        self.assertEqual(rc, 130)
        self.assertEqual(err.getvalue(), "")

    def test_broken_stdout_pipe_clean_exit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = _write_temp(
                td,
                "ok.yml",
                "tailnet_magicdns_suffix: example.ts.net\n"
                "tailnet_magicdns_nameservers:\n"
                "  - 100.100.100.100\n"
                "  - fd7a:115c:a1e0::53\n",
            )
            # Mocked BrokenPipeError
            bad_out = mock.Mock()
            bad_out.write.side_effect = BrokenPipeError(32, "Broken pipe")
            err = io.StringIO()
            with (
                mock.patch.object(sys, "stdout", bad_out),
                mock.patch.object(sys, "stderr", err),
            ):
                rc = MOD.main(["render-allow-list.py", str(path)])
            self.assertEqual(rc, 141)
            self.assertEqual(err.getvalue(), "")

            # Real subprocess with closed read end of pipe
            r_fd, w_fd = os.pipe()
            os.close(r_fd)
            try:
                proc = subprocess.run(
                    [sys.executable, str(SCRIPT), str(path)],
                    stdout=w_fd,
                    stderr=subprocess.PIPE,
                    check=False,
                )
            finally:
                os.close(w_fd)
            self.assertEqual(proc.returncode, 141)
            self.assertEqual(proc.stderr, b"")

    def test_stdout_oserror_returns_1_with_sanitized_stderr(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = _write_temp(
                td,
                "ok.yml",
                "tailnet_magicdns_suffix: example.ts.net\n"
                "tailnet_magicdns_nameservers:\n  - 100.100.100.100\n",
            )
            bad_out = mock.Mock()
            bad_out.write.side_effect = OSError(28, "No space left\x1b[31m")
            err = io.StringIO()
            with (
                mock.patch.object(sys, "stdout", bad_out),
                mock.patch.object(sys, "stderr", err),
            ):
                rc = MOD.main(["render-allow-list.py", str(path)])
            self.assertEqual(rc, 1)
            self.assertIn("write failed", err.getvalue())
            self.assertNotIn("\x1b", err.getvalue())


class SanitizerTests(unittest.TestCase):
    def test_sanitize_text_delegates_to_diag_redact(self) -> None:
        self.assertIs(MOD._shared_sanitize_diagnostic, diag_redact.sanitize_diagnostic)
        self.assertEqual(MOD.REDACTED, diag_redact.REDACTED)

        calls: list[tuple[object, int | None, int | None, bool]] = []

        def _fake_shared(
            value: object,
            *,
            max_len: int | None = None,
            max_bytes: int | None = None,
            single_line: bool = True,
        ) -> str:
            calls.append((value, max_len, max_bytes, single_line))
            return "delegated"

        with mock.patch.object(MOD, "_shared_sanitize_diagnostic", _fake_shared):
            self.assertEqual(MOD._sanitize_text("hello"), "delegated")
            self.assertEqual(MOD._sanitize_text("world", 80), "delegated")
            err = io.StringIO()
            with mock.patch.object(sys, "stderr", err):
                rc = MOD.main(["render-allow-list.py", "bad\npath.yml"])
            self.assertEqual(rc, 2)
            self.assertEqual(err.getvalue(), "render-allow-list.py: delegated\n")

        self.assertEqual(
            calls,
            [
                ("hello", MOD._MAX_STDERR_LEN, None, True),
                ("world", 80, None, True),
                (
                    "path argument contains control character",
                    MOD._MAX_STDERR_LEN,
                    None,
                    True,
                ),
            ],
        )

    def test_sanitize_text_integration_and_bounds(self) -> None:
        for raw, expected in (
            ("\x1b[31mred\x1b[0m", "red"),
            ("a\u202eb\nc\td", "ab c d"),
            ("ok\ud800!", "ok!"),
        ):
            with self.subTest(raw=repr(raw)):
                got = MOD._sanitize_text(raw)
                self.assertEqual(got, expected)
                self.assertEqual(MOD._sanitize_text(got), got)

        probes = [
            (_join("sk", "-", _TOK_TAIL), _TOK_TAIL),
            (_join("gh", "p_", _TOK_TAIL), _TOK_TAIL),
            (_join("Bea", "rer ", _PLACEHOLDER), _PLACEHOLDER),
            (_join("api", "_key=", _PLACEHOLDER), _PLACEHOLDER),
            (
                _join("ht", "tps://", "alice:", _PLACEHOLDER, "@example.org/x"),
                _PLACEHOLDER,
            ),
            (
                _join(
                    "cu",
                    "rl ",
                    "-",
                    "u ",
                    "alice:",
                    _PLACEHOLDER2,
                    " https://example.com",
                ),
                _PLACEHOLDER2,
            ),
            (
                _join(
                    "cu",
                    "rl ",
                    "--us",
                    "er=",
                    "alice:",
                    _PLACEHOLDER2,
                    " https://example.com",
                ),
                _PLACEHOLDER2,
            ),
        ]
        for raw, secret in probes:
            with self.subTest(probe=raw[:12]):
                once = MOD._sanitize_text(_join("err\r\n", raw, "\x1b[31m\u202e"))
                self.assertNotIn(secret, once)
                self.assertIn(MOD.REDACTED, once)
                self.assertNotIn("\x1b", once)
                self.assertNotIn("\u202e", once)
                self.assertNotIn("\n", once)
                self.assertEqual(MOD._sanitize_text(once), once)

        for benign in (
            "100.100.100.100",
            "example.ts.net",
            _join("git push ", "-", "u ", "origin master"),
            "alice@example.com",
        ):
            with self.subTest(benign=benign):
                self.assertEqual(MOD._sanitize_text(benign), benign)

        # Truncation honors max_len and never splits [REDACTED].
        raw_sample = "a" * 14 + " " + _join("sk", "-", _TOK_TAIL)
        got = MOD._sanitize_text(raw_sample, max_len=22)
        self.assertLessEqual(len(got), 22)
        self.assertEqual(got, "a" * 14 + " ...")
        self.assertEqual(MOD._sanitize_text(got, max_len=22), got)

    def test_stderr_never_echoes_raw_control_or_secret_in_invalid_domain(self) -> None:
        marker_val = _join("sk", "-", _TOK_TAIL)
        with tempfile.TemporaryDirectory() as td:
            yml = _write_temp(
                td,
                "inject.yml",
                f'tailnet_magicdns_suffix: "evil.example\\n\\x1b[31m\\u202eresolver {marker_val}"\n'
                "tailnet_magicdns_nameservers:\n  - 100.100.100.100\n",
            )
            env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
            proc = subprocess.run(
                [sys.executable, str(SCRIPT), str(yml)],
                cwd=td,
                env=env,
                capture_output=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(proc.stdout, b"")
            stderr = proc.stderr.decode("utf-8", errors="replace")
            self.assertNotIn("\x1b", stderr)
            self.assertNotIn("\u202e", stderr)
            self.assertNotIn(marker_val, stderr)
            self.assertIn(MOD.REDACTED, stderr)
            self.assertEqual(len(stderr.splitlines()), 1)


if __name__ == "__main__":
    unittest.main()
