"""Tests for bin/s1_search.py, the ugrep driver over the S1 archive.

Archives are built here with `compression.zstd` in a temp dir (record format:
docs/plans/s1-archive-ugrep.md section 3); the ArchiveStore is not used. Tests
that run ugrep skip with a message when ugrep or ugrep-indexer is missing.
"""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import shlex
import shutil
import sys
import tempfile
import time
import unittest
from compression import zstd
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bin"))

import s1_search


def _tool(finder) -> str | None:
    try:
        return finder()
    except s1_search.ToolError:
        return None


HAVE_UGREP = _tool(s1_search.ugrep_path) is not None
HAVE_INDEXER = _tool(s1_search.indexer_path) is not None
NEED_UGREP = unittest.skipUnless(HAVE_UGREP, "ugrep is not installed (brew install ugrep)")
NEED_INDEXER = unittest.skipUnless(
    HAVE_UGREP and HAVE_INDEXER, "ugrep or ugrep-indexer is not installed (brew install ugrep ugrep-indexer)")


def event_id(producer: str, uri: str, n: int) -> str:
    return hashlib.sha256(f"{producer}\0{uri}\0{n}".encode()).hexdigest()


def ev(producer: str, uri: str, n: int, raw: str | bytes, *, role: str = "user",
       ts: str | None = None) -> dict:
    data = raw.encode() if isinstance(raw, str) else raw
    rec = {
        "v": 1, "t": "ev", "id": event_id(producer, uri, n), "producer": producer,
        "source_uri": uri, "source_locator": str(n),
        "ts": ts or f"2026-10-{1 + n % 28:02d}T10:00:00Z", "role": role,
        "event_type": "message", "sha256": hashlib.sha256(data).hexdigest(), "size": len(data),
    }
    try:
        text = data.decode("utf-8")
        if text.encode("utf-8") != data:
            raise UnicodeError
        rec["raw"] = text
    except UnicodeError:
        import base64
        rec["raw_b64"] = base64.b64encode(data).decode("ascii")
    return rec


def conv(producer: str, uri: str, n: int) -> dict:
    return {"v": 1, "t": "conv", "id": event_id(producer, uri, n), "conversation_id": "c1",
            "assigned_by": "test", "confidence": None, "at": "2026-10-01T00:00:00Z"}


def frame(records: list[dict]) -> bytes:
    body = "".join(json.dumps(r, ensure_ascii=False, separators=(",", ":")) + "\n" for r in records)
    return zstd.compress(body.encode("utf-8"), level=3)


def archive_path(root: Path, producer: str, uri: str) -> Path:
    h = hashlib.sha256(f"{producer}\0{uri}".encode()).hexdigest()
    return root / "sessions" / producer / h[:2] / f"src-{h[:12]}.jsonl.zst"


def put(root: Path, producer: str, uri: str, *frames: list[dict], mtime: float | None = None) -> Path:
    """Write one source file with one zstd frame per argument."""
    path = archive_path(root, producer, uri)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"".join(frame(f) for f in frames))
    if mtime is not None:
        os.utime(path, (mtime, mtime))
    return path


def cli(*argv: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = s1_search.main(list(argv))
    return code, out.getvalue(), err.getvalue()


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="s1-search-test-")).resolve()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.root = self.tmp / "archive"
        (self.root / "sessions").mkdir(parents=True)

    def search(self, phrase: str, *extra: str) -> tuple[int, list[list[str]], str]:
        code, out, err = cli("search", "--root", str(self.root), *extra, "--", phrase)
        return code, [line.split("\t") for line in out.splitlines()], err


class ProjectTests(unittest.TestCase):
    def test_project_flattens_json_scalars(self):
        self.assertEqual(s1_search.project(b'{"a":"hello","b":["x",1],"c":null}'), "hello x 1")

    def test_project_falls_back_to_text(self):
        self.assertEqual(s1_search.project(b"plain \xff text"), "plain \ufffd text")


@NEED_UGREP
class SearchTests(Base):
    def test_row_columns_and_snippet(self):
        rec = ev("claude", "/log/a.jsonl", 1, "alpha beta gamma delta", role="assistant")
        put(self.root, "claude", "/log/a.jsonl", [rec])
        code, rows, _ = self.search("beta gam", "--mode", "trigram")
        self.assertEqual(code, 0)
        self.assertEqual(rows, [[rec["id"], "claude", rec["ts"], "assistant", "/log/a.jsonl",
                                 "alpha beta gamma delta"]])

    def test_snippet_is_cut_to_240_chars_around_match_of_decoded_raw(self):
        raw = "x" * 3000 + " NEEDLE-in-middle " + "y" * 3000
        put(self.root, "p", "u", [ev("p", "u", 1, raw)])
        code, rows, _ = self.search("needle-in", "--mode", "trigram")
        self.assertEqual(code, 0)
        snippet = rows[0][5]
        self.assertLessEqual(len(snippet), 240)
        self.assertIn("NEEDLE-in-middle", snippet)

    def test_text_row_is_six_tab_fields_even_with_whitespace_in_raw(self):
        put(self.root, "p", "u\twith tab", [ev("p", "u\twith tab", 1, "one\ttwo\nthree\r\nfour marker")])
        code, rows, _ = self.search("marker")
        self.assertEqual(code, 0)
        self.assertEqual(len(rows[0]), 6)
        self.assertEqual(rows[0][5], "one two three four marker")

    def test_fts_needs_every_word_in_one_record_any_order(self):
        recs = [ev("p", "u", 1, "red green blue"), ev("p", "u", 2, "red only here"),
                ev("p", "u", 3, "blue only there"), ev("p", "u", 4, "BLUE then RED")]
        put(self.root, "p", "u", recs)
        code, rows, _ = self.search("blue red")
        self.assertEqual(code, 0)
        self.assertEqual(sorted(r[0] for r in rows), sorted([recs[0]["id"], recs[3]["id"]]))

    def test_fts_words_with_regex_metacharacters_are_literal(self):
        put(self.root, "p", "u", [ev("p", "u", 1, "has a|b and (c here"), ev("p", "u", 2, "has ab and c")])
        code, rows, _ = self.search("a|b (c")
        self.assertEqual(code, 0)
        self.assertEqual([r[0] for r in rows], [event_id("p", "u", 1)])

    def test_trigram_is_substring_not_word(self):
        put(self.root, "p", "u", [ev("p", "u", 1, "xxfoobarxx"), ev("p", "u", 2, "foo bar")])
        code, rows, _ = self.search("foobar", "--mode", "trigram")
        self.assertEqual([r[0] for r in rows], [event_id("p", "u", 1)])
        _, rows, _ = self.search("foobar", "--mode", "fts")
        self.assertEqual([r[0] for r in rows], [event_id("p", "u", 1)])

    def test_case_insensitive_by_default_and_case_sensitive_on_request(self):
        put(self.root, "p", "u", [ev("p", "u", 1, "Caf\u00e9 Latte")])
        self.assertEqual(self.search("CAF\u00c9 latte", "--mode", "trigram")[0], 0)
        self.assertEqual(self.search("CAF\u00c9 latte", "--mode", "trigram", "--case-sensitive")[0], 1)
        self.assertEqual(self.search("Caf\u00e9 Latte", "--mode", "trigram", "--case-sensitive")[0], 0)

    def test_non_ascii_case_folds_even_though_ugrep_fixed_strings_do_not(self):
        # `ugrep -F -i` folds ASCII only; the driver filters with the ASCII part and re-checks in Python.
        put(self.root, "p", "u", [ev("p", "u", 1, "caf\u00e9 au lait"), ev("p", "u", 2, "cafe au lait")])
        for phrase in ("CAF\u00c9", "\u00c9", "\u00c9 AU", "\u00c9\u00c9"):
            with self.subTest(phrase=phrase):
                code, rows, _ = self.search(phrase, "--mode", "trigram")
                expected = [] if phrase == "\u00c9\u00c9" else [event_id("p", "u", 1)]
                self.assertEqual([r[0] for r in rows], expected)

    def test_phrase_with_json_special_characters_is_found(self):
        raw = 'say "hi" to back\\slash and\nnew line'
        put(self.root, "p", "u", [ev("p", "u", 1, raw), ev("p", "u", 2, "say hi to back slash")])
        for phrase in ('say "hi"', "back\\slash", "and\nnew line", 'to back\\slash and\nnew'):
            with self.subTest(phrase=phrase):
                code, rows, _ = self.search(phrase, "--mode", "trigram")
                self.assertEqual((code, [r[0] for r in rows]), (0, [event_id("p", "u", 1)]))

    def test_multi_frame_file_is_searched_across_frames(self):
        put(self.root, "p", "u", [ev("p", "u", 1, "first frame marker")],
            [ev("p", "u", 2, "second frame marker")], [ev("p", "u", 3, "third frame marker")])
        code, rows, _ = self.search("marker")
        self.assertEqual(code, 0)
        self.assertEqual(sorted(r[0] for r in rows), sorted(event_id("p", "u", n) for n in (1, 2, 3)))

    def test_non_utf8_raw_is_searchable_through_raw_b64(self):
        binary = b"header \xff\xfe zebra-crossing \x00 tail"
        rec = ev("p", "bin", 1, binary)
        self.assertIn("raw_b64", rec)
        put(self.root, "p", "bin", [rec])
        put(self.root, "p", "txt", [ev("p", "txt", 1, "ordinary zebra-crossing text")])
        code, rows, _ = self.search("ZEBRA-crossing", "--mode", "trigram")
        self.assertEqual(code, 0)
        by_uri = {r[4]: r for r in rows}
        self.assertEqual(set(by_uri), {"bin", "txt"})
        self.assertIn("zebra-crossing", by_uri["bin"][5])
        self.assertEqual(self.search("no-such-bytes", "--mode", "trigram")[0], 1)

    def test_newest_file_first_and_newest_record_first_within_a_file(self):
        now = time.time()
        put(self.root, "p", "old", [ev("p", "old", 1, "shared marker")], mtime=now - 3000)
        put(self.root, "p", "new", [ev("p", "new", 1, "shared marker"), ev("p", "new", 2, "shared marker")],
            mtime=now - 10)
        put(self.root, "p", "mid", [ev("p", "mid", 1, "shared marker")], mtime=now - 500)
        code, rows, _ = self.search("shared marker")
        self.assertEqual(code, 0)
        self.assertEqual([(r[4], r[0]) for r in rows],
                         [("new", event_id("p", "new", 2)), ("new", event_id("p", "new", 1)),
                          ("mid", event_id("p", "mid", 1)), ("old", event_id("p", "old", 1))])

    def test_limit_stops_after_newest_files(self):
        now = time.time()
        for n in range(40):
            put(self.root, "p", f"s{n}", [ev("p", f"s{n}", 1, "common marker")], mtime=now - n * 10)
        code, rows, _ = self.search("common marker", "--limit", "3")
        self.assertEqual((code, [r[4] for r in rows]), (0, ["s0", "s1", "s2"]))
        code, rows, _ = self.search("common marker", "--limit", "0")
        self.assertEqual(len(rows), 40)

    def test_producer_filter_is_repeatable(self):
        for producer in ("claude", "codex", "hermes"):
            put(self.root, producer, "u", [ev(producer, "u", 1, "shared marker")])
        code, rows, _ = self.search("marker", "--producer", "codex")
        self.assertEqual([r[1] for r in rows], ["codex"])
        _, rows, _ = self.search("marker", "--producer", "codex", "--producer", "hermes")
        self.assertEqual(sorted(r[1] for r in rows), ["codex", "hermes"])
        self.assertEqual(self.search("marker", "--producer", "absent")[0], 1)

    def test_since_filters_on_event_ts(self):
        put(self.root, "p", "u", [ev("p", "u", 1, "marker a", ts="2026-01-01T00:00:00Z"),
                                  ev("p", "u", 2, "marker b", ts="2026-06-01T00:00:00+00:00"),
                                  ev("p", "u", 3, "marker c", ts="2026-09-01T00:00:00Z")])
        code, rows, _ = self.search("marker", "--since", "2026-05-01")
        self.assertEqual(sorted(r[5] for r in rows), ["marker b", "marker c"])
        self.assertEqual(self.search("marker", "--since", "2027-01-01")[0], 1)

    def test_json_output_is_one_object_per_line(self):
        rec = ev("p", "u", 1, "json marker \u00e9")
        put(self.root, "p", "u", [rec])
        code, out, _ = cli("search", "--root", str(self.root), "--json", "marker")
        self.assertEqual(code, 0)
        objs = [json.loads(line) for line in out.splitlines()]
        self.assertEqual(objs, [{"event_id": rec["id"], "producer": "p", "ts": rec["ts"], "role": "user",
                                 "source_uri": "u", "snippet": "json marker \u00e9"}])

    def test_conv_records_never_match(self):
        put(self.root, "p", "u", [conv("p", "u", 1), ev("p", "u", 2, "nothing relevant")])
        self.assertEqual(self.search("c1", "--mode", "trigram")[0], 1)
        self.assertEqual(self.search("conv", "--mode", "trigram")[0], 1)

    def test_match_only_in_metadata_is_not_a_hit(self):
        put(self.root, "p", "/very/unique/uri", [ev("p", "/very/unique/uri", 1, "plain body")])
        self.assertEqual(self.search("unique", "--mode", "trigram")[0], 1)

    def test_symlinked_archive_file_is_not_followed(self):
        outside = self.tmp / "outside.jsonl.zst"
        outside.write_bytes(frame([ev("p", "x", 1, "outside marker")]))
        d = self.root / "sessions" / "p" / "zz"
        d.mkdir(parents=True)
        (d / "link-000000000000.jsonl.zst").symlink_to(outside)
        self.assertEqual(self.search("outside marker")[0], 1)

    def test_corrupt_file_does_not_hide_other_hits(self):
        put(self.root, "p", "u", [ev("p", "u", 1, "survivor marker")])
        bad = self.root / "sessions" / "p" / "zz" / "bad-000000000000.jsonl.zst"
        bad.parent.mkdir(parents=True)
        bad.write_bytes(b"this is not zstd")
        code, rows, _ = self.search("survivor marker")
        self.assertEqual((code, len(rows)), (0, 1))


@NEED_UGREP
class LiteralSafetyTests(Base):
    PHRASES = ("-v", "--help", "-e foo", "$(touch SENTINEL)", "`touch SENTINEL`", "a.*b", "(", "[abc",
               "x|y", "^start$", "\\d+", "semi; touch SENTINEL", "&& touch SENTINEL", "* ?")

    def test_each_hostile_phrase_finds_exactly_its_own_record(self):
        sentinel = self.tmp / "SENTINEL"
        phrases = [p.replace("SENTINEL", str(sentinel)) for p in self.PHRASES]
        for i, phrase in enumerate(phrases):
            put(self.root, "p", f"lit{i}", [ev("p", f"lit{i}", 1, f"pre {phrase} post"),
                                            ev("p", f"lit{i}", 2, "decoy axxb abc xy start 123 foo")])
        for i, phrase in enumerate(phrases):
            with self.subTest(phrase=phrase):
                code, out, _ = cli("search", "--root", str(self.root), "--mode", "trigram", "--", phrase)
                self.assertEqual(code, 0)
                hits = {line.split("\t")[4] for line in out.splitlines()}
                self.assertIn(f"lit{i}", hits)
                self.assertFalse(any("decoy" in line for line in out.splitlines()))
        self.assertFalse(sentinel.exists())

    def test_phrase_with_real_newline_matches_the_newline_in_raw(self):
        put(self.root, "p", "u", [ev("p", "u", 1, "line1\nline2"), ev("p", "u", 2, "line1 line2")])
        code, out, _ = cli("search", "--root", str(self.root), "--mode", "trigram", "--", "line1\nline2")
        self.assertEqual(code, 0)
        self.assertEqual([line.split("\t")[0] for line in out.splitlines()], [event_id("p", "u", 1)])


@NEED_UGREP
class NeighbourTests(Base):
    def setUp(self):
        super().setUp()
        recs: list[dict] = []
        for n in range(1, 8):
            recs.append(ev("p", "u", n, f"message number {n}"))
            recs.append(conv("p", "u", n))
        self.path = put(self.root, "p", "u", recs[:6], recs[6:])
        put(self.root, "p", "other", [ev("p", "other", 1, f"quotes id {event_id('p', 'u', 4)} inline")])

    def ids(self, *nums: int) -> list[str]:
        return [event_id("p", "u", n) for n in nums]

    def test_window_either_side_in_file_order_skipping_conv_records(self):
        code, out, _ = cli("neighbours", "--root", str(self.root), "--window", "2", self.ids(4)[0])
        self.assertEqual(code, 0)
        rows = [line.split("\t") for line in out.splitlines()]
        self.assertEqual([r[0] for r in rows], self.ids(2, 3, 4, 5, 6))
        self.assertEqual(rows[2][5], "message number 4")

    def test_window_clamps_at_file_edges_and_zero_is_just_the_event(self):
        code, out, _ = cli("neighbours", "--root", str(self.root), "--window", "3", self.ids(1)[0])
        self.assertEqual([line.split("\t")[0] for line in out.splitlines()], self.ids(1, 2, 3, 4))
        _, out, _ = cli("neighbours", "--root", str(self.root), "--window", "0", self.ids(7)[0])
        self.assertEqual([line.split("\t")[0] for line in out.splitlines()], self.ids(7))

    def test_id_quoted_inside_another_event_does_not_confuse_the_lookup(self):
        code, out, _ = cli("neighbours", "--root", str(self.root), "--window", "1", "--json", self.ids(4)[0])
        self.assertEqual(code, 0)
        self.assertEqual([json.loads(line)["event_id"] for line in out.splitlines()], self.ids(3, 4, 5))

    def test_unknown_and_invalid_ids(self):
        self.assertEqual(cli("neighbours", "--root", str(self.root), "0" * 64)[0], 1)
        for bad in ("abc", "g" * 64, "0" * 63, "0" * 64 + "x", "--", ""):
            with self.subTest(bad=bad):
                self.assertEqual(cli("neighbours", "--root", str(self.root), "--", bad)[0], 2)


class UsageTests(Base):
    def test_usage_errors_exit_2(self):
        r = str(self.root)
        cases = [
            ("search", "--root", r, ""),
            ("search", "--root", r, "   "),
            ("search", "--root", str(self.tmp / "missing"), "x"),
            ("search", "--root", r, "--producer", "../etc", "x"),
            ("search", "--root", r, "--producer", "a/b", "x"),
            ("search", "--root", r, "--since", "not-a-date", "x"),
            ("search", "--root", r, "--limit", "-1", "x"),
            ("search", "--root", r, "--mode", "regex", "x"),
            ("neighbours", "--root", r, "--window", "-1", "0" * 64),
            ("index", "--root", r, "--accuracy", "10"),
            ("stats", "--root", str(self.tmp / "missing")),
            ("nonsense",),
            (),
        ]
        for argv in cases:
            with self.subTest(argv=argv):
                self.assertEqual(cli(*argv)[0], 2)

    def test_help_exits_0(self):
        self.assertEqual(cli("--help")[0], 0)
        self.assertEqual(cli("search", "--help")[0], 0)

    @NEED_UGREP
    def test_no_hits_exits_1(self):
        put(self.root, "p", "u", [ev("p", "u", 1, "something")])
        self.assertEqual(cli("search", "--root", str(self.root), "absent-word")[0], 1)

    def test_missing_ugrep_exits_3(self):
        with mock.patch.dict(os.environ, {s1_search.ENV_UGREP: str(self.tmp / "no-ugrep")}):
            code, _, err = cli("search", "--root", str(self.root), "x")
            self.assertEqual(code, 3)
            self.assertIn("ugrep", err)
            self.assertEqual(cli("check", "--root", str(self.root))[0], 3)

    @NEED_UGREP
    def test_failing_ugrep_exits_3(self):
        fake = self.tmp / "fake-ugrep"
        fake.write_text("#!/bin/sh\necho boom >&2\nexit 2\n")
        fake.chmod(0o700)
        put(self.root, "p", "u", [ev("p", "u", 1, "something")])
        with mock.patch.dict(os.environ, {s1_search.ENV_UGREP: str(fake)}):
            code, _, err = cli("search", "--root", str(self.root), "something")
        self.assertEqual(code, 3)
        self.assertIn("boom", err)


@NEED_INDEXER
class IndexTests(Base):
    def test_index_stats_check_and_indexed_search(self):
        put(self.root, "claude", "a", [ev("claude", "a", 1, "Indexed Marker One")])
        put(self.root, "codex", "b", [ev("codex", "b", 1, "Indexed Marker Two")])
        code, out, err = cli("index", "--root", str(self.root), "--accuracy", "2")
        self.assertEqual((code, err), (0, ""), out)
        code, out, _ = cli("stats", "--root", str(self.root))
        stats = json.loads(out)
        self.assertEqual(code, 0)
        self.assertEqual((stats["files"], stats["producers"]), (2, {"claude": 1, "codex": 1}))
        self.assertGreater(stats["compressed_bytes"], 0)
        self.assertGreater(stats["index_bytes"], 0)
        self.assertGreater(stats["index_files"], 0)
        self.assertRegex(stats["newest_mtime"], r"^\d{4}-\d\d-\d\dT")
        code, out, _ = cli("check", "--root", str(self.root))
        self.assertEqual(code, 0, out)
        self.assertIn("ugrep-indexer", out)
        # The index files are not archive files and never show up as hits.
        for flags in ((), ("--case-sensitive",), ("--no-index",)):
            code, rows, _ = self.search("Indexed Marker", *flags)
            self.assertEqual((code, len(rows)), (0, 2), flags)
        self.assertEqual(self.search("Marker Two", "--case-sensitive", "--producer", "codex")[0], 0)
        self.assertEqual(self.search("Marker Two", "--case-sensitive", "--producer", "claude")[0], 1)

    def test_no_index_finds_a_file_appended_right_after_an_index_run(self):
        # ugrep-indexer quirk: a file modified within the second of the index run is treated as
        # indexed by --index, and a later index run does not change that. --no-index never misses it.
        path = put(self.root, "p", "u", [ev("p", "u", 1, "before the index")])
        self.assertEqual(cli("index", "--root", str(self.root))[0], 0)
        with path.open("ab") as handle:
            handle.write(frame([ev("p", "u", 2, "appended-after-index zebra")]))
        code, rows, _ = self.search("appended-after-index", "--no-index", "--case-sensitive")
        self.assertEqual((code, [r[0] for r in rows]), (0, [event_id("p", "u", 2)]))

    def test_index_repairs_a_file_appended_while_the_indexer_runs(self):
        path = put(self.root, "p", "u", [ev("p", "u", 1, "before the index")])
        frame_file = self.tmp / "late.frame"
        frame_file.write_bytes(frame([ev("p", "u", 2, "appended-during-index zebra")]))
        wrapper = self.tmp / "indexer-wrapper"
        wrapper.write_text(
            "#!/bin/sh\n"
            f"{shlex.quote(s1_search.indexer_path())} \"$@\"\n"
            "rc=$?\n"
            f"if [ ! -e {shlex.quote(str(self.tmp / 'mark'))} ]; then\n"
            f"  : > {shlex.quote(str(self.tmp / 'mark'))}\n"
            f"  cat {shlex.quote(str(frame_file))} >> {shlex.quote(str(path))}\n"
            "fi\n"
            "exit $rc\n")
        wrapper.chmod(0o700)
        with mock.patch.dict(os.environ, {s1_search.ENV_INDEXER: str(wrapper)}):
            code, out, _ = cli("index", "--root", str(self.root))
        self.assertEqual(code, 0, out)
        self.assertIn("re-indexed 1 directory", out)
        code, rows, _ = self.search("appended-during-index", "--case-sensitive")
        self.assertEqual((code, [r[0] for r in rows]), (0, [event_id("p", "u", 2)]))

    def test_index_without_sessions_dir_is_a_usage_error(self):
        empty = self.tmp / "empty"
        empty.mkdir()
        self.assertEqual(cli("index", "--root", str(empty))[0], 2)


if __name__ == "__main__":
    unittest.main()
