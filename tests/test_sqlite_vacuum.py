"""Tests for roles/site_agents/files/sqlite-vacuum (the weekly Jobber vacuum)."""

import importlib.machinery
import importlib.util
import sys
import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "roles/site_agents/files/sqlite-vacuum"


def load():
    loader = importlib.machinery.SourceFileLoader("sqlite_vacuum", str(SCRIPT))
    spec = importlib.util.spec_from_loader("sqlite_vacuum", loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


sv = load()


def make_db(path: Path, *, keep_every: int = 100, rows: int = 4000, wal: bool = False) -> None:
    """A db whose pages are mostly free: fill it, then delete almost everything."""
    conn = sqlite3.connect(path)
    if wal:
        conn.execute("pragma journal_mode=wal")
    conn.execute("create table t (id integer primary key, body text)")
    conn.execute("create table keep (id integer primary key, v text)")
    conn.executemany("insert into t(body) values (?)", [("x" * 2000,)] * rows)
    conn.executemany("insert into keep(v) values (?)", [(str(i),) for i in range(10)])
    conn.commit()
    conn.execute("delete from t where id % ? != 0", (keep_every,))
    conn.commit()
    conn.close()


@unittest.skipUnless(
    shutil.which("lsof"),
    "sqlite-vacuum uses lsof to skip open databases",
)
class TestSqliteVacuum(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def run_one(self, path, **kw):
        kw.setdefault("min_ratio", 0.3)
        kw.setdefault("min_bytes", 1000)
        kw.setdefault("dry_run", False)
        return sv.process(path, **kw)

    @unittest.skipUnless(
        sys.platform == "darwin",
        "sqlite-vacuum clones with macOS cp -c",
    )
    def test_vacuum_shrinks_and_keeps_rows(self):
        db = self.dir / "a.db"
        make_db(db)
        before = db.stat().st_size
        counts = sv.row_counts(db)
        line, ok = self.run_one(db)
        self.assertTrue(ok, line)
        self.assertIn("integrity=ok", line)
        self.assertLess(db.stat().st_size, before / 5)
        self.assertEqual(sv.row_counts(db), counts)
        self.assertEqual(list(self.dir.glob("*clone*")), [])

    @unittest.skipUnless(
        sys.platform == "darwin",
        "sqlite-vacuum clones with macOS cp -c",
    )
    def test_wal_database(self):
        db = self.dir / "w.db"
        make_db(db, wal=True)
        counts = sv.row_counts(db)
        line, ok = self.run_one(db)
        self.assertTrue(ok, line)
        self.assertEqual(sv.row_counts(db), counts)
        self.assertEqual(list(self.dir.glob("*clone*")), [])

    def test_open_database_is_skipped(self):
        db = self.dir / "busy.db"
        make_db(db)
        before = db.stat().st_size
        holder = sqlite3.connect(db)
        holder.execute("select 1").fetchone()
        try:
            line, ok = self.run_one(db)
        finally:
            holder.close()
        self.assertTrue(ok)
        self.assertIn("retry next run", line)
        self.assertEqual(db.stat().st_size, before)

    def test_below_threshold_is_skipped(self):
        db = self.dir / "full.db"
        conn = sqlite3.connect(db)
        conn.execute("create table t (id integer primary key, b text)")
        conn.executemany("insert into t(b) values (?)", [("y" * 500,)] * 2000)
        conn.commit()
        conn.close()
        before = db.stat().st_size
        line, ok = self.run_one(db)
        self.assertTrue(ok)
        self.assertIn("below threshold", line)
        self.assertEqual(db.stat().st_size, before)

    def test_min_bytes_threshold(self):
        db = self.dir / "small.db"
        make_db(db)
        line, _ = self.run_one(db, min_bytes=10**12)
        self.assertIn("below threshold", line)

    def test_dry_run_changes_nothing(self):
        db = self.dir / "dry.db"
        make_db(db)
        before = db.stat().st_size
        line, ok = self.run_one(db, dry_run=True)
        self.assertTrue(ok)
        self.assertIn("would vacuum", line)
        self.assertEqual(db.stat().st_size, before)

    def test_not_sqlite_and_absent(self):
        junk = self.dir / "junk.db"
        junk.write_bytes(b"not a database" * 100)
        self.assertIn("not a SQLite file", self.run_one(junk)[0])
        self.assertIn("absent", self.run_one(self.dir / "missing.db")[0])

    def test_expand_globs_and_home_relative(self):
        sub = self.dir / "backups"
        sub.mkdir()
        (sub / "x.sqlite").write_bytes(b"")
        (sub / "x.sqlite.sqlite-vacuum-clone").write_bytes(b"")
        got = sv.expand(["backups/*.sqlite", "backups/x.sqlite"], self.dir)
        self.assertEqual(got, [sub / "x.sqlite"])

    @unittest.skipUnless(
        sys.platform == "darwin",
        "sqlite-vacuum clones with macOS cp -c",
    )
    def test_main_exit_code(self):
        db = self.dir / "m.db"
        make_db(db)
        self.assertEqual(sv.main(["--min-bytes", "1000", str(db)]), 0)


class TestSqliteVacuumTimeouts(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_clone_timeout_removes_partial_clone_and_sidecars(self):
        from unittest import mock

        db = self.dir / "partial.db"
        db.write_bytes(b"db")
        Path(str(db) + "-wal").write_bytes(b"wal")
        Path(str(db) + "-shm").write_bytes(b"shm")
        bak = Path(str(db) + ".sqlite-vacuum-clone")

        def fake_cp(cmd, **_kwargs):
            dst = Path(cmd[-1])
            dst.write_bytes(b"partial")
            if cmd[-1].endswith("-wal"):
                raise sv.subprocess.TimeoutExpired(cmd, 120)
            return mock.MagicMock(returncode=0)

        with mock.patch.object(sv.subprocess, "run", side_effect=fake_cp):
            with self.assertRaises(sv.subprocess.TimeoutExpired):
                sv.clone(db)

        for suffix in sv.SIDECARS:
            self.assertFalse(
                Path(str(bak) + suffix).exists(),
                f"partial clone {bak}{suffix} must be cleaned up on timeout",
            )

    def test_lsof_timeout_skips_one_db_and_continues_remaining_dbs(self):
        from unittest import mock

        db1 = self.dir / "first.db"
        db2 = self.dir / "second.db"
        make_db(db1)
        make_db(db2)
        seen_paths: list[Path] = []

        def fake_holders(path: Path) -> list[str]:
            seen_paths.append(path)
            if path == db1:
                raise sv.subprocess.TimeoutExpired(["lsof", str(path)], 30)
            return []

        with mock.patch.object(sv, "holders", side_effect=fake_holders):
            rc = sv.main(["--dry-run", "--min-bytes", "1000", str(db1), str(db2)])

        self.assertEqual(rc, 1)
        self.assertEqual(seen_paths, [db1, db2])

    def test_clone_timeout_in_process_cleans_up_and_continues_remaining_dbs(self):
        from unittest import mock

        db1 = self.dir / "c1.db"
        db2 = self.dir / "c2.db"
        make_db(db1)
        make_db(db2)
        bak1 = Path(str(db1) + ".sqlite-vacuum-clone")

        def fake_cp(cmd, **_kwargs):
            Path(cmd[-1]).write_bytes(b"partial")
            if str(db1) in cmd[2]:
                raise sv.subprocess.TimeoutExpired(cmd, 120)
            return mock.MagicMock(returncode=0)

        with (
            mock.patch.object(sv, "holders", return_value=[]),
            mock.patch.object(sv.subprocess, "run", side_effect=fake_cp),
        ):
            rc = sv.main(["--min-bytes", "1000", str(db1), str(db2)])

        self.assertEqual(rc, 1)
        self.assertFalse(bak1.exists(), "partial clone for timed-out db1 must be removed")
        self.assertEqual(list(self.dir.glob("*clone*")), [])


if __name__ == "__main__":
    unittest.main()
