"""Deadline holder probe and the Linux USER fallback must not need /usr/bin.

NixOS has no /usr/bin/grep and no /usr/bin/id. The holder probe has to find
grep on PATH, and a USER that is not a plain name has to come from `command id`.
A Mac PATH that still contains /usr/bin would hide a regression back to those
absolute paths, so these tests put only a stub directory on PATH.
"""

import shutil
import subprocess
import sys
from pathlib import Path

BG = Path(__file__).resolve().parent.parent / "bin" / "bgrun"
# Resolve bash before a test replaces PATH. The child still sees only the stub
# directory, so a regression back to /usr/bin/grep or /usr/bin/id cannot hide.
BASH = shutil.which("bash")
assert BASH, "bash is required to run the holder probe"


def _line(predicate):
    for line in BG.read_text().splitlines():
        if predicate(line):
            return line
    raise AssertionError("expected line is missing from bin/bgrun")


def _stub(path: Path, body: str) -> None:
    path.write_text(body)
    path.chmod(0o755)


def test_linux_fallbacks_do_not_call_usr_bin_grep_or_id():
    text = BG.read_text()
    assert "/usr/bin/grep" not in text
    assert "/usr/bin/id" not in text
    probe = _line(lambda line: "bg_dl_h=1" in line and "grep" in line)
    ident = _line(lambda line: "id -un" in line)
    assert "command grep" in probe
    assert "command id -un" in ident


def test_holder_probe_uses_grep_on_path_when_usr_bin_is_absent(tmp_path):
    probe = _line(lambda line: "bg_dl_h=1" in line and "grep" in line)
    bindir = tmp_path / "bin"
    bindir.mkdir()
    _stub(
        bindir / "grep",
        f"""#!{sys.executable}
import sys
args = sys.argv[1:]
while args and (args[0] == "--" or (args[0].startswith("-") and not args[0].startswith("--"))):
    args.pop(0)
if len(args) != 2:
    sys.stderr.write(repr(sys.argv) + "\\n")
    sys.exit(2)
pattern, path = args
sys.exit(0 if pattern in open(path, encoding="utf-8", errors="replace").read() else 1)
""",
    )
    present = tmp_path / "deadline-with-holder"
    absent = tmp_path / "deadline-without-holder"
    present.write_text("#!/bin/sh\n# --holder PID\n")
    absent.write_text("#!/bin/sh\n# legacy deadline\n")

    def run(script: Path) -> str:
        program = f"""
bg_dl_on=1
bg_dl_h=0
bg_deadline_cmd=$1
{probe}
printf '%s' "$bg_dl_h"
"""
        result = subprocess.run(
            [BASH, "-c", program, "probe", str(script)],
            check=False,
            capture_output=True,
            text=True,
            env={"PATH": str(bindir), "HOME": str(tmp_path)},
        )
        assert result.returncode == 0, result.stderr
        return result.stdout

    assert run(present) == "1"
    assert run(absent) == "0"


def test_user_fallback_uses_id_on_path_when_usr_bin_is_absent(tmp_path):
    ident = _line(lambda line: "id -un" in line)
    bindir = tmp_path / "bin"
    bindir.mkdir()
    _stub(
        bindir / "id",
        f"""#!{sys.executable}
import sys
if sys.argv[1:] != ["-un"]:
    sys.exit(2)
print("from-path")
""",
    )
    program = f"""
user='not a name'
{ident}
printf '%s' "$user"
"""
    result = subprocess.run(
        [BASH, "-c", program],
        check=False,
        capture_output=True,
        text=True,
        env={"PATH": str(bindir), "HOME": str(tmp_path)},
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout == "from-path"
