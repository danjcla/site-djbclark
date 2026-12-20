"""Documentation and syntax checks for roles/tart_route/REBOOT-CHECKLIST.md."""

from __future__ import annotations

import pathlib
import re
import shutil
import subprocess

import pytest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
ROLE_DIR = REPO_ROOT / "roles" / "tart_route"
CHECKLIST = ROLE_DIR / "REBOOT-CHECKLIST.md"
README = ROLE_DIR / "README.md"
FIX_SCRIPT = ROLE_DIR / "files" / "fix-vmnet-route.sh"
SETUP_SCRIPT = ROLE_DIR / "files" / "tart-route-setup.sh"

# Build sensitive patterns without embedding literal secret-like markers that
# trigger gitleaks when scanning this test file.
SECRET_PATTERNS = [
    ("private key header", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE " + r"KEY-----")),
    ("GitHub classic token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("GitHub fine-grained token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("AWS access key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    (
        "hardcoded serviceAccountToken value",
        re.compile(r"""serviceAccountToken["']?\s*[:=]\s*["']?[A-Za-z0-9+/=_-]{16,}"""),
    ),
    (
        "hardcoded orchard bootstrap token",
        re.compile(r"\borchard-bootstrap-token-[A-Za-z0-9+/=_-]{8,}\b"),
    ),
]

FILE_REF_RE = re.compile(r"(?<![A-Za-z0-9_./-])(roles/tart_route/files/[A-Za-z0-9._-]+|files/[A-Za-z0-9._-]+)")
MD_LINK_RE = re.compile(r"\]\(([^)#]+)(?:#[^)]*)?\)")


def test_checklist_exists_and_linked_from_readme() -> None:
    assert CHECKLIST.is_file(), f"missing {CHECKLIST}"
    assert README.is_file(), f"missing {README}"
    readme_text = README.read_text(encoding="utf-8")
    assert "](REBOOT-CHECKLIST.md)" in readme_text


def test_checklist_contains_no_raw_secrets_or_local_vm_paths() -> None:
    text = CHECKLIST.read_text(encoding="utf-8")
    for label, pattern in SECRET_PATTERNS:
        assert not pattern.search(text), f"found potential {label} in {CHECKLIST}"
    forbidden_prefix = "/home/" + "antigravity"
    assert forbidden_prefix not in text, f"found forbidden local path in {CHECKLIST}"


def test_checklist_file_references_and_links_resolve() -> None:
    text = CHECKLIST.read_text(encoding="utf-8")

    refs = FILE_REF_RE.findall(text)
    assert refs, f"expected at least one files/... reference in {CHECKLIST}"
    for ref in refs:
        target = REPO_ROOT / ref if ref.startswith("roles/") else ROLE_DIR / ref
        assert target.is_file(), f"broken file reference {ref!r} -> {target}"

    for link in MD_LINK_RE.findall(text):
        if link.startswith(("http://", "https://", "mailto:")):
            continue
        target = (ROLE_DIR / link).resolve()
        assert target.exists(), f"broken markdown link {link!r} -> {target}"


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash not installed")
@pytest.mark.parametrize("script", [SETUP_SCRIPT, FIX_SCRIPT], ids=lambda p: p.name)
def test_bash_syntax(script: pathlib.Path) -> None:
    bash = shutil.which("bash")
    assert bash is not None
    r = subprocess.run([bash, "-n", str(script)], check=False, capture_output=True, text=True)
    assert r.returncode == 0, f"bash -n failed for {script}: {r.stderr}"


@pytest.mark.skipif(shutil.which("sh") is None, reason="sh not installed")
def test_sh_syntax_fix_vmnet_route() -> None:
    sh = shutil.which("sh")
    assert sh is not None
    r = subprocess.run([sh, "-n", str(FIX_SCRIPT)], check=False, capture_output=True, text=True)
    assert r.returncode == 0, f"sh -n failed for {FIX_SCRIPT}: {r.stderr}"
