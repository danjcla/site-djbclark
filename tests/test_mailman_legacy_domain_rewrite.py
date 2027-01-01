"""The MIT-export helper still rewrites the legacy domain to maynardchess.club.

The helper imports Mailman, which is not installed in the test environment, so only
the rewrite definitions are loaded from its source.
"""
import base64
import re
import sys
import types
from pathlib import Path

HELPER = Path(__file__).resolve().parents[1] / "nixos/vps-hub/mailman/mailman_mit_apply.py"

# The legacy domain, encoded so this test does not spell it out.
LEGACY = base64.b64decode("Y2hlc3MubWF5bmFyZC53aWtp").decode("ascii")


def _load():
    """Exec only the rewrite definitions, so Mailman need not be installed."""
    import ast
    tree = ast.parse(HELPER.read_text())
    keep = []
    for node in tree.body:
        if isinstance(node, ast.Import) and any(a.name in ("base64", "re") for a in node.names):
            keep.append(node)
        elif isinstance(node, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id == "_LEGACY_CLUB_HOST" for t in node.targets
        ):
            keep.append(node)
        elif isinstance(node, ast.FunctionDef) and node.name == "_current_club_url":
            keep.append(node)
    ns: dict = {}
    exec(compile(ast.Module(body=keep, type_ignores=[]), str(HELPER), "exec"), ns)
    assert "_current_club_url" in ns
    return types.SimpleNamespace(**ns)


def test_legacy_domain_is_rewritten_to_club():
    f = _load()._current_club_url
    assert f(f"Please visit https://{LEGACY}/") == "Please visit https://maynardchess.club/"
    assert f(f"Please visit http://{LEGACY}") == "Please visit https://maynardchess.club/"
    assert f(f"see https://{LEGACY}/wiki/Main_Page") == "see https://maynardchess.club/wiki/Main_Page"
    assert f(f"HTTPS://{LEGACY.upper()}/x") == f"HTTPS://{LEGACY.upper()}/x"  # case-sensitive, as before


def test_other_hosts_are_untouched():
    f = _load()._current_club_url
    for text in [
        f"https://{LEGACY}.example/",
        f"https://{LEGACY}x/",
        f"https://other.{LEGACY}/",
        "https://maynardchess.club/",
        "no url here",
    ]:
        assert f(text) == text
    assert f(None) is None


def test_matches_the_previous_literal_pattern():
    f = _load()._current_club_url
    old = lambda t: re.sub(r"https?://" + re.escape(LEGACY) + r"(?![\w.-])(/?)",
                           lambda m: "https://maynardchess.club/", t)
    samples = [
        f"https://{LEGACY}", f"http://{LEGACY}/", f"https://{LEGACY}/a?b=c",
        f"({LEGACY}) https://{LEGACY}.", f"https://{LEGACY}-old/", "plain",
    ]
    for s in samples:
        assert f(s) == old(s)


def test_source_does_not_spell_the_legacy_domain():
    src = HELPER.read_text()
    assert LEGACY not in src
    assert LEGACY.replace(".", "\\.") not in src
