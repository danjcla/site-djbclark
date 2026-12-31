"""Tests for HyperKitty attachment rendering helpers and response middleware."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from types import SimpleNamespace

import pytest

MODULE_PATH = (
    Path(__file__).resolve().parents[1]
    / "nixos/vps-hub/mailman/club-theme/maynardchess_attachments.py"
)


def _load_module():
    # Allow running tests without Django installed by providing a minimal stub.
    import sys
    import types

    if "django" not in sys.modules:
        django_mod = types.ModuleType("django")
        tpl_mod = types.ModuleType("django.template")

        class _Library:
            def filter(self, name=None):
                def _dec(fn):
                    return fn
                return _dec

        tpl_mod.Library = _Library
        django_mod.template = tpl_mod
        sys.modules["django"] = django_mod
        sys.modules["django.template"] = tpl_mod

    spec = importlib.util.spec_from_file_location("maynardchess_attachments", MODULE_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


att = _load_module()


class _FakeResponse(dict):
    def __init__(self, status_code=200, headers=None):
        super().__init__()
        self.status_code = status_code
        self._keys = {}
        for k, v in (headers or {}).items():
            self[k] = v

    def __setitem__(self, k, v):
        lk = k.lower()
        if lk in self._keys:
            super().__delitem__(self._keys[lk])
        self._keys[lk] = k
        super().__setitem__(k, v)

    def __getitem__(self, k):
        return super().__getitem__(self._keys[k.lower()])

    def __delitem__(self, k):
        lk = k.lower()
        real = self._keys.pop(lk)
        super().__delitem__(real)

    def get(self, k, default=None):
        lk = k.lower()
        if lk not in self._keys:
            return default
        return super().__getitem__(self._keys[lk])

    def __contains__(self, k):
        return k.lower() in self._keys


def _make_request(filename="logo.png", url_name="hk_message_attachment", query=None, path=None):
    return SimpleNamespace(
        resolver_match=SimpleNamespace(url_name=url_name, kwargs={"filename": filename})
        if url_name
        else None,
        path_info=path or f"/archives/list/maynard-chess@maynardchess.club/message/ABC/attachment/1/{filename}",
        GET=query or {},
    )


@pytest.mark.parametrize(
    "raw_ct,filename,expected_image,expected_inline",
    [
        ("image/png", "maynard-chess-logo.png", True, True),
        ("image/jpeg", "maynard-chess-flyer-2026-12.jpg", True, True),
        ("image/jpg", "photo.jpg", True, True),
        ("image/gif", "anim.gif", True, True),
        ("image/webp", "board.webp", True, True),
        ("image/svg+xml", "diagram.svg", True, True),
        ("text/html", "attachment.html", False, True),
        ("TEXT/HTML; charset=UTF-8", "attachment.html", False, True),
        ("application/pdf", "flyer.pdf", False, True),
        ("text/plain", "notes.txt", False, True),
        ("application/octet-stream", "mislabelled.png", True, True),
        ("application/octet-stream", "mislabelled.pdf", False, True),
        ("", "game.pgn", False, True),
        ("application/zip", "games.zip", False, False),
        ("application/octet-stream", "archive.bin", False, False),
    ],
)
def test_classification(raw_ct, filename, expected_image, expected_inline):
    assert att.is_inline_image(raw_ct, filename) is expected_image
    assert att.is_browser_inline(raw_ct, filename) is expected_inline


def test_middleware_fixes_hyperkitty_utf8_content_encoding_and_sandboxes_html():
    resp = _FakeResponse(
        200,
        {
            "Content-Type": "text/html",
            "Content-Encoding": "utf-8",
            "Content-Disposition": "attachment; filename*=UTF-8''attachment.html",
        },
    )
    mw = att.AttachmentResponseMiddleware(lambda _req: resp)
    out = mw(_make_request("attachment.html"))

    assert "Content-Encoding" not in out
    assert out["Content-Type"] == "text/html; charset=utf-8"
    assert out["Content-Disposition"].startswith('inline; filename="attachment.html";')
    assert "sandbox" in out["Content-Security-Policy"]
    assert "default-src 'none'" in out["Content-Security-Policy"]
    assert "allow-scripts" not in out["Content-Security-Policy"]
    assert "allow-same-origin" not in out["Content-Security-Policy"]
    assert out["X-Content-Type-Options"] == "nosniff"
    assert out["X-Frame-Options"] == "DENY"
    assert out["Cross-Origin-Resource-Policy"] == "same-site"


def test_middleware_preserves_real_gzip_content_encoding():
    resp = _FakeResponse(200, {"Content-Type": "text/plain", "Content-Encoding": "gzip"})
    mw = att.AttachmentResponseMiddleware(lambda _req: resp)
    out = mw(_make_request("notes.txt"))
    assert out["Content-Encoding"] == "gzip"
    assert out["Content-Type"] == "text/plain"


def test_middleware_svg_sandboxed_and_inline():
    resp = _FakeResponse(200, {"Content-Type": "image/svg+xml"})
    mw = att.AttachmentResponseMiddleware(lambda _req: resp)
    out = mw(_make_request("board.svg"))
    assert out["Content-Disposition"].startswith("inline;")
    assert out["Content-Security-Policy"] == "sandbox; default-src 'none'; img-src data:; style-src 'unsafe-inline'"
    assert out["X-Content-Type-Options"] == "nosniff"


def test_middleware_pdf_inline_and_download_override():
    resp = _FakeResponse(200, {"Content-Type": "application/pdf"})
    mw = att.AttachmentResponseMiddleware(lambda _req: resp)
    out = mw(_make_request("flyer.pdf"))
    assert out["Content-Disposition"].startswith("inline;")
    assert "object-src 'self'" in out["Content-Security-Policy"]
    assert out["X-Content-Type-Options"] == "nosniff"

    resp_dl = _FakeResponse(200, {"Content-Type": "application/pdf"})
    out_dl = att.AttachmentResponseMiddleware(lambda _req: resp_dl)(
        _make_request("flyer.pdf", query={"download": "1"})
    )
    assert out_dl["Content-Disposition"].startswith("attachment;")


def test_middleware_binary_stays_attachment_and_handles_unicode_filename():
    weird_name = 'résumé "2026"\r\n♔.zip'
    resp = _FakeResponse(200, {"Content-Type": "application/zip"})
    mw = att.AttachmentResponseMiddleware(lambda _req: resp)
    out = mw(_make_request(weird_name))
    cd = out["Content-Disposition"]
    assert cd.startswith("attachment;")
    assert "\r" not in cd and "\n" not in cd
    assert "filename*=UTF-8''" in cd
    assert out["X-Content-Type-Options"] == "nosniff"


def test_middleware_ignores_non_attachment_views():
    resp = _FakeResponse(200, {"Content-Type": "text/html"})
    mw = att.AttachmentResponseMiddleware(lambda _req: resp)
    out = mw(_make_request("index", url_name="hk_thread", path="/archives/list/foo/thread/123/"))
    assert "Content-Security-Policy" not in out
    assert "Content-Disposition" not in out


def test_icons_for_non_images():
    assert att.icon_info("application/pdf", "a.pdf") == ("fa-file-pdf-o", "PDF")
    assert att.icon_info("text/html", "attachment.html") == ("fa-file-code-o", "HTML")
    assert att.icon_info("text/plain", "notes.txt") == ("fa-file-text-o", "TXT")
    assert att.icon_info("application/zip", "games.zip") == ("fa-file-archive-o", "ZIP")
    assert att.icon_info("application/octet-stream", "weird.xyz") == ("fa-file-o", "XYZ")
