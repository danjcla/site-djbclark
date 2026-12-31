"""Attachment rendering helpers and response middleware for Maynard Chess HyperKitty.

Keeps HyperKitty's stored messages and database untouched while:
- Rendering image attachments (png, jpeg, gif, webp, svg via <img>) inline in messages.
- Showing thumbnails for images and icons for non-image attachments in lists.
- Serving browser-renderable attachments inline with strict sandbox CSP headers so
  member-supplied HTML/SVG cannot execute scripts or access the forum/mail origin.
- Fixing upstream HyperKitty's invalid 'Content-Encoding: utf-8' header by moving
  charset values into Content-Type so browsers can render inline text/HTML.
"""

from __future__ import annotations

import os
import re
import urllib.parse

from django import template

register = template.Library()

INLINE_IMAGE_TYPES = frozenset({
    "image/png",
    "image/jpeg",
    "image/gif",
    "image/webp",
    "image/svg+xml",
})

BROWSER_INLINE_TYPES = INLINE_IMAGE_TYPES | frozenset({
    "image/bmp",
    "image/avif",
    "image/x-icon",
    "image/vnd.microsoft.icon",
    "application/pdf",
    "text/html",
    "text/plain",
    "application/json",
    "text/xml",
    "application/xml",
    "audio/mpeg",
    "audio/ogg",
    "audio/wav",
    "audio/webm",
    "video/mp4",
    "video/webm",
    "video/ogg",
})

# Member-supplied active/markup document types: strict opaque-origin sandbox CSP.
SANDBOXED_DOCUMENT_TYPES = frozenset({
    "text/html",
    "application/xhtml+xml",
    "image/svg+xml",
    "text/xml",
    "application/xml",
})

# Valid HTTP Content-Encoding compression tokens (RFC 9110).
# Anything else (like "utf-8" or "iso-8859-1") is a charset, not a content-coding.
VALID_CONTENT_ENCODINGS = frozenset({
    "gzip",
    "x-gzip",
    "deflate",
    "br",
    "zstd",
    "compress",
    "identity",
})

MIME_ALIASES = {
    "image/jpg": "image/jpeg",
    "image/pjpeg": "image/jpeg",
    "image/x-png": "image/png",
    "text/x-markdown": "text/plain",
    "text/markdown": "text/plain",
}

GENERIC_TYPES = frozenset({
    "",
    "application/octet-stream",
    "binary/octet-stream",
    "unknown/unknown",
    "application/unknown",
})

EXT_TO_MIME = {
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".gif": "image/gif",
    ".webp": "image/webp",
    ".svg": "image/svg+xml",
    ".bmp": "image/bmp",
    ".avif": "image/avif",
    ".ico": "image/x-icon",
    ".pdf": "application/pdf",
    ".html": "text/html",
    ".htm": "text/html",
    ".txt": "text/plain",
    ".log": "text/plain",
    ".md": "text/plain",
    ".pgn": "text/plain",
    ".json": "application/json",
    ".xml": "text/xml",
    ".mp3": "audio/mpeg",
    ".wav": "audio/wav",
    ".ogg": "audio/ogg",
    ".mp4": "video/mp4",
    ".webm": "video/webm",
}

TEXT_CHARSET_TYPES = frozenset({
    "text/html",
    "text/plain",
    "text/xml",
    "text/csv",
    "text/css",
    "application/json",
    "application/xml",
    "application/xhtml+xml",
    "image/svg+xml",
})

ATTACHMENT_PATH_RE = re.compile(r"/attachment/\d+/")
CHARSET_TOKEN_RE = re.compile(r"^[A-Za-z0-9._-]+$")


def normalize_content_type(raw_type: str | None, filename: str | None = "") -> tuple[str, str]:
    """Return (effective_mime, original_params) for an attachment."""
    raw = (raw_type or "").strip()
    if ";" in raw:
        mime_part, params_part = raw.split(";", 1)
        params = params_part.strip()
    else:
        mime_part, params = raw, ""
    mime = mime_part.strip().lower()
    mime = MIME_ALIASES.get(mime, mime)

    if mime in GENERIC_TYPES and filename:
        ext = os.path.splitext(filename.strip())[1].lower()
        guessed = EXT_TO_MIME.get(ext)
        if guessed:
            mime = guessed
            params = ""

    if not mime:
        mime = "application/octet-stream"
    return mime, params


def is_inline_image(content_type: str | None, filename: str | None = "") -> bool:
    mime, _ = normalize_content_type(content_type, filename)
    return mime in INLINE_IMAGE_TYPES


def is_browser_inline(content_type: str | None, filename: str | None = "") -> bool:
    mime, _ = normalize_content_type(content_type, filename)
    return mime in BROWSER_INLINE_TYPES


def icon_info(content_type: str | None, filename: str | None = "") -> tuple[str, str]:
    """Return (fa_icon_class, short_badge) for a non-image attachment."""
    mime, _ = normalize_content_type(content_type, filename)
    ext = os.path.splitext((filename or "").strip())[1].lstrip(".").upper()
    clean_ext = re.sub(r"[^A-Z0-9]", "", ext)[:4]

    if mime == "application/pdf":
        return ("fa-file-pdf-o", "PDF")
    if mime in ("text/html", "application/xhtml+xml"):
        return ("fa-file-code-o", "HTML")
    if mime in ("text/xml", "application/xml"):
        return ("fa-file-code-o", "XML")
    if mime == "application/json":
        return ("fa-file-code-o", "JSON")
    if mime.startswith("text/"):
        return ("fa-file-text-o", clean_ext or "TXT")
    if mime.startswith("audio/"):
        return ("fa-file-audio-o", clean_ext or "AUDIO")
    if mime.startswith("video/"):
        return ("fa-file-video-o", clean_ext or "VIDEO")
    if mime in (
        "application/zip",
        "application/x-zip-compressed",
        "application/gzip",
        "application/x-gzip",
        "application/x-tar",
        "application/x-7z-compressed",
        "application/vnd.rar",
    ) or clean_ext in ("ZIP", "GZ", "TAR", "TGZ", "7Z", "RAR"):
        return ("fa-file-archive-o", clean_ext or "ZIP")
    if "word" in mime or "opendocument.text" in mime or clean_ext in ("DOC", "DOCX", "ODT", "RTF"):
        return ("fa-file-word-o", clean_ext or "DOC")
    if "excel" in mime or "spreadsheet" in mime or clean_ext in ("XLS", "XLSX", "ODS", "CSV"):
        return ("fa-file-excel-o", clean_ext or "XLS")
    if "powerpoint" in mime or "presentation" in mime or clean_ext in ("PPT", "PPTX", "ODP"):
        return ("fa-file-powerpoint-o", clean_ext or "PPT")
    return ("fa-file-o", clean_ext or "FILE")


def csp_for_mime(mime: str) -> str:
    """Return the Content-Security-Policy header for an attachment response."""
    if mime in SANDBOXED_DOCUMENT_TYPES:
        # Unique opaque origin, no scripts, no forms, no popups, no network fetches.
        # Allows inline CSS and data: images so HTML emails and SVGs render cleanly.
        return "sandbox; default-src 'none'; img-src data:; style-src 'unsafe-inline'"
    if mime == "application/pdf":
        # Chromium's built-in PDF viewer requires object-src 'self' and does not run
        # inside a CSP sandbox directive; nosniff + X-Frame-Options: DENY protect the origin.
        return "default-src 'none'; object-src 'self'; style-src 'unsafe-inline'"
    if mime in BROWSER_INLINE_TYPES:
        return "sandbox; default-src 'none'; img-src 'self' data:; media-src 'self'; style-src 'unsafe-inline'"
    return "sandbox; default-src 'none'"


def format_content_disposition(disposition: str, filename: str) -> str:
    """Build a safe RFC 6266 / RFC 5987 Content-Disposition header."""
    name = (filename or "attachment").replace("\r", "").replace("\n", "")
    # ASCII fallback: printable ASCII without quotes or backslashes.
    ascii_name = re.sub(r'[^\x20-\x7e]|[\\"/]', "_", name).strip() or "attachment"
    utf8_quoted = urllib.parse.quote(name.encode("utf-8"), safe="")
    return f"{disposition}; filename=\"{ascii_name}\"; filename*=UTF-8''{utf8_quoted}"


# ---- Django template filters ----

@register.filter(name="mc_att_is_image")
def mc_att_is_image(attachment) -> bool:
    return is_inline_image(getattr(attachment, "content_type", ""), getattr(attachment, "name", ""))


@register.filter(name="mc_att_is_inline")
def mc_att_is_inline(attachment) -> bool:
    return is_browser_inline(getattr(attachment, "content_type", ""), getattr(attachment, "name", ""))


@register.filter(name="mc_att_icon_class")
def mc_att_icon_class(attachment) -> str:
    return icon_info(getattr(attachment, "content_type", ""), getattr(attachment, "name", ""))[0]


@register.filter(name="mc_att_badge")
def mc_att_badge(attachment) -> str:
    return icon_info(getattr(attachment, "content_type", ""), getattr(attachment, "name", ""))[1]


@register.filter(name="mc_inline_images")
def mc_inline_images(email):
    """Return image attachments on an Email in display order."""
    attachments = getattr(email, "attachments", None)
    if attachments is None:
        return []
    return [att for att in attachments.all() if mc_att_is_image(att)]


# ---- Django middleware ----

class AttachmentResponseMiddleware:
    """Serve browser-renderable HyperKitty attachments inline with strict security headers."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)
        if response.status_code != 200:
            return response

        match = getattr(request, "resolver_match", None)
        is_att_view = bool(match and match.url_name == "hk_message_attachment")
        if not is_att_view and not ATTACHMENT_PATH_RE.search(getattr(request, "path_info", "") or ""):
            return response

        filename = ""
        if match and isinstance(match.kwargs, dict):
            filename = str(match.kwargs.get("filename") or "")
        if not filename:
            filename = urllib.parse.unquote((getattr(request, "path_info", "") or "").rsplit("/", 1)[-1])

        # Fix HyperKitty 1.3.x bug: att.encoding (a charset like "utf-8") is mistakenly
        # placed in Content-Encoding, which causes browsers to fail inline decoding.
        recovered_charset = ""
        raw_encoding = response.get("Content-Encoding")
        if raw_encoding:
            enc_val = raw_encoding.strip()
            if enc_val.lower() not in VALID_CONTENT_ENCODINGS:
                del response["Content-Encoding"]
                if CHARSET_TOKEN_RE.match(enc_val):
                    recovered_charset = enc_val

        effective_mime, params = normalize_content_type(response.get("Content-Type", ""), filename)

        if effective_mime in TEXT_CHARSET_TYPES:
            if "charset=" in params.lower():
                response["Content-Type"] = f"{effective_mime}; {params}"
            elif recovered_charset:
                response["Content-Type"] = f"{effective_mime}; charset={recovered_charset}"
            else:
                response["Content-Type"] = effective_mime
        else:
            response["Content-Type"] = effective_mime

        force_download = request.GET.get("download") == "1"
        if not force_download and effective_mime in BROWSER_INLINE_TYPES:
            disposition = "inline"
        else:
            disposition = "attachment"

        response["Content-Disposition"] = format_content_disposition(disposition, filename)
        response["X-Content-Type-Options"] = "nosniff"
        response["X-Frame-Options"] = "DENY"
        response["Referrer-Policy"] = "no-referrer"
        response["Cross-Origin-Resource-Policy"] = "same-site"
        response["Content-Security-Policy"] = csp_for_mime(effective_mime)
        return response
