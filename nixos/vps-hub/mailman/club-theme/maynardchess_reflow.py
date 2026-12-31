"""Remember format=flowed metadata separately from HyperKitty's stored messages."""
import hashlib
import logging
import os
import tempfile
from email import message_from_binary_file
from email.message import EmailMessage
from email.policy import default
from pathlib import Path

logger = logging.getLogger(__name__)
MODES = {"flowed", "flowed-delsp"}


def plain_parts(message):
    if message.is_attachment() or message.get_content_type() == "message/rfc822":
        return
    if message.is_multipart():
        for part in message.get_payload():
            yield from plain_parts(part)
    elif message.get_content_type() == "text/plain":
        yield message


def message_format(message):
    parts = list(plain_parts(message))
    if not parts:
        return ""
    modes = set()
    for part in parts:
        fmt = str(part.get_param("format", "") or "").lower()
        if fmt != "flowed":
            return ""
        delsp = str(part.get_param("delsp", "") or "").lower()
        modes.add("flowed-delsp" if delsp == "yes" else "flowed")
    return modes.pop() if len(modes) == 1 else ""


def metadata_dir():
    from django.conf import settings
    return Path(getattr(settings, "MC_REFLOW_METADATA_DIR", "/var/lib/mailman-web/reflow-metadata"))


def metadata_path(list_name, message_id):
    key = hashlib.sha256((str(list_name) + "\0" + str(message_id)).encode("utf-8")).hexdigest()
    return metadata_dir() / key


def save_format(list_name, message_id, mode):
    if mode not in MODES:
        return
    path = metadata_path(list_name, message_id)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=".reflow-", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="ascii") as stream:
            stream.write(mode)
        try:
            # Duplicate archive requests must not replace the original metadata.
            os.link(temporary, path)
        except FileExistsError:
            pass
    finally:
        os.unlink(temporary)


def read_format(email):
    try:
        message_id = getattr(email, "message_id", None)
        if not message_id:
            return ""
        mode = metadata_path(email.mailinglist.name, message_id).read_text(encoding="ascii").strip()
        return mode if mode in MODES else ""
    except FileNotFoundError:
        return ""
    except Exception:
        logger.warning("Could not read forum message reflow metadata", exc_info=True)
        return ""


class ReflowMetadataMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)
        if request.method != "POST" or response.status_code != 200:
            return response
        match = getattr(request, "resolver_match", None)
        if match is None or match.url_name != "hk_mailman_archive":
            return response
        # Only the authenticated HyperKitty archiver returns success here.
        try:
            upload = request.FILES["message"]
            position = upload.tell()
            try:
                upload.seek(0)
                message = message_from_binary_file(upload, _class=EmailMessage, policy=default)
            finally:
                upload.seek(position)
            mode = message_format(message)
            if mode:
                from hyperkitty.lib.utils import get_message_id
                save_format(request.POST["mlist"], get_message_id(message), mode)
        except Exception:
            logger.warning("Could not save forum message reflow metadata", exc_info=True)
        return response


def register_library():
    from django import template
    register = template.Library()
    register.filter("mc_reflow_format", read_format)
    return register


try:
    import django  # noqa: F401
except ImportError:
    # Pure metadata functions can also be tested without Django.
    pass
else:
    register = register_library()
