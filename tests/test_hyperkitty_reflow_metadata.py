import importlib.util
import tempfile
import types
import unittest
from email import message_from_bytes, policy
from email.message import EmailMessage
from pathlib import Path
from unittest.mock import patch

MODULE = Path(__file__).resolve().parents[1] / "nixos/vps-hub/mailman/club-theme/maynardchess_reflow.py"
spec = importlib.util.spec_from_file_location("maynardchess_reflow", MODULE)
reflow = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reflow)


def plain(content_type):
    return message_from_bytes(
        ("Content-Type: " + content_type + "\nMessage-ID: <test@example.org>\n\nHello \nworld\n").encode(),
        policy=policy.default,
    )


class ReflowMetadataTest(unittest.TestCase):
    def test_detects_flowed_parameters(self):
        self.assertEqual(reflow.message_format(plain("text/plain; charset=utf-8")), "")
        self.assertEqual(reflow.message_format(plain('text/plain; format="flowed"')), "flowed")
        self.assertEqual(reflow.message_format(plain("text/plain; format=flowed; delsp=yes")), "flowed-delsp")
        self.assertEqual(reflow.message_format(plain("text/plain; format=fixed")), "")

    def test_uses_body_parts_not_attachments(self):
        msg = EmailMessage()
        msg.set_content("Hello\n")
        msg.add_attachment("Hello \nworld", subtype="plain", filename="note.txt")
        msg.get_payload()[1].set_param("format", "flowed", header="Content-Type")
        self.assertEqual(reflow.message_format(msg), "")

        flowed = EmailMessage()
        flowed.set_content("Hello \nworld")
        flowed.set_param("format", "flowed", header="Content-Type")
        flowed.add_alternative("<p>Hello world</p>", subtype="html")
        self.assertEqual(reflow.message_format(flowed), "flowed")

    def test_stores_separate_metadata_without_overwriting(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp) / "metadata"
            with patch.object(reflow, "metadata_dir", return_value=directory):
                reflow.save_format("list", "one", "")
                self.assertFalse(directory.exists())
                reflow.save_format("list", "one", "flowed")
                reflow.save_format("list", "one", "flowed-delsp")
                email = types.SimpleNamespace(message_id="one", mailinglist=types.SimpleNamespace(name="list"))
                self.assertEqual(reflow.read_format(email), "flowed")
                email.message_id = "missing"
                self.assertEqual(reflow.read_format(email), "")
                self.assertEqual(reflow.read_format({"content": "temporary"}), "")
                self.assertEqual(reflow.metadata_path("list", "../../outside").parent, directory)
                self.assertNotEqual(
                    reflow.metadata_path("list", "one"),
                    reflow.metadata_path("other", "one"),
                )


if __name__ == "__main__":
    unittest.main()
