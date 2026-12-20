import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "HimayatiWebhookPolicy.c"
HEADER = ROOT / "HimayatiWebhookPolicy.h"

NONE = 0
DISCORD = 1
SLACK = 2
TELEGRAM = 3


class WebhookPolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        for required in (SOURCE, HEADER):
            if not required.is_file():
                raise AssertionError(f"Required source file is missing: {required.name}")

        compiler = os.environ.get("CC") or shutil.which("cc") or shutil.which("clang") or shutil.which("gcc")
        if not compiler:
            raise unittest.SkipTest("A C compiler (cc, clang, or gcc) is required")

        cls.temp_dir = tempfile.TemporaryDirectory(prefix="himayati-webhook-")
        cls.library_path = Path(cls.temp_dir.name) / "libhimayati_webhook.so"
        command = [
            compiler, "-std=c11", "-Wall", "-Wextra", "-Werror", "-pedantic",
            "-fPIC", "-shared", str(SOURCE), "-o", str(cls.library_path),
        ]
        completed = subprocess.run(command, text=True, capture_output=True, check=False)
        if completed.returncode != 0:
            raise AssertionError("Webhook policy compilation failed:\n" + completed.stdout + completed.stderr)

        import ctypes
        cls.ctypes = ctypes
        cls.library = ctypes.CDLL(str(cls.library_path))
        cls.library.HGWebhookPolicyClassify.argtypes = [
            ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p
        ]
        cls.library.HGWebhookPolicyClassify.restype = ctypes.c_int
        cls.library.HGWebhookClassName.argtypes = [ctypes.c_int]
        cls.library.HGWebhookClassName.restype = ctypes.c_char_p

    @classmethod
    def tearDownClass(cls):
        if hasattr(cls, "temp_dir"):
            cls.temp_dir.cleanup()

    def classify(self, host, method, path):
        encode = lambda value: value.encode("ascii") if isinstance(value, str) else value
        return self.library.HGWebhookPolicyClassify(
            encode(host), encode(method), encode(path)
        )

    def test_discord_execute_webhook_is_detected(self):
        self.assertEqual(
            self.classify(
                "discord.com", "POST",
                "/api/webhooks/123456789012345678/HIMAYATI_FAKE_DISCORD_TOKEN_000000000"
            ),
            DISCORD
        )

    def test_legacy_discord_host_is_detected(self):
        self.assertEqual(
            self.classify(
                "discordapp.com", "POST",
                "/api/webhooks/123456789012345678/HIMAYATI_FAKE_DISCORD_TOKEN_000000000"
            ),
            DISCORD
        )

    def test_discord_host_case_and_trailing_dot_are_normalized(self):
        self.assertEqual(
            self.classify(
                "DISCORD.COM.", "POST",
                "/api/webhooks/123456789012345678/HIMAYATI_FAKE_DISCORD_TOKEN_000000000"
            ),
            DISCORD
        )

    def test_discord_requires_post_or_patch(self):
        self.assertEqual(
            self.classify(
                "discord.com", "GET",
                "/api/webhooks/123456789012345678/HIMAYATI_FAKE_DISCORD_TOKEN_000000000"
            ),
            NONE
        )

    def test_discord_ordinary_api_path_is_not_a_webhook(self):
        self.assertEqual(self.classify("discord.com", "POST", "/api/users/@me"), NONE)

    def test_discord_requires_snowflake_shape(self):
        self.assertEqual(
            self.classify("discord.com", "POST", "/api/webhooks/1234/THIS_TOKEN_IS_LONG_ENOUGH_000"),
            NONE
        )

    def test_discord_requires_nontrivial_token_segment(self):
        self.assertEqual(
            self.classify("discord.com", "POST", "/api/webhooks/123456789012345678/short"),
            NONE
        )

    def test_slack_incoming_webhook_is_detected(self):
        self.assertEqual(
            self.classify(
                "hooks.slack.com", "POST",
                "/services/T12345678/B12345678/HIMAYATI_FAKE_SLACK_TOKEN_000000000"
            ),
            SLACK
        )

    def test_slack_requires_expected_host(self):
        self.assertEqual(
            self.classify(
                "slack.com", "POST",
                "/services/T12345678/B12345678/HIMAYATI_FAKE_SLACK_TOKEN_000000000"
            ),
            NONE
        )

    def test_slack_requires_post(self):
        self.assertEqual(
            self.classify(
                "hooks.slack.com", "GET",
                "/services/T12345678/B12345678/HIMAYATI_FAKE_SLACK_TOKEN_000000000"
            ),
            NONE
        )

    def test_slack_path_with_missing_segment_is_not_detected(self):
        self.assertEqual(
            self.classify("hooks.slack.com", "POST", "/services/T12345678/B12345678"),
            NONE
        )

    def test_telegram_bot_send_message_is_detected(self):
        self.assertEqual(
            self.classify(
                "api.telegram.org", "POST",
                "/bot123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijk/sendMessage"
            ),
            TELEGRAM
        )

    def test_telegram_bot_send_photo_get_is_detected(self):
        self.assertEqual(
            self.classify(
                "api.telegram.org", "GET",
                "/bot123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijk/sendPhoto"
            ),
            TELEGRAM
        )

    def test_telegram_get_updates_is_not_treated_as_exfiltration(self):
        self.assertEqual(
            self.classify(
                "api.telegram.org", "POST",
                "/bot123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijk/getUpdates"
            ),
            NONE
        )

    def test_telegram_token_must_have_expected_shape(self):
        self.assertEqual(
            self.classify("api.telegram.org", "POST", "/bot123:short/sendMessage"),
            NONE
        )

    def test_unrelated_host_does_not_match_provider_path(self):
        self.assertEqual(
            self.classify(
                "collector.example", "POST",
                "/api/webhooks/123456789012345678/HIMAYATI_FAKE_DISCORD_TOKEN_000000000"
            ),
            NONE
        )

    def test_query_or_fragment_is_rejected_from_path_input(self):
        self.assertEqual(
            self.classify(
                "discord.com", "POST",
                "/api/webhooks/123456789012345678/HIMAYATI_FAKE_DISCORD_TOKEN_000000000?x=1"
            ),
            NONE
        )
        self.assertEqual(
            self.classify(
                "discord.com", "POST",
                "/api/webhooks/123456789012345678/HIMAYATI_FAKE_DISCORD_TOKEN_000000000#frag"
            ),
            NONE
        )

    def test_null_or_missing_input_returns_none(self):
        self.assertEqual(self.classify(None, "POST", "/api/webhooks/123456789012345678/token"), NONE)
        self.assertEqual(self.classify("discord.com", None, "/api/webhooks/123456789012345678/token"), NONE)
        self.assertEqual(self.classify("discord.com", "POST", None), NONE)

    def test_long_path_is_rejected(self):
        self.assertEqual(self.classify("discord.com", "POST", "/" + "a" * 2048), NONE)

    def test_class_names_are_stable(self):
        self.assertEqual(self.library.HGWebhookClassName(DISCORD), b"discord")
        self.assertEqual(self.library.HGWebhookClassName(SLACK), b"slack")
        self.assertEqual(self.library.HGWebhookClassName(TELEGRAM), b"telegram-bot-api")


if __name__ == "__main__":
    unittest.main()
