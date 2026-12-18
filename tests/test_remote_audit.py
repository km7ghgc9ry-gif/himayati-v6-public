import importlib.util
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
MODULE_PATH = ROOT / "tools" / "audit_lua_chain.py"
SPEC = importlib.util.spec_from_file_location("audit_lua_chain", MODULE_PATH)
AUDIT = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(AUDIT)


class RemoteAuditTests(unittest.TestCase):
    def test_extracts_literal_httpget_url_from_nested_loader(self):
        source = 'loadstring(game:HttpGet("https://example.invalid/loader.lua"))()'
        self.assertEqual(
            AUDIT.extract_remote_urls(source),
            ["https://example.invalid/loader.lua"],
        )

    def test_does_not_fetch_without_explicit_opt_in(self):
        source = 'loadstring(game:HttpGet("https://example.invalid/loader.lua"))()'
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "sample.lua"
            output = Path(temp) / "audit"
            root.write_text(source, encoding="utf-8")
            called = []

            def forbidden_fetch(*_args):
                called.append(True)
                raise AssertionError("fetch must not run without opt-in")

            messages = []
            status = AUDIT.run_audit(
                root, output, follow_remote=False, fetcher=forbidden_fetch, emit=messages.append
            )
            self.assertEqual(status, 1)
            self.assertEqual(called, [])
            self.assertTrue(any("UNRESOLVED_REMOTE_PAYLOAD" in line for line in messages))
            self.assertTrue((output / "audit-manifest.json").exists())

    def test_follows_multiple_remote_stages_as_text_only(self):
        root_source = 'loadstring(game:HttpGet("https://example.invalid/first.lua"))()'
        responses = {
            "https://example.invalid/first.lua": (
                'loadstring(game:HttpGet("https://cdn.example.invalid/second.lua"))()',
                "https://example.invalid/first.lua",
            ),
            "https://cdn.example.invalid/second.lua": (
                'local harmless = "text only"',
                "https://cdn.example.invalid/second.lua",
            ),
        }
        calls = []

        def fake_fetch(url, _max_bytes, _timeout):
            calls.append(url)
            return responses[url]

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "sample.lua"
            output = Path(temp) / "audit"
            root.write_text(root_source, encoding="utf-8")
            messages = []
            status = AUDIT.run_audit(
                root, output, follow_remote=True, fetcher=fake_fetch, emit=messages.append
            )
            self.assertEqual(status, 1)
            self.assertEqual(len(calls), 2)
            manifest = (output / "audit-manifest.json").read_text(encoding="utf-8")
            self.assertIn("downloaded-not-executed", manifest)
            self.assertIn("remote-static-text", manifest)
            self.assertIn("REVIEW_REQUIRED", manifest)
            self.assertTrue(any("No Lua code was executed" in line for line in messages))

    def test_refuses_plain_http(self):
        with self.assertRaisesRegex(ValueError, "only HTTPS"):
            AUDIT._validated_target("http://example.com/script.lua")

    def test_refuses_query_string_to_avoid_embedded_tokens(self):
        with self.assertRaisesRegex(ValueError, "query strings are refused"):
            AUDIT._validated_target("https://example.com/script.lua?token=secret")

    def test_refuses_private_dns_results(self):
        fake_record = (0, 0, 6, "", ("127.0.0.1", 443))
        with mock.patch.object(AUDIT.socket, "getaddrinfo", return_value=[fake_record]):
            with self.assertRaisesRegex(ValueError, "non-public"):
                AUDIT._validated_target("https://example.com/script.lua")


if __name__ == "__main__":
    unittest.main()
