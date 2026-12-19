import ctypes
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "HimayatiHostPolicy.c"
HEADER = ROOT / "HimayatiHostPolicy.h"

INVALID = 0
UNTRUSTED = 1
ROBLOX_EXACT = 2
CHALLENGE_VENDOR_EXACT = 3


class HostPolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not SOURCE.is_file() or not HEADER.is_file():
            raise AssertionError("Host policy source files are missing")

        compiler = os.environ.get("CC") or shutil.which("cc") or shutil.which("clang") or shutil.which("gcc")
        if not compiler:
            raise unittest.SkipTest("A C compiler (cc, clang, or gcc) is required for host policy tests")

        cls.temp_dir = tempfile.TemporaryDirectory(prefix="himayati-host-policy-")
        cls.library_path = Path(cls.temp_dir.name) / "libhimayati_host_policy.so"
        command = [
            compiler,
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-pedantic",
            "-fPIC",
            "-shared",
            str(SOURCE),
            "-o",
            str(cls.library_path),
        ]
        completed = subprocess.run(command, text=True, capture_output=True, check=False)
        if completed.returncode != 0:
            raise AssertionError(
                "Host policy compilation failed:\n"
                + completed.stdout
                + completed.stderr
            )

        cls.library = ctypes.CDLL(str(cls.library_path))
        cls.library.HGHostClassify.argtypes = [ctypes.c_char_p]
        cls.library.HGHostClassify.restype = ctypes.c_int
        cls.library.HGHostClassName.argtypes = [ctypes.c_int]
        cls.library.HGHostClassName.restype = ctypes.c_char_p

    @classmethod
    def tearDownClass(cls):
        if hasattr(cls, "temp_dir"):
            cls.temp_dir.cleanup()

    def classify(self, hostname):
        if hostname is None:
            value = None
        elif isinstance(hostname, str):
            value = hostname.encode("utf-8")
        else:
            value = hostname
        return self.library.HGHostClassify(value)

    def test_all_documented_roblox_hosts_are_exactly_recognized(self):
        hosts = [
            "www.roblox.com",
            "api.roblox.com",
            "clientsettings.api.roblox.com",
            "versioncompatibility.api.roblox.com",
            "chat.roblox.com",
            "chatsite.roblox.com",
            "assetgame.roblox.com",
            "setup.roblox.com",
            "setup.rbxcdn.com",
            "js.rbxcdn.com",
            "static.rbxcdn.com",
            "captcha.roblox.com",
        ]
        for host in hosts:
            with self.subTest(host=host):
                self.assertEqual(self.classify(host), ROBLOX_EXACT)

    def test_required_arkose_hosts_are_separate_third_party_class(self):
        for host in ("cdn.arkoselabs.com", "roblox-api.arkoselabs.com"):
            with self.subTest(host=host):
                self.assertEqual(self.classify(host), CHALLENGE_VENDOR_EXACT)

    def test_arkose_vendor_is_not_classified_as_roblox_owned(self):
        result = self.classify("cdn.arkoselabs.com")
        self.assertNotEqual(result, ROBLOX_EXACT)
        self.assertEqual(result, CHALLENGE_VENDOR_EXACT)

    def test_case_insensitive_exact_match(self):
        self.assertEqual(self.classify("WWW.Roblox.COM"), ROBLOX_EXACT)

    def test_single_terminal_dot_is_normalized(self):
        self.assertEqual(self.classify("www.roblox.com."), ROBLOX_EXACT)

    def test_parent_roblox_root_is_not_implicitly_trusted(self):
        self.assertEqual(self.classify("roblox.com"), UNTRUSTED)

    def test_parent_rbxcdn_root_is_not_implicitly_trusted(self):
        self.assertEqual(self.classify("rbxcdn.com"), UNTRUSTED)

    def test_unlisted_subdomain_is_not_trusted(self):
        self.assertEqual(self.classify("telemetry.roblox.com"), UNTRUSTED)

    def test_nested_subdomain_is_not_trusted(self):
        self.assertEqual(self.classify("x.www.roblox.com"), UNTRUSTED)

    def test_suffix_attack_is_not_trusted(self):
        self.assertEqual(self.classify("www.roblox.com.attacker.example"), UNTRUSTED)

    def test_prefix_attack_is_not_trusted(self):
        self.assertEqual(self.classify("notwww.roblox.com"), UNTRUSTED)

    def test_unicode_hostname_is_invalid_not_trusted(self):
        self.assertEqual(self.classify("wｗw.roblox.com"), INVALID)

    def test_punycode_hostname_is_not_trusted_by_accident(self):
        self.assertEqual(self.classify("xn--w-7tay.roblox.com"), UNTRUSTED)

    def test_url_instead_of_hostname_is_invalid(self):
        self.assertEqual(self.classify("https://www.roblox.com/path"), INVALID)

    def test_port_suffix_is_invalid(self):
        self.assertEqual(self.classify("www.roblox.com:443"), INVALID)

    def test_whitespace_is_invalid(self):
        self.assertEqual(self.classify(" www.roblox.com"), INVALID)

    def test_empty_and_null_are_invalid(self):
        self.assertEqual(self.classify(""), INVALID)
        self.assertEqual(self.classify(None), INVALID)

    def test_multiple_terminal_dots_are_invalid(self):
        self.assertEqual(self.classify("www.roblox.com.."), INVALID)

    def test_empty_dns_label_is_invalid(self):
        self.assertEqual(self.classify("www..roblox.com"), INVALID)

    def test_leading_or_trailing_hyphen_in_label_is_invalid(self):
        self.assertEqual(self.classify("-www.roblox.com"), INVALID)
        self.assertEqual(self.classify("www-.roblox.com"), INVALID)

    def test_overlong_dns_label_is_invalid(self):
        host = ("a" * 64) + ".roblox.com"
        self.assertEqual(self.classify(host), INVALID)

    def test_ipv4_literal_is_untrusted_not_first_party(self):
        self.assertEqual(self.classify("192.0.2.10"), UNTRUSTED)

    def test_maximum_length_dns_name_is_valid_but_untrusted(self):
        host = ("a" * 63) + "." + ("b" * 63) + "." + ("c" * 63) + "." + ("d" * 61)
        self.assertEqual(len(host), 253)
        self.assertEqual(self.classify(host), UNTRUSTED)

    def test_maximum_length_absolute_dns_name_with_terminal_dot_is_valid(self):
        host = ("a" * 63) + "." + ("b" * 63) + "." + ("c" * 63) + "." + ("d" * 61) + "."
        self.assertEqual(len(host), 254)
        self.assertEqual(self.classify(host), UNTRUSTED)

    def test_overlong_total_dns_name_is_invalid(self):
        host = ("a" * 63) + "." + ("b" * 63) + "." + ("c" * 63) + "." + ("d" * 62)
        self.assertGreater(len(host), 253)
        self.assertEqual(self.classify(host), INVALID)

    def test_host_class_labels_are_stable(self):
        self.assertEqual(self.library.HGHostClassName(ROBLOX_EXACT), b"ROBLOX_DOCUMENTED_EXACT")
        self.assertEqual(self.library.HGHostClassName(CHALLENGE_VENDOR_EXACT), b"REQUIRED_CHALLENGE_VENDOR_EXACT")
        self.assertEqual(self.library.HGHostClassName(UNTRUSTED), b"UNTRUSTED")
        self.assertEqual(self.library.HGHostClassName(INVALID), b"INVALID")


if __name__ == "__main__":
    unittest.main()
