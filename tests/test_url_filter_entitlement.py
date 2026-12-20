import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tools" / "check_url_filter_entitlement.py"
SPEC = importlib.util.spec_from_file_location("check_url_filter_entitlement", SCRIPT)
MODULE = importlib.util.module_from_spec(SPEC)
assert SPEC is not None and SPEC.loader is not None
SPEC.loader.exec_module(MODULE)

KEY = MODULE.ENTITLEMENT_KEY
CAPABILITY = MODULE.REQUIRED_CAPABILITY


class URLFilterEntitlementTests(unittest.TestCase):
    def profile(self, capabilities):
        return {"Entitlements": {KEY: capabilities}}

    def test_exact_url_filter_capability_is_accepted(self):
        self.assertTrue(MODULE.has_url_filter_entitlement(self.profile([CAPABILITY])))

    def test_url_filter_among_other_network_extension_capabilities_is_accepted(self):
        self.assertTrue(
            MODULE.has_url_filter_entitlement(
                self.profile(["packet-tunnel-provider", "dns-settings", CAPABILITY])
            )
        )

    def test_missing_network_extension_entitlement_is_rejected(self):
        self.assertFalse(MODULE.has_url_filter_entitlement({"Entitlements": {}}))

    def test_other_network_extension_capability_is_not_enough(self):
        self.assertFalse(
            MODULE.has_url_filter_entitlement(
                self.profile(["packet-tunnel-provider", "content-filter-provider"])
            )
        )

    def test_similar_but_not_exact_capability_is_rejected(self):
        self.assertFalse(
            MODULE.has_url_filter_entitlement(
                self.profile(["url-filter-provider-extra"])
            )
        )

    def test_capability_value_must_be_a_list(self):
        self.assertFalse(MODULE.has_url_filter_entitlement(self.profile(CAPABILITY)))

    def test_entitlements_must_be_a_dictionary(self):
        self.assertFalse(MODULE.has_url_filter_entitlement({"Entitlements": []}))

    def test_null_or_non_dictionary_profile_is_rejected(self):
        self.assertFalse(MODULE.has_url_filter_entitlement(None))
        self.assertFalse(MODULE.has_url_filter_entitlement([]))

    def test_profile_with_missing_entitlements_is_rejected(self):
        self.assertFalse(MODULE.has_url_filter_entitlement({}))


if __name__ == "__main__":
    unittest.main()
