import unittest

from altron.network_policy import is_public_unicast_address, is_protected_address


class NetworkPolicyTests(unittest.TestCase):
    def test_public_unicast_ipv4_and_ipv6_are_allowed_candidates(self):
        self.assertTrue(is_public_unicast_address("8.8.8.8"))
        self.assertTrue(is_public_unicast_address("2001:4860:4860::8888"))

    def test_private_reserved_multicast_and_special_addresses_are_not_candidates(self):
        for address in (
            "10.0.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.1.1",
            "192.0.2.1",
            "198.18.0.1",
            "203.0.113.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "fe80::1",
            "2001:db8::1",
            "not-an-ip",
        ):
            with self.subTest(address=address):
                self.assertFalse(is_public_unicast_address(address))

    def test_protected_address_policy_fails_closed_for_invalid_ip(self):
        networks = ["10.0.0.0/8"]
        self.assertTrue(is_protected_address("10.1.2.3", networks))
        self.assertTrue(is_protected_address("not-an-ip", networks))
        self.assertFalse(is_protected_address("8.8.8.8", networks))


if __name__ == "__main__":
    unittest.main()
