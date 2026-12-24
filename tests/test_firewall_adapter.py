import subprocess
import unittest
from unittest.mock import patch

from altron.firewall import IPBlocker


class FirewallAdapterTests(unittest.TestCase):
    def test_linux_block_installs_both_directions(self):
        results = [
            subprocess.CompletedProcess([], 1),
            subprocess.CompletedProcess([], 0),
            subprocess.CompletedProcess([], 1),
            subprocess.CompletedProcess([], 0),
        ]
        with patch.object(IPBlocker, "OS", "Linux"), patch(
            "altron.firewall.subprocess.run", side_effect=results
        ) as run:
            self.assertTrue(IPBlocker.block("203.0.113.20"))
        self.assertEqual(run.call_count, 4)
        self.assertEqual(run.call_args_list[1].args[0][1:4], ["-I", "INPUT", "1"])
        self.assertEqual(run.call_args_list[3].args[0][1:4], ["-I", "OUTPUT", "1"])

    def test_linux_ipv6_block_uses_ip6tables(self):
        results = [
            subprocess.CompletedProcess([], 1),
            subprocess.CompletedProcess([], 0),
            subprocess.CompletedProcess([], 1),
            subprocess.CompletedProcess([], 0),
        ]
        with patch.object(IPBlocker, "OS", "Linux"), patch(
            "altron.firewall.subprocess.run", side_effect=results
        ) as run:
            self.assertTrue(IPBlocker.block("2001:db8::20"))
        self.assertTrue(all(call.args[0][0] == "ip6tables" for call in run.call_args_list))

    def test_linux_block_rolls_back_partial_installation(self):
        results = [
            subprocess.CompletedProcess([], 1),
            subprocess.CompletedProcess([], 0),
            subprocess.CompletedProcess([], 1),
            subprocess.CalledProcessError(1, ["iptables", "-I", "OUTPUT"]),
            subprocess.CompletedProcess([], 0),
            subprocess.CompletedProcess([], 0),
        ]
        with patch.object(IPBlocker, "OS", "Linux"), patch(
            "altron.firewall.subprocess.run", side_effect=results
        ) as run:
            self.assertFalse(IPBlocker.block("203.0.113.21"))
        self.assertEqual(run.call_count, 6)
        rollback = run.call_args_list[-1].args[0]
        self.assertEqual(rollback[1:3], ["-D", "INPUT"])

    def test_rollback_block_removes_only_rules_created_by_this_adapter(self):
        install_results = [
            subprocess.CompletedProcess([], 1),
            subprocess.CompletedProcess([], 0),
            subprocess.CompletedProcess([], 1),
            subprocess.CompletedProcess([], 0),
        ]
        with patch.object(IPBlocker, "OS", "Linux"), patch(
            "altron.firewall.subprocess.run", side_effect=install_results
        ):
            self.assertTrue(IPBlocker.block("203.0.113.24"))

        with patch.object(IPBlocker, "OS", "Linux"), patch(
            "altron.firewall.subprocess.run",
            return_value=subprocess.CompletedProcess([], 0),
        ) as rollback:
            self.assertTrue(IPBlocker.rollback_block("203.0.113.24"))
        self.assertEqual(rollback.call_count, 2)
        self.assertTrue(all(call.args[0][1] == "-D" for call in rollback.call_args_list))

    def test_rollback_block_does_not_remove_preexisting_rules(self):
        with patch.object(IPBlocker, "OS", "Linux"), patch(
            "altron.firewall.subprocess.run",
            return_value=subprocess.CompletedProcess([], 0),
        ) as run:
            self.assertTrue(IPBlocker.rollback_block("203.0.113.25"))
        run.assert_not_called()

    def test_linux_rules_use_an_explicit_ownership_marker(self):
        rules = IPBlocker._linux_rules("203.0.113.27")
        for check_cmd, add_cmd, delete_cmd in rules:
            for command in (check_cmd, add_cmd, delete_cmd):
                self.assertIn("--comment", command)
                self.assertIn("AI-IPDS-ULTRON", command)

    def test_linux_unblock_does_not_remove_unowned_legacy_rules(self):
        results = [
            subprocess.CompletedProcess([], 1),
            subprocess.CompletedProcess([], 1),
        ]
        with patch.object(IPBlocker, "OS", "Linux"), patch(
            "altron.firewall.subprocess.run", side_effect=results
        ) as run:
            self.assertTrue(IPBlocker.unblock("203.0.113.28"))
        self.assertEqual(run.call_count, 2)
        self.assertTrue(all(call.args[0][1] == "-C" for call in run.call_args_list))

    def test_linux_unblock_accepts_absent_rules(self):
        results = [
            subprocess.CompletedProcess([], 1),
            subprocess.CompletedProcess([], 1),
        ]
        with patch.object(IPBlocker, "OS", "Linux"), patch(
            "altron.firewall.subprocess.run", side_effect=results
        ):
            self.assertTrue(IPBlocker.unblock("203.0.113.22"))

    def test_linux_unblock_restores_first_rule_if_second_removal_fails(self):
        results = [
            subprocess.CompletedProcess([], 0),
            subprocess.CompletedProcess([], 0),
            subprocess.CompletedProcess([], 0),
            subprocess.CalledProcessError(1, ["iptables", "-D", "OUTPUT"]),
            subprocess.CompletedProcess([], 0),  # OUTPUT rule still exists
            subprocess.CompletedProcess([], 1),  # INPUT rule was removed
            subprocess.CompletedProcess([], 0),  # restore INPUT rule
        ]
        with patch.object(IPBlocker, "OS", "Linux"), patch(
            "altron.firewall.subprocess.run", side_effect=results
        ) as run:
            self.assertFalse(IPBlocker.unblock("203.0.113.23"))
        self.assertEqual(run.call_count, 7)
        restore = run.call_args_list[-1].args[0]
        self.assertEqual(restore[1:4], ["-I", "INPUT", "1"])

    def test_firewall_commands_are_bounded_and_timed_out_add_is_rolled_back(self):
        results = [
            subprocess.CompletedProcess([], 1),
            subprocess.TimeoutExpired(["iptables", "-I", "INPUT"], 5),
            subprocess.CompletedProcess([], 0),
        ]
        with patch.object(IPBlocker, "OS", "Linux"), patch(
            "altron.firewall.subprocess.run", side_effect=results
        ) as run:
            self.assertFalse(IPBlocker.block("203.0.113.26"))
        self.assertEqual(run.call_count, 3)
        self.assertTrue(all(call.kwargs["timeout"] == 5 for call in run.call_args_list))
        self.assertEqual(run.call_args_list[-1].args[0][1], "-D")

    def test_windows_unblock_rechecks_state_after_timeout(self):
        results = [
            subprocess.CompletedProcess([], 0),
            subprocess.TimeoutExpired(["netsh", "advfirewall"], 5),
            subprocess.CompletedProcess([], 1),
        ]
        with patch.object(IPBlocker, "OS", "Windows"), patch(
            "altron.firewall.subprocess.run", side_effect=results
        ) as run:
            self.assertTrue(IPBlocker.unblock("203.0.113.29"))
        self.assertEqual(run.call_count, 3)
        self.assertTrue(all(call.kwargs["timeout"] == 5 for call in run.call_args_list))

    def test_invalid_address_never_runs_firewall_command(self):
        with patch.object(IPBlocker, "OS", "Linux"), patch(
            "altron.firewall.subprocess.run"
        ) as run:
            self.assertFalse(IPBlocker.block("not-an-ip"))
            self.assertFalse(IPBlocker.unblock("not-an-ip"))
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
