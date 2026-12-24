"""Verified, allowlist-free OS firewall adapter for individual IP addresses.

All commands use argument arrays (never a shell) and validate the address first.
Linux installs both INPUT and OUTPUT rules and rolls back a partially installed
pair. Unsupported platforms and command failures return False.
"""
from __future__ import annotations

import ipaddress
import logging
import platform
import subprocess
from threading import RLock

log = logging.getLogger("IPDS.Firewall")


COMMAND_TIMEOUT_SECONDS = 5


class IPBlocker:
    """Small platform adapter used by the existing IPDS ResponseEngine."""

    OS = platform.system()
    _lock = RLock()
    _owned_rules = {}

    @classmethod
    def _valid(cls, ip: str) -> bool:
        try:
            ipaddress.ip_address(str(ip))
            return True
        except ValueError:
            log.error("Invalid IP rejected by firewall adapter: %r", ip)
            return False

    @classmethod
    def _run(cls, command, **kwargs):
        """Run one firewall command with a strict upper time bound."""
        kwargs.setdefault("timeout", COMMAND_TIMEOUT_SECONDS)
        return subprocess.run(command, **kwargs)

    @classmethod
    def _linux_rules(cls, ip: str):
        address = ipaddress.ip_address(ip)
        binary = "ip6tables" if address.version == 6 else "iptables"
        # A comment marker makes rule ownership explicit. Never remove a
        # generic DROP rule that may have been created by an administrator.
        owner = ["-m", "comment", "--comment", "AI-IPDS-ULTRON"]
        return (
            (
                [binary, "-C", "INPUT", "-s", ip, *owner, "-j", "DROP"],
                [binary, "-I", "INPUT", "1", "-s", ip, *owner, "-j", "DROP"],
                [binary, "-D", "INPUT", "-s", ip, *owner, "-j", "DROP"],
            ),
            (
                [binary, "-C", "OUTPUT", "-d", ip, *owner, "-j", "DROP"],
                [binary, "-I", "OUTPUT", "1", "-d", ip, *owner, "-j", "DROP"],
                [binary, "-D", "OUTPUT", "-d", ip, *owner, "-j", "DROP"],
            ),
        )

    @classmethod
    def block(cls, ip: str) -> bool:
        if not cls._valid(ip):
            return False
        if cls.OS == "Windows":
            name = f"IPDS_BLOCK_{ip}"
            add_attempted = False
            try:
                current = cls._run(
                    ["netsh", "advfirewall", "firewall", "show", "rule", f"name={name}"],
                    capture_output=True, creationflags=0x08000000,
                )
                if current.returncode == 0:
                    return True
                if current.returncode != 1:
                    return False
                add_attempted = True
                cls._run(
                    [
                        "netsh", "advfirewall", "firewall", "add", "rule",
                        f"name={name}", "dir=in", "action=block",
                        f"remoteip={ip}",
                    ],
                    check=True, capture_output=True, creationflags=0x08000000,
                )
                with cls._lock:
                    cls._owned_rules[ip] = [[
                        "netsh", "advfirewall", "firewall", "delete", "rule",
                        f"name={name}",
                    ]]
                return True
            except (OSError, subprocess.SubprocessError, ValueError) as exc:
                if add_attempted:
                    try:
                        cls._run(
                            ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={name}"],
                            capture_output=True, creationflags=0x08000000,
                        )
                    except (OSError, subprocess.SubprocessError, ValueError):
                        log.critical("Could not clean up a partially applied Windows firewall rule for %s", ip)
                log.error("Windows firewall block failed for %s: %s", ip, exc)
                return False
        if cls.OS != "Linux":
            log.error("Firewall blocking is unsupported on %s", cls.OS)
            return False

        inserted = []
        try:
            for check_cmd, add_cmd, delete_cmd in cls._linux_rules(ip):
                checked = cls._run(check_cmd, capture_output=True)
                if checked.returncode == 0:
                    continue
                if checked.returncode != 1:
                    raise RuntimeError(
                        "iptables could not verify whether a rule already exists"
                    )
                # A command may apply the rule and then time out before returning.
                inserted.append(delete_cmd)
                cls._run(add_cmd, check=True, capture_output=True)
            if inserted:
                with cls._lock:
                    existing = cls._owned_rules.get(ip, [])
                    cls._owned_rules[ip] = existing + list(inserted)
            return True
        except (OSError, subprocess.SubprocessError, RuntimeError) as exc:
            for delete_cmd in reversed(inserted):
                try:
                    cls._run(delete_cmd, capture_output=True)
                except (OSError, subprocess.SubprocessError):
                    log.critical("Could not verify rollback of a firewall rule for %s", ip)
            log.error("Linux firewall block failed for %s: %s", ip, exc)
            return False

    @classmethod
    def rollback_block(cls, ip: str) -> bool:
        """Remove only rules this adapter created for the given address."""
        with cls._lock:
            commands = cls._owned_rules.pop(str(ip), [])
        success = True
        for command in reversed(commands):
            try:
                kwargs = {"check": True, "capture_output": True}
                if cls.OS == "Windows":
                    kwargs["creationflags"] = 0x08000000
                cls._run(command, **kwargs)
            except (OSError, subprocess.SubprocessError, ValueError):
                success = False
                log.critical("Could not roll back a firewall rule created for %s", ip)
        return success

    @classmethod
    def unblock(cls, ip: str) -> bool:
        if not cls._valid(ip):
            return False
        if cls.OS == "Windows":
            name = f"IPDS_BLOCK_{ip}"
            try:
                current = cls._run(
                    ["netsh", "advfirewall", "firewall", "show", "rule", f"name={name}"],
                    capture_output=True, creationflags=0x08000000,
                )
                if current.returncode == 1:
                    with cls._lock:
                        cls._owned_rules.pop(ip, None)
                    return True
                if current.returncode != 0:
                    return False
                cls._run(
                    ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={name}"],
                    check=True, capture_output=True, creationflags=0x08000000,
                )
                with cls._lock:
                    cls._owned_rules.pop(ip, None)
                return True
            except (OSError, subprocess.SubprocessError, ValueError) as exc:
                # A timed-out delete may still have completed. Re-query before
                # reporting the final firewall state to the response engine.
                try:
                    current = cls._run(
                        ["netsh", "advfirewall", "firewall", "show", "rule", f"name={name}"],
                        capture_output=True, creationflags=0x08000000,
                    )
                    if current.returncode == 1:
                        with cls._lock:
                            cls._owned_rules.pop(ip, None)
                        return True
                except (OSError, subprocess.SubprocessError, ValueError):
                    pass
                log.error("Windows firewall unblock failed for %s: %s", ip, exc)
                return False
        if cls.OS != "Linux":
            log.error("Firewall unblocking is unsupported on %s", cls.OS)
            return False

        attempted_removals = []
        try:
            for check_cmd, add_cmd, delete_cmd in cls._linux_rules(ip):
                checked = cls._run(check_cmd, capture_output=True)
                if checked.returncode == 1:
                    continue
                if checked.returncode != 0:
                    raise RuntimeError(
                        "iptables could not verify whether a rule exists"
                    )
                # Include the current rule before deletion: timeout does not
                # tell us whether the kernel applied the delete operation.
                attempted_removals.append((check_cmd, add_cmd))
                cls._run(delete_cmd, check=True, capture_output=True)
            with cls._lock:
                cls._owned_rules.pop(ip, None)
            return True
        except (OSError, subprocess.SubprocessError, RuntimeError) as exc:
            # Re-check every attempted direction and restore only missing rules.
            for check_cmd, add_cmd in reversed(attempted_removals):
                try:
                    current = cls._run(check_cmd, capture_output=True)
                    if current.returncode == 1:
                        cls._run(add_cmd, check=True, capture_output=True)
                    elif current.returncode != 0:
                        raise RuntimeError("iptables could not verify restored firewall state")
                except (OSError, subprocess.SubprocessError, RuntimeError):
                    log.critical("Could not verify or restore a partially removed firewall rule for %s", ip)
            log.error("Linux firewall unblock failed for %s: %s", ip, exc)
            return False
