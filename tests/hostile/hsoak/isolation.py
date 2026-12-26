"""Network isolation: the harness only ever talks to a lab it started itself.

Three layers, all enforced by the harness and all recorded in the report:

1. **Addresses.** Every bind address, bootstrap peer and hostile-peer target
   must be inside the lab networks (loopback, plus ``--lab-cidr`` private
   ranges for a multi-machine lab). A public address, or any known public
   x0x bootstrap / fleet address, is refused before anything starts.
2. **Daemon config.** Every node gets an explicit ``bootstrap_peers`` list,
   ``--no-hard-coded-bootstrap``, a run-unique private ``network_id`` plane,
   ``mdns_enabled = false``, self-update off, port mapping off, no peer
   cache, and its own data, identity and HOME directories.
3. **Kernel (Linux, single box).** With ``--isolation netns`` the whole
   harness re-executes inside a fresh network namespace whose only interface
   is loopback, so no process it starts has a route off the machine.

While a run is live, the peer addresses every node reports are audited
against the same lab networks; one address outside them fails the run.
"""

from __future__ import annotations

import errno
import fcntl
import ipaddress
import os
import shutil
import socket
import struct
import sys
from pathlib import Path
from typing import Iterable

LOOPBACK_NETS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
)

# Ranges a multi-machine lab may use. Anything else is refused, whatever
# --lab-cidr says: hosts that are only reachable over public addresses belong
# behind a VPN or tailnet for this harness.
PRIVATE_SUPERNETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),  # CGNAT, used by tailnets
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)

# Public x0x seeds (src/network.rs DEFAULT_BOOTSTRAP_PEERS at 8b83ecbf0) and
# the former fleet hosts (.planning/VPS-FLEET-INVENTORY-20260916.md). Kept as
# a deny list on top of the allow list so a mistake in --lab-cidr can never
# admit them.
FORBIDDEN_PUBLIC_HOSTS = frozenset(
    ipaddress.ip_address(a)
    for a in (
        "142.93.199.50",
        "147.182.234.192",
        "152.42.210.67",
        "170.64.176.102",
        "65.21.157.229",
        "116.203.101.172",
        "155.4.82.77",
        "2604:a880:400:d1:0:3:7db3:f001",
        "2604:a880:4:1d0:0:1:6ba1:f000",
        "2400:6180:0:d2:0:2:d30b:d000",
        "2400:6180:10:200::ba69:b000",
    )
)

# RFC 5737 documentation address: never routable, never a real host. Used
# only for a route lookup (UDP connect sends no packet).
ROUTE_PROBE_V4 = ("192.0.2.1", 9)
ROUTE_PROBE_V6 = ("2001:db8::1", 9)

REEXEC_MARKER = "X0X_HOSTILE_SOAK_NETNS"


class IsolationError(RuntimeError):
    """An isolation rule would be broken; nothing may start."""


def split_host_port(addr: str) -> tuple[str, int | None]:
    """``1.2.3.4:5``, ``[::1]:5``, ``::1`` or ``1.2.3.4`` -> (host, port)."""
    s = addr.strip()
    if s.startswith("["):
        end = s.find("]")
        if end < 0:
            raise IsolationError(f"malformed address {addr!r}")
        host = s[1:end]
        rest = s[end + 1 :]
        port = int(rest[1:]) if rest.startswith(":") else None
        return host, port
    if s.count(":") == 1:
        host, port = s.split(":")
        return host, int(port)
    return s, None


class LabPolicy:
    """The set of networks this run may touch."""

    def __init__(self, lab_cidrs: Iterable[str] = ()) -> None:
        nets = list(LOOPBACK_NETS)
        for text in lab_cidrs:
            try:
                net = ipaddress.ip_network(text, strict=False)
            except ValueError as exc:
                raise IsolationError(f"--lab-cidr {text!r}: {exc}") from exc
            if not any(
                net.version == sup.version and net.subnet_of(sup)
                for sup in PRIVATE_SUPERNETS + LOOPBACK_NETS
            ):
                raise IsolationError(
                    f"--lab-cidr {text} is not a private range; the harness only "
                    "runs on loopback, RFC 1918, CGNAT (tailnet) or ULA networks"
                )
            nets.append(net)
        self.nets = tuple(nets)

    def describe(self) -> list[str]:
        return [str(n) for n in self.nets]

    def allows_ip(self, host: str) -> bool:
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            return False  # names are never resolved: an address or nothing
        if ip in FORBIDDEN_PUBLIC_HOSTS:
            return False
        mapped = getattr(ip, "ipv4_mapped", None)
        if mapped is not None:
            return self.allows_ip(str(mapped))
        return any(ip.version == n.version and ip in n for n in self.nets)

    def require(self, addr: str, what: str) -> None:
        host, _ = split_host_port(addr)
        if not self.allows_ip(host):
            raise IsolationError(
                f"{what} {addr!r} is outside the lab networks {self.describe()}"
            )

    def violations(self, addrs: Iterable[str]) -> list[str]:
        bad = []
        for addr in addrs:
            try:
                host, _ = split_host_port(str(addr))
            except (IsolationError, ValueError):
                bad.append(str(addr))
                continue
            if not self.allows_ip(host):
                bad.append(str(addr))
        return bad


# ── Linux loopback-only network namespace ─────────────────────────────────

_SIOCGIFFLAGS = 0x8913
_SIOCSIFFLAGS = 0x8914
_IFF_UP = 0x1


def _bring_loopback_up() -> None:
    """``ip link set lo up`` without needing iproute2."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        ifreq = struct.pack("16sH14s", b"lo", 0, b"")
        flags = struct.unpack("16sH14s", fcntl.ioctl(s.fileno(), _SIOCGIFFLAGS, ifreq))[1]
        fcntl.ioctl(
            s.fileno(), _SIOCSIFFLAGS, struct.pack("16sH14s", b"lo", flags | _IFF_UP, b"")
        )


def _interfaces() -> list[str]:
    # socket.if_nameindex() reads the CURRENT network namespace via netlink,
    # so it reflects a fresh netns correctly. /sys/class/net is avoided: in a
    # sandbox that does not remount sysfs per-netns it leaks the host's
    # interface list even after unshare --net.
    try:
        return sorted(name for _, name in socket.if_nameindex())
    except OSError:
        return sorted(os.listdir("/sys/class/net"))


def _has_offbox_route() -> dict[str, bool]:
    """True per family when a UDP socket can pick a route to a non-lab address."""
    out = {}
    for fam, target, key in (
        (socket.AF_INET, ROUTE_PROBE_V4, "ipv4"),
        (socket.AF_INET6, ROUTE_PROBE_V6, "ipv6"),
    ):
        try:
            with socket.socket(fam, socket.SOCK_DGRAM) as s:
                s.connect(target)
            out[key] = True
        except OSError as exc:
            out[key] = exc.errno not in (
                errno.ENETUNREACH,
                errno.EHOSTUNREACH,
                errno.EADDRNOTAVAIL,
                errno.EAFNOSUPPORT,
            )
    return out


def netns_state() -> dict:
    """What the kernel says about this process's network namespace."""
    state = {
        "platform": sys.platform,
        "netns": None,
        "interfaces": None,
        "offbox_route": _has_offbox_route(),
    }
    if sys.platform.startswith("linux"):
        try:
            state["netns"] = os.readlink("/proc/self/ns/net")
        except OSError:
            pass
        try:
            state["interfaces"] = _interfaces()
        except OSError:
            pass
    return state


def netns_is_loopback_only(state: dict) -> bool:
    return state.get("interfaces") == ["lo"] and not any(state["offbox_route"].values())


def can_unshare_net() -> tuple[bool, str]:
    if not sys.platform.startswith("linux"):
        return False, "not Linux"
    unshare = shutil.which("unshare")
    if not unshare:
        return False, "unshare(1) not found"
    if os.geteuid() == 0:
        return True, "root"
    try:
        if Path("/proc/sys/kernel/unprivileged_userns_clone").read_text().strip() == "0":
            return False, "unprivileged user namespaces are disabled"
    except OSError:
        pass
    return True, "user namespace"


def enter_netns(argv: list[str]) -> None:
    """Re-execute the harness inside a fresh loopback-only network namespace.

    Returns only when already inside (the re-executed copy); otherwise this
    process is replaced. ``IsolationError`` when the namespace cannot be
    made or does not come up loopback-only.
    """
    if os.environ.get(REEXEC_MARKER):
        parent = os.environ[REEXEC_MARKER]
        current = os.readlink("/proc/self/ns/net")
        if current == parent:
            raise IsolationError("network namespace did not change after unshare")
        _bring_loopback_up()
        state = netns_state()
        if not netns_is_loopback_only(state):
            raise IsolationError(f"namespace is not loopback-only: {state}")
        return
    ok, why = can_unshare_net()
    if not ok:
        raise IsolationError(f"cannot create a network namespace: {why}")
    unshare = shutil.which("unshare")
    cmd = [unshare, "--net"]
    if os.geteuid() != 0:
        cmd.append("--map-root-user")
    cmd += [sys.executable, *argv]
    env = dict(os.environ)
    env[REEXEC_MARKER] = os.readlink("/proc/self/ns/net")
    sys.stdout.flush()
    sys.stderr.flush()
    os.execve(unshare, cmd, env)
