"""Exercise real Linux TUN devices in two disposable network namespaces.

Run as an unprivileged user after cargo build --locked. Requires unshare,
nsenter, ip, ping, unprivileged user namespaces and a usable /dev/net/tun.
"""

import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time


def output(*args):
    return subprocess.check_output(args, text=True, timeout=15, stderr=subprocess.DEVNULL).strip()


def wait_for(label, predicate, timeout=15):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            if predicate():
                return
        except subprocess.CalledProcessError:
            pass  # The admin socket can appear before the listener is ready.
        time.sleep(0.1)
    raise TimeoutError(label)


class Node:
    def __init__(self, stack, directory, index, binary):
        self.binary = binary
        self.addr = f"10.1.0.{index}"
        self.socket = f"unix://{directory}/{index}.sock"
        self.config = directory / f"{index}.conf"
        # Keep the namespace alive after shutdown so we can inspect its routes.
        anchor = stack.enter_context(subprocess.Popen(
            ["unshare", "--net", "sh", "-ec", "ip link set lo up; echo ready; read x || :"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        ))
        stack.callback(anchor.stdin.close)
        if anchor.stdout.readline() != b"ready\n":
            raise RuntimeError("Network namespace creation failed")
        self.pid = str(anchor.pid)
        self.ns = ["nsenter", "--target", self.pid, "--net"]

    def admin(self, *args):
        return json.loads(output(*self.ns, self.binary, "-e", self.socket, *args, "--json"))

    def multicast_interfaces(self):
        response = output(*self.ns, self.binary, "-e", self.socket, "raw", "getMulticastInterfaces")
        return json.loads(response)["multicast_interfaces"]

    def routes(self):
        return output(*self.ns, "ip", "-6", "route")

    def start(self, stack, **options):
        config = json.loads(output(self.binary, "generate-config", "--json"))
        config.update(IfName="ygg0", IfMTU=1500, AdminListen=self.socket, MulticastInterfaces=[])
        config.update(options)
        self.config.write_text(json.dumps(config))
        self.daemon = stack.enter_context(subprocess.Popen(
            [*self.ns, self.binary, "run", "--config", self.config], stdout=subprocess.DEVNULL,
        ))
        stack.callback(self.daemon.kill)
        wait_for("TUN startup", lambda: self.admin("get-tun")["enabled"])
        self.identity = self.admin("get-self")
        if "200::/7 dev ygg0" not in self.routes():
            raise AssertionError("Missing global TUN route")

    def peered(self, remote):
        return any(p["up"] and p["key"] == remote.identity["key"]
                   for p in self.admin("get-peers")["peers"])

    def check(self, remote):
        for size in (56, 1452):  # ICMPv6 and IPv6 add 48 bytes.
            # iputils treats -c as a reply count with -w and may retransmit.
            # Wait up to five seconds for the one packet we actually sent.
            output(*self.ns, "ping", "-6", "-I", self.identity["address"], "-s", str(size),
                   "-c", "1", "-W", "5", remote.identity["address"])
        key = remote.identity["key"]
        if key not in self.admin("get-node-info", key):
            raise AssertionError("Unexpected nodeinfo response")

    def stop(self):
        self.daemon.terminate()
        if self.daemon.wait(timeout=10) != 0:
            raise RuntimeError("Daemon exited with an error")
        if "200::/7" in self.routes() or "ygg0" in output(*self.ns, "ip", "-brief", "address"):
            raise AssertionError("TUN resources survived shutdown")


def test_pair(options):
    os.umask(0o077)
    with ExitStack() as stack:
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        left = Node(stack, directory, 1, options.binary)
        right = Node(stack, directory, 2, options.dialer or options.binary)
        output("ip", "link", "add", "eth0", "netns", left.pid, "type", "veth",
               "peer", "name", "eth0", "netns", right.pid)
        for node in (left, right):
            output(*node.ns, "ip", "addr", "add", node.addr + "/24", "dev", "eth0")
            output(*node.ns, "ip", "link", "set", "eth0", "up")

        password = "" if options.no_password else "test-group"
        if options.transport == "multicast":
            interfaces = [dict(Regex="^eth0$", Beacon=True, Listen=True, Password=password)]
            for node in (left, right):
                node.start(stack, MulticastInterfaces=interfaces)
        else:
            uri = f"{options.transport}://{left.addr}:12357"
            if options.transport == "unix":
                uri = f"unix://{directory}/peer.sock"
            if options.transport in ("ws", "wss"):
                uri += "/"
            if password:
                uri += "?password=" + password
            left.start(stack, Listen=[uri])
            if options.interface_peer:
                right.start(stack, InterfacePeers={"eth0": [uri]})
            else:
                right.start(stack, Peers=[uri])

        wait_for("Peering", lambda: left.peered(right) and right.peered(left), timeout=35)
        if options.transport == "multicast":
            # A link-local address can become available after the daemon starts.
            for node in (left, right):
                interfaces = node.multicast_interfaces()
                if (len(interfaces) != 1 or interfaces[0]["name"] != "eth0"
                        or interfaces[0]["password"] is not bool(password)):
                    raise AssertionError("Unexpected multicast interface snapshot")
        left.check(right)
        right.check(left)
        right.stop()
        wait_for("Disconnect", lambda: not left.peered(right))
        if options.transport == "multicast":
            output(*left.ns, "ip", "link", "delete", "eth0")
            wait_for("Multicast interface removal", lambda: left.multicast_interfaces() == [])
        left.stop()
    print(f"{options.transport} peering, IPv6, nodeinfo and route cleanup passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", default="target/debug/yggdrasil", nargs="?")
    parser.add_argument("--dialer", help="Optional second build for interoperability checks")
    parser.add_argument("--transport", default="tcp",
                        choices=["tcp", "tls", "ws", "wss", "quic", "unix", "multicast"])
    parser.add_argument("--no-password", action="store_true", help="Omit the peering password")
    parser.add_argument("--interface-peer", action="store_true",
                        help="Dial the peer through InterfacePeers on the private eth0 device")
    args = parser.parse_args()
    if args.interface_peer and args.transport in ("multicast", "unix"):
        parser.error("--interface-peer requires an outbound network transport")
    if os.geteuid() != 0:
        os.execvp("unshare", ["unshare", "--user", "--map-root-user", "--net", "--mount",
                             "--pid", "--fork", "--mount-proc", "--kill-child",
                             sys.executable, *sys.argv])
    mapping = Path("/proc/self/uid_map").read_text().split()
    if len(mapping) != 3 or mapping[1] == "0" or mapping[2] != "1":
        sys.exit("Run as an unprivileged user")
    test_pair(args)
