"""Exercise real Linux TUN devices in disposable network namespaces.

Use --relay to put two endpoints on separate networks with a third node
forwarding between them. The relay must never join the traffic session.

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

    def has_interfaces(self, names, password_enabled):
        snapshot = self.multicast_interfaces()
        return (len(snapshot) == len(names)
                and {item["name"] for item in snapshot} == names
                and all(item["password"] is password_enabled for item in snapshot))

    def sessions(self):
        return {entry["key"] for entry in self.admin("get-sessions")["sessions"]}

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

    def terminate(self):
        self.daemon.terminate()
        if self.daemon.wait(timeout=10) != 0:
            raise RuntimeError("Daemon exited with an error")

    def stop(self):
        self.terminate()
        if "200::/7" in self.routes() or "ygg0" in output(*self.ns, "ip", "-brief", "address"):
            raise AssertionError("TUN resources survived shutdown")


def connect(server, client, index):
    # Each endpoint has exactly one link to the server and no shared LAN.
    interface = f"eth{index}"
    network = f"10.{index + 1}.0"
    output("ip", "link", "add", interface, "netns", server.pid, "type", "veth",
           "peer", "name", "eth0", "netns", client.pid)
    for node, device, host in [(server, interface, 1), (client, "eth0", 2)]:
        output(*node.ns, "ip", "addr", "add", f"{network}.{host}/24", "dev", device)
        output(*node.ns, "ip", "link", "set", device, "up")
    return f"{network}.1"


def start_nodes(stack, directory, options, server, clients):
    addresses = [connect(server, client, i) for i, client in enumerate(clients)]
    password = "" if options.no_password else "test-group"
    if options.transport == "multicast":
        interfaces = [dict(Regex="^eth[0-9]+$", Beacon=True, Listen=True, Password=password)]
        for node in [server, *clients]:
            node.start(stack, MulticastInterfaces=interfaces)
    else:
        listeners = []
        for i, address in enumerate(addresses):
            uri = f"{options.transport}://{address}:12357"
            if options.transport == "unix":
                uri = f"unix://{directory}/peer-{i}.sock"
            if options.transport in ("ws", "wss"):
                uri += "/"
            if password:
                uri += "?password=" + password
            listeners.append(uri)
        server.start(stack, Listen=listeners)
        for client, uri in zip(clients, listeners):
            if options.interface_peer:
                client.start(stack, InterfacePeers={"eth0": [uri]})
            else:
                client.start(stack, Peers=[uri])

    wait_for("Peering", lambda: all(server.peered(c) and c.peered(server) for c in clients),
             timeout=35)
    if options.transport == "multicast":
        names = {f"eth{i}" for i in range(len(clients))}
        if not server.has_interfaces(names, bool(password)) or not all(
                client.has_interfaces({"eth0"}, bool(password)) for client in clients):
            raise AssertionError("Unexpected multicast interface snapshot")


def check_relay(server, left, right):
    nodes = (left, server, right)
    keys = {node.identity["key"] for node in nodes}
    wait_for("Tree convergence", lambda: all(
        {entry["key"] for entry in node.admin("get-tree")["tree"]} == keys for node in nodes
    ))
    if left.peered(right) or right.peered(left):
        raise AssertionError("Unexpected direct connection between endpoints")
    left.check(right)
    right.check(left)
    if server.sessions():
        raise AssertionError("Relay established a traffic session")
    for node, remote in [(left, right), (right, left)]:
        if node.sessions() != {remote.identity["key"]}:
            raise AssertionError("Unexpected traffic session on an endpoint")


def test_mesh(options):
    os.umask(0o077)
    with ExitStack() as stack:
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        server = Node(stack, directory, 1, options.binary)
        count = 2 if options.relay else 1
        clients = [Node(stack, directory, i + 2, options.dialer or options.binary)
                   for i in range(count)]
        start_nodes(stack, directory, options, server, clients)
        if options.relay:
            check_relay(server, *clients)
        else:
            server.check(clients[0])
            clients[0].check(server)

        for i, client in enumerate(clients):
            client.stop()
            wait_for("Disconnect", lambda: not server.peered(client))
            if options.transport == "multicast":
                output(*server.ns, "ip", "link", "delete", f"eth{i}")
                remaining = {f"eth{j}" for j in range(i + 1, count)}
                wait_for("Multicast interface removal", lambda: server.has_interfaces(
                    remaining, not options.no_password
                ))
            for other in clients[i + 1:]:
                if not server.peered(other) or not other.peered(server):
                    raise AssertionError("An independent peer disconnected during teardown")
        server.stop()
    mode = " relayed" if options.relay else ""
    print(f"{options.transport}{mode} peering, IPv6, nodeinfo and route cleanup passed")


def isolate():
    """Run this script inside a private Linux network and PID namespace."""
    if os.geteuid() != 0:
        os.execvp("unshare", ["unshare", "--user", "--map-root-user", "--net", "--mount",
                             "--pid", "--fork", "--mount-proc", "--kill-child",
                             sys.executable, *sys.argv])
    mapping = Path("/proc/self/uid_map").read_text().split()
    if len(mapping) != 3 or mapping[1] == "0" or mapping[2] != "1":
        sys.exit("Run as an unprivileged user")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", default="target/debug/yggdrasil", nargs="?")
    parser.add_argument("--dialer", help="Optional second build for interoperability checks")
    parser.add_argument("--transport", default="tcp",
                        choices=["tcp", "tls", "ws", "wss", "quic", "unix", "multicast"])
    parser.add_argument("--relay", action="store_true",
                        help="Verify end-to-end traffic across a third node")
    parser.add_argument("--no-password", action="store_true", help="Omit the peering password")
    parser.add_argument("--interface-peer", action="store_true",
                        help="Dial the peer through InterfacePeers on the private eth0 device")
    args = parser.parse_args()
    if args.interface_peer and args.transport in ("multicast", "unix"):
        parser.error("--interface-peer requires an outbound network transport")
    isolate()
    test_mesh(args)
