"""Check Linux TUN route ownership without touching the host routing table.

Run as an unprivileged user with the prerequisites of linux_mesh.py.
A persistent TUN keeps the kernel from cleaning up on the daemon's behalf.
"""

import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import tempfile

from linux_mesh import Node, isolate, output


PREFIX = "200::/7"


def routes(node):
    rows = json.loads(output(*node.ns, "ip", "-j", "-6", "route", "show", "table", "all"))
    # Link state changes when the TUN file descriptor closes.
    return sorted((str(r.get("table", "main")), r.get("dev"), r.get("metric"),
                   r.get("protocol", "boot"), r.get("gateway", ""))
                  for r in rows if r.get("dst") == PREFIX)


def check(binary, case, replacement):
    with ExitStack() as stack:
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        node = Node(stack, directory, 1, binary)
        output(*node.ns, "ip", "tuntap", "add", "dev", "ygg0", "mode", "tun")
        output(*node.ns, "ip", "link", "set", "ygg0", "up")

        def change(verb, *args):
            output(*node.ns, "ip", "-6", "route", verb, PREFIX, *args)

        change("add", "dev", "lo", "metric", "399")
        change("add", "dev", "ygg0", "table", "101", "metric", "256", "proto", "static")
        original = routes(node)
        node.start(stack)
        installed = routes(node)
        if installed != sorted(original + [("main", "ygg0", 256, "static", "")]):
            raise AssertionError((case, "unexpected startup routes", original, installed))

        expected = original
        if replacement:
            change("replace", "metric", "256", *replacement)
            expected = routes(node)
            if expected == installed:
                raise AssertionError((case, "route was not replaced"))
        node.terminate()
        remaining = routes(node)
        if remaining != expected:
            raise AssertionError((case, "unexpected shutdown routes", expected, remaining))
        print(f"{case} passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", default="target/debug/yggdrasil", nargs="?")
    args = parser.parse_args()
    isolate()
    os.umask(0o077)
    check(args.binary, "remove only installed route", [])
    check(args.binary, "replaced interface", ["dev", "lo", "proto", "static"])
    check(args.binary, "replaced protocol", ["dev", "ygg0", "proto", "boot"])
    check(args.binary, "replaced gateway",
          ["dev", "ygg0", "proto", "static", "via", "fe80::1", "onlink"])
