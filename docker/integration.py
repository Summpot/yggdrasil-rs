"""Run two instances of a locally built image on an internal IPv6 bridge."""

from contextlib import ExitStack
import json
from pathlib import Path
import secrets
import subprocess
import sys
from tempfile import TemporaryDirectory
import time


CONFIG = "/etc/yggdrasil/yggdrasil.conf"
ADMIN = "unix:///var/run/yggdrasil.sock"


def docker(*args):
    return subprocess.check_output(["docker", *args], text=True, timeout=60).strip()


def wait_for(label, probe):
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        if probe():
            return
        time.sleep(1)
    raise TimeoutError(label)


def admin(node, *args):
    return json.loads(docker("exec", node, "yggdrasil", "-e", ADMIN, *args, "--json"))


def identity(node):
    def healthy():
        state = json.loads(docker("inspect", "--format", "{{json .State}}", node))
        if not state["Running"]:
            raise RuntimeError(f"Daemon exited with code {state['ExitCode']}")
        return state["Health"]["Status"] == "healthy"

    wait_for("Admin health check", healthy)
    return admin(node, "get-self")["key"]


def connected(node, key):
    peers = admin(node, "get-peers")["peers"]
    return any(p["up"] and p["key"] == key for p in peers)


def test_image(image):
    docker("run", "--rm", "--network", "none", "--entrypoint", "/bin/sh",
           image, "-ec", 'test ! -e "$1"', "check", CONFIG)
    with ExitStack() as stack:
        root = Path(stack.enter_context(TemporaryDirectory()))
        mounted = root / "node.conf"
        generated = docker("run", "--rm", "--network", "none", image, "generate-config", "--json")
        config = json.loads(generated)
        config["IfName"] = "none"
        mounted.touch(mode=0o600, exist_ok=False)
        mounted.write_text(json.dumps(config))

        network = docker("network", "create", "--internal", "--ipv6", "ygg-" + secrets.token_hex(8))
        stack.callback(docker, "network", "rm", network)

        def start(*options):
            node = docker("run", "-d", "--network", network, "--health-interval=1s", *options, image)
            stack.callback(docker, "rm", "-f", node)
            return node

        first = start("-v", f"{mounted}:{CONFIG}:ro")
        second = start()
        a, b = identity(first), identity(second)
        assert a != b
        assert a == docker("exec", first, "yggdrasil", "info", "-p", "-c", CONFIG)
        assert docker("exec", second, "stat", "-c", "%a", CONFIG) == "600"

        # Default configs have no static peers. Discovery must work in both directions.
        for node, key in [(first, b), (second, a)]:
            wait_for("Multicast peering", lambda: connected(node, key))
            assert key in admin(node, "get-node-info", key)

        docker("restart", second)
        assert identity(second) == b


if __name__ == "__main__":
    test_image(sys.argv[1])
