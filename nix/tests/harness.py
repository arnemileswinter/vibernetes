"""The cluster of `nix/tests/vm up` as nix/tests/csi-check and nix/tests/monitoring-check see it."""

import argparse
import json
import os
import pathlib
import shutil
import subprocess
import sys
import time

REPO = pathlib.Path(__file__).resolve().parents[2]
VM = str(REPO / "nix/tests/vm")
BUSYBOX = (
    "registry.k8s.io/e2e-test-images/busybox:1.38.0-1"
    "@sha256:302d6221f7d600725e0f926f9f04f8fbbb2a32678b4e991da760a5062d4dc7e1"
)


class Failed(Exception):
    """What a step found wrong."""


def run(argv, stdin=None, timeout=120):
    try:
        return subprocess.run(
            argv, input=stdin, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=timeout
        )
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(argv, 124, "", f"no answer within {timeout} s")


def checked(result, what):
    if result.returncode != 0:
        said = (result.stderr.strip() or result.stdout.strip())[-600:]
        raise Failed(f"{what} exited {result.returncode}: {said}")
    return result.stdout


def vm(node, command, timeout=120):
    """Runs a shell command in a machine as root; returns its output."""
    return checked(run([VM, "ssh", node, command], timeout=timeout), f"{node}: `{command}`")


def nodes():
    return checked(run([VM, "nodes"]), "vm nodes").split()


def test_manifests(name):
    """Builds one of nix/tests/manifests.nix; returns its path."""
    argv = ["nix", "build", "--no-link", "--print-out-paths", f"{REPO}#test-manifests.{name}"]
    return pathlib.Path(checked(run(argv, timeout=900), f"nix build {name}").strip())


class Kubectl:
    def __init__(self):
        directory = os.environ.get("V8S_CONFORMANCE_BIN", os.path.expanduser("~/.cache/vibernetes-conformance/bin"))
        path = os.path.join(directory, "kubectl")
        self.program = path if os.access(path, os.X_OK) else shutil.which("kubectl") or "kubectl"
        self.config = checked(run([VM, "kubeconfig"]), "vm kubeconfig").strip()

    def __call__(self, *args, stdin=None, timeout=60):
        argv = [self.program, f"--kubeconfig={self.config}", f"--request-timeout={timeout}s", *args]
        return checked(run(argv, stdin=stdin, timeout=timeout + 10), f"kubectl {' '.join(args)[:200]}")

    def get(self, *args):
        return json.loads(self("get", *args, "-o", "json"))

    def apply(self, *objects):
        body = json.dumps({"apiVersion": "v1", "kind": "List", "items": list(objects)})
        return self("apply", "--server-side", "--force-conflicts", "-f", "-", stdin=body)


def wait(what, condition, patience=180.0, pause=2.0):
    """Waits until `condition()` is truthy and returns it. A failure in it counts as not yet."""
    last = None
    end = time.monotonic() + patience
    while time.monotonic() < end:
        try:
            value = condition()
            if value:
                return value
        except Failed as failed:
            last = failed
        time.sleep(pause)
    raise Failed(f"not within {patience:.0f} s: {what}" + (f" ({last})" if last else ""))


def main(description, steps, cleanup):
    """Runs the steps in their order, each built on the one before; ends at the first that fails."""
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--keep", action="store_true", help="leave what the check made in the cluster")
    args = parser.parse_args()
    status = 0
    for step in steps:
        name = step.__name__.replace("_", "-")
        began = time.monotonic()
        try:
            note = step() or ""
        except Failed as failed:
            print(f"{name:20} FAIL {time.monotonic() - began:6.0f} s  {failed}", flush=True)
            status = 1
            break
        print(f"{name:20} ok   {time.monotonic() - began:6.0f} s  {note}", flush=True)
    if not args.keep:
        try:
            cleanup()
        except Failed as failed:
            print(f"cleanup: {failed}", file=sys.stderr)
            status = 1
    sys.exit(status)
