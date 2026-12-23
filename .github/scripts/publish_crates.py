#!/usr/bin/env python3
"""Publish the workspace's crates to crates.io, dependencies first.

The order comes from `cargo metadata`, so a new workspace crate is picked up
without an edit here. A version that is already on crates.io is skipped, so a
failed run can be rerun. Each crate version must be visible on crates.io before
the next crate, which may depend on it, is published.

Exit status: 0 when every crate version is on crates.io; 1 otherwise.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CRATES_IO = "https://crates.io/api/v1/crates"
ROOT_CRATE = "x0x"
VISIBLE_ATTEMPTS = 11
VISIBLE_INTERVAL_SECONDS = 30
ALREADY_PUBLISHED = re.compile(r"already (uploaded|exists)", re.IGNORECASE)
TOKEN_SCOPES = (
    "a crates.io API token with the publish-new scope (for crates not yet on "
    "crates.io) and the publish-update scope"
)


class PublishError(Exception):
    """A failure to report as a workflow error annotation."""


def workspace_metadata() -> dict:
    result = subprocess.run(
        ["cargo", "metadata", "--no-deps", "--format-version", "1", "--locked"],
        cwd=ROOT, stdout=subprocess.PIPE, text=True,
    )
    if result.returncode != 0:
        raise PublishError(f"cargo metadata failed (exit {result.returncode}); see log above")
    return json.loads(result.stdout)


def publish_order(metadata: dict) -> list[tuple[str, str]]:
    """Return (name, version) of each publishable crate, dependencies first."""
    packages = {str(Path(p["manifest_path"]).parent): p for p in metadata["packages"]}
    # `publish` is null when unrestricted and [] for `publish = false`.
    publishable = {
        p["name"]: p for p in packages.values()
        if p["publish"] is None or "crates-io" in p["publish"]
    }
    pending = {}
    for name, package in publishable.items():
        pending[name] = set()
        for dependency in package["dependencies"]:
            member = packages.get(dependency.get("path"))
            # Cargo drops a dev-dependency without a version when it packages.
            if member is None or (dependency["kind"] == "dev" and dependency["req"] == "*"):
                continue
            if member["name"] not in publishable:
                raise PublishError(
                    f"{name} depends on {member['name']}, which is not publishable")
            pending[name].add(member["name"])

    order = []
    while pending:
        ready = [name for name, dependencies in pending.items() if not dependencies]
        if not ready:
            raise PublishError(f"dependency cycle among {', '.join(sorted(pending))}")
        name = min(ready, key=lambda n: (n == ROOT_CRATE, n))
        del pending[name]
        for dependencies in pending.values():
            dependencies.discard(name)
        order.append((name, publishable[name]["version"]))
    return order


def is_published(name: str, version: str) -> bool:
    """Whether crates.io confirms this exact version; False if the lookup fails."""
    request = urllib.request.Request(
        f"{CRATES_IO}/{name}/{version}",
        # crates.io answers 403 without one: https://crates.io/policies#api
        headers={"User-Agent": f"x0x-release-ci/{version} (release@saorsalabs.com)"},
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.load(response)["version"]["num"] == version
    except urllib.error.HTTPError as error:
        error.close()
        if error.code == 404:
            return False
        print(f"crates.io answered HTTP {error.code} for {name} {version}", flush=True)
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"crates.io lookup of {name} {version} failed: {error}", flush=True)
    return False


def cargo_publish(name: str) -> tuple[int, str]:
    """Run `cargo publish`, streaming its output, and return (status, output)."""
    process = subprocess.Popen(
        ["cargo", "publish", "-p", name, "--locked"],
        cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    lines = []
    for line in process.stdout:
        print(line, end="", flush=True)
        lines.append(line)
    process.stdout.close()
    return process.wait(), "".join(lines)


def publish(name: str, version: str) -> None:
    status, output = cargo_publish(name)
    if status == 0:
        print(f"::notice::{name} {version} uploaded to crates.io", flush=True)
    elif ALREADY_PUBLISHED.search(output):
        print(f"::notice::{name} {version} was already uploaded to crates.io", flush=True)
    else:
        raise PublishError(
            f"cargo publish -p {name} failed (exit {status}); see log above. For a 401 or "
            f"403, check that CARGO_REGISTRY_TOKEN is {TOKEN_SCOPES}, that its crate scope "
            f"allows {name}, and that its account owns {name} if the crate exists. "
            "For a 429, rerun this job after the crates.io rate limit resets.")


def wait_until_visible(name: str, version: str) -> None:
    for attempt in range(1, VISIBLE_ATTEMPTS + 1):
        if is_published(name, version):
            print(f"{name} {version} is visible on crates.io", flush=True)
            return
        print(f"attempt {attempt}/{VISIBLE_ATTEMPTS}: {name} {version} is not visible yet",
              flush=True)
        if attempt < VISIBLE_ATTEMPTS:
            time.sleep(VISIBLE_INTERVAL_SECONDS)
    minutes = (VISIBLE_ATTEMPTS - 1) * VISIBLE_INTERVAL_SECONDS // 60
    raise PublishError(f"crates.io did not list {name} {version} within ~{minutes} min")


def publish_all() -> None:
    if not os.environ.get("CARGO_REGISTRY_TOKEN", "").strip():
        raise PublishError(f"CARGO_REGISTRY_TOKEN is empty; it must be {TOKEN_SCOPES}")
    order = publish_order(workspace_metadata())
    print("Publish order: " + ", ".join(f"{n} {v}" for n, v in order), flush=True)
    for name, version in order:
        if is_published(name, version):
            print(f"::notice::{name} {version} is already on crates.io; skipped", flush=True)
            continue
        publish(name, version)
        wait_until_visible(name, version)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--print-order", action="store_true",
                        help="print the publish order and exit without publishing")
    args = parser.parse_args()
    try:
        if args.print_order:
            for name, version in publish_order(workspace_metadata()):
                print(name, version)
        else:
            publish_all()
    except PublishError as error:
        print(f"::error::{error}", flush=True)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
