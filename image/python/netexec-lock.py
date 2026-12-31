#!/usr/bin/env python3
"""Derive the NetExec requirement files from NetExec's own poetry.lock.

NetExec is not on PyPI and names four of its dependencies by git URL with no
revision. Its committed poetry.lock is the only record of what a release was
resolved against, so the image installs exactly that:

  netexec.txt        packages the lock takes from PyPI that have a wheel the
                     image can use, with the wheel hashes from the lock
  netexec-sdist.txt  packages the lock takes from PyPI that have no such
                     wheel, with the source archive hash from the lock; the
                     builder stage builds them
  netexec-sources.txt
                     NetExec and its git dependencies: name, commit and the
                     SHA-256 of the unpacked tree. The commits must be the ones
                     the lock resolved; the tree digests are maintained by hand

Write the two requirement files from a lock:

    netexec-lock.py --lock poetry.lock --dir image/python

The image build runs it with --check against the lock of the commit it
fetched, so the files cannot drift from the pinned NetExec.
"""

from __future__ import annotations

import argparse
import logging
import re
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path

log = logging.getLogger("netexec-lock")

WHEELS_FILE = "netexec.txt"
SDIST_FILE = "netexec-sdist.txt"
SOURCES_FILE = "netexec-sources.txt"

# The interpreter and platforms the image is built for. A wheel counts when it
# is pure Python, or built for this CPython or its stable ABI on glibc Linux.
PYTHON_TAG = "cp312"
PLATFORMS = ("x86_64", "aarch64")

_WHEEL = re.compile(
    r"^(?P<name>.+?)-(?P<version>[^-]+)(?:-(?P<build>\d[^-]*))?"
    r"-(?P<python>[^-]+)-(?P<abi>[^-]+)-(?P<platform>[^-]+)\.whl$"
)


@dataclass(frozen=True)
class Package:
    name: str
    version: str
    marker: str
    wheel_hashes: tuple[str, ...]
    sdist_hashes: tuple[str, ...]
    git_commit: str


def wheel_fits(filename: str) -> bool:
    """Report whether pip in the image could install this wheel."""
    match = _WHEEL.match(filename)
    if match is None:
        return False
    platform = match["platform"]
    if platform == "any":
        return True
    if "manylinux" not in platform or not any(arch in platform for arch in PLATFORMS):
        return False
    pythons = match["python"].split(".")
    abi = match["abi"]
    if PYTHON_TAG in pythons:
        return True
    # A stable-ABI wheel built for an older CPython 3 runs on a newer one.
    return abi == "abi3" and any(
        tag.startswith("cp3") and int(tag[3:] or 0) <= int(PYTHON_TAG[3:]) for tag in pythons
    )


def main_marker(raw: object) -> str:
    """Return the environment marker that applies to the main group."""
    if raw is None:
        return ""
    if isinstance(raw, str):
        return raw
    if isinstance(raw, dict):
        return str(raw.get("main", ""))
    raise ValueError(f"unexpected markers value: {raw!r}")


def read_lock(path: Path) -> list[Package]:
    """Read the packages of the main dependency group from a poetry.lock."""
    with path.open("rb") as handle:
        lock = tomllib.load(handle)
    packages: list[Package] = []
    for entry in lock["package"]:
        if "main" not in entry.get("groups", ["main"]):
            continue
        source = entry.get("source") or {}
        commit = ""
        if source.get("type") == "git":
            commit = source["resolved_reference"]
        elif source:
            raise ValueError(f"{entry['name']}: source type {source.get('type')!r} is not handled")
        wheels: list[str] = []
        sdists: list[str] = []
        for item in entry.get("files", []):
            name, digest = item["file"], item["hash"]
            if not digest.startswith("sha256:"):
                raise ValueError(f"{entry['name']}: {name} has no sha256 hash")
            if name.endswith(".whl"):
                if wheel_fits(name):
                    wheels.append(digest)
            else:
                sdists.append(digest)
        packages.append(
            Package(
                name=entry["name"],
                version=entry["version"],
                marker=main_marker(entry.get("markers")),
                wheel_hashes=tuple(sorted(set(wheels))),
                sdist_hashes=tuple(sorted(set(sdists))),
                git_commit=commit,
            )
        )
    return sorted(packages, key=lambda p: p.name.lower())


def requirement(package: Package, hashes: tuple[str, ...]) -> str:
    head = f"{package.name}=={package.version}"
    if package.marker:
        head += f" ; {package.marker}"
    lines = [head + " \\"]
    lines += [f"    --hash={digest} \\" for digest in hashes]
    lines[-1] = lines[-1].removesuffix(" \\")
    return "\n".join(lines)


def is_other_platform(package: Package) -> bool:
    """Report a package the lock only installs on a platform the image is not."""
    marker = package.marker.replace(" ", "")
    return marker in ('sys_platform=="win32"', 'python_version=="3.10"')


def render(packages: list[Package]) -> dict[str, str]:
    """Return the contents of the two requirement files."""
    wheels: list[str] = []
    sdists: list[str] = []
    for package in packages:
        if package.git_commit or is_other_platform(package):
            continue
        if package.wheel_hashes:
            wheels.append(requirement(package, package.wheel_hashes))
        elif package.sdist_hashes:
            sdists.append(requirement(package, package.sdist_hashes))
        else:
            raise ValueError(f"{package.name} {package.version}: the lock records no file for it")
    header = (
        "# Generated by netexec-lock.py from NetExec's poetry.lock. Do not edit.\n"
        f"# The NetExec commit is in {SOURCES_FILE}.\n"
    )
    return {
        WHEELS_FILE: header + "# Wheels, installed with --require-hashes --only-binary :all:.\n" + "\n".join(wheels) + "\n",
        SDIST_FILE: header
        + "# No wheel for the image's Python. The builder stage builds these from the\n"
        + "# source archives below, with the build tools in netexec-build.txt.\n"
        + "\n".join(sdists)
        + "\n",
    }


def read_sources(path: Path) -> dict[str, str]:
    """Read name -> commit from the sources file."""
    commits: dict[str, str] = {}
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        fields = line.split()
        if len(fields) != 3:
            raise ValueError(f"{path}:{number}: want `name commit tree-sha256`, got {line!r}")
        commits[fields[0].lower()] = fields[1]
    return commits


def check_sources(packages: list[Package], path: Path) -> list[str]:
    """Compare the git commits in the lock with the sources file."""
    problems: list[str] = []
    recorded = read_sources(path)
    locked = {p.name.lower(): p.git_commit for p in packages if p.git_commit}
    for name, commit in sorted(locked.items()):
        if recorded.get(name) != commit:
            problems.append(f"{path.name}: {name} is {recorded.get(name, 'missing')}, the lock resolved {commit}")
    for name in sorted(set(recorded) - set(locked) - {"netexec"}):
        problems.append(f"{path.name}: {name} is not a git dependency in the lock")
    return problems


def run(args: argparse.Namespace) -> int:
    packages = read_lock(args.lock)
    files = render(packages)
    directory: Path = args.dir
    if not args.check:
        for name, text in files.items():
            (directory / name).write_text(text, encoding="utf-8", newline="\n")
            log.info("wrote %s", directory / name)
        return 0
    problems: list[str] = []
    for name, text in files.items():
        target = directory / name
        if not target.is_file() or target.read_text(encoding="utf-8") != text:
            problems.append(f"{name} is not what the lock generates; run netexec-lock.py again")
    problems += check_sources(packages, directory / SOURCES_FILE)
    for problem in problems:
        log.error("%s", problem)
    if not problems:
        log.info("%s, %s and %s match the lock", WHEELS_FILE, SDIST_FILE, SOURCES_FILE)
    return 1 if problems else 0


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--lock", type=Path, required=True, help="NetExec's poetry.lock")
    parser.add_argument("--dir", type=Path, required=True, help="directory holding the requirement files")
    parser.add_argument("--check", action="store_true", help="verify the files instead of writing them")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(name)s: %(message)s")
    try:
        return run(parse_args(sys.argv[1:] if argv is None else argv))
    except (OSError, ValueError, KeyError, tomllib.TOMLDecodeError) as err:
        log.error("%s", err)
        return 2


if __name__ == "__main__":
    sys.exit(main())
