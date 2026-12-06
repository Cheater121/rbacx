"""Audit release archives for required RBACX runtime assets and build debris.

Usage: python scripts/check_dist_artifacts.py dist
"""

from __future__ import annotations

import argparse
import sys
import tarfile
import zipfile
from email.parser import BytesParser
from pathlib import Path, PurePosixPath

REQUIRED_PACKAGE_FILES = (
    "rbacx/__init__.py",
    "rbacx/py.typed",
    "rbacx/dsl/policy.schema.json",
    "rbacx/ai/_prompts/system.md",
    "rbacx/ai/_prompts/examples/policy.json",
    "rbacx/ai/_prompts/examples/schema.json",
)


def _check_paths(names: list[str], archive: Path) -> None:
    for name in names:
        parts = PurePosixPath(name).parts
        if not parts or name.startswith("/") or ".." in parts:
            raise ValueError(f"Unsafe path in {archive.name}: {name!r}")
        if "__pycache__" in parts or name.endswith((".pyc", ".pyo")):
            raise ValueError(f"Compiled Python artifact in {archive.name}: {name!r}")


def _metadata(data: bytes, archive: Path) -> str:
    metadata = BytesParser().parsebytes(data, headersonly=True)
    if metadata.get("Name", "").lower().replace("_", "-") != "rbacx":
        raise ValueError(f"Unexpected distribution name in {archive.name}")
    value = metadata.get("Version")
    if not value:
        raise ValueError(f"Missing distribution version in {archive.name}")
    if metadata.get("License-Expression") != "MIT":
        raise ValueError(f"Missing or incorrect SPDX license expression in {archive.name}")
    license_files = metadata.get_all("License-File", [])
    if "LICENSE" not in license_files:
        raise ValueError(f"Missing LICENSE declaration in {archive.name}")
    return value


def check_artifacts(directory: Path) -> str:
    """Validate exactly one sdist/wheel pair and return its shared version."""
    wheels = sorted(directory.glob("*.whl"))
    sdists = sorted(directory.glob("*.tar.gz"))
    if len(wheels) != 1 or len(sdists) != 1:
        raise ValueError("Expected exactly one .whl and one .tar.gz in dist directory")
    wheel, sdist = wheels[0], sdists[0]

    with zipfile.ZipFile(wheel) as zf:
        names = zf.namelist()
        _check_paths(names, wheel)
        for required in REQUIRED_PACKAGE_FILES:
            if required not in names:
                raise ValueError(f"Wheel is missing required runtime file: {required}")
        metadata_paths = [name for name in names if name.endswith(".dist-info/METADATA")]
        if len(metadata_paths) != 1:
            raise ValueError("Wheel must contain exactly one dist-info/METADATA")
        wheel_version = _metadata(zf.read(metadata_paths[0]), wheel)
        dist_info = metadata_paths[0].removesuffix("/METADATA")
        license_member = f"{dist_info}/licenses/LICENSE"
        if license_member not in names:
            raise ValueError(f"Wheel is missing bundled LICENSE file: {license_member}")

    with tarfile.open(sdist, "r:gz") as tf:
        names = tf.getnames()
        _check_paths(names, sdist)
        roots = {PurePosixPath(name).parts[0] for name in names}
        if len(roots) != 1:
            raise ValueError("Source distribution must contain one root directory")
        root = next(iter(roots))
        required_files = (
            "PKG-INFO",
            "LICENSE",
            "README.md",
            "pyproject.toml",
            *(f"src/{name}" for name in REQUIRED_PACKAGE_FILES),
        )
        for required in required_files:
            path = f"{root}/{required}"
            if path not in names:
                raise ValueError(f"Source distribution is missing required file: {required}")
        info = tf.extractfile(f"{root}/PKG-INFO")
        if info is None:
            raise ValueError("Source distribution has an unreadable PKG-INFO")
        sdist_version = _metadata(info.read(), sdist)

    if wheel_version != sdist_version:
        raise ValueError(
            f"Wheel and source distribution versions differ: {wheel_version} != {sdist_version}"
        )
    if not wheel.name.startswith(f"rbacx-{wheel_version}-"):
        raise ValueError("Wheel filename version does not match METADATA")
    if metadata_paths[0].split("/", 1)[0] != f"rbacx-{wheel_version}.dist-info":
        raise ValueError("Wheel dist-info directory does not match METADATA version")
    if sdist.name != f"rbacx-{sdist_version}.tar.gz" or root != f"rbacx-{sdist_version}":
        raise ValueError("Source distribution filename/root does not match PKG-INFO version")
    return wheel_version


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, nargs="?", default=Path("dist"))
    parser.add_argument(
        "--release-tag",
        help="Require this GitHub Release tag to match the package version (X.Y.Z or vX.Y.Z)",
    )
    args = parser.parse_args(argv)
    try:
        version = check_artifacts(args.directory)
        if args.release_tag is not None and args.release_tag not in (version, f"v{version}"):
            raise ValueError(
                f"Release tag {args.release_tag!r} does not match distribution version {version!r}"
            )
    except (OSError, ValueError, tarfile.TarError, zipfile.BadZipFile) as exc:
        print(f"Distribution audit failed: {exc}", file=sys.stderr)
        return 1
    print(
        f"Distribution audit passed: RBACX {version}; SPDX MIT; LICENSE included; "
        "no bytecode; runtime assets present"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
