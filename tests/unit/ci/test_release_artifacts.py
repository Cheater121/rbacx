"""Release artifact audit regressions: catch bytecode and missing runtime resources."""

from __future__ import annotations

import io
import re
import shutil
import subprocess
import sys
import tarfile
import zipfile
from email.parser import BytesParser
from pathlib import Path

import pytest

from scripts.check_dist_artifacts import REQUIRED_PACKAGE_FILES, check_artifacts

ROOT = Path(__file__).resolve().parents[3]
VERSION = "2.0.0"


def _archives(
    directory: Path,
    *,
    wheel_add: tuple[str, ...] = (),
    sdist_add: tuple[str, ...] = (),
    wheel_remove: tuple[str, ...] = (),
    sdist_remove: tuple[str, ...] = (),
    wheel_version: str = VERSION,
    sdist_version: str = VERSION,
) -> None:
    directory.mkdir(exist_ok=True)
    files = {name: b"runtime file" for name in REQUIRED_PACKAGE_FILES if name not in wheel_remove}
    files.update({name: b"bytecode" for name in wheel_add})
    files["rbacx-2.0.0.dist-info/METADATA"] = (
        f"Metadata-Version: 2.4\nName: rbacx\nVersion: {wheel_version}\n"
        "License-Expression: MIT\nLicense-File: LICENSE\n\n"
    ).encode()
    files["rbacx-2.0.0.dist-info/licenses/LICENSE"] = b"MIT License"
    with zipfile.ZipFile(directory / "rbacx-2.0.0-py3-none-any.whl", "w") as zf:
        for path, body in files.items():
            zf.writestr(path, body)

    files = {
        f"rbacx-2.0.0/src/{name}": b"runtime file"
        for name in REQUIRED_PACKAGE_FILES
        if f"src/{name}" not in sdist_remove
    }
    files.update(
        {
            f"rbacx-2.0.0/{name}": b"runtime file"
            for name in ("LICENSE", "README.md", "pyproject.toml")
            if name not in sdist_remove
        }
    )
    files["rbacx-2.0.0/PKG-INFO"] = (
        f"Metadata-Version: 2.4\nName: rbacx\nVersion: {sdist_version}\n"
        "License-Expression: MIT\nLicense-File: LICENSE\n\n"
    ).encode()
    files.update({name: b"bytecode" for name in sdist_add})
    with tarfile.open(directory / "rbacx-2.0.0.tar.gz", "w:gz") as tf:
        for path, body in files.items():
            entry = tarfile.TarInfo(path)
            entry.size = len(body)
            tf.addfile(entry, io.BytesIO(body))


def _run(directory: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(ROOT / "scripts/check_dist_artifacts.py"), str(directory)],
        capture_output=True,
        text=True,
        check=False,
    )


def test_clean_pair_and_cli_pass(tmp_path: Path):
    _archives(tmp_path)
    assert check_artifacts(tmp_path) == VERSION
    result = _run(tmp_path)
    assert result.returncode == 0
    assert "no bytecode" in result.stdout


@pytest.mark.parametrize(
    "path",
    [
        "rbacx/__pycache__/engine.cpython-313.pyc",
        "rbacx/engine.pyc",
        "rbacx/engine.pyo",
    ],
)
def test_compiled_files_rejected_from_wheel(tmp_path: Path, path: str):
    _archives(tmp_path, wheel_add=(path,))
    with pytest.raises(ValueError, match="Compiled Python artifact"):
        check_artifacts(tmp_path)


@pytest.mark.parametrize(
    "path",
    [
        "rbacx-2.0.0/src/rbacx/__pycache__/engine.cpython-311.pyc",
        "rbacx-2.0.0/src/rbacx/engine.pyc",
    ],
)
def test_compiled_files_rejected_from_sdist(tmp_path: Path, path: str):
    _archives(tmp_path, sdist_add=(path,))
    result = _run(tmp_path)
    assert result.returncode != 0
    assert "Compiled Python artifact" in result.stderr


@pytest.mark.parametrize("missing", REQUIRED_PACKAGE_FILES)
def test_missing_wheel_runtime_asset_is_rejected(tmp_path: Path, missing: str):
    _archives(tmp_path, wheel_remove=(missing,))
    with pytest.raises(ValueError, match="missing required runtime file"):
        check_artifacts(tmp_path)


@pytest.mark.parametrize(
    "missing",
    ("LICENSE", "README.md", "pyproject.toml", "src/rbacx/ai/_prompts/system.md"),
)
def test_missing_sdist_asset_is_rejected(tmp_path: Path, missing: str):
    _archives(tmp_path, sdist_remove=(missing,))
    with pytest.raises(ValueError, match="Source distribution is missing required file"):
        check_artifacts(tmp_path)


@pytest.mark.parametrize("line_ending", [b"\n", b"\r\n"])
def test_wheel_license_metadata_accepts_standard_line_endings(
    tmp_path: Path,
    line_ending: bytes,
) -> None:
    """Wheel METADATA uses CRLF on Windows and LF on other build backends."""
    _archives(tmp_path)
    wheel = next(tmp_path.glob("*.whl"))
    with zipfile.ZipFile(wheel) as zf:
        data = {n: zf.read(n) for n in zf.namelist()}
    metadata_path = "rbacx-2.0.0.dist-info/METADATA"
    data[metadata_path] = data[metadata_path].replace(b"\n", line_ending)
    with zipfile.ZipFile(wheel, "w") as zf:
        for name, body in data.items():
            zf.writestr(name, body)
    assert check_artifacts(tmp_path) == VERSION
    parsed = BytesParser().parsebytes(data[metadata_path], headersonly=True)
    assert parsed.get("License-Expression") == "MIT"
    assert "LICENSE" in parsed.get_all("License-File", [])


def test_missing_license_metadata_fails_closed(tmp_path: Path):
    _archives(tmp_path)
    wheel = next(tmp_path.glob("*.whl"))
    with zipfile.ZipFile(wheel) as zf:
        data = {n: zf.read(n) for n in zf.namelist()}
    metadata_path = "rbacx-2.0.0.dist-info/METADATA"
    data[metadata_path] = data[metadata_path].replace(b"License-Expression: MIT\n", b"")
    with zipfile.ZipFile(wheel, "w") as zf:
        for name, body in data.items():
            zf.writestr(name, body)
    with pytest.raises(ValueError, match="SPDX license expression"):
        check_artifacts(tmp_path)


def test_missing_wheel_license_file_fails_closed(tmp_path: Path):
    _archives(tmp_path)
    wheel = next(tmp_path.glob("*.whl"))
    with zipfile.ZipFile(wheel) as zf:
        data = {n: zf.read(n) for n in zf.namelist() if not n.endswith("licenses/LICENSE")}
    with zipfile.ZipFile(wheel, "w") as zf:
        for name, body in data.items():
            zf.writestr(name, body)
    with pytest.raises(ValueError, match="missing bundled LICENSE"):
        check_artifacts(tmp_path)


def test_missing_license_declaration_fails_closed(tmp_path: Path):
    _archives(tmp_path)
    sdist = next(tmp_path.glob("*.tar.gz"))
    with tarfile.open(sdist, "r:gz") as tf:
        data = {name: tf.extractfile(name).read() for name in tf.getnames()}
    metadata_path = "rbacx-2.0.0/PKG-INFO"
    data[metadata_path] = data[metadata_path].replace(b"License-File: LICENSE\n", b"")
    with tarfile.open(sdist, "w:gz") as tf:
        for name, body in data.items():
            entry = tarfile.TarInfo(name)
            entry.size = len(body)
            tf.addfile(entry, io.BytesIO(body))
    with pytest.raises(ValueError, match="Missing LICENSE declaration"):
        check_artifacts(tmp_path)


def test_version_mismatch_is_rejected(tmp_path: Path):
    _archives(tmp_path, sdist_version="99.0.0")
    with pytest.raises(ValueError, match="versions differ"):
        check_artifacts(tmp_path)


def test_filenames_must_match_embedded_metadata(tmp_path: Path):
    _archives(tmp_path, wheel_version="3.0.0", sdist_version="3.0.0")
    with pytest.raises(ValueError, match="filename version"):
        check_artifacts(tmp_path)


def test_missing_wheel_or_sdist_fails_closed(tmp_path: Path):
    with pytest.raises(ValueError, match="exactly one"):
        check_artifacts(tmp_path)
    _archives(tmp_path)
    (tmp_path / "rbacx-2.0.0.tar.gz").unlink()
    assert _run(tmp_path).returncode == 1


def test_path_traversal_is_rejected(tmp_path: Path):
    _archives(tmp_path, wheel_add=("../unwanted.py",))
    with pytest.raises(ValueError, match="Unsafe path"):
        check_artifacts(tmp_path)


def test_broken_zip_fails_closed(tmp_path: Path):
    _archives(tmp_path)
    (tmp_path / "rbacx-2.0.0-py3-none-any.whl").write_bytes(b"not a zip")
    result = _run(tmp_path)
    assert result.returncode != 0
    assert "Distribution audit failed" in result.stderr


def test_build_workflows_require_artifact_audit():
    for workflow in ("ci.yml", "release.yml"):
        content = (ROOT / ".github/workflows" / workflow).read_text(encoding="utf-8")
        assert "python scripts/check_dist_artifacts.py dist" in content
    manifest = (ROOT / "MANIFEST.in").read_text(encoding="utf-8")
    assert "global-exclude *.pyc *.pyo" in manifest


def test_development_extra_includes_backend_for_offline_wheel_test():
    """The no-build-isolation test must not rely on ambient CI packages."""
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    match = re.search(r"^dev\s*=\s*\[([^\]]+)\]", pyproject, flags=re.MULTILINE)
    assert match is not None
    assert '"setuptools>=77.0.3"' in match.group(1)
    assert '"wheel"' in match.group(1)


def test_real_wheel_build_does_not_package_generated_python_bytecode(tmp_path: Path):
    """Reproduce CI's test-before-build workflow, not just synthetic archives."""
    source = tmp_path / "isolated-source"
    (source / "src").mkdir(parents=True)
    shutil.copytree(
        ROOT / "src" / "rbacx",
        source / "src" / "rbacx",
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo"),
    )
    for name in ("pyproject.toml", "MANIFEST.in", "README.md", "LICENSE"):
        shutil.copy2(ROOT / name, source / name)

    # Python's import machinery produces this in CI before the release build.
    bytecode = source / "src/rbacx/ai/_prompts/__pycache__/__init__.cpython-311.pyc"
    bytecode.parent.mkdir(parents=True, exist_ok=True)
    bytecode.write_bytes(b"not a real pyc: must never be shipped")
    output = tmp_path / "wheelhouse"
    output.mkdir()
    # Build without network access using backend dependencies explicitly
    # provided by the dev extra (setuptools and wheel). This test checks the
    # real wheel contents, independently from the release's isolated build.
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "pip",
            "wheel",
            "--no-deps",
            "--no-build-isolation",
            "--wheel-dir",
            str(output),
            ".",
        ],
        cwd=source,
        text=True,
        capture_output=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    wheels = list(output.glob("rbacx-*.whl"))
    assert len(wheels) == 1
    with zipfile.ZipFile(wheels[0]) as zf:
        filenames = set(zf.namelist())
        assert not any(
            "__pycache__" in name or name.endswith((".pyc", ".pyo")) for name in filenames
        )
        assert set(REQUIRED_PACKAGE_FILES).issubset(filenames)
        metadata_path = "rbacx-2.0.0.dist-info/METADATA"
        metadata = BytesParser().parsebytes(zf.read(metadata_path), headersonly=True)
        assert metadata.get("License-Expression") == "MIT"
        assert "LICENSE" in metadata.get_all("License-File", [])
        assert "rbacx-2.0.0.dist-info/licenses/LICENSE" in filenames
