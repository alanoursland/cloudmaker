#!/usr/bin/env python3
"""
Builds PyPI distribution artifacts (`dist/cloumalib-<ver>-py3-none-any.whl` and
`dist/cloumalib-<ver>.tar.gz`) from `client/`.

Uses `python -m build` when installed, with a standards-compliant PEP 427 / PEP 625
pure-stdlib fallback so artifacts can also be built in offline environments.
"""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import io
import re
import subprocess
import sys
import tarfile
import time
import zipfile
from pathlib import Path

PKG_NAME = "cloumalib"
REPO_ROOT = Path(__file__).resolve().parent.parent
CLIENT_DIR = REPO_ROOT / "client"
DIST_DIR = REPO_ROOT / "dist"


def read_version() -> str:
    src = (CLIENT_DIR / f"{PKG_NAME}.py").read_text(encoding="utf-8")
    m = re.search(r'^__version__\s*=\s*"([^"]+)"', src, re.MULTILINE)
    if not m:
        raise RuntimeError(f"Could not find __version__ in client/{PKG_NAME}.py")
    return m.group(1)


def make_core_metadata(version: str, readme_text: str) -> str:
    headers = [
        "Metadata-Version: 2.1",
        f"Name: {PKG_NAME}",
        f"Version: {version}",
        "Summary: Zero-dependency Mutual-TLS 1.3 Python client & CLI for the Cloudmaker cloud compute vault",
        "License: MIT",
        "Keywords: cloudmaker,colab,gcp,gpu,mtls,checkpoint,sync",
        "Classifier: Development Status :: 4 - Beta",
        "Classifier: Intended Audience :: Developers",
        "Classifier: Intended Audience :: Science/Research",
        "Classifier: License :: OSI Approved :: MIT License",
        "Classifier: Operating System :: OS Independent",
        "Classifier: Programming Language :: Python :: 3",
        "Classifier: Programming Language :: Python :: 3 :: Only",
        "Classifier: Programming Language :: Python :: 3.9",
        "Classifier: Programming Language :: Python :: 3.10",
        "Classifier: Programming Language :: Python :: 3.11",
        "Classifier: Programming Language :: Python :: 3.12",
        "Classifier: Programming Language :: Python :: 3.13",
        "Classifier: Topic :: Security :: Cryptography",
        "Classifier: Topic :: System :: Archiving :: Mirroring",
        "Classifier: Typing :: Typed",
        "Requires-Python: >=3.9",
        "Description-Content-Type: text/markdown",
        "",
        readme_text.strip() + "\n",
    ]
    return "\n".join(headers)


def record_hash(data: bytes) -> str:
    digest = hashlib.sha256(data).digest()
    b64 = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return f"sha256={b64}"


def build_stdlib_artifacts(version: str) -> tuple[Path, Path]:
    DIST_DIR.mkdir(parents=True, exist_ok=True)
    readme_text = (CLIENT_DIR / "README.md").read_text(encoding="utf-8")
    py_bytes = (CLIENT_DIR / f"{PKG_NAME}.py").read_bytes()
    metadata_bytes = make_core_metadata(version, readme_text).encode("utf-8")

    # 1. PEP 427 Pure-Python Wheel
    dist_info = f"{PKG_NAME}-{version}.dist-info"
    wheel_meta = (
        "Wheel-Version: 1.0\n"
        f"Generator: cloudmaker-build ({version})\n"
        "Root-Is-Purelib: true\n"
        "Tag: py3-none-any\n"
    ).encode("utf-8")
    entry_points = f"[console_scripts]\n{PKG_NAME} = {PKG_NAME}:main\n".encode("utf-8")

    files_for_wheel: list[tuple[str, bytes]] = [
        (f"{PKG_NAME}.py", py_bytes),
        (f"{dist_info}/LICENSE", (CLIENT_DIR / "LICENSE").read_bytes()),
        (f"{dist_info}/METADATA", metadata_bytes),
        (f"{dist_info}/WHEEL", wheel_meta),
        (f"{dist_info}/entry_points.txt", entry_points),
    ]

    record_lines = [
        f"{arcname},{record_hash(content)},{len(content)}"
        for arcname, content in files_for_wheel
    ]
    record_lines.append(f"{dist_info}/RECORD,,")
    record_bytes = ("\n".join(record_lines) + "\n").encode("utf-8")
    files_for_wheel.append((f"{dist_info}/RECORD", record_bytes))

    whl_path = DIST_DIR / f"{PKG_NAME}-{version}-py3-none-any.whl"
    with zipfile.ZipFile(whl_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for arcname, content in files_for_wheel:
            zi = zipfile.ZipInfo(arcname, date_time=(2026, 1, 1, 0, 0, 0))
            zi.external_attr = 0o644 << 16
            zf.writestr(zi, content, compress_type=zipfile.ZIP_DEFLATED)

    # 2. PEP 625 Source Distribution (.tar.gz)
    sdist_root = f"{PKG_NAME}-{version}"
    sdist_path = DIST_DIR / f"{sdist_root}.tar.gz"
    sdist_files: list[tuple[str, bytes]] = [
        (f"{sdist_root}/PKG-INFO", metadata_bytes),
        (f"{sdist_root}/LICENSE", (CLIENT_DIR / "LICENSE").read_bytes()),
        (f"{sdist_root}/pyproject.toml", (CLIENT_DIR / "pyproject.toml").read_bytes()),
        (f"{sdist_root}/setup.cfg", (CLIENT_DIR / "setup.cfg").read_bytes()),
        (f"{sdist_root}/setup.py", (CLIENT_DIR / "setup.py").read_bytes()),
        (f"{sdist_root}/README.md", readme_text.encode("utf-8")),
        (f"{sdist_root}/{PKG_NAME}.py", py_bytes),
    ]

    mtime = int(time.time())
    with tarfile.open(sdist_path, "w:gz") as tf:
        for arcname, content in sdist_files:
            ti = tarfile.TarInfo(name=arcname)
            ti.size = len(content)
            ti.mtime = mtime
            ti.mode = 0o644
            tf.addfile(ti, io.BytesIO(content))

    return whl_path, sdist_path


def main() -> int:
    version = read_version()
    DIST_DIR.mkdir(parents=True, exist_ok=True)

    has_pypa_build = importlib.util.find_spec("build") is not None and importlib.util.find_spec("wheel") is not None
    if has_pypa_build:
        print(f"==> Building PyPI wheel & sdist for {PKG_NAME} v{version} via 'python -m build'...")
        subprocess.check_call(
            [sys.executable, "-m", "build", str(CLIENT_DIR), "--outdir", str(DIST_DIR)]
        )
    else:
        print(f"==> Building PEP 427 wheel & PEP 625 sdist for {PKG_NAME} v{version} (stdlib builder)...")
        whl_path, sdist_path = build_stdlib_artifacts(version)
        print(f"    Built wheel: {whl_path}")
        print(f"    Built sdist: {sdist_path}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
