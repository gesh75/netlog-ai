#!/usr/bin/env python3
"""Build the dependency-free ``netlog_ai_lite`` wheel for the Hugging Face Space.

The Space (https://huggingface.co/spaces/gesh75/netlog-ai) is a static
Pyodide app: micropip installs ``python-dotenv`` plus this wheel and then
imports ``ai_log_analyzer.parsers`` / ``classifier`` / ``analyzer`` in the
browser. The lite wheel therefore carries no ``Requires-Dist`` and no
compiled extensions — everything it needs at import time is either in the
wheel or preloaded by the page (``regex``, ``requests``).

Inclusion rule (mirrors the verified 2.2.0/3.1.0 lite wheels): every
top-level ``ai_log_analyzer`` module, the ``adapters``, ``integrations``
and ``parsers`` subpackages, and ``data/eval/*.json``. Everything else —
``web``, ``mcp_server``, ``sources``, and ``data`` payloads other than the
eval scenarios — is excluded. Pure-Python PyYAML modules are vendored in
as a top-level ``yaml`` package because ``kb_loader`` imports ``yaml`` at
module load and PyPI publishes no WebAssembly PyYAML wheel for micropip.

Usage:
    python -m build --wheel                       # produces dist/netlog_ai-<version>-*.whl
    python scripts/build_lite_wheel.py --full-wheel dist/netlog_ai-3.1.0-py3-none-any.whl
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import sys
import zipfile
from importlib.util import find_spec
from pathlib import Path

PACKAGE = "ai_log_analyzer"
LITE_NAME = "netlog-ai-lite"
INCLUDED_SUBPACKAGES = ("adapters", "integrations", "parsers")
BINARY_SUFFIXES = (".so", ".pyd", ".dll")


def lite_included(name: str) -> bool:
    """True if a full-wheel entry belongs in the lite wheel."""
    if name.endswith("/") or not name.startswith(f"{PACKAGE}/"):
        return False
    rest = name[len(PACKAGE) + 1:]
    if "/" not in rest:  # top-level modules + py.typed
        return True
    parts = rest.split("/")
    if parts[0] in INCLUDED_SUBPACKAGES:
        return True
    return parts[0] == "data" and parts[1] == "eval" and name.endswith(".json")


def _metadata_value(metadata_text: str, key: str) -> str | None:
    prefix = f"{key}:"
    for line in metadata_text.splitlines():
        if line.startswith(prefix):
            return line[len(prefix):].strip() or None
    return None


def _read_metadata(wheel: zipfile.ZipFile) -> str:
    for name in wheel.namelist():
        if name.endswith(".dist-info/METADATA"):
            return wheel.read(name).decode("utf-8", errors="replace")
    raise ValueError("full wheel has no .dist-info/METADATA")


def version_from_full_wheel(full_wheel: Path) -> str:
    with zipfile.ZipFile(full_wheel) as zin:
        version = _metadata_value(_read_metadata(zin), "Version")
    if not version:
        raise ValueError(f"no Version in METADATA of {full_wheel}")
    return version


def default_yaml_pkg_dir() -> Path:
    spec = find_spec("yaml")
    locations = list(spec.submodule_search_locations or []) if spec else []
    if not locations:
        raise ValueError(
            "PyYAML not found; install it (pip install pyyaml) or pass --yaml-pkg-dir"
        )
    return Path(locations[0])


def _record_line(name: str, data: bytes) -> str:
    digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
    return f"{name},sha256={digest},{len(data)}"


def build_lite_wheel(
    full_wheel: Path,
    output_dir: Path,
    version: str | None = None,
    yaml_pkg_dir: Path | None = None,
) -> Path:
    """Build ``netlog_ai_lite-<version>-py3-none-any.whl`` into ``output_dir``."""
    full_wheel = Path(full_wheel)
    output_dir = Path(output_dir)
    yaml_dir = Path(yaml_pkg_dir) if yaml_pkg_dir is not None else default_yaml_pkg_dir()

    with zipfile.ZipFile(full_wheel) as zin:
        resolved_version = version or version_from_full_wheel(full_wheel)
        # Re-read metadata for the license line; selection is independent of it.
        license_value = _metadata_value(_read_metadata(zin), "License")
        selected = {n: zin.read(n) for n in zin.namelist() if lite_included(n)}

    # Vendor PyYAML's pure-Python modules only (never its _yaml extension):
    # kb_loader imports yaml at top level and the Space cannot pip-install a
    # wasm PyYAML wheel, so the pure loaders travel inside the lite wheel.
    for path in sorted(yaml_dir.glob("*.py")):
        selected[f"yaml/{path.name}"] = path.read_bytes()

    binaries = sorted(n for n in selected if n.lower().endswith(BINARY_SUFFIXES))
    if binaries:
        raise ValueError(f"refusing to bundle compiled binaries into the lite wheel: {binaries}")

    dist = f"netlog_ai_lite-{resolved_version}.dist-info"
    metadata_lines = [
        "Metadata-Version: 2.4",
        f"Name: {LITE_NAME}",
        f"Version: {resolved_version}",
    ]
    if license_value:
        metadata_lines.append(f"License: {license_value}")
    metadata_lines.append("")

    files: dict[str, bytes] = dict(selected)
    files[f"{dist}/METADATA"] = "\n".join(metadata_lines).encode()
    files[f"{dist}/WHEEL"] = (
        b"Wheel-Version: 1.0\n"
        b"Generator: build_lite_wheel\n"
        b"Root-Is-Purelib: true\n"
        b"Tag: py3-none-any\n"
        b"\n"
    )
    files[f"{dist}/top_level.txt"] = f"{PACKAGE}\nyaml\n".encode()
    record_lines = [_record_line(name, data) for name, data in sorted(files.items())]
    record_lines.append(f"{dist}/RECORD,,")
    files[f"{dist}/RECORD"] = ("\n".join(record_lines) + "\n").encode()

    output_dir.mkdir(parents=True, exist_ok=True)
    out = output_dir / f"netlog_ai_lite-{resolved_version}-py3-none-any.whl"
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zout:
        for name in sorted(files):
            zout.writestr(name, files[name])
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build the dependency-free netlog_ai_lite wheel for the HF Space."
    )
    parser.add_argument("--full-wheel", required=True, type=Path,
                        help="path to the built netlog_ai-<version>-py3-none-any.whl")
    parser.add_argument("--output-dir", type=Path, default=Path("dist"),
                        help="directory for the lite wheel (default: dist/)")
    parser.add_argument("--version", default=None,
                        help="lite wheel version (default: parsed from the full wheel METADATA)")
    parser.add_argument("--yaml-pkg-dir", type=Path, default=None,
                        help="path to the installed yaml package (default: resolved via importlib)")
    args = parser.parse_args(argv)
    try:
        out = build_lite_wheel(
            args.full_wheel,
            args.output_dir,
            version=args.version,
            yaml_pkg_dir=args.yaml_pkg_dir,
        )
    except (OSError, ValueError, zipfile.BadZipFile) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
