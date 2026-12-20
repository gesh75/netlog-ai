"""Tests for scripts/build_lite_wheel.py (the HF Space lite-wheel builder).

The fixture is a synthetic "full" wheel assembled from the real ``src/``
tree plus minimal dist-info, so the tests need no network and no ``build``
package. The entrypoint smoke test mirrors the Hugging Face Space: it
pip-installs the built lite wheel into a target directory and runs the
exact ``parse_line`` / ``classify_events`` / ``build_action_items`` /
``health_score`` calls from the Space's ``index.html`` against it.
"""
from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

try:  # Python 3.11+
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    import tomli as tomllib  # type: ignore[no-redef]

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
PKG = SRC / "ai_log_analyzer"

pytestmark = pytest.mark.unit

_spec = importlib.util.spec_from_file_location(
    "build_lite_wheel", ROOT / "scripts" / "build_lite_wheel.py"
)
assert _spec is not None and _spec.loader is not None  # noqa: S101 - test guard
build_lite_wheel = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(build_lite_wheel)


def _project_version() -> str:
    with (ROOT / "pyproject.toml").open("rb") as handle:
        return str(tomllib.load(handle)["project"]["version"])


def _fake_full_wheel(path: Path, *, version: str, extra: dict[str, bytes] | None = None) -> Path:
    """Assemble a synthetic full wheel from the real src tree."""
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zout:
        for path_in_pkg in sorted(PKG.rglob("*")):
            if not path_in_pkg.is_file() or "__pycache__" in path_in_pkg.parts:
                continue
            if path_in_pkg.suffix not in {".py", ".json", ".yaml", ".typed"} and path_in_pkg.name != "py.typed":
                continue
            arcname = path_in_pkg.relative_to(SRC).as_posix()
            zout.write(path_in_pkg, arcname)
        for arcname, data in (extra or {}).items():
            zout.writestr(arcname, data)
        metadata = (
            "Metadata-Version: 2.4\n"
            "Name: netlog-ai\n"
            f"Version: {version}\n"
            "License: MIT\n"
            "Requires-Dist: flask>=3\n"
            "\n"
        )
        dist = f"netlog_ai-{version}.dist-info"
        zout.writestr(f"{dist}/METADATA", metadata)
        zout.writestr(f"{dist}/WHEEL", "Wheel-Version: 1.0\n")
        zout.writestr(f"{dist}/top_level.txt", "ai_log_analyzer\n")
        zout.writestr(f"{dist}/RECORD", "")
    return path


def _record_hash(data: bytes) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()


SAMPLE_LOGS = (
    "<187>Nov  5 10:01:02 leaf1 Bgp: %BGP-3-NOTIFICATION: sent to neighbor 10.0.0.2 "
    "(VRF default AS 65002) 6/4 (Cease/administrative reset)\n"
    "<189>Nov  5 10:01:03 leaf1 Ebra: %LINEPROTO-5-UPDOWN: Line protocol on "
    "Interface Ethernet1, changed state to down\n"
    "<189>Nov  5 10:01:05 spine1 Rib: %BGP-5-ADJCHANGE: peer 10.0.0.1 "
    "(VRF default AS 65001) old state Established event Stop new state Idle\n"
)

_ENTRY_SNIPPET = """
import json
import os
os.environ["LLM_PROVIDER"] = "disabled"
from ai_log_analyzer.parsers import parse_line
from ai_log_analyzer.classifier import classify_events
from ai_log_analyzer.analyzer import build_action_items, health_score

text = __SAMPLE_LOGS__
evs = [e for e in (parse_line(line) for line in text.splitlines() if line.strip()) if e]
cl, sev, cat = classify_events(evs)
score, grade, verdict = health_score(sev)
actions = build_action_items(cl, llm_top_n=0)
print(json.dumps({"sum": f"Health {score}/100 ({grade})", "events": len(cl), "actions": len(actions)}))
""".replace("__SAMPLE_LOGS__", repr(SAMPLE_LOGS))


@pytest.mark.skipif(importlib.util.find_spec("yaml") is None, reason="PyYAML not installed")
def test_build_lite_wheel_properties(tmp_path: Path) -> None:
    version = _project_version()
    full = _fake_full_wheel(tmp_path / "full.whl", version=version)
    out = build_lite_wheel.build_lite_wheel(full, tmp_path / "dist")

    assert out.name == f"netlog_ai_lite-{version}-py3-none-any.whl"
    with zipfile.ZipFile(out) as zout:
        names = zout.namelist()
        assert not [n for n in names if n.lower().endswith((".so", ".pyd", ".dll"))]
        assert any(n.startswith("ai_log_analyzer/parsers/") for n in names)
        assert any(n.startswith("ai_log_analyzer/data/eval/") for n in names)
        assert not any(n.startswith("ai_log_analyzer/web/") for n in names)
        assert not any(n.startswith("ai_log_analyzer/mcp_server/") for n in names)
        assert not any(n.startswith("ai_log_analyzer/sources/") for n in names)
        assert not any(n.startswith("ai_log_analyzer/data/kb/") for n in names)
        # Pure-Python PyYAML is vendored for kb_loader's top-level import.
        assert "yaml/__init__.py" in names

        dist = f"netlog_ai_lite-{version}.dist-info"
        metadata = zout.read(f"{dist}/METADATA").decode()
        assert "Name: netlog-ai-lite" in metadata
        assert f"Version: {version}" in metadata
        assert not any(line.startswith("Requires-Dist:") for line in metadata.splitlines())
        top_level = zout.read(f"{dist}/top_level.txt").decode().split()
        assert top_level == ["ai_log_analyzer", "yaml"]

        record = zout.read(f"{dist}/RECORD").decode().splitlines()
        rows = [line.split(",") for line in record if line]
        assert {row[0] for row in rows} == set(names)
        for arcname, digest, size in rows:
            if arcname.endswith("/RECORD"):
                assert digest == "" and size == ""
                continue
            data = zout.read(arcname)
            assert digest == f"sha256={_record_hash(data)}", arcname
            assert int(size) == len(data), arcname


@pytest.mark.skipif(importlib.util.find_spec("yaml") is None, reason="PyYAML not installed")
def test_binary_entry_is_rejected(tmp_path: Path) -> None:
    for suffix in (".so", ".pyd", ".dll"):
        full = _fake_full_wheel(
            tmp_path / f"full{suffix}.whl",
            version=_project_version(),
            extra={f"ai_log_analyzer/parsers/native{suffix}": b"\x7fELF fake"},
        )
        with pytest.raises(ValueError, match="binaries"):
            build_lite_wheel.build_lite_wheel(full, tmp_path / "dist")


def test_version_defaults_to_full_wheel_metadata(tmp_path: Path) -> None:
    full = _fake_full_wheel(tmp_path / "full.whl", version="9.9.9")
    out = build_lite_wheel.build_lite_wheel(full, tmp_path / "dist", yaml_pkg_dir=_yaml_dir())
    assert out.name == "netlog_ai_lite-9.9.9-py3-none-any.whl"


def _yaml_dir() -> Path:
    spec = importlib.util.find_spec("yaml")
    assert spec is not None and spec.submodule_search_locations
    return Path(list(spec.submodule_search_locations)[0])


@pytest.mark.skipif(importlib.util.find_spec("yaml") is None, reason="PyYAML not installed")
def test_entrypoint_smoke(tmp_path: Path) -> None:
    full = _fake_full_wheel(tmp_path / "full.whl", version=_project_version())
    lite = build_lite_wheel.build_lite_wheel(full, tmp_path / "dist")

    target = tmp_path / "site"
    install = subprocess.run(
        [sys.executable, "-m", "pip", "install", "--quiet", "--no-deps", "--no-index",
         "--target", str(target), str(lite)],
        capture_output=True, text=True, timeout=180, check=False,
    )
    assert install.returncode == 0, install.stderr

    env = {**os.environ, "PYTHONPATH": str(target), "LLM_PROVIDER": "disabled"}
    run = subprocess.run(
        [sys.executable, "-c", _ENTRY_SNIPPET],
        capture_output=True, text=True, timeout=180, check=False, cwd=tmp_path, env=env,
    )
    assert run.returncode == 0, run.stderr
    summary = json.loads(run.stdout.strip().splitlines()[-1])
    assert summary["sum"].startswith("Health ")
    assert summary["events"] == 3
    assert summary["actions"] >= 1
