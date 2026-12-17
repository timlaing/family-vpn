"""Regression checks for the single-source development dependency list."""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEV_REQUIREMENTS = ROOT / "requirements-dev.txt"
UV_LOCK = ROOT / "uv.lock"
PYPROJECT = ROOT / "pyproject.toml"
PREK_CONFIG = ROOT / ".pre-commit-config.yaml"


def _dev_lines() -> list[str]:
    return [
        line.strip()
        for line in DEV_REQUIREMENTS.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]


def test_dev_requirements_are_a_flat_explicit_list():
    lines = _dev_lines()
    assert lines
    for line in lines:
        assert not line.startswith(("-r ", "--requirement", "--hash=")), line
        assert not line.endswith("\\"), line
        assert re.fullmatch(r"[A-Za-z0-9_.-]+(==[^ ;]+)?", line), line


def test_dev_requirements_have_no_duplicate_packages():
    names = [re.match(r"[A-Za-z0-9_.-]+", line).group(0).lower() for line in _dev_lines()]
    assert len(names) == len(set(names)), names


def test_uv_lock_pins_every_dev_requirement():
    lock = UV_LOCK.read_text(encoding="utf-8")
    for line in _dev_lines():
        if "==" not in line:
            continue
        name, version = line.split("==", 1)
        normalized = name.replace("_", "-").lower()
        assert re.search(
            rf'name = "{re.escape(normalized)}"\nversion = "{re.escape(version)}"', lock
        ), line


def test_pyproject_links_dev_extra_to_the_single_file():
    config = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))
    assert "optional-dependencies" in config["project"]["dynamic"]
    linked = config["tool"]["setuptools"]["dynamic"]["optional-dependencies"]["dev"]["file"]
    assert linked == ["requirements-dev.txt"]
    assert config["project"].get("dependencies") is None


def test_sync_machinery_is_removed():
    assert not (ROOT / "scripts/sync_prek_deps.py").exists()
    assert not (ROOT / ".github/workflows/sync-prek-deps.yml").exists()
    config = PREK_CONFIG.read_text(encoding="utf-8")
    assert "BEGIN GENERATED REQUIREMENTS" not in config
    assert "END GENERATED REQUIREMENTS" not in config
    assert "check-prek-deps" not in config
    for removed in (
        "requirements-test.txt",
        "requirements-pytest.lock",
        "requirements-coverage.lock",
        "requirements-tools.lock",
    ):
        assert not (ROOT / removed).exists(), removed


def test_pytest_hook_uses_uv_with_the_dynamic_dev_extra():
    config = PREK_CONFIG.read_text(encoding="utf-8")
    assert "entry: uv\n" in config
    assert "{config_dir}[dev]" in config
    assert re.search(r"additional_dependencies:\n\s+- uv\s*$", config, re.MULTILINE)
    # No package pins are duplicated in the hook's isolated environment.
    block = config.split("additional_dependencies:", 1)[1]
    assert "==" not in block.split("\n\n")[0]


def test_hook_tool_pins_match_upstream_revs():
    pins = dict(
        re.match(r"([A-Za-z0-9_.-]+)==(.+)", line).groups() for line in _dev_lines() if "==" in line
    )
    lines = PREK_CONFIG.read_text(encoding="utf-8").splitlines()
    for package in ("ruff", "yamllint"):
        index = next(
            i
            for i, line in enumerate(lines)
            if line.strip().startswith("- repo:") and f"/{package}" in line
        )
        rev = re.search(r"# frozen: v(\S+)", lines[index + 1])
        assert rev, package
        assert pins[package] == rev.group(1)
