"""The published package version and the version the CLI prints must agree."""

import re
from pathlib import Path

import k8s_monitor


def test_pyproject_version_matches_the_module():
    pyproject = Path(__file__).resolve().parents[1] / "pyproject.toml"
    text = pyproject.read_text(encoding="utf-8")
    match = re.search(r'^version = "([^"]+)"', text, re.MULTILINE)
    assert match, "pyproject.toml has no project version"
    assert match.group(1) == k8s_monitor.VERSION
