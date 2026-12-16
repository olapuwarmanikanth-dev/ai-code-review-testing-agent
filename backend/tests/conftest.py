"""Shared fixtures. Tests never need network, GitHub credentials or a paid model key."""

from __future__ import annotations

import json
import os
import shutil
from pathlib import Path
from typing import Any

import pytest

os.environ["AI_PROVIDER"] = "mock"
os.environ.pop("ANTHROPIC_API_KEY", None)
os.environ.pop("GITHUB_TOKEN", None)

REPO_ROOT = Path(__file__).resolve().parents[2]
SAMPLES = REPO_ROOT / "sample_repos"
SHOPCART = SAMPLES / "shopcart"


@pytest.fixture(scope="session")
def answer_key() -> dict[str, Any]:
    data: dict[str, Any] = json.loads((SAMPLES / "shopcart.expected.json").read_text("utf-8"))
    return data


@pytest.fixture
def shopcart_copy(tmp_path: Path) -> Path:
    """A private copy of the sample repository (tests may create git history in it)."""
    dst = tmp_path / "shopcart"
    shutil.copytree(SHOPCART, dst, ignore=shutil.ignore_patterns("__pycache__", ".pytest_cache"))
    return dst


def docker_available() -> bool:
    from revagent.sandbox import DockerSandbox

    return DockerSandbox.available()
