"""Shared pytest fixtures for hermes-tls-extract tests."""

from __future__ import annotations

from pathlib import Path

import pytest

import tls_extract.config


@pytest.fixture(autouse=True)
def _isolate_default_config_path(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Ensure tests never read the host user's real ~/.config/hermes-tls-extract/config.yaml."""
    monkeypatch.setattr(tls_extract.config, "DEFAULT_CONFIG_PATH", tmp_path / "no-user-config.yaml")


@pytest.fixture
def repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


@pytest.fixture
def clean_env() -> dict[str, str]:
    """Isolated empty environment mapping so tests never depend on host env vars."""
    return {}
