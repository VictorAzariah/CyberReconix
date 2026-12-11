"""Shared pytest fixtures for CyberReconix unit and local-lab integration tests."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.container import AppContainer  # noqa: E402
from app.main import create_app  # noqa: E402


@pytest.fixture()
def isolated_container(tmp_path: Path) -> AppContainer:
    db_path = tmp_path / "test_cyberreconix.db"
    vault_path = tmp_path / "test_vault.json"
    return AppContainer(db_path=db_path, vault_path=vault_path)


@pytest.fixture()
def test_app(isolated_container: AppContainer):
    return create_app(container=isolated_container)
