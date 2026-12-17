# -*- coding: utf-8 -*-
"""Shared pytest fixtures for LIX Guardian tests."""

import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


@pytest.fixture
def temp_env(tmp_path: Path):
    cfg_dir = tmp_path / "etc" / "guardian"
    state_dir = tmp_path / "var" / "lib" / "guardian"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    state_dir.mkdir(parents=True, exist_ok=True)
    return tmp_path, cfg_dir, state_dir
