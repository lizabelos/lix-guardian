# -*- coding: utf-8 -*-
"""LIX Guardian - Modular security, crypto-agility, and patch management tool."""

from __future__ import annotations

import datetime
from typing import Optional, Union

__version__ = "2026.12.1"
APP_NAME = "guardian"
LEGACY_BIN_PATH = "/usr/local/bin/php_guardian"
ALIAS_BIN_PATH = "/usr/local/bin/guardian"
DEFAULT_CONFIG_DIR = "/etc/guardian"
DEFAULT_STATE_DIR = "/var/lib/guardian"
DEFAULT_LOG_FILE = "/var/log/guardian/guardian.log"
LEGACY_CONFIG_DIR = "/etc/php-guardian"


def compute_calver(build_number: Union[int, str], dt: Optional[datetime.date] = None) -> str:
    """Return YYYY.MM.BUILD version string."""
    d = dt or datetime.datetime.now(datetime.timezone.utc).date()
    return f"{d.year:04d}.{d.month:02d}.{int(build_number)}"
