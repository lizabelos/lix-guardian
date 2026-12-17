# -*- coding: utf-8 -*-
"""Factory for detecting the appropriate distribution OSAdapter."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import TYPE_CHECKING

from guardian.os_abstraction.base import OSAdapter, OSInfo, parse_os_release
from guardian.os_abstraction.debian import DebianAdapter, UbuntuAdapter
from guardian.os_abstraction.generic import GenericLinuxAdapter
from guardian.os_abstraction.rhel import RhelAdapter
from guardian.os_abstraction.suse import SuseAdapter

if TYPE_CHECKING:
    from guardian.runner import CommandRunner

logger = logging.getLogger("guardian.os")

__all__ = [
    "OSAdapter",
    "OSInfo",
    "DebianAdapter",
    "UbuntuAdapter",
    "RhelAdapter",
    "SuseAdapter",
    "GenericLinuxAdapter",
    "detect_os_adapter",
]


def detect_os_adapter(runner: "CommandRunner", root_prefix: Path = Path("/")) -> OSAdapter:
    """Detect the local Linux distribution and return a matching OSAdapter."""
    info = parse_os_release(root_prefix=root_prefix)
    like = set(info.id_like)

    if info.distro_id == "ubuntu" or "ubuntu" in like:
        return UbuntuAdapter(info, runner, root_prefix=root_prefix)
    if info.distro_id == "debian" or "debian" in like:
        return DebianAdapter(info, runner, root_prefix=root_prefix)
    if info.distro_id in ("almalinux", "rocky", "rhel", "centos", "ol", "fedora") or ({"rhel", "fedora"} & like):
        return RhelAdapter(info, runner, root_prefix=root_prefix)
    if info.distro_id.startswith("opensuse") or info.distro_id in ("sles", "suse") or "suse" in like:
        return SuseAdapter(info, runner, root_prefix=root_prefix)

    logger.warning(
        "Distribution '%s' (id=%s) non reconnue nativement : mode degrade (audit, durcissement et crypto-agilite actifs, gestion paquets desactivee).",
        info.pretty_name,
        info.distro_id,
    )
    return GenericLinuxAdapter(info, runner, root_prefix=root_prefix)
