# -*- coding: utf-8 -*-
"""Generic Linux fallback adapter when a distribution is only partially supported."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from guardian.os_abstraction.base import OSAdapter, OSCapabilities

logger = logging.getLogger("guardian.os.generic")


class GenericLinuxAdapter(OSAdapter):
    """Graceful degradation adapter: disables package automation while preserving audits, hardening & crypto."""

    @property
    def family(self) -> str:
        return "generic"

    @property
    def capabilities(self) -> OSCapabilities:
        return OSCapabilities(
            package_management=False,
            third_party_php_repo=False,
            distro_cve_tracking=False,
            has_systemd=self.has_systemd,
        )

    @property
    def apache_service_name(self) -> str:
        if (self.root_prefix / "etc" / "httpd").exists():
            return "httpd"
        return "apache2"

    @property
    def apache_package_names(self) -> Tuple[str, ...]:
        return ("apache2", "httpd")

    @property
    def apache_base_dir(self) -> Path:
        if (self.root_prefix / "etc" / "httpd").exists():
            return self.root_prefix / "etc" / "httpd"
        return self.root_prefix / "etc" / "apache2"

    @property
    def apache_conf_dropin_dir(self) -> Path:
        if (self.apache_base_dir / "conf-available").exists():
            return self.apache_base_dir / "conf-available"
        return self.apache_base_dir / "conf.d"

    @property
    def apache_scan_dirs(self) -> List[Path]:
        dirs: List[Path] = []
        for sub in ("sites-enabled", "conf", "conf.d", "vhosts.d"):
            cand = self.apache_base_dir / sub
            if cand.exists():
                dirs.append(cand)
        return dirs

    def get_installed_package_version(self, package_names: Tuple[str, ...]) -> Optional[Tuple[str, str]]:
        return None

    def get_osv_ecosystem(self) -> Optional[str]:
        return None

    def setup_php_repository(self, supported_versions: Dict[str, str], upgrade_to_latest: bool = False) -> None:
        logger.warning(
            "Distribution '%s' partiellement supportee : gestion automatique des depots PHP desactivee.",
            self.info.pretty_name,
        )

    def select_available_php_branches(self, supported_versions: Dict[str, str]) -> List[str]:
        return []

    def install_php_branch(self, branch: str, requested_modules: List[str]) -> Tuple[bool, str]:
        logger.warning("Installation auto PHP ignoree sur distribution generique '%s'.", self.info.pretty_name)
        return False, "Package management disabled on generic OS"

    def purge_old_php_versions(self, target_branch: str) -> None:
        return None

    def uninstall_all_php_packages(self) -> None:
        logger.warning("Desinstallation auto des paquets PHP ignoree sur distribution generique.")

    def set_local_php_engine(self, enable: bool, branch: Optional[str] = None) -> None:
        return None

    def get_php_ini_conf_dirs(self, branch: Optional[str]) -> List[Path]:
        return []
