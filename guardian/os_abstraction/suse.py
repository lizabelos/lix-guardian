# -*- coding: utf-8 -*-
"""openSUSE / SLES distribution adapter."""

from __future__ import annotations

import logging
import re
import shutil
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from guardian.os_abstraction.base import OSAdapter, OSCapabilities

logger = logging.getLogger("guardian.os.suse")


class SuseAdapter(OSAdapter):
    """OS adapter for openSUSE and SLES systems (zypper/rpm, apache2)."""

    @property
    def family(self) -> str:
        return "suse"

    @property
    def capabilities(self) -> OSCapabilities:
        return OSCapabilities(
            package_management=bool(shutil.which("zypper") and shutil.which("rpm")),
            third_party_php_repo=False,
            distro_cve_tracking=True,
            has_systemd=self.has_systemd,
        )

    @property
    def apache_service_name(self) -> str:
        return "apache2"

    @property
    def apache_package_names(self) -> Tuple[str, ...]:
        return ("apache2",)

    @property
    def apache_base_dir(self) -> Path:
        return self.root_prefix / "etc" / "apache2"

    @property
    def apache_conf_dropin_dir(self) -> Path:
        return self.apache_base_dir / "conf.d"

    @property
    def apache_scan_dirs(self) -> List[Path]:
        return [self.apache_base_dir / "vhosts.d", self.apache_base_dir / "conf.d"]

    @property
    def apache_user_group(self) -> Tuple[str, str]:
        return ("wwwrun", "www")

    def enable_apache_modules(self, modules: List[str]) -> None:
        if shutil.which("a2enmod"):
            for mod in modules:
                self.runner.run(["a2enmod", mod], check=False, timeout=20)

    def get_installed_package_version(self, package_names: Tuple[str, ...]) -> Optional[Tuple[str, str]]:
        for pkg in package_names:
            res = self.runner.run(
                ["rpm", "-q", "--qf", "%{VERSION}-%{RELEASE}", pkg],
                read_only=True,
                check=False,
                timeout=15,
            )
            if res.ok and res.stdout and "not installed" not in res.stdout:
                return pkg, res.stdout.strip()
        return None

    def get_osv_ecosystem(self) -> Optional[str]:
        if self.info.distro_id.startswith("opensuse"):
            return "openSUSE"
        return "SUSE"

    def check_available_security_update(self, package_name: str) -> Optional[str]:
        res = self.runner.run(["zypper", "--non-interactive", "list-updates", "--category", "security"], read_only=True, check=False, timeout=60)
        if res.ok:
            for line in res.stdout.splitlines():
                if f"| {package_name} " in line:
                    cols = [c.strip() for c in line.split("|")]
                    if len(cols) >= 5:
                        return cols[4]
        return None

    def upgrade_packages(self, package_names: List[str], security_only: bool = True) -> Tuple[bool, str]:
        if not package_names:
            return True, "no packages specified"
        res = self.runner.run(["zypper", "--non-interactive", "update", *package_names], check=False, timeout=240)
        return res.ok, "\n".join(x for x in (res.stdout, res.stderr) if x).strip()

    def is_cve_patched_locally(self, package_name: str, cve_id: str) -> bool:
        res = self.runner.run(["rpm", "-q", "--changelog", package_name], read_only=True, check=False, timeout=15)
        return res.ok and cve_id.upper() in res.stdout.upper()

    def setup_php_repository(self, supported_versions: Dict[str, str], upgrade_to_latest: bool = False) -> None:
        self.runner.run(["zypper", "--non-interactive", "refresh"], check=False, timeout=90)

    def select_available_php_branches(self, supported_versions: Dict[str, str]) -> List[str]:
        res = self.runner.run(["zypper", "--non-interactive", "search", "-x", "php*-cli"], read_only=True, check=False, timeout=30)
        branches = set()
        for line in res.stdout.splitlines():
            m = re.search(r"\bphp(\d)(\d)?-cli\b", line)
            if m:
                if m.group(2):
                    branch = f"{m.group(1)}.{m.group(2)}"
                else:
                    branch = m.group(1)
                if not supported_versions or branch in supported_versions:
                    branches.add(branch)
        return sorted(branches)

    def install_php_branch(self, branch: str, requested_modules: List[str]) -> Tuple[bool, str]:
        nodot = branch.replace(".", "")
        pkgs = [f"php{nodot}", f"php{nodot}-cli", f"php{nodot}-fpm"]
        for mod in requested_modules:
            pkgs.append(f"php{nodot}-{mod}")
        res = self.runner.run(["zypper", "--non-interactive", "install", *pkgs], check=False, timeout=300)
        return res.ok, res.stderr

    def purge_old_php_versions(self, target_branch: str) -> None:
        return None

    def uninstall_all_php_packages(self) -> None:
        res = self.runner.run(["rpm", "-qa"], read_only=True, check=False, timeout=20)
        pkgs = [line.strip() for line in res.stdout.splitlines() if re.match(r"^php", line.strip())]
        if pkgs:
            self.runner.run(["zypper", "--non-interactive", "remove", *pkgs], check=False, timeout=240)

    def set_local_php_engine(self, enable: bool, branch: Optional[str] = None) -> None:
        if enable:
            self.runner.run(["systemctl", "enable", "--now", "php-fpm"], check=False, timeout=30)
        else:
            self.runner.run(["systemctl", "stop", "php-fpm"], check=False, timeout=30)

    def get_php_ini_conf_dirs(self, branch: Optional[str]) -> List[Path]:
        if branch:
            nodot = branch.replace(".", "")
            for cand in (
                self.root_prefix / "etc" / f"php{nodot}" / "conf.d",
                self.root_prefix / "etc" / f"php{nodot}" / "fpm" / "conf.d",
            ):
                if cand.exists():
                    return [cand]
        return []
