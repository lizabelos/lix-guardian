# -*- coding: utf-8 -*-
"""RHEL / AlmaLinux / Rocky / CentOS / Fedora distribution adapter."""

from __future__ import annotations

import logging
import re
import shutil
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from guardian.os_abstraction.base import OSAdapter, OSCapabilities

logger = logging.getLogger("guardian.os.rhel")


def _ver_key(ver_str: str) -> Tuple[int, ...]:
    m = re.match(r"^(\d+)\.(\d+)(?:\.(\d+))?", str(ver_str))
    if not m:
        return (0, 0, 0)
    return tuple(int(x or 0) for x in m.groups())


class RhelAdapter(OSAdapter):
    """OS adapter for Enterprise Linux (AlmaLinux, Rocky, RHEL, CentOS) and Fedora."""

    @property
    def is_fedora(self) -> bool:
        return self.info.distro_id == "fedora"

    @property
    def family(self) -> str:
        return "fedora" if self.is_fedora else "rhel"

    @property
    def capabilities(self) -> OSCapabilities:
        has_dnf = bool(shutil.which("dnf") or shutil.which("yum"))
        return OSCapabilities(
            package_management=bool(has_dnf and shutil.which("rpm")),
            third_party_php_repo=not self.is_fedora,
            distro_cve_tracking=True,
            has_systemd=self.has_systemd,
        )

    @property
    def _pkg_mgr(self) -> str:
        return "dnf" if shutil.which("dnf") else "yum"

    @property
    def apache_service_name(self) -> str:
        return "httpd"

    @property
    def apache_package_names(self) -> Tuple[str, ...]:
        return ("httpd", "httpd-core")

    @property
    def apache_base_dir(self) -> Path:
        return self.root_prefix / "etc" / "httpd"

    @property
    def apache_conf_dropin_dir(self) -> Path:
        return self.apache_base_dir / "conf.d"

    @property
    def apache_scan_dirs(self) -> List[Path]:
        return [self.apache_base_dir / "conf", self.apache_base_dir / "conf.d"]

    @property
    def apache_user_group(self) -> Tuple[str, str]:
        return ("apache", "apache")

    @property
    def ssh_service_name(self) -> str:
        return "sshd"

    def get_installed_package_version(self, package_names: Tuple[str, ...]) -> Optional[Tuple[str, str]]:
        for pkg in package_names:
            res = self.runner.run(
                ["rpm", "-q", "--qf", "%{VERSION}-%{RELEASE}", pkg],
                read_only=True,
                check=False,
                timeout=15,
            )
            if res.ok and res.stdout and "not installed" not in res.stdout:
                # Strip dist-tag arch suffix if any; keep full EL version-release (e.g. 2.4.57-11.el9_4)
                ver = re.sub(r"\.(x86_64|aarch64|noarch)$", "", res.stdout.strip())
                return pkg, ver
        return None

    def get_osv_ecosystem(self) -> Optional[str]:
        major = self.info.major_version
        did = self.info.distro_id
        if did == "almalinux":
            return f"AlmaLinux:{major}" if major else "AlmaLinux"
        if did == "rocky":
            return f"Rocky Linux:{major}" if major else "Rocky Linux"
        if did in ("rhel", "centos"):
            return f"Red Hat:enterprise_linux:{major}" if major else "Red Hat"
        if did == "fedora":
            return f"Fedora:{major}" if major else "Fedora"
        return None

    def check_available_security_update(self, package_name: str) -> Optional[str]:
        res = self.runner.run(
            [self._pkg_mgr, "check-update", "--security", "-q", package_name],
            read_only=True,
            check=False,
            timeout=60,
        )
        # dnf check-update exits 100 when updates are available.
        if res.returncode == 100:
            for line in res.stdout.splitlines():
                parts = line.split()
                if len(parts) >= 2 and parts[0].startswith(f"{package_name}."):
                    return parts[1]
        return None

    def upgrade_packages(self, package_names: List[str], security_only: bool = True) -> Tuple[bool, str]:
        if not package_names:
            return True, "no packages specified"
        cmd = [self._pkg_mgr, "upgrade", "-y"]
        if security_only:
            cmd.append("--security")
        cmd.extend(package_names)
        res = self.runner.run(cmd, check=False, timeout=240)
        diag = "\n".join(x for x in (res.stdout, res.stderr) if x).strip()
        return res.ok, diag

    def is_cve_patched_locally(self, package_name: str, cve_id: str) -> bool:
        res = self.runner.run(["rpm", "-q", "--changelog", package_name], read_only=True, check=False, timeout=15)
        if res.ok and cve_id.upper() in res.stdout.upper():
            return True
        return False

    def _get_rhel_major(self) -> str:
        if self.info.major_version:
            return self.info.major_version
        res = self.runner.run(["rpm", "-E", "%rhel"], read_only=True, check=False, timeout=10)
        val = res.stdout.strip()
        return val if val.isdigit() else "9"

    def setup_php_repository(self, supported_versions: Dict[str, str], upgrade_to_latest: bool = False) -> None:
        if self.is_fedora:
            self.runner.run([self._pkg_mgr, "makecache", "-q"], check=False, timeout=90)
            return

        logger.info("Verification du depot PHP Remi pour RHEL/AlmaLinux...")
        rhel_ver = self._get_rhel_major()
        epel = self.runner.run(["rpm", "-q", "epel-release"], read_only=True, check=False, timeout=15)
        if not epel.ok:
            self.runner.run([self._pkg_mgr, "install", "-y", "epel-release"], check=False, timeout=120)

        remi = self.runner.run(["rpm", "-q", "remi-release"], read_only=True, check=False, timeout=15)
        if not remi.ok:
            remi_url = f"https://rpms.remirepo.net/enterprise/remi-release-{rhel_ver}.rpm"
            self.runner.run([self._pkg_mgr, "install", "-y", remi_url], check=False, timeout=120)

        self.runner.run([self._pkg_mgr, "makecache", "-q"], check=False, timeout=120)

    def select_available_php_branches(self, supported_versions: Dict[str, str]) -> List[str]:
        if self.is_fedora:
            res = self.runner.run([self._pkg_mgr, "info", "-q", "php-cli"], read_only=True, check=False, timeout=20)
            m = re.search(r"Version\s*:\s*(\d+\.\d+)", res.stdout)
            if m:
                branch = m.group(1)
                if not supported_versions or branch in supported_versions:
                    return [branch]
            return []

        res = self.runner.run([self._pkg_mgr, "module", "list", "php", "-q"], read_only=True, check=False, timeout=30)
        branches: List[str] = []
        seen = set()
        for line in res.stdout.splitlines():
            m = re.search(r"\bremi-(\d+\.\d+)\b", line)
            if not m:
                continue
            branch = m.group(1)
            if branch in seen:
                continue
            if supported_versions and branch not in supported_versions:
                continue
            seen.add(branch)
            branches.append(branch)
        return sorted(branches, key=_ver_key)

    def install_php_branch(self, branch: str, requested_modules: List[str]) -> Tuple[bool, str]:
        if not self.is_fedora:
            mod_list = self.runner.run(
                [self._pkg_mgr, "module", "list", "--enabled", "php", "-q"],
                read_only=True,
                check=False,
                timeout=20,
            )
            if f"remi-{branch}" not in mod_list.stdout:
                logger.info("Bascule du module DNF vers php:remi-%s...", branch)
                self.runner.run([self._pkg_mgr, "module", "reset", "php", "-y"], check=False, timeout=60)
                self.runner.run([self._pkg_mgr, "module", "enable", f"php:remi-{branch}", "-y"], check=False, timeout=60)

        rhel_mod_map = {
            "mysql": "php-mysqlnd",
            "phpdbg": "php-dbg",
            "sqlite3": "php-pdo",
            "apcu": "php-pecl-apcu",
            "imagick": "php-pecl-imagick",
            "zip": "php-pecl-zip",
        }
        packages_to_install = ["php", "php-cli", "php-common", "php-fpm"]
        for mod in requested_modules:
            if mod in ("cli", "common", "readline"):
                continue
            pkg_cand = rhel_mod_map.get(mod, f"php-{mod}")
            chk = self.runner.run(
                [self._pkg_mgr, "repoquery", "-q", "--whatprovides", pkg_cand],
                read_only=True,
                check=False,
                timeout=20,
            )
            if chk.ok and chk.stdout.strip():
                packages_to_install.append(pkg_cand)
            else:
                logger.info("Module ignore sur %s (non disponible ou integre) : %s", self._pkg_mgr, pkg_cand)

        logger.info("Installation / mise a jour des paquets DNF pour PHP %s...", branch)
        res = self.runner.run(
            [self._pkg_mgr, "install", "-y", *sorted(set(packages_to_install))],
            check=False,
            timeout=300,
        )
        self.runner.run([self._pkg_mgr, "distro-sync", "-y", "php*"], check=False, timeout=300)
        return res.ok, res.stderr

    def purge_old_php_versions(self, target_branch: str) -> None:
        target_nodot = target_branch.replace(".", "")
        res = self.runner.run(["rpm", "-qa"], read_only=True, check=False, timeout=20)
        old_scl_pkgs = [
            line.strip()
            for line in res.stdout.splitlines()
            if re.match(r"^php(\d\d)-", line.strip()) and not line.strip().startswith(f"php{target_nodot}-")
        ]
        if old_scl_pkgs:
            logger.info("Suppression des anciens paquets SCL PHP (%d)...", len(old_scl_pkgs))
            self.runner.run([self._pkg_mgr, "remove", "-y", *old_scl_pkgs], check=False, timeout=240)

    def uninstall_all_php_packages(self) -> None:
        res = self.runner.run(["rpm", "-qa"], read_only=True, check=False, timeout=20)
        pkgs = [line.strip() for line in res.stdout.splitlines() if re.match(r"^php", line.strip())]
        if pkgs:
            logger.info("Suppression de %d paquet(s) PHP sous RHEL/AlmaLinux...", len(pkgs))
            self.runner.run([self._pkg_mgr, "remove", "-y", *pkgs], check=False, timeout=240)

    def set_local_php_engine(self, enable: bool, branch: Optional[str] = None) -> None:
        php_conf = self.apache_conf_dropin_dir / "php.conf"
        php_conf_bak = self.apache_conf_dropin_dir / "php.conf.disabled_by_guardian"
        if enable:
            if not self.runner.is_readonly_mode and php_conf_bak.exists() and not php_conf.exists():
                php_conf_bak.rename(php_conf)
            unit_check = self.runner.run(
                ["systemctl", "list-unit-files", "php-fpm.service"],
                read_only=True,
                check=False,
                timeout=10,
            )
            if unit_check.ok and "php-fpm.service" in unit_check.stdout:
                self.runner.run(["systemctl", "enable", "--now", "php-fpm"], check=False, timeout=30)
        else:
            if not self.runner.is_readonly_mode and php_conf.exists():
                php_conf.rename(php_conf_bak)
            self.runner.run(["systemctl", "stop", "php-fpm"], check=False, timeout=30)

    def get_php_ini_conf_dirs(self, branch: Optional[str]) -> List[Path]:
        ini_dir = self.root_prefix / "etc" / "php.d"
        return [ini_dir] if ini_dir.exists() else []

    def uses_php_fpm(self) -> bool:
        # On EL8+/EL9+/Fedora, httpd runs PHP via php-fpm + proxy_fcgi by default.
        php_conf = self.apache_conf_dropin_dir / "php.conf"
        if php_conf.exists():
            try:
                text = php_conf.read_text(encoding="utf-8", errors="ignore")
                if "proxy:unix:" in text or "fcgi://" in text or "SetHandler" in text:
                    return True
            except OSError:
                pass
        return self.is_service_active("php-fpm")
