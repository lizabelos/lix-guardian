# -*- coding: utf-8 -*-
"""Base classes and OS detection helpers for the multi-distro OS abstraction layer."""

from __future__ import annotations

import logging
import re
import shutil
from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Dict, List, Optional, Set, Tuple

if TYPE_CHECKING:
    from guardian.runner import CommandRunner

logger = logging.getLogger("guardian.os")


@dataclass(frozen=True)
class OSInfo:
    """Normalized Linux distribution metadata parsed from /etc/os-release."""

    distro_id: str
    id_like: Tuple[str, ...]
    version_id: str
    major_version: str
    version_codename: str
    pretty_name: str


@dataclass(frozen=True)
class OSCapabilities:
    """Capabilities supported by a distribution adapter."""

    package_management: bool
    third_party_php_repo: bool
    distro_cve_tracking: bool
    has_systemd: bool


def parse_os_release(root_prefix: Path = Path("/")) -> OSInfo:
    """Parse /etc/os-release (or fallback files) into OSInfo."""
    candidates = [
        root_prefix / "etc" / "os-release",
        root_prefix / "usr" / "lib" / "os-release",
    ]
    raw: Dict[str, str] = {}
    for candidate in candidates:
        if candidate.exists():
            try:
                for line in candidate.read_text(encoding="utf-8", errors="replace").splitlines():
                    line = line.strip()
                    if not line or line.startswith("#") or "=" not in line:
                        continue
                    key, val = line.split("=", 1)
                    raw[key.strip()] = val.strip().strip('"').strip("'")
                break
            except OSError:
                continue

    distro_id = raw.get("ID", "").lower().strip()
    id_like_raw = raw.get("ID_LIKE", "").lower().strip()
    id_like = tuple(p for p in id_like_raw.split() if p)
    version_id = raw.get("VERSION_ID", "").strip()
    version_codename = raw.get("VERSION_CODENAME", "").strip().lower()
    pretty_name = raw.get("PRETTY_NAME", "") or raw.get("NAME", "") or distro_id or "Unknown Linux"

    if not distro_id:
        if (root_prefix / "etc" / "debian_version").exists():
            distro_id = "debian"
        elif (root_prefix / "etc" / "redhat-release").exists():
            rh_text = (root_prefix / "etc" / "redhat-release").read_text(encoding="utf-8", errors="ignore").lower()
            if "almalinux" in rh_text:
                distro_id = "almalinux"
            elif "rocky" in rh_text:
                distro_id = "rocky"
            elif "fedora" in rh_text:
                distro_id = "fedora"
            else:
                distro_id = "rhel"
            m_ver = re.search(r"release\s+(\d+(?:\.\d+)?)", rh_text)
            if m_ver and not version_id:
                version_id = m_ver.group(1)
        elif (root_prefix / "etc" / "SuSE-release").exists():
            distro_id = "opensuse"

    major_match = re.match(r"^(\d+)", version_id)
    major_version = major_match.group(1) if major_match else ""

    return OSInfo(
        distro_id=distro_id or "unknown",
        id_like=id_like,
        version_id=version_id,
        major_version=major_version,
        version_codename=version_codename,
        pretty_name=pretty_name,
    )


class OSAdapter(ABC):
    """Abstract interface encapsulating distribution-specific paths, services, and packages."""

    def __init__(self, info: OSInfo, runner: "CommandRunner", root_prefix: Path = Path("/")) -> None:
        self.info = info
        self.runner = runner
        self.root_prefix = root_prefix
        self._restart_required: Set[str] = set()

    @property
    @abstractmethod
    def family(self) -> str:
        """Distribution family identifier (e.g., debian, ubuntu, rhel, suse, generic)."""

    @property
    @abstractmethod
    def capabilities(self) -> OSCapabilities:
        """Feature flags supported on this OS."""

    @property
    def has_systemd(self) -> bool:
        return (self.root_prefix / "run" / "systemd" / "system").exists()

    # ----- Paths & Service Names -----
    @property
    @abstractmethod
    def apache_service_name(self) -> str:
        """Systemd unit name for Apache/httpd."""

    @property
    @abstractmethod
    def apache_package_names(self) -> Tuple[str, ...]:
        """Possible package names for Apache/httpd."""

    @property
    @abstractmethod
    def apache_base_dir(self) -> Path:
        """Base configuration directory (/etc/apache2 or /etc/httpd)."""

    @property
    @abstractmethod
    def apache_conf_dropin_dir(self) -> Path:
        """Directory where Guardian places Apache drop-in config files."""

    @property
    @abstractmethod
    def apache_scan_dirs(self) -> List[Path]:
        """Directories scanned for Apache VirtualHosts and ProxyPass rules."""

    @property
    def apache_user_group(self) -> Tuple[str, str]:
        """Default (user, group) owning Apache static web content."""
        return ("www-data", "www-data")

    @property
    def ssh_service_name(self) -> str:
        """Systemd unit name for OpenSSH server (ssh vs sshd)."""
        return "sshd"

    @property
    def ssh_binary(self) -> str:
        return shutil.which("sshd") or "/usr/sbin/sshd"

    @property
    def openvpn_binary(self) -> str:
        return shutil.which("openvpn") or "/usr/sbin/openvpn"

    @property
    def apache_ctl_binary(self) -> str:
        for cand in ("apache2ctl", "apachectl", "httpd"):
            found = shutil.which(cand)
            if found:
                return found
        return "/usr/sbin/apachectl"

    # ----- Apache Helpers -----
    def is_apache_installed(self) -> bool:
        if any(shutil.which(b) for b in ("apache2ctl", "apachectl", "httpd", "apache2")):
            return True
        return (self.apache_base_dir).exists()

    def get_apache_binary_version(self) -> Optional[str]:
        ctl = self.apache_ctl_binary
        res = self.runner.run([ctl, "-v"], read_only=True, check=False, timeout=15)
        if not res.ok:
            # Try httpd -v directly as fallback
            res = self.runner.run(["httpd", "-v"], read_only=True, check=False, timeout=15)
        m = re.search(r"Apache/(\d+\.\d+\.\d+)", res.stdout or res.stderr)
        return m.group(1) if m else None

    def validate_apache_config(self) -> Tuple[bool, str]:
        ctl = self.apache_ctl_binary
        res = self.runner.run([ctl, "-t"], read_only=True, check=False, timeout=20)
        diag = "\n".join(x for x in (res.stdout, res.stderr) if x).strip()
        return res.ok, diag

    def is_apache_module_enabled(self, module_name: str) -> bool:
        ctl = self.apache_ctl_binary
        res = self.runner.run([ctl, "-M"], read_only=True, check=False, timeout=15)
        if res.ok and re.search(rf"\b{re.escape(module_name)}_module\b", res.stdout):
            return True
        return False

    def find_apache_mod_ssl_path(self) -> Optional[Path]:
        candidates = [
            self.root_prefix / "usr/lib/apache2/modules/mod_ssl.so",
            self.root_prefix / "usr/lib64/httpd/modules/mod_ssl.so",
            self.root_prefix / "etc/httpd/modules/mod_ssl.so",
            self.root_prefix / "usr/lib64/apache2/modules/mod_ssl.so",
            self.root_prefix / "usr/lib/httpd/modules/mod_ssl.so",
            self.root_prefix / "usr/lib64/apache2-prefork/mod_ssl.so",
        ]
        for cand in candidates:
            if cand.exists():
                return cand
        return None

    def enable_apache_conf(self, conf_path: Path) -> None:
        """Enable a drop-in Apache configuration file if the distro requires activation."""
        return None

    def disable_apache_conf(self, conf_path: Path) -> None:
        """Disable/remove an Apache drop-in configuration file."""
        if conf_path.exists():
            conf_path.unlink()

    def enable_apache_modules(self, modules: List[str]) -> None:
        """Ensure required Apache modules are loaded if supported by distro tooling."""
        return None

    # ----- Service Management -----
    def is_service_active(self, service_name: str) -> bool:
        if not self.has_systemd:
            return False
        res = self.runner.run(["systemctl", "is-active", service_name], read_only=True, check=False, timeout=10)
        return res.ok and res.stdout.strip() == "active"

    def reload_service(self, service_name: str) -> Tuple[bool, str]:
        """Reload an active service, or restart it if a pending change cannot be loaded on the fly."""
        if not self.has_systemd:
            logger.debug("Systemd non actif : reload de %s ignore (validation syntaxique uniquement).", service_name)
            return True, "systemd inactive (skipped reload)"
        if not self.is_service_active(service_name):
            logger.info("Service %s non actif : reload ignore apres validation.", service_name)
            return True, f"{service_name} not active (skipped reload)"
        action = "restart" if service_name in self._restart_required else "reload"
        res = self.runner.run(["systemctl", action, service_name], check=False, timeout=120)
        if not res.ok:
            diag = "\n".join(x for x in (res.stdout, res.stderr) if x).strip()
            return False, diag
        self._restart_required.discard(service_name)
        return True, f"{action}ed"

    # ----- Package & CVE Introspection -----
    @abstractmethod
    def get_installed_package_version(self, package_names: Tuple[str, ...]) -> Optional[Tuple[str, str]]:
        """Return (package_name, distro_version) for the first installed package, or None."""

    @abstractmethod
    def get_osv_ecosystem(self) -> Optional[str]:
        """Return the OSV.dev ecosystem string for this distro (e.g. 'Debian:12'), or None."""

    def check_available_security_update(self, package_name: str) -> Optional[str]:
        """Return available candidate version if an update is available, else None."""
        return None

    def upgrade_packages(self, package_names: List[str], security_only: bool = True) -> Tuple[bool, str]:
        """Upgrade specified packages. Returns (success, output)."""
        return False, "Package management not supported on this OS"

    def is_cve_patched_locally(self, package_name: str, cve_id: str) -> bool:
        """Check local package changelog/metadata for backported CVE fixes."""
        return False

    def is_package_manager_locked(self) -> Optional[str]:
        """Return description of an active package manager lock holder, or None."""
        return None

    def refresh_package_index(self, force: bool = False) -> bool:
        """Refresh package repository metadata if needed/stale."""
        return True

    # ----- PHP Management -----
    @abstractmethod
    def setup_php_repository(self, supported_versions: Dict[str, str], upgrade_to_latest: bool = False) -> None:
        """Configure PHP package repositories when applicable."""

    @abstractmethod
    def select_available_php_branches(self, supported_versions: Dict[str, str]) -> List[str]:
        """Return sorted list of stable PHP branches available in package repositories."""

    @abstractmethod
    def install_php_branch(self, branch: str, requested_modules: List[str]) -> Tuple[bool, str]:
        """Install or upgrade PHP and requested modules for *branch*."""

    @abstractmethod
    def purge_old_php_versions(self, target_branch: str) -> None:
        """Remove PHP packages belonging to branches other than *target_branch*."""

    @abstractmethod
    def uninstall_all_php_packages(self) -> None:
        """Remove all installed PHP packages."""

    @abstractmethod
    def set_local_php_engine(self, enable: bool, branch: Optional[str] = None) -> None:
        """Enable or disable local PHP execution in Apache / php-fpm."""

    @abstractmethod
    def get_php_ini_conf_dirs(self, branch: Optional[str]) -> List[Path]:
        """Return php.ini conf.d directories for the active PHP installation."""

    def uses_php_fpm(self) -> bool:
        """Return True if local PHP runs primarily via php-fpm/proxy_fcgi instead of mod_php."""
        return False
