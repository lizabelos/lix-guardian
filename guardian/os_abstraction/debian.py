# -*- coding: utf-8 -*-
"""Debian and Ubuntu distribution adapters."""

from __future__ import annotations

import glob
import gzip
import logging
import re
import shutil
import ssl
import time
import urllib.request
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from guardian.lock import detect_linux_file_lock_holder
from guardian.os_abstraction.base import OSAdapter, OSCapabilities
from guardian.transaction import atomic_write_bytes, atomic_write_text

logger = logging.getLogger("guardian.os.debian")

APT_OPTS = [
    "-y",
    "-o",
    "Dpkg::Options::=--force-confdef",
    "-o",
    "Dpkg::Options::=--force-confold",
]

APT_NET_OPTS = [
    "-o",
    "Acquire::http::Timeout=15",
    "-o",
    "Acquire::https::Timeout=15",
    "-o",
    "Acquire::ftp::Timeout=15",
    "-o",
    "Acquire::Retries=2",
]


def _ver_key(ver_str: str) -> Tuple[int, ...]:
    m = re.match(r"^(\d+)\.(\d+)(?:\.(\d+))?", str(ver_str))
    if not m:
        return (0, 0, 0)
    return tuple(int(x or 0) for x in m.groups())


class DebianAdapter(OSAdapter):
    """OS adapter for Debian systems (apt/dpkg, apache2, deb.sury.org)."""

    def __init__(self, info, runner, root_prefix: Path = Path("/")) -> None:
        super().__init__(info, runner, root_prefix=root_prefix)
        self._apt_updated: bool = False

    @property
    def family(self) -> str:
        return "debian"

    @property
    def capabilities(self) -> OSCapabilities:
        return OSCapabilities(
            package_management=bool(shutil.which("apt-get") and shutil.which("dpkg")),
            third_party_php_repo=True,
            distro_cve_tracking=True,
            has_systemd=self.has_systemd,
        )

    @property
    def apache_service_name(self) -> str:
        return "apache2"

    @property
    def apache_package_names(self) -> Tuple[str, ...]:
        return ("apache2", "apache2-bin")

    @property
    def apache_base_dir(self) -> Path:
        return self.root_prefix / "etc" / "apache2"

    @property
    def apache_conf_dropin_dir(self) -> Path:
        return self.apache_base_dir / "conf-available"

    @property
    def apache_scan_dirs(self) -> List[Path]:
        return [self.apache_base_dir / "sites-enabled"]

    @property
    def ssh_service_name(self) -> str:
        # Debian/Ubuntu use ssh.service (often aliased to sshd.service).
        if (self.root_prefix / "lib" / "systemd" / "system" / "ssh.service").exists() or (
            self.root_prefix / "usr" / "lib" / "systemd" / "system" / "ssh.service"
        ).exists():
            return "ssh"
        return "sshd"

    def enable_apache_conf(self, conf_path: Path) -> None:
        self.runner.run(["a2enconf", conf_path.stem], check=False, timeout=30)

    def disable_apache_conf(self, conf_path: Path) -> None:
        self.runner.run(["a2disconf", conf_path.stem], check=False, timeout=30)

    def enable_apache_modules(self, modules: List[str]) -> None:
        if modules:
            self.runner.run(["a2enmod", *modules], check=False, timeout=30)

    def get_installed_package_version(self, package_names: Tuple[str, ...]) -> Optional[Tuple[str, str]]:
        for pkg in package_names:
            res = self.runner.run(
                ["dpkg-query", "-W", "-f=${Status}\t${Version}", pkg],
                read_only=True,
                check=False,
                timeout=15,
            )
            if res.ok and "install ok installed" in res.stdout:
                parts = res.stdout.split("\t", 1)
                if len(parts) == 2 and parts[1].strip():
                    return pkg, parts[1].strip()
        return None

    def get_osv_ecosystem(self) -> Optional[str]:
        if self.info.major_version:
            return f"Debian:{self.info.major_version}"
        return "Debian"

    def is_package_manager_locked(self) -> Optional[str]:
        lock_paths = [
            self.root_prefix / "var" / "lib" / "apt" / "lists" / "lock",
            self.root_prefix / "var" / "lib" / "dpkg" / "lock-frontend",
            self.root_prefix / "var" / "lib" / "dpkg" / "lock",
            self.root_prefix / "var" / "cache" / "apt" / "archives" / "lock",
        ]
        return detect_linux_file_lock_holder(lock_paths)

    def _apt_cache_age_seconds(self) -> float:
        newest = 0.0
        stamp = self.root_prefix / "var" / "lib" / "apt" / "periodic" / "update-success-stamp"
        if stamp.exists():
            try:
                newest = max(newest, stamp.stat().st_mtime)
            except OSError:
                pass
        lists_dir = self.root_prefix / "var" / "lib" / "apt" / "lists"
        if lists_dir.exists():
            try:
                for p in lists_dir.iterdir():
                    if p.is_file() and ("Release" in p.name or "Packages" in p.name):
                        newest = max(newest, p.stat().st_mtime)
            except OSError:
                pass
        if newest <= 0.0:
            return float("inf")
        return max(0.0, time.time() - newest)

    def refresh_package_index(self, force: bool = False, max_age_seconds: int = 3600) -> bool:
        if self._apt_updated and not force:
            return True
        if not force and self._apt_cache_age_seconds() < max_age_seconds:
            logger.debug("Cache APT recent (< %ds) : apt-get update ignore.", max_age_seconds)
            self._apt_updated = True
            return True
        holder = self.is_package_manager_locked()
        if holder:
            logger.warning("Verrou APT/DPKG detenu par %s — report de apt-get update au prochain cycle.", holder)
            return False
        res = self.runner.run(["apt-get", "update", "-q", *APT_NET_OPTS], check=False, timeout=90)
        if res.ok:
            self._apt_updated = True
        return res.ok

    def check_available_security_update(self, package_name: str) -> Optional[str]:
        self.refresh_package_index(force=False)
        res = self.runner.run(["apt-cache", "policy", package_name], read_only=True, check=False, timeout=20)
        if not res.ok:
            return None
        inst_match = re.search(r"Installed:\s*(\S+)", res.stdout)
        cand_match = re.search(r"Candidate:\s*(\S+)", res.stdout)
        if not inst_match or not cand_match:
            return None
        inst, cand = inst_match.group(1), cand_match.group(1)
        if cand in ("(none)", inst) or inst == "(none)":
            return None
        return cand

    def upgrade_packages(self, package_names: List[str], security_only: bool = True) -> Tuple[bool, str]:
        if not package_names:
            return True, "no packages specified"
        holder = self.is_package_manager_locked()
        if holder:
            msg = f"Verrou APT/DPKG detenu par {holder} — mise a jour reportee au prochain cycle."
            logger.warning(msg)
            return False, msg
        self.refresh_package_index(force=False)
        res = self.runner.run(
            ["apt-get", "install", "--only-upgrade", *APT_OPTS, *APT_NET_OPTS, *package_names],
            check=False,
            timeout=180,
        )
        diag = "\n".join(x for x in (res.stdout, res.stderr) if x).strip()
        return res.ok, diag

    def is_cve_patched_locally(self, package_name: str, cve_id: str) -> bool:
        changelog_paths = [
            self.root_prefix / "usr" / "share" / "doc" / package_name / "changelog.Debian.gz",
            self.root_prefix / "usr" / "share" / "doc" / package_name / "changelog.gz",
        ]
        for path in changelog_paths:
            if path.exists():
                try:
                    with gzip.open(str(path), "rt", encoding="utf-8", errors="ignore") as fh:
                        if cve_id.upper() in fh.read().upper():
                            return True
                except OSError:
                    continue
        return False

    def _get_codename(self) -> str:
        if self.info.version_codename:
            return self.info.version_codename
        res = self.runner.run(["lsb_release", "-sc"], read_only=True, check=False, timeout=10)
        return res.stdout.strip() or "bookworm"

    def setup_php_repository(self, supported_versions: Dict[str, str], upgrade_to_latest: bool = False) -> None:
        codename = self._get_codename()
        keyring_path = self.root_prefix / "usr" / "share" / "keyrings" / "deb.sury.org-php.gpg"
        source_list = self.root_prefix / "etc" / "apt" / "sources.list.d" / "php-sury.list"
        source_content = f"deb [signed-by={keyring_path}] https://packages.sury.org/php/ {codename} main\n"

        if (
            keyring_path.exists()
            and source_list.exists()
            and source_list.read_text(encoding="utf-8", errors="ignore") == source_content
        ):
            self.refresh_package_index(force=False)
            return

        logger.info("Configuration du depot officiel PHP (deb.sury.org) pour Debian...")
        holder = self.is_package_manager_locked()
        if holder:
            logger.warning("Verrou APT/DPKG detenu par %s — configuration depot reportee.", holder)
            return

        prereqs = ["apt-transport-https", "ca-certificates", "curl", "lsb-release", "gnupg"]
        missing_prereqs = [
            p for p in prereqs if not self.get_installed_package_version((p,))
        ]
        if missing_prereqs:
            self.refresh_package_index(force=False)
            self.runner.run(
                ["apt-get", "install", *APT_OPTS, *APT_NET_OPTS, *missing_prereqs],
                check=False,
                timeout=120,
            )

        if not keyring_path.exists() and not self.runner.is_readonly_mode:
            try:
                ctx = ssl.create_default_context()
                req = urllib.request.Request("https://packages.sury.org/php/apt.gpg")
                with urllib.request.urlopen(req, timeout=10, context=ctx) as resp:
                    atomic_write_bytes(keyring_path, resp.read(), mode=0o644)
            except Exception as exc:
                logger.warning("Impossible de telecharger la cle GPG de Sury : %s", exc)

        if keyring_path.exists() and not self.runner.is_readonly_mode:
            if not source_list.exists() or source_list.read_text(encoding="utf-8", errors="ignore") != source_content:
                atomic_write_text(source_list, source_content, mode=0o644)
                logger.info("Fichier sources.list.d mis a jour pour deb.sury.org (%s).", codename)

        self.refresh_package_index(force=True)

    def select_available_php_branches(self, supported_versions: Dict[str, str]) -> List[str]:
        res = self.runner.run(["apt-cache", "pkgnames", "php"], read_only=True, check=False, timeout=20)
        available: List[str] = []
        seen = set()
        for line in res.stdout.splitlines():
            m = re.match(r"^php(\d+\.\d+)-cli$", line.strip())
            if not m:
                continue
            branch = m.group(1)
            if branch in seen:
                continue
            if supported_versions and branch not in supported_versions:
                continue
            policy = self.runner.run(["apt-cache", "policy", f"php{branch}-cli"], read_only=True, check=False, timeout=15)
            cand_match = re.search(r"Candidate:\s*(\S+)", policy.stdout)
            if cand_match:
                cand_ver = cand_match.group(1)
                if cand_ver != "(none)" and not re.search(r"(rc|alpha|beta|dev)", cand_ver, re.I):
                    seen.add(branch)
                    available.append(branch)
        return sorted(available, key=_ver_key)

    def install_php_branch(self, branch: str, requested_modules: List[str]) -> Tuple[bool, str]:
        candidates = [f"php{branch}", f"libapache2-mod-php{branch}"]
        for mod in requested_modules:
            candidates.append(f"php{branch}-{mod}")

        needs_action: List[str] = []
        for pkg in candidates:
            pol = self.runner.run(["apt-cache", "policy", pkg], read_only=True, check=False, timeout=15)
            cand_m = re.search(r"Candidate:\s*(\S+)", pol.stdout)
            inst_m = re.search(r"Installed:\s*(\S+)", pol.stdout)
            cand_ver = cand_m.group(1) if cand_m else "(none)"
            inst_ver = inst_m.group(1) if inst_m else "(none)"
            if cand_ver == "(none)":
                if pkg not in (f"php{branch}", f"libapache2-mod-php{branch}"):
                    logger.debug("Module ignore (non disponible ou integre en %s) : %s", branch, pkg)
                continue
            if inst_ver != cand_ver:
                needs_action.append(pkg)

        if not needs_action:
            logger.debug("Tous les paquets PHP %s sont deja installes et a jour — aucun appel apt-get.", branch)
            return True, "already up-to-date"

        holder = self.is_package_manager_locked()
        if holder:
            msg = f"Verrou APT/DPKG detenu par {holder} — installation/mise a jour PHP reportee au prochain cycle."
            logger.warning(msg)
            return False, msg

        logger.info("Installation / mise a jour de %d paquet(s) APT pour PHP %s...", len(needs_action), branch)
        res = self.runner.run(
            ["apt-get", "install", *APT_OPTS, *APT_NET_OPTS, *needs_action],
            check=False,
            timeout=300,
        )
        return res.ok, res.stderr

    def purge_old_php_versions(self, target_branch: str) -> None:
        res = self.runner.run(["dpkg", "-l"], read_only=True, check=False, timeout=20)
        pkgs_to_purge: List[str] = []
        old_apache_mods = set()
        for line in res.stdout.splitlines():
            parts = line.split()
            if len(parts) < 2 or parts[0] not in ("ii", "rc"):
                continue
            pkg = parts[1].split(":")[0]
            m = re.match(r"^(?:libapache2-mod-)?php(\d+\.\d+)", pkg)
            if m:
                pkg_branch = m.group(1)
                if pkg_branch != target_branch:
                    pkgs_to_purge.append(pkg)
                    if pkg.startswith("libapache2-mod-php"):
                        old_apache_mods.add(f"php{pkg_branch}")

        for mod in sorted(old_apache_mods):
            logger.info("Desactivation de l'ancien module Apache : %s", mod)
            self.runner.run(["a2dismod", "-f", mod], check=False, timeout=20)

        if pkgs_to_purge:
            holder = self.is_package_manager_locked()
            if holder:
                logger.warning("Verrou APT/DPKG detenu par %s — purge PHP reportee.", holder)
                return
            logger.info("Purge des anciennes versions PHP (%d paquets)...", len(pkgs_to_purge))
            self.runner.run(["apt-get", "purge", *APT_OPTS, *pkgs_to_purge], check=False, timeout=240)
            self.runner.run(["apt-get", "autoremove", *APT_OPTS], check=False, timeout=180)

    def uninstall_all_php_packages(self) -> None:
        res = self.runner.run(["dpkg", "-l"], read_only=True, check=False, timeout=20)
        pkgs: List[str] = []
        for line in res.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[0] in ("ii", "rc"):
                pkg = parts[1].split(":")[0]
                if re.match(r"^(?:libapache2-mod-)?php", pkg):
                    pkgs.append(pkg)
        if pkgs:
            holder = self.is_package_manager_locked()
            if holder:
                logger.warning("Verrou APT/DPKG detenu par %s — desinstallation PHP reportee.", holder)
                return
            logger.info("Purge de %d paquet(s) PHP sous %s...", len(pkgs), self.family)
            self.runner.run(["apt-get", "purge", *APT_OPTS, *pkgs], check=False, timeout=240)
            self.runner.run(["apt-get", "autoremove", *APT_OPTS], check=False, timeout=180)

    def set_local_php_engine(self, enable: bool, branch: Optional[str] = None) -> None:
        if enable and branch:
            res = self.runner.run(["a2enmod", f"php{branch}"], check=False, timeout=20)
            if "restart" in res.stdout:
                # a2enmod asks for it: PHP >= 8.5 crashes every Apache worker when first loaded by a reload.
                self._restart_required.add(self.apache_service_name)
        else:
            mods_enabled = self.apache_base_dir / "mods-enabled"
            for mod_file in sorted(glob.glob(str(mods_enabled / "php*.load"))):
                mod_name = Path(mod_file).stem
                self.runner.run(["a2dismod", "-f", mod_name], check=False, timeout=20)

    def get_php_ini_conf_dirs(self, branch: Optional[str]) -> List[Path]:
        if not branch:
            return []
        dirs: List[Path] = []
        for sapi in ("apache2", "fpm", "cli"):
            cand = self.root_prefix / "etc" / "php" / branch / sapi / "conf.d"
            if cand.exists():
                dirs.append(cand)
        return dirs

    def uses_php_fpm(self) -> bool:
        mods_enabled = self.apache_base_dir / "mods-enabled"
        has_mod_php = bool(glob.glob(str(mods_enabled / "php*.load")))
        has_proxy_fcgi = (mods_enabled / "proxy_fcgi.load").exists()
        return has_proxy_fcgi and not has_mod_php


class UbuntuAdapter(DebianAdapter):
    """OS adapter for Ubuntu (uses native repos first, optional PPA ondrej/php instead of Debian Sury)."""

    @property
    def family(self) -> str:
        return "ubuntu"

    def get_osv_ecosystem(self) -> Optional[str]:
        if self.info.version_id:
            return f"Ubuntu:{self.info.version_id}"
        return "Ubuntu"

    def setup_php_repository(self, supported_versions: Dict[str, str], upgrade_to_latest: bool = False) -> None:
        # Never configure packages.sury.org on Ubuntu (Debian-only, 404 on Ubuntu codenames).
        self.refresh_package_index(force=False)
        available = self.select_available_php_branches(supported_versions)
        needs_ppa = not available
        if upgrade_to_latest and supported_versions:
            latest_branch = sorted(supported_versions.keys(), key=_ver_key)[-1]
            if latest_branch not in available:
                needs_ppa = True

        if not needs_ppa:
            logger.info("Branches PHP supportees deja disponibles via les depots Ubuntu natifs : %s", available)
            return

        if shutil.which("add-apt-repository") and not self.runner.is_readonly_mode:
            holder = self.is_package_manager_locked()
            if holder:
                logger.warning("Verrou APT/DPKG detenu par %s — ajout PPA reporte.", holder)
                return
            logger.info("Ajout du PPA ondrej/php pour Ubuntu...")
            self.runner.run(["add-apt-repository", "-y", "ppa:ondrej/php"], check=False, timeout=90)
            self.refresh_package_index(force=True)
        else:
            logger.info("Utilisation des depots Ubuntu disponibles (add-apt-repository absent ou mode lecture).")
