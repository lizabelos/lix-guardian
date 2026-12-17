# -*- coding: utf-8 -*-
"""Typed configuration schema for Guardian (global policy + local host overrides)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Set

DEFAULT_PHP_MODULES = [
    "apcu",
    "cli",
    "common",
    "curl",
    "gd",
    "imagick",
    "intl",
    "ldap",
    "mbstring",
    "mysql",
    "opcache",
    "phpdbg",
    "readline",
    "sqlite3",
    "xml",
    "zip",
]

KNOWN_POLICY_SECTIONS = frozenset(
    {"general", "host", "sync", "update", "distribution", "alerts", "php", "apache", "crypto", "wordpress_static"}
)


def split_tokens(raw: str) -> List[str]:
    """Split whitespace or comma separated configuration tokens preserving order."""
    return [tok.strip() for tok in re.split(r"[\s,]+", raw or "") if tok.strip()]


def split_algo_list(raw: str) -> List[str]:
    """Split comma/colon/whitespace separated algorithm names preserving order."""
    return [tok.strip() for tok in re.split(r"[\s,:]+", raw or "") if tok.strip()]


@dataclass
class HostConfig:
    roles: Set[str] = field(default_factory=lambda: {"php", "apache", "crypto"})
    disable_local_php: bool = False
    static_fallback_dir: Path = Path("/var/www/mainlix")


@dataclass
class SyncConfig:
    enabled: bool = False
    policy_url: str = ""
    auth_token_file: str = ""
    ca_bundle: str = ""
    hmac_secret_file: str = ""
    timeout_seconds: int = 10
    max_sync_failures: int = 4


@dataclass
class UpdateConfig:
    enabled: bool = False
    manifest_url: str = ""
    channel: str = "stable"
    ca_bundle: str = ""
    hmac_secret_file: str = ""
    public_key_file: str = ""
    auto_sync_systemd: bool = True


@dataclass
class DistributionConfig:
    enabled: bool = False
    web_dir: Path = Path("/var/www/guardian")
    url_path: str = "/guardian"
    public_base_url: str = ""
    restrict_to_internal_ips: bool = True
    sign_hmac_file: str = ""
    sign_pem_key: str = ""


@dataclass
class AlertsConfig:
    alert_email: str = "sysres@lix.polytechnique.fr"
    alert_cooldown_hours: float = 24.0
    send_recovery_email: bool = True


@dataclass
class PhpConfig:
    enabled: bool = True
    upgrade_to_latest_branch: bool = False
    check_proxied_servers: bool = True
    block_unexposed_php: bool = False
    bypass_maintenance_for_internal_ips: bool = True
    internal_allowed_ips: str = (
        "193.55.176 192.168.112 129.104.71 129.104.77 129.104.78 129.104.0.0/16 10.200.0.0/16"
    )
    modules_file: Path = Path("/etc/guardian/modules.txt")
    max_api_failures: int = 3
    static_fallback_backends: Set[str] = field(default_factory=lambda: {"sagittarius.lix.polytechnique.fr"})
    force_test_maintenance: bool = False


@dataclass
class ApacheConfig:
    enabled: bool = True
    auto_security_update: bool = True
    alert_on_unpatched_cve: bool = True
    min_alert_severity: str = "high"
    hardening_enabled: bool = True
    hide_server_tokens: bool = True
    disable_trace: bool = True
    security_headers: bool = True
    protect_sensitive_files: bool = True
    sensitive_files_regex: str = r"/(wp-config\.php|\.ht|\.git|\.svn|\.hg|\.env|composer\.(json|lock))"


@dataclass
class CryptoConfig:
    enabled: bool = True
    services: List[str] = field(default_factory=lambda: ["auto"])
    profile: str = "modern_pqc"
    deny_families: List[str] = field(default_factory=list)
    prefer_ssh_kex: List[str] = field(default_factory=list)
    allow_ssh_kex: List[str] = field(default_factory=list)
    deny_ssh_kex: List[str] = field(default_factory=list)
    prefer_ssh_ciphers: List[str] = field(default_factory=list)
    allow_ssh_ciphers: List[str] = field(default_factory=list)
    deny_ssh_ciphers: List[str] = field(default_factory=list)
    prefer_ssh_macs: List[str] = field(default_factory=list)
    allow_ssh_macs: List[str] = field(default_factory=list)
    deny_ssh_macs: List[str] = field(default_factory=list)
    prefer_ssh_hostkeys: List[str] = field(default_factory=list)
    allow_ssh_hostkeys: List[str] = field(default_factory=list)
    deny_ssh_hostkeys: List[str] = field(default_factory=list)
    prefer_ssh_pubkeys: List[str] = field(default_factory=list)
    allow_ssh_pubkeys: List[str] = field(default_factory=list)
    deny_ssh_pubkeys: List[str] = field(default_factory=list)
    prefer_tls_groups: List[str] = field(default_factory=list)
    allow_tls_groups: List[str] = field(default_factory=list)
    deny_tls_groups: List[str] = field(default_factory=list)
    prefer_tls13_ciphers: List[str] = field(default_factory=list)
    allow_tls13_ciphers: List[str] = field(default_factory=list)
    deny_tls13_ciphers: List[str] = field(default_factory=list)
    prefer_tls12_ciphers: List[str] = field(default_factory=list)
    allow_tls12_ciphers: List[str] = field(default_factory=list)
    deny_tls12_ciphers: List[str] = field(default_factory=list)
    prefer_openvpn_data_ciphers: List[str] = field(default_factory=list)
    allow_openvpn_data_ciphers: List[str] = field(default_factory=list)
    deny_openvpn_data_ciphers: List[str] = field(default_factory=list)
    openvpn_tls_crypt_v2_mode: str = "audit"
    auto_generate_rsa4096_hostkey: bool = True
    require_min_tls_version: str = "1.2"
    precheck_keys_and_certs: bool = True
    force_apply_incompatible_crypto: bool = False


@dataclass
class WordPressStaticConfig:
    enabled: bool = True
    default_mode: str = "shield"  # shield | fallback | off
    storage_root: Path = Path("/var/www/guardian-static")
    shield_sites: Set[str] = field(default_factory=set)
    fallback_sites: Set[str] = field(default_factory=set)
    excluded_sites: Set[str] = field(default_factory=set)
    extra_sites: List[str] = field(default_factory=list)
    fast_change_detection: bool = True
    full_refresh_minutes: int = 60
    fast_timer_enabled: bool = False
    fast_timer_minutes: int = 5
    workers: int = 8
    request_timeout: int = 15
    max_pages_per_site: int = 1500
    max_size_mb_per_site: int = 500
    max_query_variants_per_path: int = 12


@dataclass
class GuardianConfig:
    """Merged configuration object."""

    host: HostConfig = field(default_factory=HostConfig)
    sync: SyncConfig = field(default_factory=SyncConfig)
    update: UpdateConfig = field(default_factory=UpdateConfig)
    distribution: DistributionConfig = field(default_factory=DistributionConfig)
    alerts: AlertsConfig = field(default_factory=AlertsConfig)
    php: PhpConfig = field(default_factory=PhpConfig)
    apache: ApacheConfig = field(default_factory=ApacheConfig)
    crypto: CryptoConfig = field(default_factory=CryptoConfig)
    wordpress_static: WordPressStaticConfig = field(default_factory=WordPressStaticConfig)


LEGACY_KEY_MAP: Dict[str, tuple[str, str]] = {
    "disable_local_php": ("host", "disable_local_php"),
    "static_fallback_dir": ("host", "static_fallback_dir"),
    "upgrade_to_latest_branch": ("php", "upgrade_to_latest_branch"),
    "check_proxied_servers": ("php", "check_proxied_servers"),
    "block_unexposed_php": ("php", "block_unexposed_php"),
    "bypass_maintenance_for_internal_ips": ("php", "bypass_maintenance_for_internal_ips"),
    "internal_allowed_ips": ("php", "internal_allowed_ips"),
    "modules_file": ("php", "modules_file"),
    "force_test_maintenance": ("php", "force_test_maintenance"),
    "max_api_failures": ("php", "max_api_failures"),
    "static_fallback_backends": ("php", "static_fallback_backends"),
    "alert_email": ("alerts", "alert_email"),
    "alert_cooldown_hours": ("alerts", "alert_cooldown_hours"),
    "send_recovery_email": ("alerts", "send_recovery_email"),
}
