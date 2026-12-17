# -*- coding: utf-8 -*-
"""Configuration loader: defaults <- cached global policy <- local overrides, plus legacy migration."""

from __future__ import annotations

import configparser
import logging
import shutil
from pathlib import Path
from typing import Any, Dict, List, Optional

from guardian import LEGACY_CONFIG_DIR
from guardian.config.schema import (
    DEFAULT_PHP_MODULES,
    LEGACY_KEY_MAP,
    GuardianConfig,
    split_algo_list,
    split_tokens,
)
from guardian.transaction import atomic_write_text

logger = logging.getLogger("guardian.config.loader")


def _parse_bool(val: str, default: bool = False) -> bool:
    s = str(val).strip().lower()
    if s in ("true", "1", "yes", "oui", "on"):
        return True
    if s in ("false", "0", "no", "non", "off"):
        return False
    return default


def ensure_default_modules_file(mod_path: Path, *, dry_run: bool = False) -> None:
    """Ensure modules.txt exists with default PHP extensions."""
    if not mod_path.exists() and not dry_run:
        atomic_write_text(mod_path, "\n".join(DEFAULT_PHP_MODULES) + "\n", mode=0o644)


def render_local_conf(cfg: GuardianConfig) -> str:
    """Render a clean documented /etc/guardian/local.conf from a GuardianConfig."""
    roles_str = ", ".join(sorted(cfg.host.roles))
    fb_str = ", ".join(sorted(cfg.php.static_fallback_backends))
    dist_block = ""
    if (
        cfg.distribution.enabled
        or str(cfg.distribution.web_dir) != "/var/www/guardian"
        or cfg.distribution.url_path != "/guardian"
        or cfg.distribution.public_base_url
        or not cfg.distribution.restrict_to_internal_ips
        or cfg.distribution.sign_hmac_file
        or cfg.distribution.sign_pem_key
    ):
        dist_block = (
            "\n[distribution]\n"
            f"enabled = {'true' if cfg.distribution.enabled else 'false'}\n"
            f"web_dir = {cfg.distribution.web_dir}\n"
            f"url_path = {cfg.distribution.url_path}\n"
            f"public_base_url = {cfg.distribution.public_base_url}\n"
            f"restrict_to_internal_ips = {'true' if cfg.distribution.restrict_to_internal_ips else 'false'}\n"
            f"sign_hmac_file = {cfg.distribution.sign_hmac_file}\n"
            f"sign_pem_key = {cfg.distribution.sign_pem_key}\n"
        )

    return (
        "# =====================================================================\n"
        "# Configuration locale LIX Guardian (/etc/guardian/local.conf)\n"
        "# Surcharges specifiques a cette machine (prioritaires sur la politique globale).\n"
        "# =====================================================================\n\n"
        "[host]\n"
        f"roles = {roles_str}\n"
        f"disable_local_php = {'true' if cfg.host.disable_local_php else 'false'}\n"
        f"static_fallback_dir = {cfg.host.static_fallback_dir}\n\n"
        "[sync]\n"
        f"enabled = {'true' if cfg.sync.enabled else 'false'}\n"
        f"policy_url = {cfg.sync.policy_url}\n"
        f"auth_token_file = {cfg.sync.auth_token_file}\n"
        f"ca_bundle = {cfg.sync.ca_bundle}\n"
        f"hmac_secret_file = {cfg.sync.hmac_secret_file}\n"
        f"timeout_seconds = {cfg.sync.timeout_seconds}\n"
        f"max_sync_failures = {cfg.sync.max_sync_failures}\n\n"
        "[update]\n"
        f"enabled = {'true' if cfg.update.enabled else 'false'}\n"
        f"manifest_url = {cfg.update.manifest_url}\n"
        f"channel = {cfg.update.channel}\n"
        f"ca_bundle = {cfg.update.ca_bundle}\n"
        f"hmac_secret_file = {cfg.update.hmac_secret_file}\n"
        f"public_key_file = {cfg.update.public_key_file}\n"
        f"auto_sync_systemd = {'true' if cfg.update.auto_sync_systemd else 'false'}\n\n"
        "[alerts]\n"
        f"alert_email = {cfg.alerts.alert_email}\n"
        f"alert_cooldown_hours = {cfg.alerts.alert_cooldown_hours:g}\n"
        f"send_recovery_email = {'true' if cfg.alerts.send_recovery_email else 'false'}\n\n"
        "[php]\n"
        f"upgrade_to_latest_branch = {'true' if cfg.php.upgrade_to_latest_branch else 'false'}\n"
        f"check_proxied_servers = {'true' if cfg.php.check_proxied_servers else 'false'}\n"
        f"block_unexposed_php = {'true' if cfg.php.block_unexposed_php else 'false'}\n"
        f"bypass_maintenance_for_internal_ips = {'true' if cfg.php.bypass_maintenance_for_internal_ips else 'false'}\n"
        f"internal_allowed_ips = {cfg.php.internal_allowed_ips}\n"
        f"modules_file = {cfg.php.modules_file}\n"
        f"max_api_failures = {cfg.php.max_api_failures}\n"
        f"static_fallback_backends = {fb_str}\n"
        f"force_test_maintenance = {'true' if cfg.php.force_test_maintenance else 'false'}\n\n"
        "[apache]\n"
        f"enabled = {'true' if cfg.apache.enabled else 'false'}\n"
        f"auto_security_update = {'true' if cfg.apache.auto_security_update else 'false'}\n"
        f"alert_on_unpatched_cve = {'true' if cfg.apache.alert_on_unpatched_cve else 'false'}\n"
        f"min_alert_severity = {cfg.apache.min_alert_severity}\n"
        f"hardening_enabled = {'true' if cfg.apache.hardening_enabled else 'false'}\n\n"
        "[crypto]\n"
        f"enabled = {'true' if cfg.crypto.enabled else 'false'}\n"
        f"services = {', '.join(cfg.crypto.services)}\n"
        f"profile = {cfg.crypto.profile}\n"
        f"openvpn_tls_crypt_v2_mode = {cfg.crypto.openvpn_tls_crypt_v2_mode}\n"
        f"auto_generate_rsa4096_hostkey = {'true' if cfg.crypto.auto_generate_rsa4096_hostkey else 'false'}\n\n"
        "[wordpress_static]\n"
        f"enabled = {'true' if cfg.wordpress_static.enabled else 'false'}\n"
        f"default_mode = {cfg.wordpress_static.default_mode}\n"
        f"storage_root = {cfg.wordpress_static.storage_root}\n"
        f"shield_sites = {', '.join(sorted(cfg.wordpress_static.shield_sites))}\n"
        f"fallback_sites = {', '.join(sorted(cfg.wordpress_static.fallback_sites))}\n"
        f"excluded_sites = {', '.join(sorted(cfg.wordpress_static.excluded_sites))}\n"
        f"extra_sites = {', '.join(cfg.wordpress_static.extra_sites)}\n"
        f"fast_change_detection = {'true' if cfg.wordpress_static.fast_change_detection else 'false'}\n"
        f"full_refresh_minutes = {cfg.wordpress_static.full_refresh_minutes}\n"
        f"fast_timer_enabled = {'true' if cfg.wordpress_static.fast_timer_enabled else 'false'}\n"
        f"fast_timer_minutes = {cfg.wordpress_static.fast_timer_minutes}\n"
        f"{dist_block}"
    )


def _apply_ini_layer(cfg: GuardianConfig, parser: configparser.ConfigParser, config_dir: Path) -> None:
    """Apply parsed INI sections onto *cfg* in-place."""
    # Support legacy [general] section first.
    if parser.has_section("general"):
        for key, raw_val in parser.items("general"):
            mapped = LEGACY_KEY_MAP.get(key)
            if mapped:
                sec_name, attr = mapped
                _set_typed_attr(getattr(cfg, sec_name), attr, raw_val)

    section_map = {
        "host": cfg.host,
        "sync": cfg.sync,
        "update": cfg.update,
        "distribution": cfg.distribution,
        "alerts": cfg.alerts,
        "php": cfg.php,
        "apache": cfg.apache,
        "crypto": cfg.crypto,
        "wordpress_static": cfg.wordpress_static,
    }
    for sec_name, target_obj in section_map.items():
        if not parser.has_section(sec_name):
            continue
        for key, raw_val in parser.items(sec_name):
            if key == "extra_internal_allowed_ips" and sec_name in ("php", "host"):
                extra = " ".join(split_tokens(raw_val))
                if extra:
                    cfg.php.internal_allowed_ips = f"{cfg.php.internal_allowed_ips} {extra}".strip()
                continue
            if key == "extra_static_fallback_backends" and sec_name in ("php", "host"):
                cfg.php.static_fallback_backends.update(t.lower() for t in split_tokens(raw_val))
                continue
            if sec_name == "crypto" and key.startswith("extra_"):
                base_attr = key[len("extra_"):]
                if hasattr(cfg.crypto, base_attr):
                    cur_list = list(getattr(cfg.crypto, base_attr))
                    for item in split_algo_list(raw_val):
                        if item not in cur_list:
                            cur_list.append(item)
                    setattr(cfg.crypto, base_attr, cur_list)
                continue
            if hasattr(target_obj, key):
                _set_typed_attr(target_obj, key, raw_val)

    # Ensure modules_file defaults inside config_dir if left untouched on custom config_dir
    if str(cfg.php.modules_file) == "/etc/guardian/modules.txt" and config_dir != Path("/etc/guardian"):
        cfg.php.modules_file = config_dir / "modules.txt"


def _set_typed_attr(obj: Any, attr: str, raw_val: str) -> None:
    current = getattr(obj, attr)
    val = raw_val.strip()
    if isinstance(current, bool):
        setattr(obj, attr, _parse_bool(val, current))
    elif isinstance(current, int):
        try:
            setattr(obj, attr, max(1, int(val)))
        except ValueError:
            pass
    elif isinstance(current, float):
        try:
            setattr(obj, attr, max(0.1, float(val)))
        except ValueError:
            pass
    elif isinstance(current, Path):
        if val:
            setattr(obj, attr, Path(val))
    elif isinstance(current, set):
        setattr(obj, attr, {t.lower() for t in split_tokens(val)})
    elif isinstance(current, list):
        if attr in ("services", "deny_families", "extra_sites"):
            setattr(obj, attr, [t.lower() if attr != "extra_sites" else t for t in split_tokens(val)])
        else:
            setattr(obj, attr, split_algo_list(val))
    else:
        setattr(obj, attr, val)


def migrate_legacy_config_if_needed(
    config_dir: Path,
    state_dir: Path,
    legacy_dir: Path = Path(LEGACY_CONFIG_DIR),
    *,
    dry_run: bool = False,
) -> bool:
    """Transparently migrate /etc/php-guardian/* to /etc/guardian/ and /var/lib/guardian/ if present."""
    local_conf = config_dir / "local.conf"
    legacy_conf = legacy_dir / "config.conf"
    if local_conf.exists() or not legacy_conf.exists():
        return False

    logger.info("Migration automatique de l'ancienne configuration %s vers %s...", legacy_conf, local_conf)
    if dry_run:
        return True

    cfg = GuardianConfig()
    parser = configparser.ConfigParser()
    parser.read(str(legacy_conf), encoding="utf-8")
    _apply_ini_layer(cfg, parser, config_dir)

    # Copy legacy modules.txt if present.
    legacy_modules = legacy_dir / "modules.txt"
    new_modules = config_dir / "modules.txt"
    if legacy_modules.exists() and not new_modules.exists():
        new_modules.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(str(legacy_modules), str(new_modules))
        cfg.php.modules_file = new_modules

    for fname in ("state.json", "alert_state.json"):
        src = legacy_dir / fname
        dst = state_dir / fname
        if src.exists() and not dst.exists():
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(str(src), str(dst))

    # Write only the host/alerts/php sections migrated from legacy config.conf so
    # central global_policy.conf settings (like [crypto] / [apache]) are not shadowed.
    fb_str = ", ".join(sorted(cfg.php.static_fallback_backends))
    migrated_content = (
        "# =====================================================================\n"
        "# Configuration locale LIX Guardian (migree depuis /etc/php-guardian/config.conf)\n"
        "# =====================================================================\n\n"
        "[host]\n"
        f"disable_local_php = {'true' if cfg.host.disable_local_php else 'false'}\n"
        f"static_fallback_dir = {cfg.host.static_fallback_dir}\n\n"
        "[alerts]\n"
        f"alert_email = {cfg.alerts.alert_email}\n"
        f"alert_cooldown_hours = {cfg.alerts.alert_cooldown_hours:g}\n"
        f"send_recovery_email = {'true' if cfg.alerts.send_recovery_email else 'false'}\n\n"
        "[php]\n"
        f"upgrade_to_latest_branch = {'true' if cfg.php.upgrade_to_latest_branch else 'false'}\n"
        f"check_proxied_servers = {'true' if cfg.php.check_proxied_servers else 'false'}\n"
        f"block_unexposed_php = {'true' if cfg.php.block_unexposed_php else 'false'}\n"
        f"bypass_maintenance_for_internal_ips = {'true' if cfg.php.bypass_maintenance_for_internal_ips else 'false'}\n"
        f"internal_allowed_ips = {cfg.php.internal_allowed_ips}\n"
        f"modules_file = {cfg.php.modules_file}\n"
        f"max_api_failures = {cfg.php.max_api_failures}\n"
        f"static_fallback_backends = {fb_str}\n"
        f"force_test_maintenance = {'true' if cfg.php.force_test_maintenance else 'false'}\n"
    )
    atomic_write_text(local_conf, migrated_content, mode=0o644)
    return True


def load_bootstrap_sync_config(config_dir: Path) -> GuardianConfig:
    """Load local.conf (or legacy config) first so sync settings are known before fetching global policy."""
    cfg = GuardianConfig()
    local_conf = config_dir / "local.conf"
    if local_conf.exists():
        parser = configparser.ConfigParser()
        parser.read(str(local_conf), encoding="utf-8")
        _apply_ini_layer(cfg, parser, config_dir)
    return cfg


def load_merged_config(
    config_dir: Path,
    state_dir: Path,
    *,
    dry_run: bool = False,
) -> GuardianConfig:
    """Load config with precedence: Defaults <- Cached Global Policy <- Local Host Config."""
    cfg = GuardianConfig()
    if config_dir != Path("/etc/guardian"):
        cfg.php.modules_file = config_dir / "modules.txt"

    global_cache = state_dir / "cache" / "global_policy.conf"
    if global_cache.exists():
        try:
            g_parser = configparser.ConfigParser()
            g_parser.read(str(global_cache), encoding="utf-8")
            _apply_ini_layer(cfg, g_parser, config_dir)
        except Exception as exc:
            logger.warning("Impossible de charger le cache politique globale %s : %s", global_cache, exc)

    local_conf = config_dir / "local.conf"
    if local_conf.exists():
        l_parser = configparser.ConfigParser()
        l_parser.read(str(local_conf), encoding="utf-8")
        _apply_ini_layer(cfg, l_parser, config_dir)

    ensure_default_modules_file(cfg.php.modules_file, dry_run=dry_run)
    return cfg
