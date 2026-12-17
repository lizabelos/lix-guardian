# -*- coding: utf-8 -*-
"""Interactive first-run / --configure wizard writing /etc/guardian/local.conf."""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

from guardian import LEGACY_BIN_PATH
from guardian.config.loader import ensure_default_modules_file, load_merged_config, render_local_conf
from guardian.config.schema import GuardianConfig
from guardian.transaction import atomic_write_text
from guardian.updater import install_binary, sync_systemd_units


def ask_yes_no(prompt: str, default: bool = True) -> bool:
    suffix = "[O/n]" if default else "[o/N]"
    while True:
        ans = input(f"{prompt} {suffix} : ").strip().lower()
        if not ans:
            return default
        if ans in ("o", "oui", "y", "yes"):
            return True
        if ans in ("n", "non", "no"):
            return False


def run_configuration_wizard(
    config_dir: Path,
    state_dir: Path,
    runner,
    *,
    has_systemd: bool = True,
) -> GuardianConfig:
    """Interactive configuration wizard producing /etc/guardian/local.conf."""
    print("=====================================================================")
    print("   INITIALISATION / CONFIGURATION DE LIX GUARDIAN")
    print("=====================================================================")

    cfg = load_merged_config(config_dir, state_dir)
    local_conf = config_dir / "local.conf"
    ensure_default_modules_file(cfg.php.modules_file)

    if not local_conf.exists():
        atomic_write_text(local_conf, render_local_conf(cfg), mode=0o644)
        print(f"[+] Fichier de configuration locale cree : {local_conf}")

    if not sys.stdin.isatty():
        print("[i] Execution non-interactive detectee : valeurs par defaut conservees.")
        return cfg

    if ask_yes_no("\nSouhaites-tu modifier la configuration locale maintenant ?", default=False):
        no_php = ask_yes_no(
            "1. Ce serveur doit-il fonctionner SANS PHP (desinstaller PHP et annoncer NONE) ?",
            default=cfg.host.disable_local_php,
        )
        cfg.host.disable_local_php = no_php

        if not no_php:
            cfg.php.upgrade_to_latest_branch = ask_yes_no(
                "2. Forcer le passage a la toute derniere branche PHP ?",
                default=cfg.php.upgrade_to_latest_branch,
            )

        cfg.php.check_proxied_servers = ask_yes_no(
            "3. Verifier et bloquer les serveurs proxifies (ProxyPass Apache) non a jour ?",
            default=cfg.php.check_proxied_servers,
        )
        if cfg.php.check_proxied_servers:
            cfg.php.block_unexposed_php = ask_yes_no(
                "4. Bloquer les serveurs proxifies utilisant PHP sans exposer leur version ?",
                default=cfg.php.block_unexposed_php,
            )
            cfg.php.bypass_maintenance_for_internal_ips = ask_yes_no(
                "5. Autoriser le reseau interne / VPN a acceder aux proxys en maintenance ?",
                default=cfg.php.bypass_maintenance_for_internal_ips,
            )
            if cfg.php.bypass_maintenance_for_internal_ips:
                ips = input(f"6. Plages d'IP internes [{cfg.php.internal_allowed_ips}] : ").strip()
                if ips:
                    cfg.php.internal_allowed_ips = ips

        cfg.apache.enabled = ask_yes_no("7. Activer l'audit CVE et le durcissement Apache/httpd ?", default=cfg.apache.enabled)
        cfg.crypto.enabled = ask_yes_no("8. Activer le module de crypto-agilite (SSH / Apache SSL / OpenVPN) ?", default=cfg.crypto.enabled)
        if cfg.crypto.enabled:
            prof = input(f"9. Profil crypto [modern_pqc/pqc_strict/zero_ecc_pure/zero_ecc_absolute] [{cfg.crypto.profile}] : ").strip()
            if prof:
                cfg.crypto.profile = prof

        sync_url = input(f"10. URL de synchronisation politique globale (vide pour desactiver) [{cfg.sync.policy_url}] : ").strip()
        if sync_url:
            cfg.sync.enabled = True
            cfg.sync.policy_url = sync_url

        email_in = input(f"11. Adresse mail d'alerte [{cfg.alerts.alert_email}] : ").strip()
        if email_in:
            cfg.alerts.alert_email = email_in

        atomic_write_text(local_conf, render_local_conf(cfg), mode=0o644)
        print(f"[+] Configuration enregistree dans {local_conf}")

        if not no_php and shutil.which("nano"):
            if ask_yes_no(f"Souhaites-tu editer la liste des modules PHP ({cfg.php.modules_file}) avec nano ?", default=False):
                subprocess.run(["nano", str(cfg.php.modules_file)])

    if has_systemd and ask_yes_no("\nInstaller et activer le service automatique (timer systemd toutes les 15 min) ?", default=True):
        target_bin = Path(LEGACY_BIN_PATH)
        install_binary(target_bin)
        sync_systemd_units(target_bin, runner)

    print("=====================================================================\n")
    return cfg
