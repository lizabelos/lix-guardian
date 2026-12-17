# -*- coding: utf-8 -*-
"""Command-line interface and main orchestration for LIX Guardian."""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from pathlib import Path
from typing import Any, Dict, List

from guardian import (
    DEFAULT_CONFIG_DIR,
    DEFAULT_LOG_FILE,
    DEFAULT_STATE_DIR,
    LEGACY_BIN_PATH,
    __version__,
)
from guardian.alerts import process_alerts
from guardian.config import (
    load_bootstrap_sync_config,
    load_merged_config,
    migrate_legacy_config_if_needed,
    render_local_conf,
    sync_global_policy,
)
from guardian.context import AlertItem, ExecutionContext
from guardian.lock import SingleInstanceLock
from guardian.logging_setup import setup_logging
from guardian.modules import (
    ApacheSecurityModule,
    CryptoAgilityModule,
    PhpGuardianModule,
    WordPressStaticModule,
)
from guardian.modules.crypto import collect_crypto_status
from guardian.modules.wp_static import collect_static_status
from guardian.os_abstraction import detect_os_adapter
from guardian.publisher import publish_to_apache, unpublish_from_apache
from guardian.runner import CommandRunner
from guardian.transaction import atomic_write_text
from guardian.updater import SelfUpdater, install_binary, sync_systemd_units
from guardian.wizard import run_configuration_wizard

logger = logging.getLogger("guardian.cli")


def parse_args(argv: List[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="php_guardian",
        description="LIX Guardian - Protection PHP, Apache/httpd, Crypto-agilite (SSH/Apache/OpenVPN) et Sync Parc.",
    )
    parser.add_argument("--version", action="version", version=f"LIX Guardian {__version__}")
    parser.add_argument("--dry-run", action="store_true", help="Simule toutes les actions et affiche les diffs sans modifier le systeme.")
    parser.add_argument("--check", action="store_true", help="Audit pur sans modification (retourne 0=conforme, 2=non-conforme/derive, 1=erreur).")
    parser.add_argument("--status", action="store_true", help="Affiche l'etat complet OS, PHP, Apache et Crypto-agilite.")
    parser.add_argument("--crypto-status", action="store_true", help="Affiche les capacites cryptographiques reelles (OpenSSL lie, OpenSSH, OpenVPN).")
    parser.add_argument(
        "--module",
        action="append",
        dest="modules",
        default=[],
        help="Module(s) a executer : all, php, apache, crypto, wp_static (repetable ou separe par virgules).",
    )
    parser.add_argument("--refresh-static", action="store_true", help="Detecte les changements rapides sur les WordPress et rafraichit les miroirs modifies/expires.")
    parser.add_argument("--force-refresh-static", action="store_true", help="Force la regeneration immediate de tous les miroirs statiques WordPress.")
    parser.add_argument("--static-status", action="store_true", help="Affiche l'etat des miroirs statiques WordPress.")
    parser.add_argument("--sync-config", action="store_true", help="Force la synchronisation de la politique globale.")
    parser.add_argument("--self-update", action="store_true", help="Verifie et applique une mise a jour securisee de Guardian.")
    parser.add_argument("--force-update", action="store_true", help="Force la mise a jour meme si la version distante est <= locale.")
    parser.add_argument("--self-check", action="store_true", help="Auto-diagnostic interne (utilise avant/apres bascule d'auto-update).")
    parser.add_argument("--sync-systemd", action="store_true", help="Met a jour les unites systemd si leur definition a change.")
    parser.add_argument("--install-service", action="store_true", help="Installe /usr/local/bin/php_guardian et active le timer systemd.")
    parser.add_argument("--publish-apache", action="store_true", help="Installe ou met a jour le depot Guardian (binaire, manifest.json, global.conf, install.sh) servi par Apache.")
    parser.add_argument("--unpublish-apache", action="store_true", help="Retire la configuration Apache servant le depot Guardian.")
    parser.add_argument("--publish-dir", default="", help="Repertoire web pour --publish-apache (defaut: /var/www/guardian).")
    parser.add_argument("--publish-url-path", default="", help="Chemin URL Apache pour --publish-apache (defaut: /guardian).")
    parser.add_argument("--publish-base-url", default="", help="URL publique/interne de base (ex: https://www.lix.polytechnique.fr/guardian).")
    parser.add_argument("--publish-public", action="store_true", help="Autorise l'acces HTTP au depot Guardian hors plages IP internes (Require all granted).")
    parser.add_argument("--sign-hmac-file", default="", help="Cle secrete HMAC-SHA256 pour signer manifest.json et global.conf lors de --publish-apache.")
    parser.add_argument("--sign-pem-key", default="", help="Cle privee PEM pour signer manifest.json lors de --publish-apache.")
    parser.add_argument("--configure", action="store_true", help="Lance l'assistant interactif de configuration.")
    parser.add_argument("--no-php", action="store_true", help="Active disable_local_php = true dans local.conf et desinstalle PHP.")
    parser.add_argument("--with-php", action="store_true", help="Active disable_local_php = false dans local.conf et maintient PHP.")
    parser.add_argument("--test-maintenance", action="store_true", help="Force la mise en maintenance pour tester l'affichage et la bascule statique.")
    parser.add_argument(
        "--force-crypto",
        action="store_true",
        help="Force l'application de la politique crypto meme si certaines cles SSH ou certificats SSL existants sont incompatibles.",
    )
    parser.add_argument("--config-dir", default=DEFAULT_CONFIG_DIR, help=f"Repertoire de config (defaut: {DEFAULT_CONFIG_DIR}).")
    parser.add_argument("--state-dir", default=DEFAULT_STATE_DIR, help=f"Repertoire d'etat/cache (defaut: {DEFAULT_STATE_DIR}).")
    parser.add_argument("--log-level", default="INFO", choices=("DEBUG", "INFO", "WARNING", "ERROR"), help="Niveau de journalisation.")
    parser.add_argument("--json", action="store_true", help="Affiche le rapport d'execution au format JSON.")
    return parser.parse_args(argv)


def _run_self_check() -> int:
    # Verify core imports and stdlib capabilities.
    assert __version__
    assert ApacheSecurityModule and CryptoAgilityModule and PhpGuardianModule and WordPressStaticModule
    print(f"SELF_CHECK_OK {__version__}")
    return 0


def _expand_selected_modules(raw_modules: List[str]) -> set[str]:
    all_mods = {"php", "apache", "crypto", "wp_static"}
    if not raw_modules:
        return set(all_mods)
    selected: set[str] = set()
    for entry in raw_modules:
        for tok in entry.split(","):
            name = tok.strip().lower()
            if name == "all":
                return set(all_mods)
            if name in all_mods:
                selected.add(name)
    return selected or set(all_mods)


def _print_status_report(ctx: ExecutionContext, crypto_report: Dict[str, Any], json_mode: bool) -> None:
    payload = {
        "guardian_version": __version__,
        "os": {
            "id": ctx.os_adapter.info.distro_id,
            "pretty_name": ctx.os_adapter.info.pretty_name,
            "family": ctx.os_adapter.family,
            "package_management": ctx.os_adapter.capabilities.package_management,
        },
        "roles": sorted(ctx.config.host.roles),
        "disable_local_php": ctx.config.host.disable_local_php,
        "apache_installed": ctx.os_adapter.is_apache_installed(),
        "apache_version": ctx.os_adapter.get_apache_binary_version() if ctx.os_adapter.is_apache_installed() else None,
        "crypto": crypto_report,
    }
    if json_mode:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return

    print("=====================================================================")
    print(f"LIX Guardian v{__version__} — Etat Systeme & Capacites Crypto")
    print("=====================================================================")
    print(f"OS             : {payload['os']['pretty_name']} (adaptateur={payload['os']['family']}, pkg_mgmt={payload['os']['package_management']})")
    print(f"Roles actifs   : {', '.join(payload['roles'])}")
    print(f"PHP local      : {'DESACTIVE (NONE)' if payload['disable_local_php'] else 'ACTIF'}")
    print(f"Apache/httpd   : {payload['apache_version'] or ('installe' if payload['apache_installed'] else 'non installe')}")
    print(f"Profil crypto  : {crypto_report.get('profile')}")
    for svc, info in crypto_report.get("targets", {}).items():
        print(f"  - [{svc}] {json.dumps(info, ensure_ascii=False)}")
    print("=====================================================================")


def main(argv: List[str] | None = None) -> int:
    args = parse_args(argv)

    if args.self_check:
        return _run_self_check()

    readonly_mode = bool(args.dry_run or args.check or args.status or args.crypto_status or args.static_status)
    if not readonly_mode and hasattr(os, "geteuid") and os.geteuid() != 0:
        print("Ce script doit etre execute en tant que root (utilisez --dry-run / --check / --status en lecture seule).", file=sys.stderr)
        return 1

    config_dir = Path(args.config_dir)
    state_dir = Path(args.state_dir)
    log_path = Path(DEFAULT_LOG_FILE) if not readonly_mode else None
    setup_logging(log_level=args.log_level, log_file=log_path, json_mode=args.json)

    runner = CommandRunner(dry_run=args.dry_run, check_only=args.check)
    os_adapter = detect_os_adapter(runner)

    if args.sync_systemd:
        sync_systemd_units(Path(LEGACY_BIN_PATH), runner, dry_run=readonly_mode)
        return 0

    lock_dir = Path("/run") if (not readonly_mode and os.access("/run", os.W_OK)) else state_dir
    instance_lock = SingleInstanceLock(lock_dir / "guardian.lock")
    if not readonly_mode and not instance_lock.acquire():
        logger.info("Une autre instance de LIX Guardian est deja en cours d'execution — arret propre.")
        return 0

    try:
        return _execute_cli(args, readonly_mode, config_dir, state_dir, runner, os_adapter)
    finally:
        instance_lock.release()


def _execute_cli(args, readonly_mode: bool, config_dir: Path, state_dir: Path, runner: CommandRunner, os_adapter) -> int:
    migrate_legacy_config_if_needed(config_dir, state_dir, dry_run=readonly_mode)

    if args.configure and not readonly_mode:
        run_configuration_wizard(config_dir, state_dir, runner, has_systemd=os_adapter.has_systemd)

    # Bootstrap sync settings from local.conf before fetching central global policy.
    boot_cfg = load_bootstrap_sync_config(config_dir)
    sync_outcome = None
    if boot_cfg.sync.enabled or args.sync_config:
        sync_outcome = sync_global_policy(
            boot_cfg.sync,
            state_dir / "cache",
            dry_run=args.check,
        )

    cfg = load_merged_config(config_dir, state_dir, dry_run=readonly_mode)

    if (args.no_php or args.with_php) and not readonly_mode:
        cfg.host.disable_local_php = bool(args.no_php)
        atomic_write_text(config_dir / "local.conf", render_local_conf(cfg), mode=0o644)

    if args.publish_dir:
        cfg.distribution.web_dir = Path(args.publish_dir)
    if args.publish_url_path:
        cfg.distribution.url_path = args.publish_url_path
    if args.publish_base_url:
        cfg.distribution.public_base_url = args.publish_base_url
    if args.publish_public:
        cfg.distribution.restrict_to_internal_ips = False
    if args.sign_hmac_file:
        cfg.distribution.sign_hmac_file = args.sign_hmac_file
    if args.sign_pem_key:
        cfg.distribution.sign_pem_key = args.sign_pem_key
    if args.force_crypto:
        cfg.crypto.force_apply_incompatible_crypto = True

    if args.install_service and not readonly_mode:
        target_bin = Path(LEGACY_BIN_PATH)
        install_binary(target_bin)
        sync_systemd_units(
            target_bin,
            runner,
            fast_static_enabled=cfg.wordpress_static.fast_timer_enabled,
            fast_static_minutes=cfg.wordpress_static.fast_timer_minutes,
        )

    ctx = ExecutionContext(
        config=cfg,
        os_adapter=os_adapter,
        runner=runner,
        config_dir=config_dir,
        state_dir=state_dir,
        dry_run=args.dry_run,
        check_only=args.check,
        force_test_maintenance=args.test_maintenance,
        force_refresh_static=args.force_refresh_static,
    )

    if sync_outcome and sync_outcome.alert_needed:
        ctx.add_alert(
            AlertItem(
                issue_type="CONFIG_SYNC_FAILURE",
                target=cfg.sync.policy_url,
                severity="high",
                summary=f"Synchronisation politique globale en echec ({sync_outcome.consecutive_failures}x)",
                reasons=[sync_outcome.error],
            )
        )

    if args.static_status:
        st_report = collect_static_status(ctx)
        if args.json:
            print(json.dumps(st_report, indent=2, ensure_ascii=False))
        else:
            print("=====================================================================")
            print(f"LIX Guardian v{__version__} — Miroirs Statiques WordPress")
            print("=====================================================================")
            print(f"Actif        : {st_report['enabled']} (mode defaut: {st_report['default_mode']})")
            print(f"Stockage     : {st_report['storage_root']}")
            for s in st_report["sites"]:
                print(
                    f"  - {s['slug']} [{s['mode']}] ready={s['ready']} maint={s['maintenance_active']} "
                    f"pages={s['pages']} assets={s['assets']} backend={s['internal_host']}"
                )
            print("=====================================================================")
        return 0

    if args.status or args.crypto_status:
        crypto_report = collect_crypto_status(ctx)
        _print_status_report(ctx, crypto_report, json_mode=args.json)
        return 0

    if args.unpublish_apache:
        ok = unpublish_from_apache(ctx)
        if args.json:
            print(json.dumps({"unpublished": ok}))
        else:
            print("[+] Depot Apache Guardian desactive." if ok else "[ERREUR] Echec desactivation depot Apache Guardian.")
        return 0 if ok else 1

    if args.publish_apache:
        if not readonly_mode:
            cfg.distribution.enabled = True
            atomic_write_text(config_dir / "local.conf", render_local_conf(cfg), mode=0o644)
        try:
            pub_info = publish_to_apache(ctx)
        except Exception as exc:
            logger.error("Echec publication Apache : %s", exc)
            if args.json:
                print(json.dumps({"published": False, "error": str(exc)}, ensure_ascii=False))
            return 1
        if args.json:
            print(json.dumps({"published": not pub_info["rolled_back"], **pub_info}, indent=2, ensure_ascii=False))
        else:
            print("=====================================================================")
            print("LIX Guardian — Depot Apache publie / mis a jour")
            print("=====================================================================")
            print(f"Version       : {pub_info['version']} (sha256={pub_info['sha256'][:16]}...)")
            print(f"Repertoire    : {pub_info['web_dir']}")
            print(f"URL Manifest  : {pub_info['manifest_url']}")
            print(f"URL Politique : {pub_info['policy_url']}")
            print(f"Enrolement    : {pub_info['install_cmd']}")
            if pub_info["rolled_back"]:
                print(f"[ERREUR] Rollback Apache declenche : {pub_info['error']}")
            print("=====================================================================")
        return 1 if pub_info["rolled_back"] else 0

    # Self-update phase (before or on explicit request, skipped on lightweight --refresh-static).
    if args.self_update or args.force_update or (
        cfg.update.enabled and cfg.update.manifest_url and not (args.refresh_static or args.force_refresh_static)
    ):
        updater = SelfUpdater(target_bin=Path(LEGACY_BIN_PATH))
        up_out = updater.check_and_update(ctx, force=(args.self_update or args.force_update))
        if up_out.updated and (args.self_update or args.force_update):
            if args.json:
                print(json.dumps({"updated": True, "version": up_out.target_version, "message": up_out.message}))
            return 0

    if (args.refresh_static or args.force_refresh_static) and not args.modules:
        selected = {"wp_static"}
    else:
        selected = _expand_selected_modules(args.modules)

    module_instances = [
        m
        for m in (PhpGuardianModule(), WordPressStaticModule(), ApacheSecurityModule(), CryptoAgilityModule())
        if m.name in selected
    ]

    results = []
    for mod in module_instances:
        if not mod.is_enabled(ctx):
            logger.debug("Module '%s' desactive par configuration/roles.", mod.name)
            continue
        res = mod.run(ctx)
        results.append({"module": res.name, "status": res.status, "summary": res.summary, "details": res.details})

    process_alerts(ctx)

    # Keep Apache distribution directory synchronized automatically if this host is a publisher.
    if cfg.distribution.enabled and not args.publish_apache and not args.unpublish_apache:
        try:
            publish_to_apache(ctx)
        except Exception as exc:
            logger.warning("Synchronisation automatique du depot Apache ignoree : %s", exc)

    if args.json:
        report = {
            "version": __version__,
            "os": os_adapter.info.pretty_name,
            "dry_run": args.dry_run,
            "check_only": args.check,
            "drift_detected": ctx.drift_detected,
            "non_compliant": ctx.non_compliant,
            "modules": results,
            "findings": ctx.findings,
            "alerts": [
                {
                    "type": a.issue_type,
                    "target": a.target,
                    "severity": a.severity,
                    "summary": a.summary,
                    "reasons": a.reasons,
                }
                for a in ctx.alerts
            ],
            "planned_actions": runner.planned_actions,
        }
        print(json.dumps(report, indent=2, ensure_ascii=False))

    if args.check and (ctx.non_compliant or ctx.drift_detected):
        return 2
    return 0
