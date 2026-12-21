# -*- coding: utf-8 -*-
"""Tests for PHP exposure rules (including FPM fix), proxy discovery, and static fallback."""

import json
from pathlib import Path

from guardian.config import load_merged_config
from guardian.context import ExecutionContext
from guardian.modules import php
from guardian.modules.php import (
    PHP_NET_ACTIVE_RELEASES_URL,
    PhpGuardianModule,
    build_local_php_exposure_conf,
    discover_apache_proxies,
    evaluate_php_version,
    fetch_php_net_state,
    stage_static_fallback_rewrite_conds,
)
from guardian.os_abstraction import detect_os_adapter
from guardian.runner import CommandRunner
from guardian.transaction import ConfigTransaction

PHP_NET_STATE = ({"8.5": "8.5.14"}, (8, 5), "8.5.14", None, [])


def test_php_exposure_conf_skips_ifmodule_php_module_when_fpm(temp_env):
    root, cfg_dir, state_dir = temp_env
    cfg = load_merged_config(cfg_dir, state_dir)

    fpm_conf = build_local_php_exposure_conf("8.3.14", cfg, php_disabled_or_blocked=False, uses_fpm=True)
    assert "<IfModule !php_module>" not in fpm_conf
    assert 'Header always set X-LIX-PHP-Version "8.3.14"' in fpm_conf

    modphp_conf = build_local_php_exposure_conf("8.3.14", cfg, php_disabled_or_blocked=False, uses_fpm=False)
    assert "<IfModule !php_module>" in modphp_conf

    blocked_conf = build_local_php_exposure_conf("NONE", cfg, php_disabled_or_blocked=True, uses_fpm=True)
    assert "Require all denied" in blocked_conf


def test_discover_apache_proxies_and_static_fallback_rewrite_cond(temp_env):
    root, cfg_dir, state_dir = temp_env
    sites_enabled = root / "etc" / "apache2" / "sites-enabled"
    sites_enabled.mkdir(parents=True, exist_ok=True)
    (root / "etc" / "os-release").write_text("ID=debian\nVERSION_ID=12\n", encoding="utf-8")

    vhost = sites_enabled / "www.lix.conf"
    vhost.write_text(
        "<VirtualHost *:443>\n"
        "  ServerName www.example.org\n"
        "  ProxyPass /app http://backend-php.internal:8080/app\n"
        "  RewriteRule ^/(.*)$ https://sagittarius.lix.polytechnique.fr/$1 [P,L]\n"
        "</VirtualHost>\n",
        encoding="utf-8",
    )

    cfg = load_merged_config(cfg_dir, state_dir)
    runner = CommandRunner(dry_run=True)
    adapter = detect_os_adapter(runner, root_prefix=root)
    ctx = ExecutionContext(config=cfg, os_adapter=adapter, runner=runner, config_dir=cfg_dir, state_dir=state_dir, dry_run=True)

    proxies = discover_apache_proxies(ctx)
    assert "backend-php.internal" in proxies
    assert "sagittarius.lix.polytechnique.fr" in proxies

    tx = ConfigTransaction("apache-php")
    flag_file = Path("/var/www/mainlix/.php_maintenance")
    stage_static_fallback_rewrite_conds(tx, {vhost}, flag_file, {"sagittarius.lix.polytechnique.fr"})
    out = tx.commit()
    assert out.changed is True
    assert "RewriteCond /var/www/mainlix/.php_maintenance !-f" in vhost.read_text(encoding="utf-8")


def _make_context(temp_env) -> ExecutionContext:
    root, cfg_dir, state_dir = temp_env
    runner = CommandRunner(dry_run=True)
    return ExecutionContext(
        config=load_merged_config(cfg_dir, state_dir),
        os_adapter=detect_os_adapter(runner, root_prefix=root),
        runner=runner,
        config_dir=cfg_dir,
        state_dir=state_dir,
    )


def test_php_net_security_release_flags_previous_patch_version(temp_env, monkeypatch):
    active_releases = {"8": {"8.4": {"version": "8.4.29"}, "8.5": {"version": "8.5.14"}}}

    def fake_fetch(url, **_kwargs):
        return json.dumps(active_releases if url == PHP_NET_ACTIVE_RELEASES_URL else {"vulns": []})

    monkeypatch.setattr(php, "http_fetch_with_retries", fake_fetch)
    ctx = _make_context(temp_env)

    state = fetch_php_net_state(ctx)
    assert state == ({"8.4": "8.4.29", "8.5": "8.5.14"}, (8, 4), "8.5.14", None, [])

    is_vulnerable, required, _ = evaluate_php_version(ctx, "8.5.13", state)
    assert (is_vulnerable, required) == (True, "8.5.14")
    assert evaluate_php_version(ctx, "8.5.14", state)[0] is False
    assert evaluate_php_version(ctx, "8.3.38", state)[0] is True
    assert evaluate_php_version(ctx, "8.5.4-0ubuntu1.8", state, is_local=True)[0] is True


def test_php_net_empty_response_falls_back_to_cache(temp_env, monkeypatch):
    ctx = _make_context(temp_env)
    ctx.save_state({"php_net": {"supported_versions": {"8.5": "8.5.14"}, "min_branch": [8, 5], "latest_ver": "8.5.14"}})
    monkeypatch.setattr(php, "http_fetch_with_retries", lambda *_args, **_kwargs: "{}")

    versions, min_branch, latest, error, warnings = fetch_php_net_state(ctx)
    assert (versions, min_branch, latest, error) == ({"8.5": "8.5.14"}, (8, 5), "8.5.14", None)
    assert len(warnings) == 1


def test_osv_vulnerability_without_fix_blocks_latest_php_version(temp_env, monkeypatch):
    queries = []

    def fake_osv(_url, data, **_kwargs):
        queries.append(json.loads(data))
        return json.dumps({"vulns": [{"id": "BIT-php-2026-1", "aliases": ["BIT-libphp-2026-1", "CVE-2026-1"]}]})

    monkeypatch.setattr(php, "http_fetch_with_retries", fake_osv)

    is_vulnerable, _, reasons = evaluate_php_version(_make_context(temp_env), "8.5.14", PHP_NET_STATE)
    assert is_vulnerable is True
    assert reasons == ["Vulnerabilites actives referencees sur OSV.dev : CVE-2026-1"]
    assert queries == [{"version": "8.5.14", "package": {"name": "php", "ecosystem": "Bitnami"}}]


def test_osv_outage_is_tolerated_per_run_not_per_backend(temp_env, monkeypatch):
    def unreachable(*_args, **_kwargs):
        raise OSError("timed out")

    monkeypatch.setattr(php, "http_fetch_with_retries", unreachable)

    blocked_by_run = []
    for _run in range(4):
        ctx = _make_context(temp_env)
        blocked_by_run.append([evaluate_php_version(ctx, "8.5.14", PHP_NET_STATE, max_failures=3)[0] for _backend in range(5)])
    assert blocked_by_run == [[False] * 5, [False] * 5, [False] * 5, [True] * 5]


def test_local_php_block_keeps_the_static_mirrors_available(temp_env, monkeypatch):
    root, cfg_dir, state_dir = temp_env
    (root / "etc" / "os-release").write_text("ID=debian\nVERSION_ID=12\n", encoding="utf-8")
    cfg = load_merged_config(cfg_dir, state_dir)
    cfg.wordpress_static.storage_root = root / "mirrors"
    mirrors = {host: root / "mirrors" / name for host, name in (("127.0.0.1", "local"), ("wp.example.org", "remote"))}
    for mirror in mirrors.values():
        mirror.mkdir(parents=True)
        (mirror / "index.html").write_text("STATIC", encoding="utf-8")
    sites = {m.name: {"internal_host": host, "target_dir": str(m)} for host, m in mirrors.items()}
    (state_dir / "wp_static_state.json").write_text(json.dumps({"sites": sites}), encoding="utf-8")

    runner = CommandRunner()
    adapter = detect_os_adapter(runner, root_prefix=root)
    monkeypatch.setattr(adapter, "is_apache_installed", lambda: True)
    monkeypatch.setattr(adapter, "validate_apache_config", lambda: (True, "Syntax OK"))
    monkeypatch.setattr(adapter, "reload_service", lambda svc: (True, "reloaded"))
    for name in ("enable_apache_conf", "disable_apache_conf", "enable_apache_modules"):
        monkeypatch.setattr(adapter, name, lambda arg: None)
    monkeypatch.setattr(adapter, "set_local_php_engine", lambda enable, branch=None: None)
    ctx = ExecutionContext(config=cfg, os_adapter=adapter, runner=runner, config_dir=cfg_dir, state_dir=state_dir)

    def apply(local_block_info):
        PhpGuardianModule()._apply_apache_and_ini_changes(
            ctx,
            target_branch=None,
            installed_ver="8.5.13",
            local_block_info=local_block_info,
            blocked_proxies={},
            backends_info={},
        )
        return [(m / ".php_maintenance").exists() for m in mirrors.values()]

    # Only the mirror of this server takes over, and the PHP block spares every mirror (".../index.php/page/index.html").
    assert apply(("8.5.13", "8.5.14", ["Version obsolete"])) == [True, False]
    maintenance = (adapter.apache_conf_dropin_dir / "zzz-php-security-maintenance.conf").read_text(encoding="utf-8")
    assert f'<Directory "{mirrors["127.0.0.1"]}">' in maintenance
    assert php.get_php_request_expr(cfg) in maintenance
    assert apply(None) == [False, False]
