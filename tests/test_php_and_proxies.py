# -*- coding: utf-8 -*-
"""Tests for PHP exposure rules (including FPM fix), proxy discovery, and static fallback."""

from pathlib import Path

from guardian.config import load_merged_config
from guardian.context import ExecutionContext
from guardian.modules.php import (
    build_local_php_exposure_conf,
    discover_apache_proxies,
    stage_static_fallback_rewrite_conds,
)
from guardian.os_abstraction import detect_os_adapter
from guardian.runner import CommandRunner
from guardian.transaction import ConfigTransaction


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
