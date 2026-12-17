# -*- coding: utf-8 -*-
"""Unit and live WSL Apache2 integration tests for --publish-apache."""

import hashlib
import json
import os
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from guardian import __version__
from guardian.config import load_merged_config, sync_global_policy
from guardian.context import ExecutionContext
from guardian.os_abstraction import detect_os_adapter
from guardian.publisher import (
    DISTRIBUTION_CONF_NAME,
    build_apache_distribution_conf,
    normalize_url_path,
    publish_to_apache,
    unpublish_from_apache,
)
from guardian.runner import CommandRunner
from guardian.updater import SelfUpdater, build_zipapp_from_tree
from tests.test_updater import _patch_zipapp_version

IS_LINUX_ROOT = sys.platform.startswith("linux") and hasattr(os, "geteuid") and os.geteuid() == 0


def test_normalize_url_path():
    assert normalize_url_path("/guardian/") == "/guardian"
    assert normalize_url_path("guardian") == "/guardian"
    assert normalize_url_path("/infra/guardian/") == "/infra/guardian"
    with pytest.raises(ValueError):
        normalize_url_path("/")
    with pytest.raises(ValueError):
        normalize_url_path("")


def test_build_apache_distribution_conf_restricted_vs_public(tmp_path: Path):
    restricted = build_apache_distribution_conf(
        url_path="/guardian",
        web_dir=tmp_path / "guardian",
        internal_allowed_ips="193.55.176 10.200.0.0/16",
        restrict_internal=True,
    )
    assert "ProxyPass /guardian !" in restricted
    assert 'SetEnvIf Request_URI "^/guardian(/|$)" no-proxy=1' in restricted
    assert "Require ip 127.0.0.1 ::1 193.55.176 10.200.0.0/16" in restricted
    assert "Require all granted" not in restricted

    public = build_apache_distribution_conf(
        url_path="/guardian",
        web_dir=tmp_path / "guardian",
        internal_allowed_ips="193.55.176",
        restrict_internal=False,
    )
    assert "Require all granted" in public


def test_publish_idempotence_and_corrupt_global_conf_rejection(temp_env, monkeypatch):
    root, cfg_dir, state_dir = temp_env
    web_dir = root / "var" / "www" / "guardian"
    dropin_dir = root / "etc" / "apache2" / "conf-available"
    dropin_dir.mkdir(parents=True, exist_ok=True)
    (root / "etc" / "os-release").write_text("ID=debian\nVERSION_ID=12\n", encoding="utf-8")

    cfg = load_merged_config(cfg_dir, state_dir)
    cfg.distribution.enabled = True
    cfg.distribution.web_dir = web_dir
    cfg.distribution.public_base_url = "https://front.example.org/guardian"

    runner = CommandRunner()
    adapter = detect_os_adapter(runner, root_prefix=root)
    reloads = []
    monkeypatch.setattr(adapter, "is_apache_installed", lambda: True)
    monkeypatch.setattr(adapter, "validate_apache_config", lambda: (True, "Syntax OK"))
    monkeypatch.setattr(adapter, "reload_service", lambda svc: (reloads.append(svc) or True, "reloaded"))
    monkeypatch.setattr(adapter, "enable_apache_conf", lambda p: None)
    monkeypatch.setattr(adapter, "enable_apache_modules", lambda mods: None)

    ctx = ExecutionContext(config=cfg, os_adapter=adapter, runner=runner, config_dir=cfg_dir, state_dir=state_dir)

    res1 = publish_to_apache(ctx, update_local_bin=False)
    assert res1["rolled_back"] is False
    assert (web_dir / "php_guardian").exists()
    assert (web_dir / "manifest.json").exists()
    assert (web_dir / "global.conf").exists()
    assert (web_dir / "install.sh").exists()
    assert "\r\n" not in (web_dir / "install.sh").read_text(encoding="utf-8")
    assert len(reloads) == 1
    first_manifest = (web_dir / "manifest.json").read_text(encoding="utf-8")

    # Second publish with identical state -> idempotent (manifest preserved, zero Apache reload).
    res2 = publish_to_apache(ctx, update_local_bin=False)
    assert res2["apache_changed"] is False
    assert len(reloads) == 1
    assert (web_dir / "manifest.json").read_text(encoding="utf-8") == first_manifest

    # Corrupt /etc/guardian/global.conf -> rejected before touching published web_dir/global.conf.
    (cfg_dir / "global.conf").write_text("<html>not ini</html>", encoding="utf-8")
    with pytest.raises(ValueError):
        publish_to_apache(ctx, update_local_bin=False)
    assert "[crypto]" in (web_dir / "global.conf").read_text(encoding="utf-8")


@pytest.mark.skipif(not IS_LINUX_ROOT, reason="Requires Linux/WSL root with Apache2")
def test_wsl_real_apache_publish_http_serve_sync_and_self_update(tmp_path: Path):
    if not shutil.which("apache2ctl"):
        pytest.skip("apache2ctl not installed")

    runner = CommandRunner()
    adapter = detect_os_adapter(runner)

    # Ensure Apache2 is running in WSL on localhost:80.
    if not adapter.is_service_active(adapter.apache_service_name):
        start_res = runner.run(["systemctl", "start", adapter.apache_service_name], check=False, timeout=20)
        if not start_res.ok:
            pytest.skip(f"Could not start apache2 in WSL: {start_res.stderr}")

    cfg_dir = tmp_path / "etc" / "guardian"
    state_dir = tmp_path / "var" / "lib" / "guardian"
    web_dir = Path("/var/www/guardian_wsl_test")
    conf_path = adapter.apache_conf_dropin_dir / DISTRIBUTION_CONF_NAME
    orig_conf = conf_path.read_bytes() if conf_path.exists() else None

    try:
        cfg = load_merged_config(cfg_dir, state_dir)
        cfg.distribution.enabled = True
        cfg.distribution.web_dir = web_dir
        cfg.distribution.url_path = "/guardian-test"
        cfg.distribution.public_base_url = "http://127.0.0.1/guardian-test"
        cfg.distribution.restrict_to_internal_ips = True

        ctx = ExecutionContext(config=cfg, os_adapter=adapter, runner=runner, config_dir=cfg_dir, state_dir=state_dir)
        res = publish_to_apache(ctx, update_local_bin=False)
        assert res["rolled_back"] is False, res
        assert conf_path.exists()

        # Fetch all served artifacts via real Apache2 HTTP requests.
        with urllib.request.urlopen("http://127.0.0.1/guardian-test/manifest.json", timeout=5) as r_man:
            assert r_man.status == 200
            assert "no-cache" in (r_man.headers.get("Cache-Control", "")).lower()
            manifest = json.loads(r_man.read().decode("utf-8"))
        assert manifest["version"] == __version__

        with urllib.request.urlopen("http://127.0.0.1/guardian-test/php_guardian", timeout=5) as r_bin:
            assert r_bin.status == 200
            bin_bytes = r_bin.read()
        assert hashlib.sha256(bin_bytes).hexdigest() == manifest["sha256"]

        with urllib.request.urlopen("http://127.0.0.1/guardian-test/install.sh", timeout=5) as r_sh:
            assert r_sh.status == 200
            sh_text = r_sh.read().decode("utf-8")
        assert "sha256sum -c php_guardian.sha256" in sh_text

        # Test client sync_global_policy against live Apache2 endpoint.
        client_cfg_dir = tmp_path / "client_etc"
        client_state_dir = tmp_path / "client_state"
        client_cfg = load_merged_config(client_cfg_dir, client_state_dir)
        client_cfg.sync.enabled = True
        client_cfg.sync.policy_url = "http://127.0.0.1/guardian-test/global.conf"
        sync_out = sync_global_policy(client_cfg.sync, client_state_dir / "cache")
        assert sync_out.updated is True
        assert (client_state_dir / "cache" / "global_policy.conf").exists()

        # Publish a simulated 2026.12.2 release into Apache and verify SelfUpdater upgrades from Apache!
        client_bin = tmp_path / "client_bin" / "php_guardian"
        build_zipapp_from_tree(Path(__file__).resolve().parent.parent, client_bin)
        new_sha = _patch_zipapp_version(client_bin, web_dir / "php_guardian", "2026.12.2", break_self_check=False)
        manifest["version"] = "2026.12.2"
        manifest["sha256"] = new_sha
        (web_dir / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

        client_cfg.update.enabled = True
        client_cfg.update.auto_sync_systemd = False
        client_cfg.update.manifest_url = "http://127.0.0.1/guardian-test/manifest.json"
        client_ctx = ExecutionContext(
            config=client_cfg, os_adapter=adapter, runner=runner, config_dir=client_cfg_dir, state_dir=client_state_dir
        )
        up_out = SelfUpdater(target_bin=client_bin).check_and_update(client_ctx)
        assert up_out.updated is True
        assert up_out.target_version == "2026.12.2"
        assert hashlib.sha256(client_bin.read_bytes()).hexdigest() == new_sha

        # Unpublish from Apache and verify 404.
        assert unpublish_from_apache(ctx) is True
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen("http://127.0.0.1/guardian-test/manifest.json", timeout=5)
        assert exc_info.value.code == 404
    finally:
        if orig_conf is not None:
            conf_path.write_bytes(orig_conf)
            adapter.enable_apache_conf(conf_path)
            adapter.reload_service(adapter.apache_service_name)
        elif conf_path.exists():
            adapter.disable_apache_conf(conf_path)
            conf_path.unlink()
            adapter.reload_service(adapter.apache_service_name)
        if web_dir.exists():
            shutil.rmtree(str(web_dir), ignore_errors=True)

