# -*- coding: utf-8 -*-
"""Tests for global policy synchronization, cache fallback, legacy migration, and alert deduplication."""

import hashlib
import hmac
import http.server
import threading
from pathlib import Path

from guardian.alerts import process_alerts
from guardian.config import (
    load_merged_config,
    migrate_legacy_config_if_needed,
    sync_global_policy,
)
from guardian.config.schema import SyncConfig
from guardian.context import AlertItem, ExecutionContext
from guardian.os_abstraction import detect_os_adapter
from guardian.runner import CommandRunner


def test_legacy_migration_and_layered_precedence(temp_env):
    root, cfg_dir, state_dir = temp_env
    legacy_dir = root / "etc" / "php-guardian"
    legacy_dir.mkdir(parents=True, exist_ok=True)
    (legacy_dir / "config.conf").write_text(
        "[general]\ndisable_local_php = true\nalert_email = admin@example.org\n",
        encoding="utf-8",
    )
    (legacy_dir / "modules.txt").write_text("cli\nmbstring\n", encoding="utf-8")

    migrated = migrate_legacy_config_if_needed(cfg_dir, state_dir, legacy_dir=legacy_dir)
    assert migrated is True
    assert (cfg_dir / "local.conf").exists()

    # Global policy tries to set disable_local_php = false and profile = pqc_strict.
    cache_dir = state_dir / "cache"
    cache_dir.mkdir(parents=True, exist_ok=True)
    (cache_dir / "global_policy.conf").write_text(
        "[host]\ndisable_local_php = false\n[crypto]\nprofile = pqc_strict\n",
        encoding="utf-8",
    )

    merged = load_merged_config(cfg_dir, state_dir)
    # Local override wins for disable_local_php, global policy wins for crypto.profile.
    assert merged.host.disable_local_php is True
    assert merged.alerts.alert_email == "admin@example.org"
    assert merged.crypto.profile == "pqc_strict"


def test_sync_http_hmac_etag_corrupt_and_outage_cache(temp_env):
    root, cfg_dir, state_dir = temp_env
    srv_dir = root / "srv"
    srv_dir.mkdir()
    policy_text = "[crypto]\nprofile = zero_ecc_pure\n[alerts]\nalert_email = sec@lix.test\n"
    secret = b"super-secret-key"
    (srv_dir / "global.conf").write_text(policy_text, encoding="utf-8")
    (srv_dir / "global.conf.hmac").write_text(
        hmac.new(secret, policy_text.encode("utf-8"), hashlib.sha256).hexdigest(),
        encoding="utf-8",
    )
    secret_file = root / "hmac.key"
    secret_file.write_bytes(secret)

    class Handler(http.server.SimpleHTTPRequestHandler):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, directory=str(srv_dir), **kwargs)

        def log_message(self, format, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        cache_dir = state_dir / "cache"
        sync_cfg = SyncConfig(
            enabled=True,
            policy_url=f"http://127.0.0.1:{port}/global.conf",
            hmac_secret_file=str(secret_file),
            max_sync_failures=2,
        )
        out1 = sync_global_policy(sync_cfg, cache_dir)
        assert out1.updated is True
        assert (cache_dir / "global_policy.conf").exists()

        # Corrupt server payload with HTML error page -> rejected, cache preserved!
        import os
        import time

        html_err = "<html>502 Bad Gateway</html>"
        conf_file = srv_dir / "global.conf"
        conf_file.write_text(html_err, encoding="utf-8")
        future_ts = time.time() + 5
        os.utime(conf_file, (future_ts, future_ts))
        (srv_dir / "global.conf.hmac").write_text(
            hmac.new(secret, html_err.encode("utf-8"), hashlib.sha256).hexdigest(),
            encoding="utf-8",
        )
        out2 = sync_global_policy(sync_cfg, cache_dir)
        assert out2.updated is False
        assert out2.used_cache is True
        assert out2.consecutive_failures == 1
        assert "HTML" in out2.error
        assert "zero_ecc_pure" in (cache_dir / "global_policy.conf").read_text(encoding="utf-8")
    finally:
        server.shutdown()
        server.server_close()

    # Central server now unreachable -> keeps cached policy, triggers alert after > max_sync_failures.
    out3 = sync_global_policy(sync_cfg, cache_dir)
    assert out3.used_cache is True
    assert out3.alert_needed is False  # failure 2/2
    out4 = sync_global_policy(sync_cfg, cache_dir)
    assert out4.used_cache is True
    assert out4.alert_needed is True   # failure 3 > 2


def test_alert_dedup_cooldown_and_recovery(temp_env, monkeypatch):
    root, cfg_dir, state_dir = temp_env
    sent = []

    def fake_send(recipient, subject, body, hostname):
        sent.append((recipient, subject, body))
        return True

    monkeypatch.setattr("guardian.alerts.send_email_notification", fake_send)

    cfg = load_merged_config(cfg_dir, state_dir)
    cfg.alerts.alert_email = "ops@example.org"
    runner = CommandRunner()
    ctx = ExecutionContext(
        config=cfg,
        os_adapter=detect_os_adapter(runner, root_prefix=root),
        runner=runner,
        config_dir=cfg_dir,
        state_dir=state_dir,
    )
    ctx.add_alert(AlertItem(issue_type="APACHE_CVE", target="httpd", severity="high", summary="CVE test", reasons=["CVE-2025-0001"]))
    process_alerts(ctx)
    assert len(sent) == 1
    assert "[ALERTE LIX-Guardian]" in sent[0][1]

    # Same alert immediately -> deduplicated (no spam).
    process_alerts(ctx)
    assert len(sent) == 1

    # Clear alerts -> recovery mail sent.
    ctx.alerts.clear()
    process_alerts(ctx)
    assert len(sent) == 2
    assert "RÉSOLU" in sent[1][1]
