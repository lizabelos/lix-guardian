# -*- coding: utf-8 -*-
"""Tests for zipapp packaging, secure self-updater verification, atomic swap, and rollback."""

import hashlib
import http.server
import json
import sys
import threading
import zipfile
from pathlib import Path

from guardian import __version__
from guardian.config import load_merged_config
from guardian.context import ExecutionContext
from guardian.os_abstraction import detect_os_adapter
from guardian.runner import CommandRunner
from guardian.updater import SelfUpdater, build_zipapp_from_tree


def _patch_zipapp_version(src_zip: Path, dst_zip: Path, new_version: str, break_self_check: bool = False) -> str:
    with zipfile.ZipFile(str(src_zip), "r") as zin, zipfile.ZipFile(str(dst_zip), "w", zipfile.ZIP_DEFLATED) as zout:
        for item in zin.infolist():
            data = zin.read(item.filename)
            if item.filename == "guardian/__init__.py":
                text = data.decode("utf-8").replace(f'__version__ = "{__version__}"', f'__version__ = "{new_version}"')
                data = text.encode("utf-8")
            elif break_self_check and item.filename == "guardian/cli.py":
                text = data.decode("utf-8").replace('print(f"SELF_CHECK_OK {__version__}")', 'raise RuntimeError("broken release")')
                data = text.encode("utf-8")
            zout.writestr(item, data)
    # Prepend zipapp shebang so direct execution works too.
    raw_zip = dst_zip.read_bytes()
    full_bytes = b"#!/usr/bin/env python3\n" + raw_zip
    dst_zip.write_bytes(full_bytes)
    dst_zip.chmod(0o755)
    return hashlib.sha256(full_bytes).hexdigest()


def test_self_update_success_and_rollback_on_broken_candidate(temp_env):
    root, cfg_dir, state_dir = temp_env
    project_root = Path(__file__).resolve().parent.parent

    target_bin = root / "usr" / "local" / "bin" / "php_guardian"
    build_zipapp_from_tree(project_root, target_bin)
    assert target_bin.exists()

    srv_dir = root / "repo"
    srv_dir.mkdir()
    good_cand = srv_dir / "php_guardian"
    good_sha = _patch_zipapp_version(target_bin, good_cand, "2026.12.2", break_self_check=False)

    manifest = {
        "version": "2026.12.2",
        "channel": "stable",
        "artifact_url": "php_guardian",
        "sha256": good_sha,
    }
    (srv_dir / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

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
        cfg = load_merged_config(cfg_dir, state_dir)
        cfg.update.enabled = True
        cfg.update.auto_sync_systemd = False
        cfg.update.manifest_url = f"http://127.0.0.1:{port}/manifest.json"
        runner = CommandRunner()
        ctx = ExecutionContext(
            config=cfg,
            os_adapter=detect_os_adapter(runner, root_prefix=root),
            runner=runner,
            config_dir=cfg_dir,
            state_dir=state_dir,
        )

        updater = SelfUpdater(target_bin=target_bin)
        out1 = updater.check_and_update(ctx)
        assert out1.updated is True
        assert out1.target_version == "2026.12.2"
        assert hashlib.sha256(target_bin.read_bytes()).hexdigest() == good_sha

        # Now publish a broken 2026.12.3 candidate whose --self-check crashes -> must be rejected BEFORE swap!
        bad_cand = srv_dir / "php_guardian"
        bad_sha = _patch_zipapp_version(target_bin, bad_cand, "2026.12.3", break_self_check=True)
        (srv_dir / "manifest.json").write_text(
            json.dumps({"version": "2026.12.3", "channel": "stable", "artifact_url": "php_guardian", "sha256": bad_sha}),
            encoding="utf-8",
        )
        out2 = updater.check_and_update(ctx, allow_downgrade_or_same=True)
        assert out2.updated is False
        # Previous working 2026.12.2 binary remains untouched!
        assert hashlib.sha256(target_bin.read_bytes()).hexdigest() == good_sha
    finally:
        server.shutdown()
