# -*- coding: utf-8 -*-
"""Tests for ConfigTransaction atomic writes, idempotence, dry-run, and automatic rollback."""

from pathlib import Path

from guardian.transaction import ConfigTransaction


def test_transaction_commit_and_idempotence(tmp_path: Path):
    target = tmp_path / "service.conf"
    target.write_text("old=1\n", encoding="utf-8")

    reloads = []
    tx1 = ConfigTransaction(
        "svc",
        validate_fn=lambda: (True, "ok"),
        reload_fn=lambda: (reloads.append(1) or True, "reloaded"),
        backup_root=tmp_path / "backups",
    )
    assert tx1.stage_write(target, "new=2\n") is True
    out1 = tx1.commit()
    assert out1.changed is True
    assert out1.rolled_back is False
    assert target.read_text(encoding="utf-8") == "new=2\n"
    assert len(reloads) == 1

    # Second identical commit must be a no-op with zero reloads.
    tx2 = ConfigTransaction(
        "svc",
        validate_fn=lambda: (True, "ok"),
        reload_fn=lambda: (reloads.append(2) or True, "reloaded"),
        backup_root=tmp_path / "backups",
    )
    assert tx2.stage_write(target, "new=2\n") is False
    out2 = tx2.commit()
    assert out2.changed is False
    assert len(reloads) == 1


def test_transaction_rollback_on_validation_failure(tmp_path: Path):
    existing = tmp_path / "existing.conf"
    existing.write_text("good_config\n", encoding="utf-8")
    new_file = tmp_path / "new_dropin.conf"
    hook_state = {"enabled": False}

    tx = ConfigTransaction(
        "apache",
        validate_fn=lambda: (False, "Syntax error on line 1"),
        reload_fn=lambda: (True, "should not run"),
        backup_root=tmp_path / "backups",
    )
    tx.stage_write(existing, "broken_config\n")
    tx.stage_write(new_file, "new_broken_dropin\n")
    tx.stage_hook(
        lambda: hook_state.__setitem__("enabled", True),
        lambda: hook_state.__setitem__("enabled", False),
        "enable hook",
    )
    outcome = tx.commit()

    assert outcome.rolled_back is True
    assert outcome.changed is False
    assert "Syntax error" in outcome.error
    assert existing.read_text(encoding="utf-8") == "good_config\n"
    assert not new_file.exists()
    assert hook_state["enabled"] is False


def test_transaction_rollback_on_reload_failure(tmp_path: Path):
    existing = tmp_path / "sshd.conf"
    existing.write_text("KexAlgorithms curve25519-sha256\n", encoding="utf-8")
    reload_calls = []

    def reload_fn():
        reload_calls.append(existing.read_text(encoding="utf-8"))
        if "broken" in existing.read_text(encoding="utf-8"):
            return False, "systemd reload failed"
        return True, "ok"

    tx = ConfigTransaction(
        "sshd",
        validate_fn=lambda: (True, "ok"),
        reload_fn=reload_fn,
        backup_root=tmp_path / "backups",
    )
    tx.stage_write(existing, "KexAlgorithms broken\n")
    outcome = tx.commit()

    assert outcome.rolled_back is True
    assert existing.read_text(encoding="utf-8") == "KexAlgorithms curve25519-sha256\n"
    assert len(reload_calls) == 2


def test_transaction_dry_run_never_touches_disk(tmp_path: Path):
    target = tmp_path / "dry.conf"
    target.write_text("initial\n", encoding="utf-8")
    tx = ConfigTransaction("dry", dry_run=True)
    tx.stage_write(target, "modified\n")
    outcome = tx.commit()
    assert outcome.changed is True
    assert target.read_text(encoding="utf-8") == "initial\n"
