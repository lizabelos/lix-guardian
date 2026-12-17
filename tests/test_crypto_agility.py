# -*- coding: utf-8 -*-
"""Unit tests for Crypto-Agility policy solver and SSH anti-lockout guards."""

from pathlib import Path

from guardian.config import load_merged_config
from guardian.context import ExecutionContext
from guardian.modules.crypto.capabilities import OpenSSHCapabilities
from guardian.modules.crypto.policy import get_profile, resolve_algorithms
from guardian.modules.crypto.sshd_target import SshdCryptoTarget
from guardian.os_abstraction import detect_os_adapter
from guardian.runner import CommandRunner


def test_policy_zero_ecc_pure_keeps_pqc_hybrid_and_drops_pure_ecc():
    profile, ok = get_profile("zero_ecc_pure")
    assert ok is True
    from guardian.config.schema import CryptoConfig

    cfg = CryptoConfig(profile="zero_ecc_pure")
    supported_kex = [
        "mlkem768x25519-sha256",
        "curve25519-sha256",
        "ecdh-sha2-nistp256",
        "diffie-hellman-group16-sha512",
    ]
    res = resolve_algorithms(
        category_label="ssh_kex",
        profile_defaults=profile.ssh_kex,
        supported=supported_kex,
        prefer=[],
        allow=[],
        deny=[],
        cfg=cfg,
        profile=profile,
    )
    assert "mlkem768x25519-sha256" in res.algorithms
    assert "diffie-hellman-group16-sha512" in res.algorithms
    assert "curve25519-sha256" not in res.algorithms
    assert "ecdh-sha2-nistp256" not in res.algorithms


def test_policy_zero_ecc_absolute_removes_all_ecc_including_hybrids():
    profile, _ = get_profile("zero_ecc_absolute")
    from guardian.config.schema import CryptoConfig

    cfg = CryptoConfig(profile="zero_ecc_absolute")
    supported_groups = ["X25519MLKEM768", "MLKEM1024", "MLKEM768", "x25519", "secp256r1", "ffdhe4096", "ffdhe3072"]
    res = resolve_algorithms(
        category_label="tls_groups",
        profile_defaults=profile.tls_groups,
        supported=supported_groups,
        prefer=[],
        allow=[],
        deny=[],
        cfg=cfg,
        profile=profile,
    )
    assert res.algorithms == ["MLKEM1024", "MLKEM768", "ffdhe4096", "ffdhe3072"]


def test_ssh_anti_lockout_preserves_ed25519_when_authorized_keys_has_only_ed25519(temp_env):
    root, cfg_dir, state_dir = temp_env
    cfg = load_merged_config(cfg_dir, state_dir)
    cfg.crypto.profile = "zero_ecc_absolute"
    runner = CommandRunner(dry_run=True)
    adapter = detect_os_adapter(runner, root_prefix=root)
    ctx = ExecutionContext(config=cfg, os_adapter=adapter, runner=runner, config_dir=cfg_dir, state_dir=state_dir, dry_run=True)

    caps = OpenSSHCapabilities(
        installed=True,
        sshd_binary="/usr/sbin/sshd",
        version_text="OpenSSH_10.2p1",
        version_tuple=(10, 2, 1),
        kex=["diffie-hellman-group16-sha512"],
        ciphers=["aes256-gcm@openssh.com"],
        macs=["hmac-sha2-512-etm@openssh.com"],
        keys=["ssh-ed25519", "ssh-rsa"],
        sigs=["ssh-ed25519", "rsa-sha2-512", "rsa-sha2-256"],
        host_key_files={"ed25519": Path("/etc/ssh/ssh_host_ed25519_key")},
        authorized_key_types={"ssh-ed25519"},
        password_auth_enabled=False,
    )

    target = SshdCryptoTarget()
    warnings = []
    pubkeys = target._ensure_authorized_keys_anti_lockout(ctx, caps, ["rsa-sha2-512", "rsa-sha2-256"], warnings)
    assert "ssh-ed25519" in pubkeys
    assert any("ANTI-LOCKOUT" in w for w in warnings)
    assert any(a.issue_type == "CRYPTO_ANTI_LOCKOUT" for a in ctx.alerts)


def test_ssh_rsa_authorized_key_matches_rsa_sha2_signatures(temp_env):
    root, cfg_dir, state_dir = temp_env
    cfg = load_merged_config(cfg_dir, state_dir)
    runner = CommandRunner(dry_run=True)
    adapter = detect_os_adapter(runner, root_prefix=root)
    ctx = ExecutionContext(config=cfg, os_adapter=adapter, runner=runner, config_dir=cfg_dir, state_dir=state_dir, dry_run=True)

    caps = OpenSSHCapabilities(
        installed=True,
        sshd_binary="/usr/sbin/sshd",
        version_text="OpenSSH_10.2p1",
        version_tuple=(10, 2, 1),
        sigs=["ssh-ed25519", "rsa-sha2-512", "rsa-sha2-256"],
        authorized_key_types={"ssh-rsa"},
        password_auth_enabled=False,
    )
    target = SshdCryptoTarget()
    warnings = []
    pubkeys = target._ensure_authorized_keys_anti_lockout(ctx, caps, ["rsa-sha2-512", "rsa-sha2-256"], warnings)
    assert pubkeys == ["rsa-sha2-512", "rsa-sha2-256"]
    assert warnings == []
