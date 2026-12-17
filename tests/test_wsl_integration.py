# -*- coding: utf-8 -*-
"""Real daemon integration tests on Linux/WSL (apache2ctl -t, sshd -t/-T, openvpn, ctypes libssl)."""

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from guardian.config import load_merged_config
from guardian.context import ExecutionContext
from guardian.modules.apache import ApacheSecurityModule
from guardian.modules.crypto.apache_ssl_target import ApacheSslCryptoTarget
from guardian.modules.crypto.capabilities import inspect_linked_openssl, inspect_openvpn_capabilities
from guardian.modules.crypto.openvpn_target import OpenVpnCryptoTarget, validate_openvpn_server_config
from guardian.modules.crypto.sshd_target import SshdCryptoTarget
from guardian.os_abstraction import detect_os_adapter
from guardian.runner import CommandRunner

IS_LINUX_ROOT = sys.platform.startswith("linux") and hasattr(os, "geteuid") and os.geteuid() == 0


@pytest.mark.skipif(not IS_LINUX_ROOT, reason="Requires Linux/WSL root with apache2, sshd, openvpn installed")
def test_wsl_real_linked_openssl_and_apache_hardening_and_ssl_crypto(tmp_path: Path):
    if not shutil.which("apache2ctl"):
        pytest.skip("apache2ctl not installed")

    runner = CommandRunner()
    adapter = detect_os_adapter(runner)
    mod_ssl = adapter.find_apache_mod_ssl_path()
    assert mod_ssl is not None and mod_ssl.exists()

    caps = inspect_linked_openssl("apache_mod_ssl", mod_ssl, runner, candidate_groups=["X25519MLKEM768", "MLKEM768", "ffdhe4096"])
    assert caps.libssl_path is not None
    assert caps.version_tuple >= (3, 0, 0)

    cfg = load_merged_config(tmp_path / "etc", tmp_path / "var")
    ctx = ExecutionContext(config=cfg, os_adapter=adapter, runner=runner, config_dir=tmp_path / "etc", state_dir=tmp_path / "var")

    hard_conf = adapter.apache_conf_dropin_dir / "guardian-apache-hardening.conf"
    ssl_conf = adapter.apache_conf_dropin_dir / "zzz-guardian-ssl-crypto.conf"
    try:
        ApacheSecurityModule().run(ctx)
        assert hard_conf.exists()
        ssl_res = ApacheSslCryptoTarget().apply(ctx)
        assert ssl_res.status in ("ok", "updated", "degraded")
        assert ssl_conf.exists()
        ok, diag = adapter.validate_apache_config()
        assert ok, diag
    finally:
        for p in (hard_conf, ssl_conf):
            if p.exists():
                adapter.disable_apache_conf(p)
                p.unlink()


@pytest.mark.skipif(not IS_LINUX_ROOT, reason="Requires Linux/WSL root with openssh-server")
def test_wsl_real_sshd_profiles_and_rollback(tmp_path: Path):
    if not shutil.which("sshd"):
        pytest.skip("sshd not installed")

    runner = CommandRunner()
    adapter = detect_os_adapter(runner)
    dropin = Path("/etc/ssh/sshd_config.d/00-guardian-crypto.conf")
    orig_dropin = dropin.read_bytes() if dropin.exists() else None
    orig_rsa = Path("/etc/ssh/ssh_host_rsa_key").exists()

    try:
        for profile_name, expected_kex in (
            ("modern_pqc", "mlkem768x25519-sha256"),
            ("zero_ecc_pure", "mlkem768x25519-sha256"),
            ("zero_ecc_absolute", "diffie-hellman-group18-sha512"),
        ):
            cfg = load_merged_config(tmp_path / "etc", tmp_path / "var")
            cfg.crypto.profile = profile_name
            ctx = ExecutionContext(config=cfg, os_adapter=adapter, runner=runner, config_dir=tmp_path / "etc", state_dir=tmp_path / "var")
            res = SshdCryptoTarget().apply(ctx)
            assert res.status in ("ok", "updated", "degraded"), res
            assert dropin.exists()
            text = dropin.read_text(encoding="utf-8")
            assert expected_kex in text
            t_res = runner.run([adapter.ssh_binary, "-T"], read_only=True, check=False)
            assert t_res.ok, t_res.stderr

        # Test automatic rollback when invalid SSH directive is staged in a transaction.
        saved_good = dropin.read_text(encoding="utf-8")
        tx = ctx.new_transaction(
            "sshd-rollback-test",
            validate_fn=lambda: (runner.run([adapter.ssh_binary, "-t"], read_only=True).ok, "sshd -t"),
        )
        tx.stage_write(dropin, "BogusInvalidSshDirective yes\n")
        out = tx.commit()
        assert out.rolled_back is True
        assert dropin.read_text(encoding="utf-8") == saved_good
    finally:
        if orig_dropin is not None:
            dropin.write_bytes(orig_dropin)
        elif dropin.exists():
            dropin.unlink()
        if not orig_rsa:
            for f in (Path("/etc/ssh/ssh_host_rsa_key"), Path("/etc/ssh/ssh_host_rsa_key.pub")):
                if f.exists():
                    f.unlink()


@pytest.mark.skipif(not IS_LINUX_ROOT, reason="Requires Linux/WSL root with openvpn")
def test_wsl_real_openvpn_validation_and_rollback(tmp_path: Path):
    if not shutil.which("openvpn"):
        pytest.skip("openvpn not installed")

    runner = CommandRunner()
    adapter = detect_os_adapter(runner)
    caps = inspect_openvpn_capabilities(adapter, runner, candidate_groups=["X25519MLKEM768", "MLKEM768", "x25519", "ffdhe4096"])
    assert caps.installed is True
    assert caps.linked_openssl is not None

    # Create isolated fake root for OpenVPN server config + PKI certs for validation.
    ovpn_dir = tmp_path / "etc" / "openvpn" / "server"
    ovpn_dir.mkdir(parents=True, exist_ok=True)
    ca_key = ovpn_dir / "ca.key"
    ca_crt = ovpn_dir / "ca.crt"
    srv_key = ovpn_dir / "srv.key"
    srv_csr = ovpn_dir / "srv.csr"
    srv_crt = ovpn_dir / "srv.crt"
    dh_pem = ovpn_dir / "dh.pem"

    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(ca_key), "-out", str(ca_crt), "-days", "1", "-subj", "/CN=CA"], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    subprocess.run(["openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", str(srv_key), "-out", str(srv_csr), "-subj", "/CN=srv"], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    subprocess.run(["openssl", "x509", "-req", "-in", str(srv_csr), "-CA", str(ca_crt), "-CAkey", str(ca_key), "-CAcreateserial", "-out", str(srv_crt), "-days", "1"], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    subprocess.run(["openssl", "dhparam", "-dsaparam", "-out", str(dh_pem), "2048"], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    srv_conf = ovpn_dir / "testvpn.conf"
    srv_conf.write_text(
        f"port 1194\nproto udp\ndev tun\nserver 10.8.0.0 255.255.255.0\n"
        f"ca {ca_crt}\ncert {srv_crt}\nkey {srv_key}\ndh {dh_pem}\n",
        encoding="utf-8",
    )

    cfg = load_merged_config(tmp_path / "cfg", tmp_path / "state")
    iso_adapter = detect_os_adapter(runner, root_prefix=tmp_path)
    ctx = ExecutionContext(config=cfg, os_adapter=iso_adapter, runner=runner, config_dir=tmp_path / "cfg", state_dir=tmp_path / "state")

    res = OpenVpnCryptoTarget().apply(ctx)
    assert res.status in ("ok", "updated", "degraded"), res
    dropin = tmp_path / "etc" / "openvpn" / "guardian-crypto-testvpn.conf"
    assert dropin.exists()
    ok, diag = validate_openvpn_server_config(srv_conf, caps.binary, runner)
    assert ok, diag

    # Verify invalid OpenVPN option fails validation and triggers rollback!
    good_dropin = dropin.read_text(encoding="utf-8")
    tx = ctx.new_transaction(
        "openvpn-rollback-test",
        validate_fn=lambda: validate_openvpn_server_config(srv_conf, caps.binary, runner),
    )
    tx.stage_write(dropin, "totally-invalid-openvpn-option-xyz 123\n")
    out = tx.commit()
    assert out.rolled_back is True
    assert dropin.read_text(encoding="utf-8") == good_dropin
