# -*- coding: utf-8 -*-
"""Tests for process-group killpg, APT/instance locks, zero redundant apt-get, pre-apply SSH/SSL alerts, and CalVer build."""

import datetime
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from guardian import compute_calver
from guardian.config import load_merged_config
from guardian.context import ExecutionContext
from guardian.lock import SingleInstanceLock, detect_linux_file_lock_holder
from guardian.modules.crypto.apache_ssl_target import ApacheSslCryptoTarget
from guardian.modules.crypto.capabilities import AuthorizedKeyEntry, OpenSSHCapabilities
from guardian.modules.crypto.sshd_target import SshdCryptoTarget
from guardian.os_abstraction import detect_os_adapter
from guardian.runner import CmdResult, CommandRunner

IS_POSIX = os.name == "posix"


def test_calver_format():
    assert compute_calver(42, datetime.date(2026, 12, 17)) == "2026.12.42"
    assert compute_calver("7", datetime.date(2027, 1, 5)) == "2027.01.7"


@pytest.mark.skipif(not IS_POSIX, reason="POSIX process groups and /proc/locks required")
def test_runner_timeout_kills_entire_process_group(tmp_path: Path):
    pid_file = tmp_path / "child.pid"
    script = (
        "import subprocess, sys, time\n"
        f"p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
        f"open({str(pid_file)!r}, 'w').write(str(p.pid))\n"
        "time.sleep(60)\n"
    )
    runner = CommandRunner()
    res = runner.run([sys.executable, "-c", script], timeout=1)
    assert res.returncode == 124
    assert pid_file.exists()
    child_pid = int(pid_file.read_text().strip())

    # Allow kernel a brief moment to reap the killed child process.
    time.sleep(0.15)
    with pytest.raises(ProcessLookupError):
        os.kill(child_pid, 0)


@pytest.mark.skipif(not IS_POSIX, reason="POSIX flock and /proc/locks required")
def test_single_instance_lock_and_apt_lock_detection(tmp_path: Path):
    lock_file = tmp_path / "guardian.lock"
    l1 = SingleInstanceLock(lock_file)
    l2 = SingleInstanceLock(lock_file)
    assert l1.acquire() is True
    assert l2.acquire() is False
    l1.release()
    assert l2.acquire() is True
    l2.release()

    # Spawn a subprocess holding a POSIX lockf on a simulated /var/lib/apt/lists/lock.
    apt_lock = tmp_path / "var" / "lib" / "apt" / "lists" / "lock"
    apt_lock.parent.mkdir(parents=True, exist_ok=True)
    ready_file = tmp_path / "ready"
    holder_code = (
        "import fcntl, os, time\n"
        f"fd = os.open({str(apt_lock)!r}, os.O_RDWR | os.O_CREAT, 0o640)\n"
        "fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)\n"
        f"open({str(ready_file)!r}, 'w').write('ok')\n"
        "time.sleep(15)\n"
    )
    proc = subprocess.Popen([sys.executable, "-c", holder_code])
    try:
        for _ in range(50):
            if ready_file.exists():
                break
            time.sleep(0.05)
        assert ready_file.exists()

        holder = detect_linux_file_lock_holder([apt_lock])
        assert holder is not None
        assert f"PID {proc.pid}" in holder

        # Verify DebianAdapter skips apt-get update politely when APT lock is held.
        (tmp_path / "etc").mkdir(parents=True, exist_ok=True)
        (tmp_path / "etc" / "os-release").write_text("ID=debian\nVERSION_ID=12\n", encoding="utf-8")
        runner = CommandRunner()
        calls = []
        orig_run = runner.run

        def spy_run(cmd, **kw):
            calls.append(cmd)
            return orig_run(cmd, **kw)

        runner.run = spy_run  # type: ignore[method-assign]
        adapter = detect_os_adapter(runner, root_prefix=tmp_path)
        assert adapter.refresh_package_index(force=True) is False
        assert not any("apt-get" in c for c in calls)
    finally:
        proc.kill()
        proc.wait()


def test_debian_install_php_branch_skips_apt_get_when_up_to_date(tmp_path: Path):
    (tmp_path / "etc").mkdir(parents=True, exist_ok=True)
    (tmp_path / "etc" / "os-release").write_text("ID=debian\nVERSION_ID=12\n", encoding="utf-8")

    executed = []

    class FakeRunner(CommandRunner):
        def run(self, cmd, **kw):
            executed.append(list(cmd))
            if cmd[:2] == ["apt-cache", "policy"]:
                return CmdResult(cmd=list(cmd), returncode=0, stdout="  Installed: 8.3.14-1\n  Candidate: 8.3.14-1\n", stderr="")
            return CmdResult(cmd=list(cmd), returncode=0, stdout="", stderr="")

    adapter = detect_os_adapter(FakeRunner(), root_prefix=tmp_path)
    ok, msg = adapter.install_php_branch("8.3", ["cli", "mbstring"])
    assert ok is True
    assert "up-to-date" in msg
    assert not any(c[0] == "apt-get" for c in executed)


def test_ssh_preapply_blocks_and_alerts_before_writing_when_key_incompatible(temp_env, monkeypatch):
    root, cfg_dir, state_dir = temp_env
    cfg = load_merged_config(cfg_dir, state_dir)
    cfg.crypto.profile = "zero_ecc_pure"
    runner = CommandRunner()
    adapter = detect_os_adapter(runner, root_prefix=root)
    ctx = ExecutionContext(config=cfg, os_adapter=adapter, runner=runner, config_dir=cfg_dir, state_dir=state_dir)

    caps = OpenSSHCapabilities(
        installed=True,
        sshd_binary="/usr/sbin/sshd",
        version_text="OpenSSH_10.2p1",
        version_tuple=(10, 2, 1),
        kex=["mlkem768x25519-sha256", "diffie-hellman-group16-sha512"],
        ciphers=["aes256-gcm@openssh.com"],
        macs=["hmac-sha2-512-etm@openssh.com"],
        keys=["ssh-ed25519", "ssh-rsa"],
        sigs=["ssh-ed25519", "rsa-sha2-512", "rsa-sha2-256"],
        host_key_files={"rsa": root / "etc" / "ssh" / "ssh_host_rsa_key"},
        authorized_key_types={"ssh-rsa", "ssh-ed25519"},
        authorized_key_entries=[
            AuthorizedKeyEntry(Path("/root/.ssh/authorized_keys"), "ssh-rsa", "admin@bastion"),
            AuthorizedKeyEntry(Path("/home/deploy/.ssh/authorized_keys"), "ssh-ed25519", "ci@deploy"),
        ],
    )
    monkeypatch.setattr("guardian.modules.crypto.sshd_target.inspect_openssh_capabilities", lambda *a, **kw: caps)

    res = SshdCryptoTarget().apply(ctx)
    dropin = root / "etc" / "ssh" / "sshd_config.d" / "00-guardian-crypto.conf"
    assert not dropin.exists()
    assert res.details.get("blocked_by_precheck") is True
    assert any(a.issue_type == "CRYPTO_PREAPPLY_SSH_KEYS_BLOCKED" for a in ctx.alerts)
    assert any("ci@deploy" in r for a in ctx.alerts for r in a.reasons)


def test_apache_ssl_preapply_blocks_and_alerts_on_ecdsa_cert_until_forced(temp_env, monkeypatch):
    root, cfg_dir, state_dir = temp_env
    sites_enabled = root / "etc" / "apache2" / "sites-enabled"
    conf_avail = root / "etc" / "apache2" / "conf-available"
    sites_enabled.mkdir(parents=True, exist_ok=True)
    conf_avail.mkdir(parents=True, exist_ok=True)
    (root / "etc" / "os-release").write_text("ID=debian\nVERSION_ID=12\n", encoding="utf-8")

    # Generate a real ECDSA P-256 self-signed cert.
    cert_path = root / "ecdsa.crt"
    key_path = root / "ecdsa.key"
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-keyout", str(key_path), "-out", str(cert_path),
            "-days", "1", "-subj", "/CN=ecdsa.test",
        ],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    (sites_enabled / "ssl-site.conf").write_text(
        f"<VirtualHost *:443>\n  ServerName ecdsa.test\n  SSLCertificateFile {cert_path}\n</VirtualHost>\n",
        encoding="utf-8",
    )

    cfg = load_merged_config(cfg_dir, state_dir)
    cfg.crypto.profile = "zero_ecc_pure"
    runner = CommandRunner()
    adapter = detect_os_adapter(runner, root_prefix=root)
    monkeypatch.setattr(adapter, "is_apache_installed", lambda: True)
    monkeypatch.setattr(adapter, "is_apache_module_enabled", lambda m: m == "ssl")
    monkeypatch.setattr(adapter, "validate_apache_config", lambda: (True, "Syntax OK"))
    monkeypatch.setattr(adapter, "reload_service", lambda svc: (True, "reloaded"))
    monkeypatch.setattr(adapter, "enable_apache_conf", lambda p: None)

    ctx = ExecutionContext(config=cfg, os_adapter=adapter, runner=runner, config_dir=cfg_dir, state_dir=state_dir)
    res = ApacheSslCryptoTarget().apply(ctx)
    dropin = conf_avail / "zzz-guardian-ssl-crypto.conf"
    assert not dropin.exists()
    assert res.details.get("blocked_by_precheck") is True
    assert any(a.issue_type == "CRYPTO_PREAPPLY_APACHE_CERT_BLOCKED" for a in ctx.alerts)

    # When --force-crypto is enabled, it proceeds to write the drop-in.
    cfg.crypto.force_apply_incompatible_crypto = True
    res2 = ApacheSslCryptoTarget().apply(ctx)
    assert res2.status in ("updated", "degraded", "ok")
    assert dropin.exists()


def test_build_release_dynamic_build_number(tmp_path: Path):
    project_root = Path(__file__).resolve().parent.parent
    out_dir = tmp_path / "out"
    proc = subprocess.run(
        [sys.executable, str(project_root / "build_release.py"), "--output-dir", str(out_dir), "--build-number", "77"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
        check=True,
    )
    assert "77" in proc.stdout
    manifest = json.loads((out_dir / "manifest.json").read_text(encoding="utf-8"))
    now = datetime.datetime.now(datetime.timezone.utc).date()
    expected_ver = f"{now.year:04d}.{now.month:02d}.77"
    assert manifest["version"] == expected_ver
    assert (out_dir / "php_guardian.sha256").exists()

    chk = subprocess.run(
        [sys.executable, str(out_dir / "php_guardian"), "--self-check"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
        check=True,
    )
    assert f"SELF_CHECK_OK {expected_ver}" in chk.stdout
