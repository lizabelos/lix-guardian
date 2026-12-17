# -*- coding: utf-8 -*-
"""Tests for the multi-distro OS abstraction layer."""

from pathlib import Path

from guardian.os_abstraction import (
    DebianAdapter,
    GenericLinuxAdapter,
    RhelAdapter,
    SuseAdapter,
    UbuntuAdapter,
    detect_os_adapter,
)
from guardian.runner import CmdResult, CommandRunner


def _write_os_release(root: Path, content: str) -> None:
    os_rel = root / "etc" / "os-release"
    os_rel.parent.mkdir(parents=True, exist_ok=True)
    os_rel.write_text(content, encoding="utf-8")


def test_detect_debian(tmp_path: Path):
    _write_os_release(
        tmp_path,
        'ID=debian\nVERSION_ID="12"\nVERSION_CODENAME=bookworm\nPRETTY_NAME="Debian GNU/Linux 12"\n',
    )
    adapter = detect_os_adapter(CommandRunner(dry_run=True), root_prefix=tmp_path)
    assert isinstance(adapter, DebianAdapter)
    assert not isinstance(adapter, UbuntuAdapter)
    assert adapter.apache_service_name == "apache2"
    assert adapter.get_osv_ecosystem() == "Debian:12"


def test_detect_ubuntu_does_not_use_sury(tmp_path: Path):
    _write_os_release(
        tmp_path,
        'ID=ubuntu\nID_LIKE=debian\nVERSION_ID="24.04"\nVERSION_CODENAME=noble\nPRETTY_NAME="Ubuntu 24.04"\n',
    )
    adapter = detect_os_adapter(CommandRunner(dry_run=True), root_prefix=tmp_path)
    assert isinstance(adapter, UbuntuAdapter)
    assert adapter.get_osv_ecosystem() == "Ubuntu:24.04"
    # Verify UbuntuAdapter never writes php-sury.list
    adapter.setup_php_repository({"8.3": "8.3.14"})
    assert not (tmp_path / "etc" / "apt" / "sources.list.d" / "php-sury.list").exists()


def test_detect_almalinux(tmp_path: Path):
    _write_os_release(
        tmp_path,
        'ID="almalinux"\nID_LIKE="rhel centos fedora"\nVERSION_ID="9.4"\nPRETTY_NAME="AlmaLinux 9.4"\n',
    )
    adapter = detect_os_adapter(CommandRunner(dry_run=True), root_prefix=tmp_path)
    assert isinstance(adapter, RhelAdapter)
    assert not adapter.is_fedora
    assert adapter.apache_service_name == "httpd"
    assert adapter.ssh_service_name == "sshd"
    assert adapter.get_osv_ecosystem() == "AlmaLinux:9"


def test_detect_fedora(tmp_path: Path):
    _write_os_release(
        tmp_path,
        'ID=fedora\nVERSION_ID=41\nPRETTY_NAME="Fedora Linux 41"\n',
    )
    adapter = detect_os_adapter(CommandRunner(dry_run=True), root_prefix=tmp_path)
    assert isinstance(adapter, RhelAdapter)
    assert adapter.is_fedora
    assert adapter.get_osv_ecosystem() == "Fedora:41"


def test_detect_opensuse(tmp_path: Path):
    _write_os_release(
        tmp_path,
        'ID="opensuse-leap"\nID_LIKE="suse opensuse"\nVERSION_ID="15.6"\nPRETTY_NAME="openSUSE Leap 15.6"\n',
    )
    adapter = detect_os_adapter(CommandRunner(dry_run=True), root_prefix=tmp_path)
    assert isinstance(adapter, SuseAdapter)
    assert adapter.apache_service_name == "apache2"


def test_detect_generic_linux_graceful_degradation(tmp_path: Path):
    _write_os_release(
        tmp_path,
        'ID="void"\nPRETTY_NAME="Void Linux"\n',
    )
    adapter = detect_os_adapter(CommandRunner(dry_run=True), root_prefix=tmp_path)
    assert isinstance(adapter, GenericLinuxAdapter)
    assert adapter.capabilities.package_management is False
    # Should not crash when calling package methods
    adapter.setup_php_repository({"8.4": "8.4.1"})
    ok, _ = adapter.install_php_branch("8.4", ["cli"])
    assert ok is False


def test_apache_restarts_once_after_php_module_activation(tmp_path: Path, monkeypatch):
    _write_os_release(tmp_path, 'ID=debian\nVERSION_ID="13"\n')
    (tmp_path / "run" / "systemd" / "system").mkdir(parents=True)
    dependency = "Considering dependency mpm_prefork for php8.6:\nModule mpm_prefork already enabled\n"
    activation = "Enabling module php8.6.\nTo activate the new configuration, you need to run:\n  systemctl restart apache2"
    replies = {"a2enmod": dependency + activation, "systemctl": "active"}
    commands = []

    def fake_run(cmd, **_kwargs):
        commands.append(" ".join(cmd))
        return CmdResult(cmd=cmd, returncode=0, stdout=replies[cmd[0]], stderr="")

    runner = CommandRunner()
    monkeypatch.setattr(runner, "run", fake_run)
    adapter = detect_os_adapter(runner, root_prefix=tmp_path)

    adapter.set_local_php_engine(True, "8.6")
    adapter.reload_service("apache2")
    assert commands[-1] == "systemctl restart apache2"
    adapter.reload_service("apache2")
    assert commands[-1] == "systemctl reload apache2"

    replies["a2enmod"] = dependency + "Module php8.6 already enabled"
    adapter.set_local_php_engine(True, "8.6")
    adapter.reload_service("apache2")
    assert commands[-1] == "systemctl reload apache2"
