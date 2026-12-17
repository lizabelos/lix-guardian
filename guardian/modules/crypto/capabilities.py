# -*- coding: utf-8 -*-
"""Dynamic cryptographic capability probing for linked OpenSSL, OpenSSH, and OpenVPN."""

from __future__ import annotations

import ctypes
import ctypes.util
import logging
import re
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Dict, List, Optional, Set, Tuple

if TYPE_CHECKING:
    from guardian.os_abstraction.base import OSAdapter
    from guardian.runner import CommandRunner

logger = logging.getLogger("guardian.modules.crypto.capabilities")

# OpenSSL SSL_CTRL_SET_GROUPS_LIST = 92 (stable across OpenSSL 1.1.1 and 3.x)
SSL_CTRL_SET_GROUPS_LIST = 92


def parse_version_tuple(text: str) -> Tuple[int, int, int]:
    m = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", text or "")
    if not m:
        return (0, 0, 0)
    return int(m.group(1)), int(m.group(2)), int(m.group(3) or 0)


@dataclass
class LinkedOpenSSLCapabilities:
    """Capabilities of the exact libssl shared library linked to a binary or .so module."""

    target_name: str
    libssl_path: Optional[str]
    version_text: str
    version_tuple: Tuple[int, int, int]
    supported_groups: Set[str] = field(default_factory=set)
    supported_tls13_ciphers: Set[str] = field(default_factory=set)
    supported_tls12_ciphers: Set[str] = field(default_factory=set)
    probe_error: str = ""
    _lib: Optional[ctypes.CDLL] = field(default=None, repr=False, compare=False)

    def supports_group(self, group_name: str) -> bool:
        if group_name in self.supported_groups:
            return True
        if self._lib is not None:
            ok = _probe_ssl_ctx_group(self._lib, group_name)
            if ok:
                self.supported_groups.add(group_name)
            return ok
        return False

    def supports_tls13_suite(self, suite_name: str) -> bool:
        if suite_name in self.supported_tls13_ciphers:
            return True
        if self._lib is not None:
            ok = _probe_ssl_ctx_tls13(self._lib, suite_name)
            if ok:
                self.supported_tls13_ciphers.add(suite_name)
            return ok
        return False

    def supports_tls12_cipher(self, cipher_name: str) -> bool:
        if cipher_name in self.supported_tls12_ciphers:
            return True
        if self._lib is not None:
            ok = _probe_ssl_ctx_tls12(self._lib, cipher_name)
            if ok:
                self.supported_tls12_ciphers.add(cipher_name)
            return ok
        return False


def _load_libssl(lib_path: str) -> Optional[ctypes.CDLL]:
    try:
        lib = ctypes.CDLL(lib_path)
        lib.OpenSSL_version.argtypes = [ctypes.c_int]
        lib.OpenSSL_version.restype = ctypes.c_char_p
        lib.TLS_method.restype = ctypes.c_void_p
        lib.SSL_CTX_new.argtypes = [ctypes.c_void_p]
        lib.SSL_CTX_new.restype = ctypes.c_void_p
        lib.SSL_CTX_free.argtypes = [ctypes.c_void_p]
        lib.SSL_CTX_ctrl.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_long, ctypes.c_char_p]
        lib.SSL_CTX_ctrl.restype = ctypes.c_long
        lib.SSL_CTX_set_ciphersuites.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
        lib.SSL_CTX_set_ciphersuites.restype = ctypes.c_int
        lib.SSL_CTX_set_cipher_list.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
        lib.SSL_CTX_set_cipher_list.restype = ctypes.c_int
        return lib
    except Exception as exc:
        logger.debug("ctypes failed to load %s: %s", lib_path, exc)
        return None


def _probe_ssl_ctx_group(lib: ctypes.CDLL, group_name: str) -> bool:
    ctx = lib.SSL_CTX_new(lib.TLS_method())
    if not ctx:
        return False
    try:
        return bool(lib.SSL_CTX_ctrl(ctx, SSL_CTRL_SET_GROUPS_LIST, 0, group_name.encode("ascii")) == 1)
    except Exception:
        return False
    finally:
        lib.SSL_CTX_free(ctx)


def _probe_ssl_ctx_tls13(lib: ctypes.CDLL, suite_name: str) -> bool:
    ctx = lib.SSL_CTX_new(lib.TLS_method())
    if not ctx:
        return False
    try:
        return bool(lib.SSL_CTX_set_ciphersuites(ctx, suite_name.encode("ascii")) == 1)
    except Exception:
        return False
    finally:
        lib.SSL_CTX_free(ctx)


def _probe_ssl_ctx_tls12(lib: ctypes.CDLL, cipher_name: str) -> bool:
    ctx = lib.SSL_CTX_new(lib.TLS_method())
    if not ctx:
        return False
    try:
        return bool(lib.SSL_CTX_set_cipher_list(ctx, cipher_name.encode("ascii")) == 1)
    except Exception:
        return False
    finally:
        lib.SSL_CTX_free(ctx)


def resolve_linked_libssl_path(target_binary_or_so: Optional[Path], runner: "CommandRunner") -> Optional[str]:
    """Use ldd to find the exact libssl.so linked to a service binary or module, with find_library fallback."""
    if target_binary_or_so is not None and target_binary_or_so.exists():
        res = runner.run(["ldd", str(target_binary_or_so)], read_only=True, check=False, timeout=10)
        if res.ok:
            for line in res.stdout.splitlines():
                if "libssl.so" in line and "=>" in line:
                    rhs = line.split("=>", 1)[1].strip()
                    path_tok = rhs.split()[0]
                    if path_tok.startswith("/") and Path(path_tok).exists():
                        return path_tok
    found = ctypes.util.find_library("ssl")
    return found


def inspect_linked_openssl(
    target_name: str,
    target_binary_or_so: Optional[Path],
    runner: "CommandRunner",
    candidate_groups: Optional[List[str]] = None,
    candidate_tls13: Optional[List[str]] = None,
    candidate_tls12: Optional[List[str]] = None,
) -> LinkedOpenSSLCapabilities:
    """Inspect real linked OpenSSL version and supported groups/ciphers for *target_name*."""
    lib_path = resolve_linked_libssl_path(target_binary_or_so, runner)
    lib = _load_libssl(lib_path) if lib_path else None

    version_text = ""
    if lib is not None:
        try:
            raw_ver = lib.OpenSSL_version(0)
            if raw_ver:
                version_text = raw_ver.decode("utf-8", errors="replace")
        except Exception:
            pass

    if not version_text:
        res = runner.run(["openssl", "version"], read_only=True, check=False, timeout=10)
        version_text = res.stdout.strip() or "unknown"

    ver_tuple = parse_version_tuple(version_text)
    caps = LinkedOpenSSLCapabilities(
        target_name=target_name,
        libssl_path=lib_path,
        version_text=version_text,
        version_tuple=ver_tuple,
        _lib=lib,
    )

    # Probe groups via ctypes first, fallback to `openssl list -tls-groups`.
    if lib is not None:
        for grp in candidate_groups or []:
            if _probe_ssl_ctx_group(lib, grp):
                caps.supported_groups.add(grp)
        for suite in candidate_tls13 or []:
            if _probe_ssl_ctx_tls13(lib, suite):
                caps.supported_tls13_ciphers.add(suite)
        for cip in candidate_tls12 or []:
            if _probe_ssl_ctx_tls12(lib, cip):
                caps.supported_tls12_ciphers.add(cip)
    else:
        caps.probe_error = "ctypes libssl unavailable, used openssl CLI fallback"
        g_res = runner.run(["openssl", "list", "-tls-groups"], read_only=True, check=False, timeout=10)
        if g_res.ok:
            for grp in re.split(r"[\s:]+", g_res.stdout):
                if grp.strip():
                    caps.supported_groups.add(grp.strip())
        c_res = runner.run(["openssl", "ciphers", "-s", "ALL"], read_only=True, check=False, timeout=10)
        if c_res.ok:
            for cip in c_res.stdout.split(":"):
                if cip.strip():
                    caps.supported_tls12_ciphers.add(cip.strip())
                    if cip.startswith("TLS_"):
                        caps.supported_tls13_ciphers.add(cip.strip())

    return caps


@dataclass(frozen=True)
class AuthorizedKeyEntry:
    """Metadata of a public key entry in authorized_keys (never stores key material)."""

    file_path: Path
    key_type: str
    comment: str = ""


@dataclass
class OpenSSHCapabilities:
    """Detected OpenSSH server/client capabilities and host/user key inventory."""

    installed: bool
    sshd_binary: str
    version_text: str
    version_tuple: Tuple[int, int, int]
    kex: List[str] = field(default_factory=list)
    ciphers: List[str] = field(default_factory=list)
    macs: List[str] = field(default_factory=list)
    keys: List[str] = field(default_factory=list)
    sigs: List[str] = field(default_factory=list)
    host_key_files: Dict[str, Path] = field(default_factory=dict)
    authorized_key_types: Set[str] = field(default_factory=set)
    authorized_key_entries: List[AuthorizedKeyEntry] = field(default_factory=list)
    password_auth_enabled: bool = False


def inspect_openssh_capabilities(
    os_adapter: "OSAdapter",
    runner: "CommandRunner",
    root_prefix: Path = Path("/"),
) -> OpenSSHCapabilities:
    """Inspect OpenSSH version, supported algorithms via `ssh -Q`, host keys, and authorized_keys."""
    sshd_bin = os_adapter.ssh_binary
    ssh_bin = shutil.which("ssh") or "/usr/bin/ssh"
    installed = Path(sshd_bin).exists() or bool(shutil.which("sshd"))
    if not installed:
        return OpenSSHCapabilities(installed=False, sshd_binary=sshd_bin, version_text="not installed", version_tuple=(0, 0, 0))

    ver_res = runner.run([ssh_bin, "-V"], read_only=True, check=False, timeout=10)
    ver_text = (ver_res.stderr or ver_res.stdout).strip() or "OpenSSH_unknown"
    ver_tuple = parse_version_tuple(ver_text)

    def query_list(kind: str) -> List[str]:
        res = runner.run([ssh_bin, "-Q", kind], read_only=True, check=False, timeout=10)
        if not res.ok:
            return []
        return [line.strip() for line in res.stdout.splitlines() if line.strip()]

    host_keys: Dict[str, Path] = {}
    ssh_dir = root_prefix / "etc" / "ssh"
    for key_type, fname in (
        ("ed25519", "ssh_host_ed25519_key"),
        ("rsa", "ssh_host_rsa_key"),
        ("ecdsa", "ssh_host_ecdsa_key"),
        ("dsa", "ssh_host_dsa_key"),
    ):
        p = ssh_dir / fname
        if p.exists():
            host_keys[key_type] = p

    auth_key_types: Set[str] = set()
    auth_key_entries: List[AuthorizedKeyEntry] = []
    auth_files: List[Path] = [root_prefix / "root" / ".ssh" / "authorized_keys"]
    home_dir = root_prefix / "home"
    if home_dir.exists():
        for user_dir in home_dir.iterdir():
            if user_dir.is_dir():
                auth_files.append(user_dir / ".ssh" / "authorized_keys")

    for ak_file in auth_files:
        if not ak_file.exists():
            continue
        try:
            for line in ak_file.read_text(encoding="utf-8", errors="ignore").splitlines():
                s = line.strip()
                if not s or s.startswith("#"):
                    continue
                parts = s.split()
                for idx, tok in enumerate(parts):
                    if tok.startswith(("ssh-", "ecdsa-", "sk-")):
                        auth_key_types.add(tok)
                        comment = " ".join(parts[idx + 2 :])[:80] if len(parts) > idx + 2 else ""
                        auth_key_entries.append(
                            AuthorizedKeyEntry(file_path=ak_file, key_type=tok, comment=comment)
                        )
                        break
        except OSError:
            continue

    password_auth = False
    sshd_cfg = ssh_dir / "sshd_config"
    if sshd_cfg.exists():
        try:
            for line in sshd_cfg.read_text(encoding="utf-8", errors="ignore").splitlines():
                m = re.match(r"^\s*PasswordAuthentication\s+(\S+)", line, re.I)
                if m:
                    password_auth = m.group(1).lower() == "yes"
        except OSError:
            pass

    return OpenSSHCapabilities(
        installed=True,
        sshd_binary=sshd_bin,
        version_text=ver_text,
        version_tuple=ver_tuple,
        kex=query_list("kex"),
        ciphers=query_list("cipher"),
        macs=query_list("mac"),
        keys=query_list("key"),
        sigs=query_list("sig"),
        host_key_files=host_keys,
        authorized_key_types=auth_key_types,
        authorized_key_entries=auth_key_entries,
        password_auth_enabled=password_auth,
    )


@dataclass
class OpenVPNCapabilities:
    """Detected OpenVPN capabilities and linked OpenSSL library."""

    installed: bool
    binary: str
    version_text: str
    version_tuple: Tuple[int, int, int]
    supported_groups: Set[str] = field(default_factory=set)
    supported_ciphers: Set[str] = field(default_factory=set)
    supported_tls_ciphers: Set[str] = field(default_factory=set)
    linked_openssl: Optional[LinkedOpenSSLCapabilities] = None


def inspect_openvpn_capabilities(
    os_adapter: "OSAdapter",
    runner: "CommandRunner",
    candidate_groups: Optional[List[str]] = None,
    candidate_tls13: Optional[List[str]] = None,
    candidate_tls12: Optional[List[str]] = None,
) -> OpenVPNCapabilities:
    """Inspect OpenVPN version, --show-groups / --show-ciphers / --show-tls, and linked libssl."""
    ovpn_bin = os_adapter.openvpn_binary
    if not Path(ovpn_bin).exists() and not shutil.which("openvpn"):
        return OpenVPNCapabilities(installed=False, binary=ovpn_bin, version_text="not installed", version_tuple=(0, 0, 0))

    ver_res = runner.run([ovpn_bin, "--version"], read_only=True, check=False, timeout=10)
    first_line = (ver_res.stdout or ver_res.stderr).splitlines()[0] if (ver_res.stdout or ver_res.stderr) else "OpenVPN"
    m_ver = re.search(r"OpenVPN\s+(\d+\.\d+(?:\.\d+)?)", first_line)
    ver_str = m_ver.group(1) if m_ver else "0.0.0"

    groups: Set[str] = set()
    g_res = runner.run([ovpn_bin, "--show-groups"], read_only=True, check=False, timeout=10)
    if g_res.ok:
        for line in g_res.stdout.splitlines():
            s = line.strip()
            if not s or s.startswith(("Available", "Elliptic", "---")):
                continue
            tok = s.split()[0]
            groups.add(tok)

    ciphers: Set[str] = set()
    c_res = runner.run([ovpn_bin, "--show-ciphers"], read_only=True, check=False, timeout=10)
    if c_res.ok:
        for line in c_res.stdout.splitlines():
            m = re.match(r"^([A-Z0-9-]+)\s+\(", line.strip())
            if m:
                ciphers.add(m.group(1))

    tls_ciphers: Set[str] = set()
    t_res = runner.run([ovpn_bin, "--show-tls"], read_only=True, check=False, timeout=10)
    if t_res.ok:
        for line in t_res.stdout.splitlines():
            s = line.strip()
            if s.startswith(("TLS-", "TLS_")):
                tls_ciphers.add(s.split()[0])

    linked_ssl = inspect_linked_openssl(
        "openvpn",
        Path(ovpn_bin),
        runner,
        candidate_groups=candidate_groups,
        candidate_tls13=candidate_tls13,
        candidate_tls12=candidate_tls12,
    )

    return OpenVPNCapabilities(
        installed=True,
        binary=ovpn_bin,
        version_text=first_line,
        version_tuple=parse_version_tuple(ver_str),
        supported_groups=groups,
        supported_ciphers=ciphers,
        supported_tls_ciphers=tls_ciphers,
        linked_openssl=linked_ssl,
    )
