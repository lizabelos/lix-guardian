# -*- coding: utf-8 -*-
"""Cryptographic agility profiles, family deny rules, and capability-safe resolver."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

from guardian.config.schema import CryptoConfig

# Canonical algorithm classification for family-based emergency disabling.
ALGO_FAMILIES: Dict[str, Set[str]] = {
    "ecc_pure": {
        "curve25519-sha256",
        "curve25519-sha256@libssh.org",
        "ecdh-sha2-nistp256",
        "ecdh-sha2-nistp384",
        "ecdh-sha2-nistp521",
        "ssh-ed25519",
        "ssh-ed25519-cert-v01@openssh.com",
        "sk-ssh-ed25519@openssh.com",
        "sk-ssh-ed25519-cert-v01@openssh.com",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521",
        "ecdsa-sha2-nistp256-cert-v01@openssh.com",
        "ecdsa-sha2-nistp384-cert-v01@openssh.com",
        "ecdsa-sha2-nistp521-cert-v01@openssh.com",
        "sk-ecdsa-sha2-nistp256@openssh.com",
        "X25519",
        "x25519",
        "x448",
        "X448",
        "secp256r1",
        "secp384r1",
        "secp521r1",
        "prime256v1",
        "P-256",
        "P-384",
        "P-521",
        "ECDHE-ECDSA-AES256-GCM-SHA384",
        "ECDHE-RSA-AES256-GCM-SHA384",
        "ECDHE-ECDSA-CHACHA20-POLY1305",
        "ECDHE-RSA-CHACHA20-POLY1305",
        "ECDHE-ECDSA-AES128-GCM-SHA256",
        "ECDHE-RSA-AES128-GCM-SHA256",
    },
    "ecc_hybrid": {
        "mlkem768x25519-sha256",
        "sntrup761x25519-sha512",
        "sntrup761x25519-sha512@openssh.com",
        "X25519MLKEM768",
        "SecP256r1MLKEM768",
        "SecP384r1MLKEM1024",
    },
    "nist_curves": {
        "ecdh-sha2-nistp256",
        "ecdh-sha2-nistp384",
        "ecdh-sha2-nistp521",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521",
        "secp256r1",
        "secp384r1",
        "secp521r1",
        "prime256v1",
        "P-256",
        "P-384",
        "P-521",
        "SecP256r1MLKEM768",
        "SecP384r1MLKEM1024",
    },
    "x25519": {
        "curve25519-sha256",
        "curve25519-sha256@libssh.org",
        "X25519",
        "x25519",
        "mlkem768x25519-sha256",
        "sntrup761x25519-sha512",
        "sntrup761x25519-sha512@openssh.com",
        "X25519MLKEM768",
    },
    "ed25519": {
        "ssh-ed25519",
        "ssh-ed25519-cert-v01@openssh.com",
        "sk-ssh-ed25519@openssh.com",
        "sk-ssh-ed25519-cert-v01@openssh.com",
    },
    "ecdsa": {
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521",
        "ecdsa-sha2-nistp256-cert-v01@openssh.com",
        "ecdsa-sha2-nistp384-cert-v01@openssh.com",
        "ecdsa-sha2-nistp521-cert-v01@openssh.com",
        "sk-ecdsa-sha2-nistp256@openssh.com",
        "ECDHE-ECDSA-AES256-GCM-SHA384",
        "ECDHE-ECDSA-CHACHA20-POLY1305",
        "ECDHE-ECDSA-AES128-GCM-SHA256",
    },
    "cbc": {
        "3des-cbc",
        "aes128-cbc",
        "aes192-cbc",
        "aes256-cbc",
        "AES-128-CBC",
        "AES-256-CBC",
        "BF-CBC",
    },
    "sha1": {
        "diffie-hellman-group1-sha1",
        "diffie-hellman-group14-sha1",
        "diffie-hellman-group-exchange-sha1",
        "hmac-sha1",
        "hmac-sha1-96",
        "hmac-sha1-etm@openssh.com",
        "hmac-sha1-96-etm@openssh.com",
        "ssh-rsa",
        "ssh-rsa-cert-v01@openssh.com",
    },
    "weak_dh": {
        "diffie-hellman-group1-sha1",
        "diffie-hellman-group14-sha1",
        "diffie-hellman-group-exchange-sha1",
        "ffdhe2048",
    },
}


@dataclass(frozen=True)
class CryptoProfileSpec:
    name: str
    description: str
    min_tls_version: str
    allow_tls12: bool
    ssh_kex: Tuple[str, ...]
    ssh_ciphers: Tuple[str, ...]
    ssh_macs: Tuple[str, ...]
    ssh_hostkeys: Tuple[str, ...]
    ssh_pubkeys: Tuple[str, ...]
    tls_groups: Tuple[str, ...]
    tls13_ciphers: Tuple[str, ...]
    tls12_ciphers: Tuple[str, ...]
    openvpn_data_ciphers: Tuple[str, ...]
    default_deny_families: Tuple[str, ...] = ()


PROFILES: Dict[str, CryptoProfileSpec] = {
    "modern_pqc": CryptoProfileSpec(
        name="modern_pqc",
        description="Hybrides PQC en tete + meilleurs classiques modernes (sans SHA1/CBC)",
        min_tls_version="1.2",
        allow_tls12=True,
        ssh_kex=(
            "mlkem768x25519-sha256",
            "sntrup761x25519-sha512@openssh.com",
            "sntrup761x25519-sha512",
            "curve25519-sha256",
            "curve25519-sha256@libssh.org",
            "ecdh-sha2-nistp256",
            "ecdh-sha2-nistp384",
            "diffie-hellman-group18-sha512",
            "diffie-hellman-group16-sha512",
            "diffie-hellman-group-exchange-sha256",
        ),
        ssh_ciphers=(
            "chacha20-poly1305@openssh.com",
            "aes256-gcm@openssh.com",
            "aes128-gcm@openssh.com",
            "aes256-ctr",
            "aes192-ctr",
            "aes128-ctr",
        ),
        ssh_macs=(
            "hmac-sha2-512-etm@openssh.com",
            "hmac-sha2-256-etm@openssh.com",
            "umac-128-etm@openssh.com",
            "hmac-sha2-512",
            "hmac-sha2-256",
        ),
        ssh_hostkeys=(
            "ssh-ed25519",
            "rsa-sha2-512",
            "rsa-sha2-256",
            "ecdsa-sha2-nistp256",
            "ecdsa-sha2-nistp384",
        ),
        ssh_pubkeys=(
            "ssh-ed25519",
            "sk-ssh-ed25519@openssh.com",
            "rsa-sha2-512",
            "rsa-sha2-256",
            "ecdsa-sha2-nistp256",
            "ecdsa-sha2-nistp384",
            "sk-ecdsa-sha2-nistp256@openssh.com",
        ),
        tls_groups=(
            "X25519MLKEM768",
            "SecP256r1MLKEM768",
            "SecP384r1MLKEM1024",
            "x25519",
            "X25519",
            "secp256r1",
            "prime256v1",
            "secp384r1",
            "ffdhe3072",
            "ffdhe4096",
        ),
        tls13_ciphers=(
            "TLS_AES_256_GCM_SHA384",
            "TLS_CHACHA20_POLY1305_SHA256",
            "TLS_AES_128_GCM_SHA256",
        ),
        tls12_ciphers=(
            "ECDHE-ECDSA-AES256-GCM-SHA384",
            "ECDHE-RSA-AES256-GCM-SHA384",
            "ECDHE-ECDSA-CHACHA20-POLY1305",
            "ECDHE-RSA-CHACHA20-POLY1305",
            "ECDHE-ECDSA-AES128-GCM-SHA256",
            "ECDHE-RSA-AES128-GCM-SHA256",
            "DHE-RSA-AES256-GCM-SHA384",
            "DHE-RSA-CHACHA20-POLY1305",
            "DHE-RSA-AES128-GCM-SHA256",
        ),
        openvpn_data_ciphers=("AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305"),
    ),
    "pqc_strict": CryptoProfileSpec(
        name="pqc_strict",
        description="Uniquement echanges de cles post-quantiques ou hybrides PQC + TLS 1.3 strict",
        min_tls_version="1.3",
        allow_tls12=False,
        ssh_kex=(
            "mlkem768x25519-sha256",
            "sntrup761x25519-sha512@openssh.com",
            "sntrup761x25519-sha512",
        ),
        ssh_ciphers=(
            "chacha20-poly1305@openssh.com",
            "aes256-gcm@openssh.com",
            "aes128-gcm@openssh.com",
        ),
        ssh_macs=(
            "hmac-sha2-512-etm@openssh.com",
            "hmac-sha2-256-etm@openssh.com",
        ),
        ssh_hostkeys=("ssh-ed25519", "rsa-sha2-512", "rsa-sha2-256"),
        ssh_pubkeys=("ssh-ed25519", "sk-ssh-ed25519@openssh.com", "rsa-sha2-512", "rsa-sha2-256"),
        tls_groups=("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM1024", "MLKEM768"),
        tls13_ciphers=("TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256", "TLS_AES_128_GCM_SHA256"),
        tls12_ciphers=(),
        openvpn_data_ciphers=("AES-256-GCM", "CHACHA20-POLY1305", "AES-128-GCM"),
    ),
    "zero_ecc_pure": CryptoProfileSpec(
        name="zero_ecc_pure",
        description="Urgence : interdit les courbes elliptiques pures, conserve hybrides PQC + ML-KEM + FFDHE/RSA",
        min_tls_version="1.2",
        allow_tls12=True,
        ssh_kex=(
            "mlkem768x25519-sha256",
            "sntrup761x25519-sha512@openssh.com",
            "sntrup761x25519-sha512",
            "diffie-hellman-group18-sha512",
            "diffie-hellman-group16-sha512",
            "diffie-hellman-group-exchange-sha256",
        ),
        ssh_ciphers=(
            "chacha20-poly1305@openssh.com",
            "aes256-gcm@openssh.com",
            "aes128-gcm@openssh.com",
            "aes256-ctr",
        ),
        ssh_macs=("hmac-sha2-512-etm@openssh.com", "hmac-sha2-256-etm@openssh.com"),
        ssh_hostkeys=("rsa-sha2-512", "rsa-sha2-256"),
        ssh_pubkeys=("rsa-sha2-512", "rsa-sha2-256"),
        tls_groups=("X25519MLKEM768", "MLKEM1024", "MLKEM768", "ffdhe4096", "ffdhe3072", "ffdhe6144"),
        tls13_ciphers=("TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256", "TLS_AES_128_GCM_SHA256"),
        tls12_ciphers=("DHE-RSA-AES256-GCM-SHA384", "DHE-RSA-CHACHA20-POLY1305", "DHE-RSA-AES128-GCM-SHA256"),
        openvpn_data_ciphers=("AES-256-GCM", "CHACHA20-POLY1305", "AES-128-GCM"),
        default_deny_families=("ecc_pure",),
    ),
    "zero_ecc_absolute": CryptoProfileSpec(
        name="zero_ecc_absolute",
        description="Urgence maximale : aucune courbe elliptique (meme hybride) — ML-KEM pur + FFDHE + RSA-SHA2 uniquement",
        min_tls_version="1.2",
        allow_tls12=True,
        ssh_kex=(
            "diffie-hellman-group18-sha512",
            "diffie-hellman-group16-sha512",
            "diffie-hellman-group-exchange-sha256",
            "diffie-hellman-group14-sha256",
        ),
        ssh_ciphers=(
            "chacha20-poly1305@openssh.com",
            "aes256-gcm@openssh.com",
            "aes128-gcm@openssh.com",
            "aes256-ctr",
        ),
        ssh_macs=("hmac-sha2-512-etm@openssh.com", "hmac-sha2-256-etm@openssh.com"),
        ssh_hostkeys=("rsa-sha2-512", "rsa-sha2-256"),
        ssh_pubkeys=("rsa-sha2-512", "rsa-sha2-256"),
        tls_groups=("MLKEM1024", "MLKEM768", "ffdhe4096", "ffdhe3072", "ffdhe6144", "ffdhe8192"),
        tls13_ciphers=("TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256", "TLS_AES_128_GCM_SHA256"),
        tls12_ciphers=("DHE-RSA-AES256-GCM-SHA384", "DHE-RSA-CHACHA20-POLY1305", "DHE-RSA-AES128-GCM-SHA256"),
        openvpn_data_ciphers=("AES-256-GCM", "CHACHA20-POLY1305", "AES-128-GCM"),
        default_deny_families=("ecc_pure", "ecc_all"),
    ),
    "compat": CryptoProfileSpec(
        name="compat",
        description="Compatibilite elargie tout en bloquant CBC, SHA1, RC4, TLS < 1.2",
        min_tls_version="1.2",
        allow_tls12=True,
        ssh_kex=(
            "mlkem768x25519-sha256",
            "sntrup761x25519-sha512@openssh.com",
            "curve25519-sha256",
            "curve25519-sha256@libssh.org",
            "ecdh-sha2-nistp256",
            "ecdh-sha2-nistp384",
            "ecdh-sha2-nistp521",
            "diffie-hellman-group18-sha512",
            "diffie-hellman-group16-sha512",
            "diffie-hellman-group14-sha256",
        ),
        ssh_ciphers=(
            "chacha20-poly1305@openssh.com",
            "aes256-gcm@openssh.com",
            "aes128-gcm@openssh.com",
            "aes256-ctr",
            "aes192-ctr",
            "aes128-ctr",
        ),
        ssh_macs=(
            "hmac-sha2-512-etm@openssh.com",
            "hmac-sha2-256-etm@openssh.com",
            "umac-128-etm@openssh.com",
            "hmac-sha2-512",
            "hmac-sha2-256",
        ),
        ssh_hostkeys=(
            "ssh-ed25519",
            "rsa-sha2-512",
            "rsa-sha2-256",
            "ecdsa-sha2-nistp256",
            "ecdsa-sha2-nistp384",
            "ecdsa-sha2-nistp521",
        ),
        ssh_pubkeys=(
            "ssh-ed25519",
            "sk-ssh-ed25519@openssh.com",
            "rsa-sha2-512",
            "rsa-sha2-256",
            "ecdsa-sha2-nistp256",
            "ecdsa-sha2-nistp384",
            "ecdsa-sha2-nistp521",
        ),
        tls_groups=(
            "X25519MLKEM768",
            "SecP256r1MLKEM768",
            "x25519",
            "X25519",
            "secp256r1",
            "prime256v1",
            "secp384r1",
            "secp521r1",
            "ffdhe2048",
            "ffdhe3072",
            "ffdhe4096",
        ),
        tls13_ciphers=("TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256", "TLS_AES_128_GCM_SHA256"),
        tls12_ciphers=(
            "ECDHE-ECDSA-AES256-GCM-SHA384",
            "ECDHE-RSA-AES256-GCM-SHA384",
            "ECDHE-ECDSA-CHACHA20-POLY1305",
            "ECDHE-RSA-CHACHA20-POLY1305",
            "ECDHE-ECDSA-AES128-GCM-SHA256",
            "ECDHE-RSA-AES128-GCM-SHA256",
            "DHE-RSA-AES256-GCM-SHA384",
            "DHE-RSA-AES128-GCM-SHA256",
        ),
        openvpn_data_ciphers=("AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305"),
    ),
}


@dataclass
class ResolvedCategory:
    """Resolved algorithm list plus any degradation warning."""

    algorithms: List[str] = field(default_factory=list)
    degraded_reason: str = ""


def _expanded_deny_set(cfg: CryptoConfig, profile: CryptoProfileSpec, explicit_deny: Sequence[str]) -> Set[str]:
    denied: Set[str] = set(explicit_deny)
    families = set(profile.default_deny_families) | set(cfg.deny_families)
    if "ecc_all" in families:
        families.add("ecc_pure")
        families.add("ecc_hybrid")
    for fam in families:
        denied.update(ALGO_FAMILIES.get(fam, set()))
    return denied


def resolve_algorithms(
    *,
    category_label: str,
    profile_defaults: Sequence[str],
    supported: Sequence[str],
    prefer: Sequence[str],
    allow: Sequence[str],
    deny: Sequence[str],
    cfg: CryptoConfig,
    profile: CryptoProfileSpec,
    fallback_candidates: Sequence[str] = (),
) -> ResolvedCategory:
    """
    Compute the exact ordered list of algorithms supported locally and permitted by policy.
    Never emits an algorithm missing from *supported*.
    """
    supported_list = list(supported)
    supported_lookup = {s.lower(): s for s in supported_list}
    denied_lower = {d.lower() for d in _expanded_deny_set(cfg, profile, deny)}

    # Base desired order: explicit prefer -> allow (if provided) or profile defaults.
    base_candidates: List[str] = []
    if allow:
        desired_pool = list(prefer) + list(allow)
    else:
        desired_pool = list(prefer) + list(profile_defaults)

    seen_lower = set()
    for alg in desired_pool:
        low = alg.lower()
        if low in seen_lower or low in denied_lower:
            continue
        if low in supported_lookup:
            seen_lower.add(low)
            base_candidates.append(supported_lookup[low])

    if base_candidates:
        return ResolvedCategory(algorithms=base_candidates)

    # Anti-lockout / non-empty fallback when policy intersected with local binary is empty.
    fb_pool = list(fallback_candidates) + list(PROFILES["compat"].ssh_kex if "kex" in category_label else ()) + supported_list
    for alg in fb_pool:
        low = alg.lower()
        if low in denied_lower:
            continue
        if low in supported_lookup:
            return ResolvedCategory(
                algorithms=[supported_lookup[low]],
                degraded_reason=(
                    f"[{category_label}] Aucun algorithme du profil '{profile.name}' supporte localement "
                    f"— fallback sur '{supported_lookup[low]}'."
                ),
            )

    # Ultimate last-resort fallback ignoring deny only if binary would otherwise fail completely.
    if supported_list:
        return ResolvedCategory(
            algorithms=[supported_list[0]],
            degraded_reason=(
                f"[{category_label}] Politique trop restrictive pour la version locale — "
                f"conservation anti-blocage de '{supported_list[0]}'."
            ),
        )
    return ResolvedCategory(algorithms=[], degraded_reason=f"[{category_label}] Aucun algorithme disponible.")


def get_profile(name: str) -> Tuple[CryptoProfileSpec, bool]:
    key = (name or "modern_pqc").strip().lower()
    if key in PROFILES:
        return PROFILES[key], True
    return PROFILES["modern_pqc"], False


def all_known_tls_groups(cfg: CryptoConfig) -> List[str]:
    """Collect all TLS group names we want to probe via ctypes/OpenSSL."""
    groups: List[str] = []
    for p in PROFILES.values():
        groups.extend(p.tls_groups)
    groups.extend(cfg.prefer_tls_groups)
    groups.extend(cfg.allow_tls_groups)
    # Deduplicate preserving order
    out: List[str] = []
    seen = set()
    for g in groups:
        if g not in seen:
            seen.add(g)
            out.append(g)
    return out


def all_known_tls13_ciphers(cfg: CryptoConfig) -> List[str]:
    out = list(PROFILES["modern_pqc"].tls13_ciphers) + list(cfg.prefer_tls13_ciphers) + list(cfg.allow_tls13_ciphers)
    return list(dict.fromkeys(out))


def all_known_tls12_ciphers(cfg: CryptoConfig) -> List[str]:
    out: List[str] = []
    for p in PROFILES.values():
        out.extend(p.tls12_ciphers)
    out.extend(cfg.prefer_tls12_ciphers)
    out.extend(cfg.allow_tls12_ciphers)
    return list(dict.fromkeys(out))
