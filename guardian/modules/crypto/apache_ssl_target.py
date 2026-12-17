# -*- coding: utf-8 -*-
"""Apache mod_ssl crypto-agility target probing real linked libssl.so."""

from __future__ import annotations

import glob
import logging
import re
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Dict, List, Set

from guardian.context import AlertItem
from guardian.modules.crypto.base_target import CryptoTarget, CryptoTargetResult, register_crypto_target
from guardian.modules.crypto.capabilities import inspect_linked_openssl
from guardian.modules.crypto.policy import (
    all_known_tls12_ciphers,
    all_known_tls13_ciphers,
    all_known_tls_groups,
    get_profile,
    resolve_algorithms,
)

if TYPE_CHECKING:
    from guardian.context import ExecutionContext

logger = logging.getLogger("guardian.modules.crypto.apache_ssl")


@dataclass(frozen=True)
class ApacheCertInfo:
    """Detected Apache SSLCertificateFile metadata."""

    vhost: str
    conf_file: Path
    cert_path: Path
    key_type: str  # ECDSA | ED25519 | RSA | UNKNOWN
    detail: str


def inspect_apache_certificates(ctx: "ExecutionContext") -> List[ApacheCertInfo]:
    """Scan active Apache config for SSLCertificateFile directives and inspect their public key types."""
    certs: List[ApacheCertInfo] = []
    seen: Set[tuple[str, Path]] = set()
    scan_dirs = list(ctx.os_adapter.apache_scan_dirs)
    conf_d = ctx.os_adapter.apache_conf_dropin_dir
    if conf_d not in scan_dirs and conf_d.exists():
        scan_dirs.append(conf_d)

    for d in scan_dirs:
        if not d.exists():
            continue
        for f in sorted(glob.glob(str(d / "*.conf"))):
            fpath = Path(f)
            try:
                text = fpath.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            current_vhost = fpath.stem
            for line in text.splitlines():
                sn_m = re.match(r"^\s*ServerName\s+(\S+)", line, re.I)
                if sn_m:
                    current_vhost = sn_m.group(1)
                    continue
                cert_m = re.match(r"^\s*SSLCertificateFile\s+[\"']?([^\s\"'#]+)[\"']?", line, re.I)
                if not cert_m:
                    continue
                cert_path = Path(cert_m.group(1))
                if (current_vhost, cert_path) in seen or not cert_path.exists():
                    continue
                seen.add((current_vhost, cert_path))
                res = ctx.runner.run(
                    ["openssl", "x509", "-in", str(cert_path), "-noout", "-text"],
                    read_only=True,
                    check=False,
                    timeout=10,
                )
                if not res.ok:
                    continue
                out = res.stdout
                if "id-ecPublicKey" in out or "ECDSA" in out:
                    m_curve = re.search(r"(?:ASN1 OID|NIST CURVE):\s*(\S+)", out)
                    detail = m_curve.group(1) if m_curve else "ECDSA"
                    certs.append(ApacheCertInfo(current_vhost, fpath, cert_path, "ECDSA", detail))
                elif "ED25519" in out:
                    certs.append(ApacheCertInfo(current_vhost, fpath, cert_path, "ED25519", "Ed25519"))
                elif "rsaEncryption" in out:
                    m_bits = re.search(r"Public-Key:\s*\((\d+)\s*bit\)", out)
                    detail = f"RSA-{m_bits.group(1)}" if m_bits else "RSA"
                    certs.append(ApacheCertInfo(current_vhost, fpath, cert_path, "RSA", detail))
    return certs


def _find_incompatible_apache_certs(
    certs: List[ApacheCertInfo],
    profile,
    cfg,
    allow_tls12: bool,
    t12_ciphers: List[str],
) -> List[str]:
    denied_fams = set(profile.default_deny_families) | set(cfg.deny_families)
    if "ecc_all" in denied_fams:
        denied_fams.update({"ecc_pure", "ecc_hybrid"})

    incompat: List[str] = []
    for cert in certs:
        if cert.key_type in ("ECDSA", "ED25519"):
            if ({"ecc_pure", "ecc_all", "ecdsa", "ed25519"} & denied_fams) or (
                allow_tls12 and not any("ECDSA" in c for c in t12_ciphers)
            ):
                incompat.append(
                    f"{cert.cert_path} (vhost={cert.vhost}, type={cert.key_type}/{cert.detail}) "
                    f"incompatible avec le profil '{profile.name}' (ECC/ECDSA interdit)"
                )
        elif cert.key_type == "RSA":
            if allow_tls12 and not any(("RSA" in c and "ECDSA" not in c) for c in t12_ciphers):
                incompat.append(
                    f"{cert.cert_path} (vhost={cert.vhost}, type=RSA/{cert.detail}) "
                    f"n'a aucun cipher TLS 1.2 RSA compatible dans {t12_ciphers}"
                )
    return incompat


@register_crypto_target
class ApacheSslCryptoTarget(CryptoTarget):
    """Enforces TLS groups, ciphersuites, and protocols in Apache mod_ssl."""

    service_name = "apache_ssl"

    def is_applicable(self, ctx: "ExecutionContext") -> bool:
        if not ctx.os_adapter.is_apache_installed():
            return False
        if ctx.os_adapter.is_apache_module_enabled("ssl"):
            return True
        return ctx.os_adapter.find_apache_mod_ssl_path() is not None

    def inspect_status(self, ctx: "ExecutionContext") -> Dict[str, object]:
        if not ctx.os_adapter.is_apache_installed():
            return {"installed": False}
        mod_ssl = ctx.os_adapter.find_apache_mod_ssl_path()
        ssl_enabled = ctx.os_adapter.is_apache_module_enabled("ssl")
        caps = inspect_linked_openssl(
            "apache_mod_ssl",
            mod_ssl,
            ctx.runner,
            candidate_groups=all_known_tls_groups(ctx.config.crypto),
            candidate_tls13=all_known_tls13_ciphers(ctx.config.crypto),
            candidate_tls12=all_known_tls12_ciphers(ctx.config.crypto),
        )
        dropin = ctx.os_adapter.apache_conf_dropin_dir / "zzz-guardian-ssl-crypto.conf"
        return {
            "installed": True,
            "mod_ssl_enabled": ssl_enabled,
            "mod_ssl_path": str(mod_ssl) if mod_ssl else "not found",
            "linked_libssl": caps.libssl_path or "unknown",
            "openssl_version": caps.version_text,
            "pqc_x25519mlkem768": caps.supports_group("X25519MLKEM768"),
            "pqc_mlkem768": caps.supports_group("MLKEM768"),
            "supported_groups_sample": sorted(caps.supported_groups),
            "dropin_active": dropin.exists(),
        }

    def apply(self, ctx: "ExecutionContext") -> CryptoTargetResult:
        if not ctx.os_adapter.is_apache_installed():
            return CryptoTargetResult(service=self.service_name, status="not_applicable", summary="Apache non installe")
        if not ctx.os_adapter.is_apache_module_enabled("ssl"):
            return CryptoTargetResult(service=self.service_name, status="not_applicable", summary="mod_ssl non active")

        cfg = ctx.config.crypto
        profile, _ = get_profile(cfg.profile)
        mod_ssl = ctx.os_adapter.find_apache_mod_ssl_path()
        caps = inspect_linked_openssl(
            "apache_mod_ssl",
            mod_ssl,
            ctx.runner,
            candidate_groups=all_known_tls_groups(cfg),
            candidate_tls13=all_known_tls13_ciphers(cfg),
            candidate_tls12=all_known_tls12_ciphers(cfg),
        )

        warnings: List[str] = []
        grp_res = resolve_algorithms(
            category_label="apache_tls_groups",
            profile_defaults=profile.tls_groups,
            supported=[g for g in all_known_tls_groups(cfg) if caps.supports_group(g)],
            prefer=cfg.prefer_tls_groups,
            allow=cfg.allow_tls_groups,
            deny=cfg.deny_tls_groups,
            cfg=cfg,
            profile=profile,
            fallback_candidates=("X25519", "x25519", "secp256r1", "prime256v1", "ffdhe3072", "ffdhe2048"),
        )
        t13_res = resolve_algorithms(
            category_label="apache_tls13_ciphers",
            profile_defaults=profile.tls13_ciphers,
            supported=[c for c in all_known_tls13_ciphers(cfg) if caps.supports_tls13_suite(c)],
            prefer=cfg.prefer_tls13_ciphers,
            allow=cfg.allow_tls13_ciphers,
            deny=cfg.deny_tls13_ciphers,
            cfg=cfg,
            profile=profile,
            fallback_candidates=("TLS_AES_256_GCM_SHA384", "TLS_AES_128_GCM_SHA256"),
        )

        allow_tls12 = profile.allow_tls12 and ("tls12" not in cfg.deny_families) and (cfg.require_min_tls_version != "1.3")
        t12_ciphers: List[str] = []
        if allow_tls12:
            t12_res = resolve_algorithms(
                category_label="apache_tls12_ciphers",
                profile_defaults=profile.tls12_ciphers,
                supported=[c for c in all_known_tls12_ciphers(cfg) if caps.supports_tls12_cipher(c)],
                prefer=cfg.prefer_tls12_ciphers,
                allow=cfg.allow_tls12_ciphers,
                deny=cfg.deny_tls12_ciphers,
                cfg=cfg,
                profile=profile,
                fallback_candidates=("ECDHE-RSA-AES256-GCM-SHA384", "DHE-RSA-AES256-GCM-SHA384"),
            )
            t12_ciphers = t12_res.algorithms
            if t12_res.degraded_reason:
                warnings.append(t12_res.degraded_reason)

        # Pre-apply compatibility check on Apache SSL certificates before writing config.
        certs = inspect_apache_certificates(ctx)
        incompat_certs = _find_incompatible_apache_certs(certs, profile, cfg, allow_tls12, t12_ciphers)
        if incompat_certs and cfg.precheck_keys_and_certs and not cfg.force_apply_incompatible_crypto:
            logger.warning(
                "[PRE-CHECK APACHE SSL] Application crypto (%s) suspendue : %d certificat(s) SSL incompatibles. Alerte mail envoyee.",
                profile.name,
                len(incompat_certs),
            )
            ctx.add_alert(
                AlertItem(
                    issue_type="CRYPTO_PREAPPLY_APACHE_CERT_BLOCKED",
                    target="apache_ssl",
                    severity="high",
                    summary=f"Application crypto Apache SSL ({profile.name}) suspendue : certificat(s) SSL incompatibles",
                    installed=", ".join(f"{c.cert_path.name}:{c.detail}" for c in certs),
                    required=f"Profil {profile.name}",
                    reasons=[
                        *incompat_certs,
                        "Aucune modification n'a ete ecrite dans zzz-guardian-ssl-crypto.conf.",
                        "Action requise : renouvelez/remplacez ces certificats avec un algorithme compatible "
                        "(ex: RSA 4096) ou forcez l'application avec --force-crypto / force_apply_incompatible_crypto = true.",
                    ],
                )
            )
            return CryptoTargetResult(
                service=self.service_name,
                status="degraded",
                summary=f"Application suspendue avant modification ({len(incompat_certs)} certificat(s) SSL incompatibles)",
                details={"blocked_by_precheck": True, "incompatible_certs": incompat_certs},
                warnings=incompat_certs,
            )

        if incompat_certs:
            warnings.extend(incompat_certs)

        if profile.name in ("modern_pqc", "pqc_strict") and "X25519MLKEM768" not in grp_res.algorithms:
            warnings.append(
                f"OpenSSL lie a mod_ssl ({caps.version_text}) ne supporte pas X25519MLKEM768 (requiert OpenSSL >= 3.5)."
            )

        for r in (grp_res, t13_res):
            if r.degraded_reason:
                warnings.append(r.degraded_reason)

        if warnings:
            ctx.add_alert(
                AlertItem(
                    issue_type="CRYPTO_POLICY_DEGRADED",
                    target="apache_ssl",
                    severity="medium",
                    summary=f"Conformite crypto Apache mod_ssl partielle ({caps.version_text})",
                    installed=caps.version_text,
                    required=f"Profil {profile.name}",
                    reasons=warnings,
                )
            )

        lines = [
            "# Fichier genere automatiquement par LIX Guardian - NE PAS MODIFIER MANUELLEMENT",
            f"# Profil: {profile.name} | OpenSSL mod_ssl: {caps.version_text}",
            "<IfModule mod_ssl.c>",
        ]
        if allow_tls12:
            lines.append("  SSLProtocol -all +TLSv1.2 +TLSv1.3")
        else:
            lines.append("  SSLProtocol -all +TLSv1.3")

        lines.append("  SSLHonorCipherOrder On")
        if t12_ciphers:
            lines.append(f"  SSLCipherSuite {':'.join(t12_ciphers)}")
        if t13_res.algorithms:
            lines.append(f"  SSLCipherSuite TLSv1.3 {':'.join(t13_res.algorithms)}")
        if grp_res.algorithms and caps.version_tuple >= (1, 1, 1):
            lines.append(f"  SSLOpenSSLConfCmd Groups {':'.join(grp_res.algorithms)}")
        lines.append("</IfModule>")
        conf_content = "\n".join(lines) + "\n"

        dropin_path = ctx.os_adapter.apache_conf_dropin_dir / "zzz-guardian-ssl-crypto.conf"
        tx = ctx.new_transaction(
            service_name="apache-ssl-crypto",
            validate_fn=ctx.os_adapter.validate_apache_config,
            reload_fn=lambda: ctx.os_adapter.reload_service(ctx.os_adapter.apache_service_name),
        )
        changed = tx.stage_write(dropin_path, conf_content, mode=0o644)
        if changed:
            tx.stage_hook(
                lambda p=dropin_path: ctx.os_adapter.enable_apache_conf(p),
                lambda p=dropin_path: ctx.os_adapter.disable_apache_conf(p),
                f"enable {dropin_path.name}",
            )
        outcome = tx.commit()
        ctx.record_transaction(outcome)

        if outcome.rolled_back:
            return CryptoTargetResult(
                service=self.service_name,
                status="rolled_back",
                summary=f"Rollback mod_ssl effectue : {outcome.error}",
                warnings=warnings,
            )

        status = "degraded" if warnings else ("updated" if outcome.changed else "ok")
        return CryptoTargetResult(
            service=self.service_name,
            status=status,
            summary=f"Apache mod_ssl ({caps.version_text}) Groups={':'.join(grp_res.algorithms[:3])}",
            details={
                "openssl_version": caps.version_text,
                "groups": grp_res.algorithms,
                "tls13_ciphers": t13_res.algorithms,
                "tls12_ciphers": t12_ciphers,
                "changed": outcome.changed,
            },
            warnings=warnings,
        )
