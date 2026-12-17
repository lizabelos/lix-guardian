# -*- coding: utf-8 -*-
"""OpenVPN crypto-agility target with tls-crypt-v2 audit/prepare/enforce and rollback."""

from __future__ import annotations

import logging
import os
import re
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING, Dict, List, Tuple

from guardian.context import AlertItem
from guardian.modules.crypto.base_target import CryptoTarget, CryptoTargetResult, register_crypto_target
from guardian.modules.crypto.capabilities import OpenVPNCapabilities, inspect_openvpn_capabilities
from guardian.modules.crypto.policy import (
    all_known_tls12_ciphers,
    all_known_tls13_ciphers,
    all_known_tls_groups,
    get_profile,
    resolve_algorithms,
)

if TYPE_CHECKING:
    from guardian.context import ExecutionContext

logger = logging.getLogger("guardian.modules.crypto.openvpn")

OPENVPN_FATAL_ERRORS = (
    "Options error:",
    "OpenSSL: error:",
    "Failed to set",
    "Unrecognized option",
    "Cannot open",
    "CIPHER ERROR",
)


def discover_openvpn_server_configs(root_prefix: Path = Path("/")) -> List[Path]:
    """Locate active OpenVPN server configuration files."""
    candidates: List[Path] = []
    for base in (root_prefix / "etc" / "openvpn" / "server", root_prefix / "etc" / "openvpn"):
        if not base.exists():
            continue
        for conf in sorted(base.glob("*.conf")):
            if conf.name.startswith("guardian-"):
                continue
            try:
                text = conf.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            if re.search(r"^\s*(server|mode\s+server|tls-server)\b", text, re.M):
                candidates.append(conf)
    return candidates


def validate_openvpn_server_config(conf_path: Path, ovpn_bin: str, runner) -> Tuple[bool, str]:
    """
    Validate an OpenVPN config file without opening a TUN device or binding a port.
    Writes a temporary wrapper config overriding dev/lport/ifconfig/route and inspects stderr/stdout.
    """
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            prefix="guardian_ovpn_check_",
            suffix=".conf",
            dir=str(conf_path.parent),
            delete=False,
            encoding="utf-8",
        ) as tf:
            tmp_path = Path(tf.name)
            tf.write(f"config {conf_path}\n")
            tf.write("dev null\n")
            tf.write("ifconfig-noexec\n")
            tf.write("route-noexec\n")
            tf.write("lport 0\n")
            tf.write("script-security 2\n")
            tf.write('up "/bin/false"\n')

        res = runner.run([ovpn_bin, "--config", str(tmp_path)], read_only=True, check=False, timeout=5)
        combined = "\n".join(x for x in (res.stdout, res.stderr) if x)
        for marker in OPENVPN_FATAL_ERRORS:
            if marker in combined:
                return False, combined.strip()
        # If it reached script failed / up /bin/false or dev null init without option/OpenSSL errors, syntax & crypto passed.
        return True, "openvpn config syntax & crypto validated"
    finally:
        if tmp_path is not None and tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


def _format_ovpn_option(directive: str, items: List[str], max_line_len: int = 240) -> str:
    """Format an OpenVPN colon-separated directive respecting OpenVPN's 256-char line limit."""
    chosen: List[str] = []
    prefix_len = len(directive) + 1
    for item in items:
        cand = ":".join([*chosen, item])
        if prefix_len + len(cand) <= max_line_len or not chosen:
            chosen.append(item)
        else:
            break
    return f"{directive} {':'.join(chosen)}"


@register_crypto_target
class OpenVpnCryptoTarget(CryptoTarget):
    """Enforces crypto-agility across OpenVPN server instances."""

    service_name = "openvpn"

    def is_applicable(self, ctx: "ExecutionContext") -> bool:
        caps = inspect_openvpn_capabilities(ctx.os_adapter, ctx.runner)
        if not caps.installed:
            return False
        return bool(discover_openvpn_server_configs(ctx.os_adapter.root_prefix))

    def inspect_status(self, ctx: "ExecutionContext") -> Dict[str, object]:
        caps = inspect_openvpn_capabilities(
            ctx.os_adapter,
            ctx.runner,
            candidate_groups=all_known_tls_groups(ctx.config.crypto),
        )
        if not caps.installed:
            return {"installed": False}
        confs = discover_openvpn_server_configs(ctx.os_adapter.root_prefix)
        linked = caps.linked_openssl
        return {
            "installed": True,
            "version": caps.version_text,
            "linked_libssl": linked.libssl_path if linked else "unknown",
            "openssl_version": linked.version_text if linked else "unknown",
            "pqc_x25519mlkem768": (
                "X25519MLKEM768" in caps.supported_groups
                or (linked.supports_group("X25519MLKEM768") if linked else False)
            ),
            "server_configs": [str(c) for c in confs],
        }

    def apply(self, ctx: "ExecutionContext") -> CryptoTargetResult:
        root_prefix = ctx.os_adapter.root_prefix
        cfg = ctx.config.crypto
        confs = discover_openvpn_server_configs(root_prefix)
        caps = inspect_openvpn_capabilities(
            ctx.os_adapter,
            ctx.runner,
            candidate_groups=all_known_tls_groups(cfg),
            candidate_tls13=all_known_tls13_ciphers(cfg),
            candidate_tls12=all_known_tls12_ciphers(cfg),
        )
        if not caps.installed or not confs:
            return CryptoTargetResult(
                service=self.service_name,
                status="not_applicable",
                summary="OpenVPN non installe ou aucune config serveur active",
            )

        profile, _ = get_profile(cfg.profile)
        linked = caps.linked_openssl
        warnings: List[str] = []

        # Combine OpenVPN --show-groups and linked libssl group support.
        group_pool: List[str] = []
        for g in all_known_tls_groups(cfg):
            if g in caps.supported_groups or (linked and linked.supports_group(g)):
                group_pool.append(g)

        grp_res = resolve_algorithms(
            category_label="openvpn_tls_groups",
            profile_defaults=profile.tls_groups,
            supported=group_pool,
            prefer=cfg.prefer_tls_groups,
            allow=cfg.allow_tls_groups,
            deny=cfg.deny_tls_groups,
            cfg=cfg,
            profile=profile,
            fallback_candidates=("X25519", "secp256r1", "P-256", "ffdhe3072"),
        )
        data_res = resolve_algorithms(
            category_label="openvpn_data_ciphers",
            profile_defaults=profile.openvpn_data_ciphers,
            supported=sorted(caps.supported_ciphers) or ["AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305"],
            prefer=cfg.prefer_openvpn_data_ciphers,
            allow=cfg.allow_openvpn_data_ciphers,
            deny=cfg.deny_openvpn_data_ciphers,
            cfg=cfg,
            profile=profile,
            fallback_candidates=("AES-256-GCM", "AES-128-GCM"),
        )
        t13_res = resolve_algorithms(
            category_label="openvpn_tls13_ciphers",
            profile_defaults=profile.tls13_ciphers,
            supported=[c for c in all_known_tls13_ciphers(cfg) if linked and linked.supports_tls13_suite(c)],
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
            # OpenVPN uses IANA names in --show-tls (e.g. TLS-ECDHE-RSA-WITH-AES-256-GCM-SHA384) or OpenSSL names depending on version.
            t12_pool = [c for c in all_known_tls12_ciphers(cfg) if linked and linked.supports_tls12_cipher(c)]
            t12_res = resolve_algorithms(
                category_label="openvpn_tls12_ciphers",
                profile_defaults=profile.tls12_ciphers,
                supported=t12_pool,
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

        for r in (grp_res, data_res, t13_res):
            if r.degraded_reason:
                warnings.append(r.degraded_reason)

        any_changed = False
        any_rolled_back = False

        for conf in confs:
            name = conf.stem
            dropin_path = root_prefix / "etc" / "openvpn" / f"guardian-crypto-{name}.conf"
            conf_text = conf.read_text(encoding="utf-8", errors="ignore")

            has_v2 = bool(re.search(r"^\s*tls-crypt-v2\b", conf_text, re.M))
            has_legacy_tc = bool(re.search(r"^\s*(tls-crypt|tls-auth)\b", conf_text, re.M))
            tc_mode = cfg.openvpn_tls_crypt_v2_mode.lower()
            tc_v2_key = root_prefix / "etc" / "openvpn" / f"guardian-tls-crypt-v2-{name}.key"

            if tc_mode == "audit" and not has_v2:
                warnings.append(
                    f"[{conf.name}] tls-crypt-v2 non active (mode audit — recommander la migration pour protection PQC/metadata)."
                )
            elif tc_mode in ("prepare", "enforce") and not has_v2 and not tc_v2_key.exists():
                if not ctx.dry_run and not ctx.check_only:
                    gen = ctx.runner.run(
                        [caps.binary, "--genkey", "tls-crypt-v2-server", str(tc_v2_key)],
                        check=False,
                        timeout=15,
                    )
                    if gen.ok and tc_v2_key.exists():
                        os.chmod(str(tc_v2_key), 0o600)

            lines = [
                "# Fichier genere automatiquement par LIX Guardian - NE PAS MODIFIER MANUELLEMENT",
                f"# Profil: {profile.name} | {caps.version_text}",
                f"tls-version-min {'1.2' if allow_tls12 else '1.3'}",
            ]
            if caps.version_tuple >= (2, 5, 0) and data_res.algorithms:
                lines.append(_format_ovpn_option("data-ciphers", data_res.algorithms))
            if caps.version_tuple >= (2, 5, 0) and grp_res.algorithms:
                lines.append(_format_ovpn_option("tls-groups", grp_res.algorithms))
            if t13_res.algorithms:
                lines.append(_format_ovpn_option("tls-ciphersuites", t13_res.algorithms))
            if t12_ciphers:
                lines.append(_format_ovpn_option("tls-cipher", t12_ciphers))
            if tc_mode == "enforce" and not has_v2 and not has_legacy_tc and tc_v2_key.exists():
                lines.append(f"tls-crypt-v2 {tc_v2_key}")

            dropin_content = "\n".join(lines) + "\n"
            include_directive = f"config {dropin_path}"

            svc_unit = f"openvpn-server@{name}" if (conf.parent.name == "server") else f"openvpn@{name}"

            tx = ctx.new_transaction(
                service_name=f"openvpn-{name}",
                validate_fn=lambda p=conf, b=caps.binary: validate_openvpn_server_config(p, b, ctx.runner),
                reload_fn=lambda u=svc_unit: ctx.os_adapter.reload_service(u),
            )
            tx.stage_write(dropin_path, dropin_content, mode=0o644)
            if include_directive not in conf_text:
                new_conf = conf_text.rstrip() + f"\n\n# LIX Guardian crypto-agility\n{include_directive}\n"
                tx.stage_write(conf, new_conf, mode=0o644)

            outcome = tx.commit()
            ctx.record_transaction(outcome)
            if outcome.rolled_back:
                any_rolled_back = True
            elif outcome.changed:
                any_changed = True

        if warnings:
            ctx.add_alert(
                AlertItem(
                    issue_type="CRYPTO_POLICY_DEGRADED",
                    target="openvpn",
                    severity="low" if all("tls-crypt-v2" in w for w in warnings) else "medium",
                    summary=f"Remarques crypto OpenVPN ({len(confs)} instance(s))",
                    installed=caps.version_text,
                    required=f"Profil {profile.name}",
                    reasons=warnings,
                )
            )

        if any_rolled_back:
            return CryptoTargetResult(service=self.service_name, status="rolled_back", summary="Rollback OpenVPN effectue", warnings=warnings)
        status = "degraded" if warnings else ("updated" if any_changed else "ok")
        return CryptoTargetResult(
            service=self.service_name,
            status=status,
            summary=f"OpenVPN ({len(confs)} serveur(s)) groupes={':'.join(grp_res.algorithms[:3])}",
            details={"configs": [str(c) for c in confs], "groups": grp_res.algorithms, "data_ciphers": data_res.algorithms},
            warnings=warnings,
        )
