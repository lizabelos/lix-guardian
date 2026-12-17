# -*- coding: utf-8 -*-
"""OpenSSH (sshd) crypto-agility target with strict anti-lockout guards."""

from __future__ import annotations

import logging
import os
import re
from pathlib import Path
from typing import TYPE_CHECKING, Dict, List, Sequence, Set, Tuple

from guardian.context import AlertItem
from guardian.modules.crypto.base_target import CryptoTarget, CryptoTargetResult, register_crypto_target
from guardian.modules.crypto.capabilities import OpenSSHCapabilities, inspect_openssh_capabilities
from guardian.modules.crypto.policy import get_profile, resolve_algorithms

if TYPE_CHECKING:
    from guardian.context import ExecutionContext

logger = logging.getLogger("guardian.modules.crypto.sshd")

# Maps an authorized_keys public key header token to matching PubkeyAcceptedAlgorithms signatures.
PUBKEY_TO_SIG_ALGS: Dict[str, Tuple[str, ...]] = {
    "ssh-ed25519": ("ssh-ed25519", "ssh-ed25519-cert-v01@openssh.com"),
    "sk-ssh-ed25519@openssh.com": ("sk-ssh-ed25519@openssh.com", "sk-ssh-ed25519-cert-v01@openssh.com"),
    "ssh-rsa": ("rsa-sha2-512", "rsa-sha2-256", "ssh-rsa", "rsa-sha2-512-cert-v01@openssh.com", "rsa-sha2-256-cert-v01@openssh.com"),
    "ecdsa-sha2-nistp256": ("ecdsa-sha2-nistp256", "ecdsa-sha2-nistp256-cert-v01@openssh.com"),
    "ecdsa-sha2-nistp384": ("ecdsa-sha2-nistp384", "ecdsa-sha2-nistp384-cert-v01@openssh.com"),
    "ecdsa-sha2-nistp521": ("ecdsa-sha2-nistp521", "ecdsa-sha2-nistp521-cert-v01@openssh.com"),
    "sk-ecdsa-sha2-nistp256@openssh.com": ("sk-ecdsa-sha2-nistp256@openssh.com",),
}

HOSTKEY_TYPE_TO_ALGS: Dict[str, Tuple[str, ...]] = {
    "ed25519": ("ssh-ed25519", "ssh-ed25519-cert-v01@openssh.com"),
    "rsa": ("rsa-sha2-512", "rsa-sha2-256", "ssh-rsa"),
    "ecdsa": ("ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"),
}


def _rsa_key_bits(pub_path: Path, runner) -> int:
    if not pub_path.exists():
        return 0
    res = runner.run(["ssh-keygen", "-lf", str(pub_path)], read_only=True, check=False, timeout=10)
    m = re.match(r"^\s*(\d+)\s+", res.stdout or "")
    return int(m.group(1)) if m else 0


@register_crypto_target
class SshdCryptoTarget(CryptoTarget):
    """Enforces crypto-agility on OpenSSH server via 00-guardian-crypto.conf."""

    service_name = "sshd"

    def is_applicable(self, ctx: "ExecutionContext") -> bool:
        caps = inspect_openssh_capabilities(ctx.os_adapter, ctx.runner, root_prefix=ctx.os_adapter.root_prefix)
        return caps.installed

    def inspect_status(self, ctx: "ExecutionContext") -> Dict[str, object]:
        caps = inspect_openssh_capabilities(ctx.os_adapter, ctx.runner, root_prefix=ctx.os_adapter.root_prefix)
        if not caps.installed:
            return {"installed": False}
        dropin = ctx.os_adapter.root_prefix / "etc" / "ssh" / "sshd_config.d" / "00-guardian-crypto.conf"
        return {
            "installed": True,
            "version": caps.version_text,
            "pqc_mlkem": "mlkem768x25519-sha256" in caps.kex,
            "pqc_sntrup": any(k.startswith("sntrup761x25519") for k in caps.kex),
            "host_keys": sorted(caps.host_key_files.keys()),
            "authorized_key_types": sorted(caps.authorized_key_types),
            "dropin_active": dropin.exists(),
        }

    def _find_incompatible_ssh_keys(
        self,
        caps: OpenSSHCapabilities,
        allowed_pubkeys: Sequence[str],
    ) -> List[str]:
        """Return descriptions of any authorized_keys entries that would stop working under *allowed_pubkeys*."""
        allowed_set = set(allowed_pubkeys)
        grouped: Dict[Tuple[Path, str], List[str]] = {}

        if caps.authorized_key_entries:
            for entry in caps.authorized_key_entries:
                matching_sigs = PUBKEY_TO_SIG_ALGS.get(entry.key_type, (entry.key_type,))
                if not any(sig in allowed_set for sig in matching_sigs):
                    grouped.setdefault((entry.file_path, entry.key_type), []).append(entry.comment or "sans commentaire")
        else:
            for key_tok in sorted(caps.authorized_key_types):
                matching_sigs = PUBKEY_TO_SIG_ALGS.get(key_tok, (key_tok,))
                if not any(sig in allowed_set for sig in matching_sigs):
                    grouped.setdefault((Path("authorized_keys"), key_tok), []).append("cle detectee")

        reasons: List[str] = []
        for (fpath, ktype), comments in sorted(grouped.items(), key=lambda x: (str(x[0][0]), x[0][1])):
            sample = ", ".join(comments[:3])
            if len(comments) > 3:
                sample += f", +{len(comments) - 3} autre(s)"
            reasons.append(
                f"{fpath} : {len(comments)} cle(s) {ktype} ({sample}) ne fonctionneraient plus "
                f"avec PubkeyAcceptedAlgorithms={','.join(allowed_pubkeys)}"
            )
        return reasons

    def _ensure_host_keys_anti_lockout(
        self,
        ctx: "ExecutionContext",
        caps: OpenSSHCapabilities,
        hostkeys: List[str],
        warnings: List[str],
    ) -> List[str]:
        ssh_dir = ctx.os_adapter.root_prefix / "etc" / "ssh"
        needs_rsa = any(a in ("rsa-sha2-512", "rsa-sha2-256", "ssh-rsa") for a in hostkeys)
        rsa_key = ssh_dir / "ssh_host_rsa_key"
        rsa_pub = ssh_dir / "ssh_host_rsa_key.pub"

        if needs_rsa and ctx.config.crypto.auto_generate_rsa4096_hostkey:
            bits = _rsa_key_bits(rsa_pub, ctx.runner) if rsa_key.exists() else 0
            if not rsa_key.exists() or bits < 3072:
                if ctx.dry_run or ctx.check_only:
                    logger.info("[DRY-RUN] Generation d'une cle hote SSH RSA 4096 bits (%s) prevue.", rsa_key)
                else:
                    if rsa_key.exists() and bits < 3072:
                        logger.warning("Cle hote RSA existante trop faible (%d bits) — regeneration en 4096 bits.", bits)
                        rsa_key.unlink()
                        if rsa_pub.exists():
                            rsa_pub.unlink()
                    res = ctx.runner.run(
                        ["ssh-keygen", "-t", "rsa", "-b", "4096", "-f", str(rsa_key), "-N", ""],
                        check=False,
                        timeout=30,
                    )
                    if res.ok and rsa_key.exists():
                        caps.host_key_files["rsa"] = rsa_key
                        logger.info("Cle hote SSH RSA 4096 bits generee avec succes (%s).", rsa_key)

        # Verify at least one physical host key matches the chosen HostKeyAlgorithms.
        supported_by_disk: Set[str] = set()
        for ktype in caps.host_key_files:
            supported_by_disk.update(HOSTKEY_TYPE_TO_ALGS.get(ktype, ()))

        if any(alg in supported_by_disk for alg in hostkeys):
            return hostkeys

        # Anti-lockout fallback: re-include strongest existing hostkey algorithm.
        for ktype in ("ed25519", "rsa", "ecdsa"):
            if ktype in caps.host_key_files:
                for alg in HOSTKEY_TYPE_TO_ALGS[ktype]:
                    if alg in caps.sigs or alg in caps.keys:
                        msg = (
                            f"[ANTI-LOCKOUT SSH] Aucune cle hote physique compatible avec HostKeyAlgorithms={hostkeys}. "
                            f"Conservation de '{alg}' (cle {caps.host_key_files[ktype]}) pour eviter un refus de connexion SSH."
                        )
                        logger.critical(msg)
                        warnings.append(msg)
                        ctx.add_alert(
                            AlertItem(
                                issue_type="CRYPTO_ANTI_LOCKOUT",
                                target="sshd:HostKeyAlgorithms",
                                severity="critical",
                                summary="Garde anti-lockout SSH activee sur les cles hotes",
                                reasons=[msg],
                            )
                        )
                        return list(dict.fromkeys([*hostkeys, alg]))
        return hostkeys

    def _ensure_authorized_keys_anti_lockout(
        self,
        ctx: "ExecutionContext",
        caps: OpenSSHCapabilities,
        pubkeys: List[str],
        warnings: List[str],
    ) -> List[str]:
        if not caps.authorized_key_types or caps.password_auth_enabled:
            return pubkeys

        pubkeys_set = set(pubkeys)
        for key_tok in caps.authorized_key_types:
            matching_sigs = PUBKEY_TO_SIG_ALGS.get(key_tok, (key_tok,))
            if any(sig in pubkeys_set for sig in matching_sigs):
                return pubkeys

        # Zero intersection between authorized_keys and allowed PubkeyAcceptedAlgorithms -> would lock out!
        preserved: List[str] = []
        for pref_tok in ("ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384"):
            if pref_tok in caps.authorized_key_types:
                for sig in PUBKEY_TO_SIG_ALGS.get(pref_tok, (pref_tok,)):
                    if sig in caps.sigs or sig in caps.keys:
                        preserved.append(sig)
                        break
                if preserved:
                    break
        if not preserved:
            first_tok = sorted(caps.authorized_key_types)[0]
            preserved.append(PUBKEY_TO_SIG_ALGS.get(first_tok, (first_tok,))[0])

        msg = (
            f"[ANTI-LOCKOUT SSH] Les fichiers authorized_keys locaux ne contiennent que {sorted(caps.authorized_key_types)}, "
            f"incompatibles avec PubkeyAcceptedAlgorithms={pubkeys} (et PasswordAuthentication != yes). "
            f"Conservation forcee de {preserved} pour eviter tout verrouillage SSH ! "
            "Deployez d'abord une cle RSA-4096 dans authorized_keys avant d'activer zero_ecc_absolute."
        )
        logger.critical(msg)
        warnings.append(msg)
        ctx.add_alert(
            AlertItem(
                issue_type="CRYPTO_ANTI_LOCKOUT",
                target="sshd:PubkeyAcceptedAlgorithms",
                severity="critical",
                summary="Garde anti-lockout SSH activee sur authorized_keys",
                installed=", ".join(sorted(caps.authorized_key_types)),
                required=", ".join(pubkeys),
                reasons=[msg],
            )
        )
        return list(dict.fromkeys([*pubkeys, *preserved]))

    def apply(self, ctx: "ExecutionContext") -> CryptoTargetResult:
        root_prefix = ctx.os_adapter.root_prefix
        caps = inspect_openssh_capabilities(ctx.os_adapter, ctx.runner, root_prefix=root_prefix)
        if not caps.installed:
            return CryptoTargetResult(service=self.service_name, status="not_applicable", summary="OpenSSH non installe")

        cfg = ctx.config.crypto
        profile, found_profile = get_profile(cfg.profile)
        warnings: List[str] = []
        if not found_profile:
            warnings.append(f"Profil crypto inconnu '{cfg.profile}' — fallback sur modern_pqc.")

        # Resolve each SSH category strictly against `ssh -Q` output.
        kex_res = resolve_algorithms(
            category_label="ssh_kex",
            profile_defaults=profile.ssh_kex,
            supported=caps.kex,
            prefer=cfg.prefer_ssh_kex,
            allow=cfg.allow_ssh_kex,
            deny=cfg.deny_ssh_kex,
            cfg=cfg,
            profile=profile,
            fallback_candidates=("sntrup761x25519-sha512@openssh.com", "curve25519-sha256", "diffie-hellman-group16-sha512"),
        )
        cip_res = resolve_algorithms(
            category_label="ssh_ciphers",
            profile_defaults=profile.ssh_ciphers,
            supported=caps.ciphers,
            prefer=cfg.prefer_ssh_ciphers,
            allow=cfg.allow_ssh_ciphers,
            deny=cfg.deny_ssh_ciphers,
            cfg=cfg,
            profile=profile,
            fallback_candidates=("aes256-gcm@openssh.com", "aes256-ctr"),
        )
        mac_res = resolve_algorithms(
            category_label="ssh_macs",
            profile_defaults=profile.ssh_macs,
            supported=caps.macs,
            prefer=cfg.prefer_ssh_macs,
            allow=cfg.allow_ssh_macs,
            deny=cfg.deny_ssh_macs,
            cfg=cfg,
            profile=profile,
            fallback_candidates=("hmac-sha2-512", "hmac-sha2-256"),
        )
        sig_pool = caps.sigs or caps.keys
        hk_res = resolve_algorithms(
            category_label="ssh_hostkeys",
            profile_defaults=profile.ssh_hostkeys,
            supported=sig_pool,
            prefer=cfg.prefer_ssh_hostkeys,
            allow=cfg.allow_ssh_hostkeys,
            deny=cfg.deny_ssh_hostkeys,
            cfg=cfg,
            profile=profile,
            fallback_candidates=("ssh-ed25519", "rsa-sha2-512", "rsa-sha2-256"),
        )
        pk_res = resolve_algorithms(
            category_label="ssh_pubkeys",
            profile_defaults=profile.ssh_pubkeys,
            supported=sig_pool,
            prefer=cfg.prefer_ssh_pubkeys,
            allow=cfg.allow_ssh_pubkeys,
            deny=cfg.deny_ssh_pubkeys,
            cfg=cfg,
            profile=profile,
            fallback_candidates=("ssh-ed25519", "rsa-sha2-512", "rsa-sha2-256"),
        )

        # Check if PQC strict/preferred fell back due to older OpenSSH.
        if profile.name in ("modern_pqc", "pqc_strict") and "mlkem768x25519-sha256" not in kex_res.algorithms:
            if any(k.startswith("sntrup761x25519") for k in kex_res.algorithms):
                warnings.append(
                    f"OpenSSH local ({caps.version_text}) < 9.9 : mlkem768x25519-sha256 indisponible, "
                    "utilisation de l'hybride sntrup761x25519-sha512."
                )
            else:
                warnings.append(
                    f"OpenSSH local ({caps.version_text}) ne supporte aucun KEX hybride PQC (mlkem/sntrup)."
                )

        for r in (kex_res, cip_res, mac_res, hk_res, pk_res):
            if r.degraded_reason:
                warnings.append(r.degraded_reason)

        # Pre-apply compatibility check: alert by email and do NOT apply if any existing SSH key would break.
        incompat_keys = self._find_incompatible_ssh_keys(caps, pk_res.algorithms)
        if incompat_keys and cfg.precheck_keys_and_certs and not cfg.force_apply_incompatible_crypto:
            logger.warning(
                "[PRE-CHECK SSH] Application crypto (%s) suspendue : %d groupe(s) de cles SSH seraient bloques. Alerte mail envoyee.",
                profile.name,
                len(incompat_keys),
            )
            ctx.add_alert(
                AlertItem(
                    issue_type="CRYPTO_PREAPPLY_SSH_KEYS_BLOCKED",
                    target="sshd",
                    severity="high",
                    summary=f"Application crypto SSH ({profile.name}) suspendue : cles SSH incompatibles detectees",
                    installed=", ".join(sorted(caps.authorized_key_types)),
                    required=",".join(pk_res.algorithms),
                    reasons=[
                        *incompat_keys,
                        "Aucune modification n'a ete ecrite dans sshd_config.d/00-guardian-crypto.conf.",
                        "Action requise : migrez ces cles SSH (ex: RSA-4096 ou Ed25519 selon profil) "
                        "ou forcez l'application avec --force-crypto / force_apply_incompatible_crypto = true.",
                    ],
                )
            )
            return CryptoTargetResult(
                service=self.service_name,
                status="degraded",
                summary=f"Application suspendue avant modification ({len(incompat_keys)} groupe(s) de cles SSH incompatibles)",
                details={"blocked_by_precheck": True, "incompatible_keys": incompat_keys},
                warnings=incompat_keys,
            )

        final_hostkeys = self._ensure_host_keys_anti_lockout(ctx, caps, hk_res.algorithms, warnings)
        final_pubkeys = self._ensure_authorized_keys_anti_lockout(ctx, caps, pk_res.algorithms, warnings)

        if warnings:
            ctx.add_alert(
                AlertItem(
                    issue_type="CRYPTO_POLICY_DEGRADED",
                    target="sshd",
                    severity="medium",
                    summary=f"Conformite crypto SSH partielle sur {caps.version_text}",
                    installed=caps.version_text,
                    required=f"Profil {profile.name}",
                    reasons=warnings,
                )
            )

        ssh_dir = root_prefix / "etc" / "ssh"
        sshd_config = ssh_dir / "sshd_config"
        dropin_dir = ssh_dir / "sshd_config.d"
        dropin_path = dropin_dir / "00-guardian-crypto.conf"

        # Ensure /run/sshd exists before running sshd -t (common container/WSL issue).
        run_sshd = root_prefix / "run" / "sshd"
        if not ctx.dry_run and not ctx.check_only and not run_sshd.exists():
            try:
                run_sshd.mkdir(parents=True, exist_ok=True)
                os.chmod(str(run_sshd), 0o755)
            except OSError:
                pass

        pub_kw = "PubkeyAcceptedAlgorithms" if caps.version_tuple >= (8, 5, 0) else "PubkeyAcceptedKeyTypes"
        dropin_content = (
            "# Fichier genere automatiquement par LIX Guardian - NE PAS MODIFIER MANUELLEMENT\n"
            f"# Profil: {profile.name} | OpenSSH detecte: {caps.version_text}\n"
            f"KexAlgorithms {','.join(kex_res.algorithms)}\n"
            f"Ciphers {','.join(cip_res.algorithms)}\n"
            f"MACs {','.join(mac_res.algorithms)}\n"
            f"HostKeyAlgorithms {','.join(final_hostkeys)}\n"
            f"{pub_kw} {','.join(final_pubkeys)}\n"
            "CASignatureAlgorithms ssh-ed25519,rsa-sha2-512,rsa-sha2-256\n"
        )

        def validate_sshd() -> Tuple[bool, str]:
            if not run_sshd.exists():
                try:
                    run_sshd.mkdir(parents=True, exist_ok=True)
                except OSError:
                    pass
            t_res = ctx.runner.run([caps.sshd_binary, "-t"], read_only=True, check=False, timeout=15)
            if not t_res.ok:
                return False, "\n".join(x for x in (t_res.stdout, t_res.stderr) if x).strip()
            eff_res = ctx.runner.run([caps.sshd_binary, "-T"], read_only=True, check=False, timeout=15)
            if not eff_res.ok:
                return False, "\n".join(x for x in (eff_res.stdout, eff_res.stderr) if x).strip()
            return True, "sshd -t & -T ok"

        tx = ctx.new_transaction(
            service_name="sshd-crypto",
            validate_fn=validate_sshd,
            reload_fn=lambda: ctx.os_adapter.reload_service(ctx.os_adapter.ssh_service_name),
        )

        if sshd_config.exists():
            cur_main = sshd_config.read_text(encoding="utf-8", errors="ignore")
            include_re = re.compile(r"^\s*Include\s+/etc/ssh/sshd_config\.d/\*\.conf\b", re.M | re.I)
            if not include_re.search(cur_main):
                new_main = "Include /etc/ssh/sshd_config.d/*.conf\n\n" + cur_main
                tx.stage_write(sshd_config, new_main, mode=0o644)

        tx.stage_write(dropin_path, dropin_content, mode=0o644)
        outcome = tx.commit()
        ctx.record_transaction(outcome)

        if outcome.rolled_back:
            return CryptoTargetResult(
                service=self.service_name,
                status="rolled_back",
                summary=f"Rollback sshd effectue : {outcome.error}",
                warnings=warnings,
            )

        status = "degraded" if warnings else ("updated" if outcome.changed else "ok")
        return CryptoTargetResult(
            service=self.service_name,
            status=status,
            summary=f"OpenSSH ({caps.version_text}) KEX={kex_res.algorithms[0]}",
            details={
                "kex": kex_res.algorithms,
                "ciphers": cip_res.algorithms,
                "macs": mac_res.algorithms,
                "hostkeys": final_hostkeys,
                "pubkeys": final_pubkeys,
                "changed": outcome.changed,
            },
            warnings=warnings,
        )
