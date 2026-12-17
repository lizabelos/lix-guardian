# -*- coding: utf-8 -*-
"""Secure self-updater, zipapp packager, and systemd unit synchronization."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request
import zipfile
import zipapp
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Optional, Tuple

from guardian import ALIAS_BIN_PATH, LEGACY_BIN_PATH, __version__
from guardian.context import AlertItem
from guardian.modules.php import version_tuple
from guardian.transaction import atomic_write_bytes, atomic_write_text

if TYPE_CHECKING:
    from guardian.config.schema import UpdateConfig
    from guardian.context import ExecutionContext

logger = logging.getLogger("guardian.updater")


@dataclass
class UpdateOutcome:
    """Result of checking or applying a Guardian self-update."""

    checked: bool = False
    updated: bool = False
    rolled_back: bool = False
    target_version: str = __version__
    message: str = ""


def _build_ssl_context(ca_bundle: str) -> ssl.SSLContext:
    if ca_bundle:
        return ssl.create_default_context(cafile=ca_bundle)
    return ssl.create_default_context()


def build_zipapp_from_tree(
    project_root: Path,
    output_path: Path,
    *,
    version_override: Optional[str] = None,
) -> None:
    """Build a deterministic standalone compressed Python zipapp executable containing the guardian package."""
    guardian_pkg = project_root / "guardian"
    if not guardian_pkg.is_dir():
        raise FileNotFoundError(f"Package 'guardian' introuvable dans {project_root}")

    output_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_out = output_path.parent / f".{output_path.name}.zipapp.tmp.{os.getpid()}"
    fixed_dt = (2026, 1, 1, 0, 0, 0)

    main_stub = (
        "# -*- coding: utf-8 -*-\n"
        "from guardian.cli import main\n"
        "import sys\n"
        "if __name__ == '__main__':\n"
        "    sys.exit(main())\n"
    ).encode("utf-8")

    files_to_pack: list[tuple[str, bytes]] = [("__main__.py", main_stub)]
    for src_file in sorted(guardian_pkg.rglob("*")):
        if not src_file.is_file():
            continue
        if "__pycache__" in src_file.parts or src_file.suffix in (".pyc", ".pyo"):
            continue
        rel = src_file.relative_to(project_root).as_posix()
        data = src_file.read_bytes()
        if version_override and rel == "guardian/__init__.py":
            import re as _re

            text = data.decode("utf-8")
            text = _re.sub(
                r'^__version__\s*=\s*["\'][^"\']+["\']',
                f'__version__ = "{version_override}"',
                text,
                count=1,
                flags=_re.M,
            )
            data = text.encode("utf-8")
        files_to_pack.append((rel, data))

    with open(str(tmp_out), "wb") as out_fh:
        out_fh.write(b"#!/usr/bin/env python3\n")
        with zipfile.ZipFile(out_fh, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for arcname, data in files_to_pack:
                zi = zipfile.ZipInfo(filename=arcname, date_time=fixed_dt)
                zi.compress_type = zipfile.ZIP_DEFLATED
                zi.external_attr = 0o644 << 16
                zf.writestr(zi, data)

    os.chmod(str(tmp_out), 0o755)
    os.replace(str(tmp_out), str(output_path))


def install_binary(target_bin: Path = Path(LEGACY_BIN_PATH)) -> None:
    """Install the running Guardian binary (either zipapp copy or built from source tree) to *target_bin*."""
    current_file = Path(__file__).resolve()
    # If running inside a zipapp archive, current_file.parents[1] is the archive path.
    archive_candidate = None
    for parent in current_file.parents:
        if parent.is_file() and zipfile.is_zipfile(str(parent)):
            archive_candidate = parent
            break

    target_bin.parent.mkdir(parents=True, exist_ok=True)
    if archive_candidate is not None:
        if archive_candidate.resolve() != target_bin.resolve():
            atomic_write_bytes(target_bin, archive_candidate.read_bytes(), mode=0o755)
    else:
        project_root = next((p for p in current_file.parents if (p / "guardian").is_dir()), current_file.parents[1])
        build_zipapp_from_tree(project_root, target_bin)

    os.chmod(str(target_bin), 0o755)

    # Create convenient symlink /usr/local/bin/guardian -> /usr/local/bin/php_guardian
    alias_path = target_bin.parent / Path(ALIAS_BIN_PATH).name
    if alias_path != target_bin and not alias_path.exists():
        try:
            alias_path.symlink_to(target_bin.name)
        except OSError:
            pass


def sync_systemd_units(
    target_bin: Path,
    runner,
    *,
    dry_run: bool = False,
    systemd_dir: Path = Path("/etc/systemd/system"),
    fast_static_enabled: bool = False,
    fast_static_minutes: int = 5,
) -> bool:
    """Create or update php-guardian systemd units (and optional fast static-mirror timer)."""
    service_path = systemd_dir / "php-guardian.service"
    timer_path = systemd_dir / "php-guardian.timer"

    service_content = (
        "[Unit]\n"
        "Description=LIX Guardian - Security, Crypto-Agility & Update Checker\n"
        "After=network-online.target\n"
        "Wants=network-online.target\n\n"
        "[Service]\n"
        "Type=oneshot\n"
        f"ExecStart=/usr/bin/python3 {target_bin}\n"
        "TimeoutStartSec=5min\n"
        "KillMode=control-group\n"
        "StandardOutput=journal\n"
        "StandardError=journal\n"
    )
    timer_content = (
        "[Unit]\n"
        "Description=Run LIX Guardian every 15 minutes\n"
        "Requires=php-guardian.service\n\n"
        "[Timer]\n"
        "OnBootSec=1min\n"
        "OnUnitActiveSec=15min\n"
        "AccuracySec=1s\n\n"
        "[Install]\n"
        "WantedBy=timers.target\n"
    )

    changed = False
    for path, content in ((service_path, service_content), (timer_path, timer_content)):
        existing = path.read_text(encoding="utf-8", errors="ignore") if path.exists() else ""
        if existing != content:
            changed = True
            if dry_run:
                logger.info("[DRY-RUN] Mise a jour prevue de l'unite systemd %s", path)
            else:
                atomic_write_text(path, content, mode=0o644)
                logger.info("Unite systemd ecrite/mise a jour : %s", path)

    fast_svc = systemd_dir / "php-guardian-static.service"
    fast_tmr = systemd_dir / "php-guardian-static.timer"
    if fast_static_enabled:
        mins = max(1, int(fast_static_minutes))
        fast_svc_content = (
            "[Unit]\n"
            "Description=LIX Guardian - Fast WordPress Static Mirror Refresh\n"
            "After=network-online.target\n\n"
            "[Service]\n"
            "Type=oneshot\n"
            f"ExecStart=/usr/bin/python3 {target_bin} --refresh-static\n"
            "TimeoutStartSec=10min\n"
            "KillMode=control-group\n"
            "StandardOutput=journal\n"
            "StandardError=journal\n"
        )
        fast_tmr_content = (
            "[Unit]\n"
            f"Description=Run LIX Guardian static change check every {mins} minutes\n"
            "Requires=php-guardian-static.service\n\n"
            "[Timer]\n"
            "OnBootSec=2min\n"
            f"OnUnitActiveSec={mins}min\n"
            "AccuracySec=5s\n\n"
            "[Install]\n"
            "WantedBy=timers.target\n"
        )
        for path, content in ((fast_svc, fast_svc_content), (fast_tmr, fast_tmr_content)):
            existing = path.read_text(encoding="utf-8", errors="ignore") if path.exists() else ""
            if existing != content:
                changed = True
                if not dry_run:
                    atomic_write_text(path, content, mode=0o644)
        if changed and not dry_run:
            runner.run(["systemctl", "daemon-reload"], check=False, timeout=20)
            runner.run(["systemctl", "enable", "--now", "php-guardian-static.timer"], check=False, timeout=20)
    elif fast_tmr.exists() and not dry_run:
        runner.run(["systemctl", "disable", "--now", "php-guardian-static.timer"], check=False, timeout=20)
        fast_tmr.unlink()
        if fast_svc.exists():
            fast_svc.unlink()
        changed = True

    if changed and not dry_run:
        runner.run(["systemctl", "daemon-reload"], check=False, timeout=20)
        runner.run(["systemctl", "enable", "--now", "php-guardian.timer"], check=False, timeout=20)
    return changed


def verify_candidate_zipapp(candidate_path: Path, expected_sha256: str) -> Tuple[bool, str]:
    """Verify SHA-256, compile all Python bytecode inside archive, and run --self-check."""
    if not candidate_path.exists():
        return False, "Fichier candidat absent."

    actual_sha = hashlib.sha256(candidate_path.read_bytes()).hexdigest().lower()
    if actual_sha != expected_sha256.strip().lower():
        return False, f"SHA-256 invalide (attendu {expected_sha256}, obtenu {actual_sha})."

    if not zipfile.is_zipfile(str(candidate_path)):
        return False, "Le binaire telecharge n'est pas une archive zipapp valide."

    try:
        with zipfile.ZipFile(str(candidate_path), "r") as zf:
            py_files = [n for n in zf.namelist() if n.endswith(".py")]
            if not py_files or "__main__.py" not in py_files:
                return False, "Archive zipapp incomplete (__main__.py ou modules manquants)."
            for member in py_files:
                src = zf.read(member).decode("utf-8")
                compile(src, member, "exec")
    except Exception as exc:
        return False, f"Verification syntaxe Python echouee dans le candidat : {exc}"

    try:
        proc = subprocess.run(
            [sys.executable, str(candidate_path), "--self-check"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
            timeout=15,
        )
        if proc.returncode != 0 or "SELF_CHECK_OK" not in proc.stdout:
            return False, f"--self-check candidat echoue (rc={proc.returncode}): {proc.stderr or proc.stdout}"
    except Exception as exc:
        return False, f"Impossible d'executer --self-check sur le candidat : {exc}"

    return True, "Candidate verified"


def _verify_manifest_signature(manifest: dict, candidate_bytes: bytes, update_cfg: "UpdateConfig") -> Tuple[bool, str]:
    if update_cfg.hmac_secret_file:
        secret_path = Path(update_cfg.hmac_secret_file)
        if not secret_path.exists():
            return False, f"Secret HMAC introuvable : {secret_path}"
        sig = str(manifest.get("hmac_sha256") or manifest.get("signature") or "").strip().lower()
        if not sig:
            return False, "Signature HMAC manquante dans manifest.json."
        expected = hmac.new(secret_path.read_bytes().strip(), candidate_bytes, hashlib.sha256).hexdigest().lower()
        if not hmac.compare_digest(expected, sig):
            return False, "Signature HMAC du manifest invalide."

    if update_cfg.public_key_file:
        pub_path = Path(update_cfg.public_key_file)
        if not pub_path.exists():
            return False, f"Cle publique introuvable : {pub_path}"
        sig_b64 = str(manifest.get("signature_b64") or "").strip()
        if not sig_b64:
            return False, "Signature asymetrique (signature_b64) manquante dans manifest.json."
        with tempfile.TemporaryDirectory(prefix="guardian_sig_") as td:
            td_p = Path(td)
            cand_f = td_p / "artifact.bin"
            sig_f = td_p / "artifact.sig"
            cand_f.write_bytes(candidate_bytes)
            sig_f.write_bytes(base64.b64decode(sig_b64))
            proc = subprocess.run(
                ["openssl", "dgst", "-sha256", "-verify", str(pub_path), "-signature", str(sig_f), str(cand_f)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                universal_newlines=True,
                timeout=10,
            )
            if proc.returncode != 0:
                return False, f"Verification signature OpenSSL echouee : {proc.stderr or proc.stdout}"

    return True, "Signature ok"


class SelfUpdater:
    """Performs verified, atomic self-updates with automatic rollback."""

    def __init__(self, target_bin: Path = Path(LEGACY_BIN_PATH)) -> None:
        self.target_bin = target_bin

    def check_and_update(
        self,
        ctx: "ExecutionContext",
        *,
        force: bool = False,
        allow_downgrade_or_same: bool = False,
    ) -> UpdateOutcome:
        cfg = ctx.config.update
        if not cfg.manifest_url or (not cfg.enabled and not force):
            return UpdateOutcome(checked=False, message="Auto-update desactive ou manifest_url non configure.")

        ssl_ctx = _build_ssl_context(cfg.ca_bundle)
        headers = {"User-Agent": f"LIX-Guardian/{__version__}"}

        try:
            req = urllib.request.Request(cfg.manifest_url, headers=headers)
            with urllib.request.urlopen(req, timeout=10, context=ssl_ctx) as resp:
                manifest = json.loads(resp.read().decode("utf-8"))
        except Exception as exc:
            msg = f"Impossible de recuperer manifest.json ({cfg.manifest_url}) : {exc}"
            logger.warning(msg)
            return UpdateOutcome(checked=True, message=msg)

        remote_ver = str(manifest.get("version", "")).strip()
        expected_sha = str(manifest.get("sha256", "")).strip()
        artifact_url = str(manifest.get("artifact_url", "")).strip()
        if not remote_ver or not expected_sha or not artifact_url:
            return UpdateOutcome(checked=True, message="manifest.json incomplet (version/sha256/artifact_url requis).")

        if not allow_downgrade_or_same and version_tuple(remote_ver) <= version_tuple(__version__):
            logger.debug("Guardian deja a jour (%s >= %s).", __version__, remote_ver)
            return UpdateOutcome(checked=True, target_version=remote_ver, message=f"Deja a jour ({__version__}).")

        resolved_url = urllib.parse.urljoin(cfg.manifest_url, artifact_url)
        if ctx.dry_run or ctx.check_only:
            msg = f"[DRY-RUN] Mise a jour Guardian disponible : {__version__} -> {remote_ver} ({resolved_url})"
            logger.info(msg)
            ctx.add_finding("updater", "drift", msg)
            return UpdateOutcome(checked=True, target_version=remote_ver, message=msg)

        staging_path = ctx.staging_dir / "php_guardian.candidate"
        backup_path = ctx.backup_dir / "php_guardian.prev"
        staging_path.parent.mkdir(parents=True, exist_ok=True)
        backup_path.parent.mkdir(parents=True, exist_ok=True)

        try:
            art_req = urllib.request.Request(resolved_url, headers=headers)
            with urllib.request.urlopen(art_req, timeout=30, context=ssl_ctx) as resp:
                candidate_bytes = resp.read()
        except Exception as exc:
            msg = f"Echec telechargement mise a jour {resolved_url} : {exc}"
            logger.error(msg)
            return UpdateOutcome(checked=True, target_version=remote_ver, message=msg)

        sig_ok, sig_diag = _verify_manifest_signature(manifest, candidate_bytes, cfg)
        if not sig_ok:
            logger.critical("Auto-update bloque : %s", sig_diag)
            ctx.add_alert(
                AlertItem(
                    issue_type="SELF_UPDATE_REJECTED",
                    target=str(self.target_bin),
                    severity="critical",
                    summary=f"Signature auto-update rejetee ({remote_ver})",
                    reasons=[sig_diag],
                )
            )
            return UpdateOutcome(checked=True, target_version=remote_ver, message=sig_diag)

        atomic_write_bytes(staging_path, candidate_bytes, mode=0o755)
        ok, diag = verify_candidate_zipapp(staging_path, expected_sha)
        if not ok:
            logger.critical("Auto-update candidat invalide (%s) — bascule annulee : %s", remote_ver, diag)
            ctx.add_alert(
                AlertItem(
                    issue_type="SELF_UPDATE_REJECTED",
                    target=str(self.target_bin),
                    severity="critical",
                    summary=f"Verification pre-bascule echouee ({remote_ver})",
                    reasons=[diag],
                )
            )
            return UpdateOutcome(checked=True, target_version=remote_ver, message=diag)

        # Backup current binary if present.
        had_previous = self.target_bin.exists()
        if had_previous:
            atomic_write_bytes(backup_path, self.target_bin.read_bytes(), mode=0o755)

        # Atomic swap in target_bin.parent.
        atomic_write_bytes(self.target_bin, candidate_bytes, mode=0o755)

        # Post-swap self-check on final location.
        try:
            post_proc = subprocess.run(
                [sys.executable, str(self.target_bin), "--self-check"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                universal_newlines=True,
                timeout=15,
            )
            post_ok = (post_proc.returncode == 0 and "SELF_CHECK_OK" in post_proc.stdout)
            post_diag = post_proc.stderr or post_proc.stdout
        except Exception as exc:
            post_ok = False
            post_diag = str(exc)

        if not post_ok:
            logger.critical("Post-swap --self-check echoue (%s) — rollback automatique vers version precedente.", post_diag)
            if had_previous and backup_path.exists():
                atomic_write_bytes(self.target_bin, backup_path.read_bytes(), mode=0o755)
            ctx.add_alert(
                AlertItem(
                    issue_type="SELF_UPDATE_ROLLBACK",
                    target=str(self.target_bin),
                    severity="critical",
                    summary=f"Rollback auto-update {__version__} <- {remote_ver}",
                    reasons=[post_diag],
                )
            )
            return UpdateOutcome(
                checked=True,
                updated=False,
                rolled_back=True,
                target_version=remote_ver,
                message=f"Rollback effectue: {post_diag}",
            )

        if cfg.auto_sync_systemd and ctx.os_adapter.has_systemd:
            subprocess.run(
                [sys.executable, str(self.target_bin), "--sync-systemd"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=20,
                check=False,
            )

        logger.info("Auto-update reussi : %s -> %s (%s)", __version__, remote_ver, self.target_bin)
        return UpdateOutcome(
            checked=True,
            updated=True,
            target_version=remote_ver,
            message=f"Mis a jour vers {remote_ver}",
        )
