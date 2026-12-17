# -*- coding: utf-8 -*-
"""Publish and update LIX Guardian distribution repository served by Apache/httpd."""

from __future__ import annotations

import base64
import datetime
import hashlib
import hmac
import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path
from typing import TYPE_CHECKING, Any, Dict, Optional

from guardian import LEGACY_BIN_PATH, __version__
from guardian.alerts import get_hostname
from guardian.config.loader import render_local_conf
from guardian.config.sync import validate_policy_ini
from guardian.transaction import atomic_write_bytes, atomic_write_text
from guardian.updater import build_zipapp_from_tree, verify_candidate_zipapp

if TYPE_CHECKING:
    from guardian.config.schema import GuardianConfig
    from guardian.context import ExecutionContext

logger = logging.getLogger("guardian.publisher")

DISTRIBUTION_CONF_NAME = "guardian-distribution.conf"


def normalize_url_path(raw_path: str) -> str:
    """Normalize and validate an Apache URL path prefix (e.g. '/guardian')."""
    cleaned = (raw_path or "").strip()
    if not cleaned.startswith("/"):
        cleaned = "/" + cleaned
    cleaned = cleaned.rstrip("/")
    if not cleaned or cleaned == "/":
        raise ValueError("url_path ne peut pas etre vide ni '/' (risque d'ecraser la racine Apache).")
    if not re.fullmatch(r"/[A-Za-z0-9._/-]+", cleaned):
        raise ValueError(f"url_path invalide : '{raw_path}' (caracteres autorises : A-Za-z0-9._/-).")
    return cleaned


def _build_require_ips_line(internal_allowed_ips: str) -> str:
    tokens = ["127.0.0.1", "::1"]
    for tok in (internal_allowed_ips or "").split():
        if tok not in tokens:
            tokens.append(tok)
    return "Require ip " + " ".join(tokens)


def build_apache_distribution_conf(
    url_path: str,
    web_dir: Path,
    internal_allowed_ips: str,
    restrict_internal: bool,
) -> str:
    """Render Apache/httpd drop-in configuration serving the Guardian repository."""
    norm_path = normalize_url_path(url_path)
    escaped_path = re.escape(norm_path)
    access_rule = (
        f"  {_build_require_ips_line(internal_allowed_ips)}"
        if restrict_internal
        else "  Require all granted"
    )

    return (
        "# Fichier genere automatiquement par LIX Guardian - NE PAS MODIFIER MANUELLEMENT\n"
        "# Depot HTTP/HTTPS Guardian (auto-update, politique globale et bootstrap)\n\n"
        "<IfModule mod_setenvif.c>\n"
        f'  SetEnvIf Request_URI "^{escaped_path}(/|$)" no-proxy=1\n'
        "</IfModule>\n\n"
        "<IfModule mod_proxy.c>\n"
        f"  ProxyPass {norm_path} !\n"
        "</IfModule>\n\n"
        "<IfModule mod_alias.c>\n"
        f'  Alias {norm_path} "{web_dir}"\n'
        "</IfModule>\n\n"
        f'<Directory "{web_dir}">\n'
        "  Options -Indexes -ExecCGI\n"
        "  AllowOverride None\n"
        "  SetHandler default-handler\n"
        "  <IfModule mod_mime.c>\n"
        "    RemoveHandler .py .php .cgi .pl .sh\n"
        '    <Files "php_guardian">\n'
        "      ForceType application/octet-stream\n"
        "    </Files>\n"
        '    <Files "manifest.json">\n'
        "      ForceType application/json\n"
        "    </Files>\n"
        '    <FilesMatch "\\.(conf|sha256|hmac|sh)$">\n'
        "      ForceType text/plain\n"
        "    </FilesMatch>\n"
        "  </IfModule>\n"
        "  <IfModule mod_headers.c>\n"
        '    Header always set Cache-Control "no-cache, must-revalidate"\n'
        '    Header always set X-Content-Type-Options "nosniff"\n'
        "  </IfModule>\n"
        f"{access_rule}\n"
        "</Directory>\n"
    )


def render_default_global_policy(cfg: "GuardianConfig", base_url: str) -> str:
    """Render initial /etc/guardian/global.conf content pointing update.manifest_url to *base_url*."""
    fb_str = ", ".join(sorted(cfg.php.static_fallback_backends))
    return (
        "# =====================================================================\n"
        "# Politique globale centralisee LIX Guardian (/etc/guardian/global.conf)\n"
        "# Publiee automatiquement vers Apache via --publish-apache\n"
        "# =====================================================================\n\n"
        "[alerts]\n"
        f"alert_email = {cfg.alerts.alert_email}\n"
        f"alert_cooldown_hours = {cfg.alerts.alert_cooldown_hours:g}\n"
        f"send_recovery_email = {'true' if cfg.alerts.send_recovery_email else 'false'}\n\n"
        "[php]\n"
        f"upgrade_to_latest_branch = {'true' if cfg.php.upgrade_to_latest_branch else 'false'}\n"
        f"check_proxied_servers = {'true' if cfg.php.check_proxied_servers else 'false'}\n"
        f"block_unexposed_php = {'true' if cfg.php.block_unexposed_php else 'false'}\n"
        f"bypass_maintenance_for_internal_ips = {'true' if cfg.php.bypass_maintenance_for_internal_ips else 'false'}\n"
        f"internal_allowed_ips = {cfg.php.internal_allowed_ips}\n"
        f"max_api_failures = {cfg.php.max_api_failures}\n"
        f"static_fallback_backends = {fb_str}\n\n"
        "[apache]\n"
        f"enabled = {'true' if cfg.apache.enabled else 'false'}\n"
        f"auto_security_update = {'true' if cfg.apache.auto_security_update else 'false'}\n"
        f"alert_on_unpatched_cve = {'true' if cfg.apache.alert_on_unpatched_cve else 'false'}\n"
        f"min_alert_severity = {cfg.apache.min_alert_severity}\n"
        f"hardening_enabled = {'true' if cfg.apache.hardening_enabled else 'false'}\n"
        f"hide_server_tokens = {'true' if cfg.apache.hide_server_tokens else 'false'}\n"
        f"disable_trace = {'true' if cfg.apache.disable_trace else 'false'}\n"
        f"security_headers = {'true' if cfg.apache.security_headers else 'false'}\n"
        f"protect_sensitive_files = {'true' if cfg.apache.protect_sensitive_files else 'false'}\n\n"
        "[crypto]\n"
        f"enabled = {'true' if cfg.crypto.enabled else 'false'}\n"
        f"services = {', '.join(cfg.crypto.services)}\n"
        f"profile = {cfg.crypto.profile}\n"
        f"openvpn_tls_crypt_v2_mode = {cfg.crypto.openvpn_tls_crypt_v2_mode}\n"
        f"auto_generate_rsa4096_hostkey = {'true' if cfg.crypto.auto_generate_rsa4096_hostkey else 'false'}\n\n"
        "[update]\n"
        "enabled = true\n"
        f"manifest_url = {base_url}/manifest.json\n"
        f"channel = {cfg.update.channel}\n"
        f"auto_sync_systemd = {'true' if cfg.update.auto_sync_systemd else 'false'}\n"
    )


def render_bootstrap_install_script(base_url: str) -> str:
    """Render bootstrap install.sh served by Apache for fleet node enrollment."""
    clean_base = base_url.rstrip("/")
    return (
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n\n"
        'if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then\n'
        '  echo "[ERREUR] Ce script doit etre execute en tant que root (sudo)." >&2\n'
        "  exit 1\n"
        "fi\n\n"
        f'GUARDIAN_BASE_URL="${{GUARDIAN_BASE_URL:-{clean_base}}}"\n'
        'TARGET_BIN="/usr/local/bin/php_guardian"\n'
        'CONFIG_DIR="/etc/guardian"\n'
        'LOCAL_CONF="${CONFIG_DIR}/local.conf"\n\n'
        'TMP_DIR="$(mktemp -d)"\n'
        'trap \'rm -rf "$TMP_DIR"\' EXIT\n\n'
        'echo "[*] Telechargement de LIX Guardian depuis ${GUARDIAN_BASE_URL}..."\n'
        'curl -fsSL "${GUARDIAN_BASE_URL}/php_guardian" -o "${TMP_DIR}/php_guardian"\n'
        'curl -fsSL "${GUARDIAN_BASE_URL}/php_guardian.sha256" -o "${TMP_DIR}/php_guardian.sha256"\n\n'
        '(cd "$TMP_DIR" && sha256sum -c php_guardian.sha256)\n'
        'chmod 0755 "${TMP_DIR}/php_guardian"\n'
        '/usr/bin/python3 "${TMP_DIR}/php_guardian" --self-check\n\n'
        'mkdir -p "$(dirname "$TARGET_BIN")" "$CONFIG_DIR"\n'
        'cp -f "${TMP_DIR}/php_guardian" "${TARGET_BIN}.tmp.$$"\n'
        'chmod 0755 "${TARGET_BIN}.tmp.$$"\n'
        'mv -f "${TARGET_BIN}.tmp.$$" "$TARGET_BIN"\n\n'
        'if [[ ! -f "$LOCAL_CONF" ]]; then\n'
        '  cat > "$LOCAL_CONF" <<EOF\n'
        "[host]\n"
        "roles = php, apache, crypto\n"
        "disable_local_php = false\n\n"
        "[sync]\n"
        "enabled = true\n"
        "policy_url = ${GUARDIAN_BASE_URL}/global.conf\n\n"
        "[update]\n"
        "enabled = true\n"
        "manifest_url = ${GUARDIAN_BASE_URL}/manifest.json\n"
        "auto_sync_systemd = true\n"
        "EOF\n"
        '  echo "[+] Configuration locale creee : ${LOCAL_CONF}"\n'
        "fi\n\n"
        '"$TARGET_BIN" --sync-config --install-service "$@"\n'
        'echo "[+] LIX Guardian installe et enregistre avec succes."\n'
    )


def _obtain_current_zipapp_bytes(tmp_artifact: Path) -> bytes:
    """Copy current zipapp if running from one, otherwise build zipapp from source tree."""
    current_file = Path(__file__).resolve()
    archive_candidate: Optional[Path] = None
    for parent in current_file.parents:
        if parent.is_file() and zipfile.is_zipfile(str(parent)):
            archive_candidate = parent
            break

    if archive_candidate is not None:
        data = archive_candidate.read_bytes()
        atomic_write_bytes(tmp_artifact, data, mode=0o755)
        return data

    project_root = next((p for p in current_file.parents if (p / "guardian").is_dir()), current_file.parents[1])
    build_zipapp_from_tree(project_root, tmp_artifact)
    return tmp_artifact.read_bytes()


def _write_if_changed_bytes(path: Path, data: bytes, mode: int, *, dry_run: bool) -> bool:
    if path.exists():
        try:
            if path.read_bytes() == data:
                if not dry_run and (path.stat().st_mode & 0o777) != mode:
                    os.chmod(str(path), mode)
                return False
        except OSError:
            pass
    if dry_run:
        logger.info("[DRY-RUN] [distribution] Ecriture prevue : %s (%d octets)", path, len(data))
        return True
    atomic_write_bytes(path, data, mode=mode)
    return True


def _write_if_changed_text(path: Path, text: str, mode: int, *, dry_run: bool) -> bool:
    return _write_if_changed_bytes(path, text.encode("utf-8"), mode=mode, dry_run=dry_run)


def publish_to_apache(
    ctx: "ExecutionContext",
    *,
    update_local_bin: bool = True,
    local_bin_path: Path = Path(LEGACY_BIN_PATH),
) -> Dict[str, Any]:
    """Build/verify Guardian zipapp and publish repository + Apache drop-in atomically."""
    adapter = ctx.os_adapter
    if not adapter.is_apache_installed():
        raise RuntimeError("Apache/httpd n'est pas installe sur cette machine : impossible de publier via Apache.")

    cfg = ctx.config
    dist = cfg.distribution
    url_path = normalize_url_path(dist.url_path)
    web_dir = Path(dist.web_dir)
    base_url = (dist.public_base_url or "").strip().rstrip("/")
    if not base_url:
        base_url = f"https://{get_hostname(ctx)}{url_path}"

    is_dry = ctx.dry_run or ctx.check_only

    # Step A: Build and verify candidate zipapp in a temporary staging directory.
    with tempfile.TemporaryDirectory(prefix="guardian_publish_") as td:
        tmp_artifact = Path(td) / "php_guardian"
        artifact_bytes = _obtain_current_zipapp_bytes(tmp_artifact)
        sha256_hex = hashlib.sha256(artifact_bytes).hexdigest()

        ok, diag = verify_candidate_zipapp(tmp_artifact, sha256_hex)
        if not ok:
            raise RuntimeError(f"Auto-verification du binaire a publier echouee : {diag}")

    # Check whether existing binary & manifest already match (idempotence preserves published_at).
    pub_bin = web_dir / "php_guardian"
    pub_manifest = web_dir / "manifest.json"
    existing_manifest: Dict[str, Any] = {}
    if pub_manifest.exists():
        try:
            existing_manifest = json.loads(pub_manifest.read_text(encoding="utf-8"))
        except Exception:
            existing_manifest = {}

    manifest_hmac = ""
    if dist.sign_hmac_file:
        secret_path = Path(dist.sign_hmac_file)
        if not secret_path.exists():
            raise FileNotFoundError(f"Fichier secret HMAC introuvable : {secret_path}")
        secret = secret_path.read_bytes().strip()
        manifest_hmac = hmac.new(secret, artifact_bytes, hashlib.sha256).hexdigest()

    manifest_sig_b64 = ""
    if dist.sign_pem_key:
        pem_path = Path(dist.sign_pem_key)
        if not pem_path.exists():
            raise FileNotFoundError(f"Cle privee PEM introuvable : {pem_path}")
        with tempfile.TemporaryDirectory(prefix="guardian_sign_") as sd:
            art_tmp = Path(sd) / "php_guardian"
            art_tmp.write_bytes(artifact_bytes)
            sig_proc = subprocess.run(
                ["openssl", "dgst", "-sha256", "-sign", str(pem_path), str(art_tmp)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=True,
                timeout=15,
            )
            manifest_sig_b64 = base64.b64encode(sig_proc.stdout).decode("ascii")

    bin_up_to_date = (
        pub_bin.exists()
        and hashlib.sha256(pub_bin.read_bytes()).hexdigest() == sha256_hex
        and existing_manifest.get("version") == __version__
        and existing_manifest.get("sha256") == sha256_hex
        and existing_manifest.get("channel") == cfg.update.channel
        and existing_manifest.get("hmac_sha256", "") == manifest_hmac
        and existing_manifest.get("signature_b64", "") == manifest_sig_b64
    )

    if bin_up_to_date:
        manifest_data = existing_manifest
    else:
        manifest_data = {
            "version": __version__,
            "channel": cfg.update.channel,
            "artifact_url": "php_guardian",
            "sha256": sha256_hex,
            "min_python": "3.8",
            "published_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        if manifest_hmac:
            manifest_data["hmac_sha256"] = manifest_hmac
        if manifest_sig_b64:
            manifest_data["signature_b64"] = manifest_sig_b64

    # Step B: Validate or initialize /etc/guardian/global.conf.
    global_conf_src = ctx.config_dir / "global.conf"
    if global_conf_src.exists():
        global_conf_text = global_conf_src.read_text(encoding="utf-8")
        validate_policy_ini(global_conf_text)
    else:
        global_conf_text = render_default_global_policy(cfg, base_url)
        validate_policy_ini(global_conf_text)
        if is_dry:
            logger.info("[DRY-RUN] [distribution] Creation initiale prevue de %s", global_conf_src)
        else:
            atomic_write_text(global_conf_src, global_conf_text, mode=0o644)
            logger.info("Politique globale par defaut creee : %s", global_conf_src)

    # Step C: Write files atomically into web_dir.
    if not is_dry:
        web_dir.mkdir(parents=True, exist_ok=True)

    changed_files: list[str] = []
    if _write_if_changed_bytes(pub_bin, artifact_bytes, 0o755, dry_run=is_dry):
        changed_files.append(str(pub_bin))
    if _write_if_changed_text(web_dir / "php_guardian.sha256", f"{sha256_hex}  php_guardian\n", 0o644, dry_run=is_dry):
        changed_files.append(str(web_dir / "php_guardian.sha256"))
    if not bin_up_to_date or not pub_manifest.exists():
        if _write_if_changed_text(
            pub_manifest, json.dumps(manifest_data, indent=2, ensure_ascii=False) + "\n", 0o644, dry_run=is_dry
        ):
            changed_files.append(str(pub_manifest))

    pub_global = web_dir / "global.conf"
    if _write_if_changed_text(pub_global, global_conf_text, 0o644, dry_run=is_dry):
        changed_files.append(str(pub_global))

    pub_global_hmac = web_dir / "global.conf.hmac"
    if dist.sign_hmac_file:
        secret = Path(dist.sign_hmac_file).read_bytes().strip()
        g_hmac = hmac.new(secret, global_conf_text.encode("utf-8"), hashlib.sha256).hexdigest() + "\n"
        if _write_if_changed_text(pub_global_hmac, g_hmac, 0o644, dry_run=is_dry):
            changed_files.append(str(pub_global_hmac))
    elif pub_global_hmac.exists() and not is_dry:
        pub_global_hmac.unlink()

    if _write_if_changed_text(
        web_dir / "install.sh", render_bootstrap_install_script(base_url), 0o644, dry_run=is_dry
    ):
        changed_files.append(str(web_dir / "install.sh"))

    if not is_dry and shutil.which("restorecon"):
        ctx.runner.run(["restorecon", "-Rv", str(web_dir)], check=False, timeout=30)

    if update_local_bin and not is_dry and local_bin_path.exists():
        try:
            cur_local_sha = hashlib.sha256(local_bin_path.read_bytes()).hexdigest()
        except OSError:
            cur_local_sha = ""
        if cur_local_sha != sha256_hex:
            atomic_write_bytes(local_bin_path, artifact_bytes, mode=0o755)
            logger.info("Binaire local %s aligne sur la version publiee (%s).", local_bin_path, __version__)

    # Step D: Transactional Apache drop-in configuration.
    adapter.enable_apache_modules(["alias", "headers", "setenvif", "mime"])
    conf_path = adapter.apache_conf_dropin_dir / DISTRIBUTION_CONF_NAME
    conf_content = build_apache_distribution_conf(
        url_path=url_path,
        web_dir=web_dir,
        internal_allowed_ips=cfg.php.internal_allowed_ips,
        restrict_internal=dist.restrict_to_internal_ips,
    )

    tx = ctx.new_transaction(
        service_name="apache-distribution",
        validate_fn=adapter.validate_apache_config,
        reload_fn=lambda: adapter.reload_service(adapter.apache_service_name),
    )
    if tx.stage_write(conf_path, conf_content, mode=0o644):
        tx.stage_hook(
            lambda p=conf_path: adapter.enable_apache_conf(p),
            lambda p=conf_path: adapter.disable_apache_conf(p),
            f"enable {conf_path.name}",
        )
    outcome = tx.commit()
    ctx.record_transaction(outcome)

    return {
        "version": __version__,
        "sha256": sha256_hex,
        "web_dir": str(web_dir),
        "url_path": url_path,
        "base_url": base_url,
        "manifest_url": f"{base_url}/manifest.json",
        "policy_url": f"{base_url}/global.conf",
        "install_url": f"{base_url}/install.sh",
        "install_cmd": f"curl -fsSL {base_url}/install.sh | sudo bash",
        "changed_files": changed_files,
        "apache_changed": outcome.changed,
        "rolled_back": outcome.rolled_back,
        "error": outcome.error,
    }


def unpublish_from_apache(ctx: "ExecutionContext") -> bool:
    """Disable and remove the Apache Guardian distribution drop-in safely."""
    adapter = ctx.os_adapter
    conf_path = adapter.apache_conf_dropin_dir / DISTRIBUTION_CONF_NAME
    if adapter.is_apache_installed() and conf_path.exists():
        tx = ctx.new_transaction(
            service_name="apache-distribution-remove",
            validate_fn=adapter.validate_apache_config,
            reload_fn=lambda: adapter.reload_service(adapter.apache_service_name),
        )
        tx.stage_hook(
            lambda p=conf_path: adapter.disable_apache_conf(p),
            lambda p=conf_path: adapter.enable_apache_conf(p),
            f"disable {conf_path.name}",
        )
        tx.stage_delete(conf_path)
        outcome = tx.commit()
        ctx.record_transaction(outcome)
        if outcome.rolled_back:
            return False

    if not (ctx.dry_run or ctx.check_only):
        ctx.config.distribution.enabled = False
        local_conf = ctx.config_dir / "local.conf"
        if local_conf.exists():
            atomic_write_text(local_conf, render_local_conf(ctx.config), mode=0o644)
    return True
