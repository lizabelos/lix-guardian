# -*- coding: utf-8 -*-
"""Unified deduplicated e-mail alerting engine with cooldown and recovery notifications."""

from __future__ import annotations

import datetime
import email.message
import email.utils
import hashlib
import json
import logging
import shutil
import smtplib
import subprocess
import time
from pathlib import Path
from typing import TYPE_CHECKING, Dict, List

from guardian.transaction import atomic_write_text

if TYPE_CHECKING:
    from guardian.context import AlertItem, ExecutionContext

logger = logging.getLogger("guardian.alerts")


def get_hostname(ctx: "ExecutionContext") -> str:
    res = ctx.runner.run(["hostname", "-f"], read_only=True, check=False, timeout=5)
    return (res.stdout or "").strip() or "localhost"


def send_email_notification(recipient: str, subject: str, body: str, hostname: str) -> bool:
    """Send an email via local sendmail or SMTP localhost:25."""
    if not recipient:
        return False

    msg = email.message.EmailMessage()
    msg["From"] = f"LIX Guardian <root@{hostname}>"
    msg["To"] = recipient
    msg["Subject"] = subject
    msg["Date"] = email.utils.formatdate(localtime=True)
    domain = hostname if "." in hostname else f"{hostname}.lix.polytechnique.fr"
    msg["Message-ID"] = email.utils.make_msgid(domain=domain)
    msg.set_content(body)

    sendmail_bin = shutil.which("sendmail") or "/usr/sbin/sendmail"
    if Path(sendmail_bin).exists():
        try:
            proc = subprocess.run(
                [sendmail_bin, "-t", "-oi"],
                input=msg.as_string(),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                universal_newlines=True,
                timeout=15,
            )
            if proc.returncode == 0:
                logger.info("Mail d'alerte envoye a %s via sendmail : %s", recipient, subject)
                return True
        except Exception as exc:
            logger.warning("Echec d'envoi via sendmail (%s), tentative SMTP localhost...", exc)

    try:
        with smtplib.SMTP("localhost", 25, timeout=10) as smtp:
            smtp.send_message(msg)
        logger.info("Mail d'alerte envoye a %s via SMTP localhost : %s", recipient, subject)
        return True
    except Exception as exc:
        logger.error("Impossible d'envoyer le mail d'alerte a %s : %s", recipient, exc)
        return False


def _load_alert_state(path: Path) -> Dict[str, object]:
    default: Dict[str, object] = {
        "active": False,
        "signature": "",
        "last_sent_ts": 0.0,
        "last_summary": "",
    }
    try:
        if path.exists():
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                default.update(data)
    except Exception as exc:
        logger.warning("Impossible de lire %s : %s", path, exc)
    return default


def _save_alert_state(path: Path, data: Dict[str, object]) -> None:
    try:
        atomic_write_text(path, json.dumps(data, indent=2, ensure_ascii=False) + "\n", mode=0o644)
    except Exception as exc:
        logger.warning("Impossible d'ecrire %s : %s", path, exc)


def _normalize_issues(alerts: List["AlertItem"]) -> List[Dict[str, object]]:
    items = []
    for a in alerts:
        items.append(
            {
                "type": a.issue_type,
                "target": a.target,
                "severity": a.severity,
                "installed": a.installed,
                "required": a.required,
                "summary": a.summary,
                "reasons": sorted(a.reasons),
            }
        )
    return sorted(items, key=lambda d: (str(d["type"]), str(d["target"]), str(d["summary"])))


def process_alerts(ctx: "ExecutionContext", *, dry_run_skip_mail: bool = True) -> None:
    """Process accumulated AlertItems with SHA-256 deduplication, cooldown, and recovery mails."""
    recipient = ctx.config.alerts.alert_email.strip()
    if not recipient:
        return

    hostname = get_hostname(ctx)
    alert_state = _load_alert_state(ctx.alert_state_file)
    issues = _normalize_issues(ctx.alerts)
    now = time.time()
    cooldown_hours = float(ctx.config.alerts.alert_cooldown_hours)
    cooldown_sec = cooldown_hours * 3600.0

    if not issues:
        if alert_state.get("active"):
            if ctx.dry_run or ctx.check_only:
                if dry_run_skip_mail:
                    logger.info("[DRY-RUN] Mail de resolution [RESOLU] serait envoye a %s.", recipient)
                    return
            if ctx.config.alerts.send_recovery_email:
                subject = f"[RÉSOLU LIX-Guardian] {hostname} : Retour à la normale"
                body = (
                    f"Bonjour,\n\n"
                    f"Les problèmes de sécurité détectés précédemment sur {hostname} sont désormais résolus.\n"
                    f"Tous les services surveillés fonctionnent à nouveau normalement.\n\n"
                    f"Rappel du problème précédent :\n{alert_state.get('last_summary', '(non disponible)')}\n\n"
                    f"-- \nLIX Guardian sur {hostname}\n"
                )
                send_email_notification(recipient, subject, body, hostname)
            _save_alert_state(
                ctx.alert_state_file,
                {
                    "active": False,
                    "signature": "",
                    "last_sent_ts": now,
                    "last_summary": "",
                },
            )
        return

    signature_payload = json.dumps(issues, sort_keys=True, ensure_ascii=False)
    signature = hashlib.sha256(signature_payload.encode("utf-8")).hexdigest()

    lines = [
        f"Serveur exécutant Guardian : {hostname}",
        f"Distribution : {ctx.os_adapter.info.pretty_name}",
        f"Date : {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        "",
    ]

    static_hosts = [
        item["target"] for item in issues if item["type"] == "STATIC_FALLBACK"
    ]
    if static_hosts:
        lines.append(
            f"[INFO SECOURS STATIQUE] La version statique ({ctx.config.host.static_fallback_dir}) a pris le relais "
            f"automatiquement avec un bandeau d'avertissement pour : {', '.join(static_hosts)}."
        )
        lines.append("")

    for idx, item in enumerate(issues, 1):
        lines.append(f"{idx}. [{item['type']}] ({str(item['severity']).upper()}) Cible : {item['target']}")
        if item["summary"]:
            lines.append(f"   - Resume           : {item['summary']}")
        if item["installed"]:
            lines.append(f"   - Version/Etat     : {item['installed']}")
        if item["required"]:
            lines.append(f"   - Requis/Attendu   : {item['required']}")
        for r in item["reasons"]:  # type: ignore[attr-defined]
            lines.append(f"   - Detail           : {r}")
        lines.append("")

    if ctx.warnings:
        lines.append("Avertissements :")
        for w in ctx.warnings:
            lines.append(f"  * {w}")
        lines.append("")

    summary_text = "\n".join(lines)
    prev_active = bool(alert_state.get("active", False))
    prev_sig = str(alert_state.get("signature", ""))
    last_sent = float(alert_state.get("last_sent_ts", 0.0))  # type: ignore[arg-type]
    elapsed = now - last_sent

    should_send = False
    prefix = "[ALERTE LIX-Guardian]"
    if not prev_active or prev_sig != signature:
        should_send = True
        prefix = "[ALERTE LIX-Guardian]"
    elif elapsed >= cooldown_sec:
        should_send = True
        prefix = "[RAPPEL LIX-Guardian]"
    else:
        mins_left = int((cooldown_sec - elapsed) / 60)
        logger.info(
            "Alerte identique deja envoyee il y a %d min — prochain rappel dans %d min.",
            int(elapsed / 60),
            mins_left,
        )

    if should_send:
        if (ctx.dry_run or ctx.check_only) and dry_run_skip_mail:
            logger.info("[DRY-RUN] Mail %s serait envoye a %s (%d alerte(s)).", prefix, recipient, len(issues))
            return

        subject = f"{prefix} {hostname} : {len(issues)} alerte(s) securite"
        body = (
            f"Bonjour,\n\n"
            f"LIX Guardian a détecté un ou plusieurs événements nécessitant votre attention sur {hostname} :\n\n"
            f"{summary_text}\n"
            f"(Ce message ne sera pas répété avant {int(cooldown_hours)}h tant que l'état reste identique.)\n\n"
            f"-- \nLIX Guardian sur {hostname}\n"
        )
        if send_email_notification(recipient, subject, body, hostname):
            _save_alert_state(
                ctx.alert_state_file,
                {
                    "active": True,
                    "signature": signature,
                    "last_sent_ts": now,
                    "last_summary": summary_text,
                },
            )
