# -*- coding: utf-8 -*-
"""Apache / httpd protection module: CVE audit (backport-aware), security updates, and hardening."""

from __future__ import annotations

import json
import logging
import math
import re
import ssl
import urllib.request
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Tuple

from guardian import __version__
from guardian.context import AlertItem
from guardian.modules.base import GuardianModule, ModuleResult

if TYPE_CHECKING:
    from guardian.context import ExecutionContext

logger = logging.getLogger("guardian.modules.apache")

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}
IGNORED_URGENCIES = {"unimportant", "low", "negligible", "end-of-life", "not-affected"}


@dataclass
class ApacheVulnerability:
    """Normalized CVE / distribution advisory entry for Apache/httpd."""

    vuln_id: str
    aliases: List[str]
    severity: str
    fixed_versions: List[str]
    summary: str


def _round_up_1(val: float) -> float:
    return math.ceil(val * 10.0) / 10.0


def cvss3_base_score(vector: str) -> Optional[float]:
    """Compute CVSS v3.0/v3.1 Base Score from vector string."""
    if not vector or not vector.startswith("CVSS:3."):
        return None
    metrics: Dict[str, str] = {}
    for part in vector.split("/")[1:]:
        if ":" in part:
            k, v = part.split(":", 1)
            metrics[k] = v

    av_map = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
    ac_map = {"L": 0.77, "H": 0.44}
    ui_map = {"N": 0.85, "R": 0.62}
    cia_map = {"H": 0.56, "L": 0.22, "N": 0.0}
    scope = metrics.get("S", "U")
    pr_u = {"N": 0.85, "L": 0.62, "H": 0.27}
    pr_c = {"N": 0.85, "L": 0.68, "H": 0.50}

    try:
        av = av_map[metrics["AV"]]
        ac = ac_map[metrics["AC"]]
        pr = (pr_c if scope == "C" else pr_u)[metrics["PR"]]
        ui = ui_map[metrics["UI"]]
        c = cia_map[metrics["C"]]
        i = cia_map[metrics["I"]]
        a = cia_map[metrics["A"]]
    except KeyError:
        return None

    iss = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))
    if iss <= 0.0:
        return 0.0
    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    if impact <= 0.0:
        return 0.0
    exploitability = 8.22 * av * ac * pr * ui
    raw = (impact + exploitability) if scope == "U" else 1.08 * (impact + exploitability)
    return _round_up_1(min(raw, 10.0))


def score_to_severity(score: Optional[float], text_label: str = "") -> str:
    """Map numeric CVSS score or text label to low/medium/high/critical, prioritizing numeric score."""
    score_sev: Optional[str] = None
    if score is not None:
        if score >= 9.0:
            score_sev = "critical"
        elif score >= 7.0:
            score_sev = "high"
        elif score >= 4.0:
            score_sev = "medium"
        else:
            score_sev = "low"

    lbl = text_label.strip().lower()
    label_sev: Optional[str] = None
    if lbl in ("critical",):
        label_sev = "critical"
    elif lbl in ("high", "important"):
        label_sev = "high"
    elif lbl in ("medium", "moderate"):
        label_sev = "medium"
    elif lbl in ("low", "unimportant", "negligible"):
        label_sev = "low"

    if score_sev and label_sev:
        return score_sev if SEVERITY_ORDER[score_sev] >= SEVERITY_ORDER[label_sev] else label_sev
    return score_sev or label_sev or "medium"


def _extract_vuln_severity(vuln: Dict[str, Any], aff_urgency: str) -> str:
    best_score: Optional[float] = None
    best_label = aff_urgency

    for sev in vuln.get("severity") or []:
        if not isinstance(sev, dict):
            continue
        score_val = str(sev.get("score", ""))
        if score_val.startswith("CVSS:3."):
            sc = cvss3_base_score(score_val)
            if sc is not None and (best_score is None or sc > best_score):
                best_score = sc
        else:
            mapped = score_to_severity(None, score_val)
            if SEVERITY_ORDER.get(mapped, 0) > SEVERITY_ORDER.get(best_label, 0):
                best_label = mapped

    db_spec = vuln.get("database_specific") or {}
    if isinstance(db_spec, dict) and db_spec.get("severity"):
        mapped = score_to_severity(None, str(db_spec["severity"]))
        if SEVERITY_ORDER.get(mapped, 0) > SEVERITY_ORDER.get(best_label, 0):
            best_label = mapped

    return score_to_severity(best_score, best_label)


def parse_osv_apache_vulns(
    osv_data: Dict[str, Any],
    ecosystem: Optional[str],
    pkg_name: str,
    os_adapter=None,
) -> List[ApacheVulnerability]:
    """Filter OSV results to eliminate distro backport false positives."""
    results: List[ApacheVulnerability] = []
    seen_ids = set()

    for vuln in osv_data.get("vulns") or []:
        vuln_id = str(vuln.get("id", "CVE"))
        if vuln_id in seen_ids:
            continue
        aliases = [str(a) for a in (vuln.get("aliases") or [])]

        matched_urgency = ""
        fixed_versions: List[str] = []
        matched_ecosystem = False

        for aff in vuln.get("affected") or []:
            pkg = aff.get("package") or {}
            aff_eco = str(pkg.get("ecosystem", ""))
            if ecosystem and not aff_eco.startswith(ecosystem):
                continue
            matched_ecosystem = True
            eco_spec = aff.get("ecosystem_specific") or {}
            urg = str(eco_spec.get("urgency") or eco_spec.get("severity") or "").strip().lower()
            if urg in IGNORED_URGENCIES:
                matched_urgency = urg
                continue

            for rng in aff.get("ranges") or []:
                for ev in rng.get("events") or []:
                    if "fixed" in ev and ev["fixed"] not in fixed_versions:
                        fixed_versions.append(str(ev["fixed"]))

            if urg and not matched_urgency:
                matched_urgency = urg

        if ecosystem and not matched_ecosystem:
            continue
        if matched_urgency in IGNORED_URGENCIES and not fixed_versions:
            continue

        severity = _extract_vuln_severity(vuln, matched_urgency)

        # Skip unfixed items still awaiting triage unless severe.
        if not fixed_versions and matched_urgency == "not yet assigned" and SEVERITY_ORDER.get(severity, 0) < 3:
            continue

        # Cross-check local package changelog for CVE IDs (backports).
        cve_candidates = [c for c in [vuln_id, *aliases] if c.upper().startswith("CVE-")]
        if os_adapter is not None and cve_candidates:
            if any(os_adapter.is_cve_patched_locally(pkg_name, cve) for cve in cve_candidates):
                continue

        seen_ids.add(vuln_id)
        summary = str(vuln.get("summary") or vuln.get("details") or "").strip().splitlines()[0][:180] if (vuln.get("summary") or vuln.get("details")) else ""
        results.append(
            ApacheVulnerability(
                vuln_id=vuln_id,
                aliases=aliases,
                severity=severity,
                fixed_versions=fixed_versions,
                summary=summary,
            )
        )

    return results


def query_osv_apache(
    ctx: "ExecutionContext",
    pkg_name: str,
    version_str: str,
    ecosystem: Optional[str],
) -> Tuple[List[ApacheVulnerability], Optional[str]]:
    """Query api.osv.dev for Apache/httpd with resilient state.json caching."""
    state = ctx.load_state()
    osv_apache = state.setdefault("osv_apache", {})
    cache = osv_apache.setdefault("cache", {})
    cache_key = f"{ecosystem or 'upstream'}:{pkg_name}:{version_str}"

    payload_pkg: Dict[str, str] = {"name": pkg_name}
    if ecosystem:
        payload_pkg["ecosystem"] = ecosystem
    else:
        payload_pkg["ecosystem"] = "Apache"

    payload = json.dumps({"version": version_str, "package": payload_pkg}).encode("utf-8")
    ssl_ctx = ssl.create_default_context()

    try:
        req = urllib.request.Request(
            "https://api.osv.dev/v1/query",
            data=payload,
            headers={
                "Content-Type": "application/json",
                "User-Agent": f"LIX-Guardian/{__version__}",
            },
        )
        with urllib.request.urlopen(req, timeout=8, context=ssl_ctx) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="ignore"))

        vulns = parse_osv_apache_vulns(data, ecosystem, pkg_name, os_adapter=ctx.os_adapter)
        osv_apache["failures"] = 0
        cache[cache_key] = [
            {
                "vuln_id": v.vuln_id,
                "aliases": v.aliases,
                "severity": v.severity,
                "fixed_versions": v.fixed_versions,
                "summary": v.summary,
            }
            for v in vulns
        ]
        ctx.save_state(state)
        return vulns, None

    except Exception as exc:
        failures = int(osv_apache.get("failures", 0)) + 1
        osv_apache["failures"] = failures
        ctx.save_state(state)

        cached_list = [
            ApacheVulnerability(
                vuln_id=item["vuln_id"],
                aliases=item.get("aliases", []),
                severity=item.get("severity", "medium"),
                fixed_versions=item.get("fixed_versions", []),
                summary=item.get("summary", ""),
            )
            for item in cache.get(cache_key, [])
        ]
        if failures <= ctx.config.php.max_api_failures:
            warn = f"api.osv.dev (Apache) injoignable ({exc}) — echec {failures}/{ctx.config.php.max_api_failures} tolere."
            logger.warning(warn)
            ctx.warnings.append(warn)
            return cached_list, None

        err = f"api.osv.dev (Apache) injoignable depuis {failures} executions ({exc})."
        logger.warning(err)
        ctx.warnings.append(err)
        return cached_list, err


def build_apache_hardening_conf(cfg) -> str:
    """Build Apache baseline security hardening drop-in content."""
    lines = [
        "# Fichier genere automatiquement par LIX Guardian - NE PAS MODIFIER MANUELLEMENT",
        "",
    ]
    if cfg.hide_server_tokens:
        lines.extend(["ServerTokens Prod", "ServerSignature Off", ""])
    if cfg.disable_trace:
        lines.extend(["TraceEnable Off", ""])
    if cfg.security_headers:
        lines.extend(
            [
                "<IfModule mod_headers.c>",
                "  Header always unset X-Powered-By",
                '  Header always setifempty X-Content-Type-Options "nosniff"',
                '  Header always setifempty X-Frame-Options "SAMEORIGIN"',
                '  Header always setifempty Referrer-Policy "strict-origin-when-cross-origin"',
                "</IfModule>",
                "",
            ]
        )
    if cfg.protect_sensitive_files and cfg.sensitive_files_regex:
        lines.extend(
            [
                '<Location "/">',
                f'  <If "%{{REQUEST_URI}} =~ m#{cfg.sensitive_files_regex}#i">',
                "    Require all denied",
                "  </If>",
                "</Location>",
                "",
            ]
        )
    return "\n".join(lines)


class ApacheSecurityModule(GuardianModule):
    """Audits Apache/httpd CVEs, optionally applies security updates, and enforces baseline hardening."""

    name = "apache"

    def is_enabled(self, ctx: "ExecutionContext") -> bool:
        return ctx.config.apache.enabled and ("apache" in ctx.config.host.roles)

    def run(self, ctx: "ExecutionContext") -> ModuleResult:
        adapter = ctx.os_adapter
        if not adapter.is_apache_installed():
            logger.info("Apache/httpd non installe sur cette machine — module apache ignore.")
            return ModuleResult(name=self.name, status="skipped", summary="Apache non installe")

        cfg = ctx.config.apache
        pkg_info = adapter.get_installed_package_version(adapter.apache_package_names)
        bin_ver = adapter.get_apache_binary_version()
        pkg_name = pkg_info[0] if pkg_info else adapter.apache_package_names[0]
        pkg_ver = pkg_info[1] if pkg_info else (bin_ver or "unknown")
        ecosystem = adapter.get_osv_ecosystem() if pkg_info else None

        logger.info(
            "Audit Apache/httpd : paquet=%s (%s), binaire=%s, ecosystem=%s",
            pkg_name,
            pkg_ver,
            bin_ver or "inconnu",
            ecosystem or "upstream",
        )

        # 1. Baseline Apache hardening via ConfigTransaction.
        hardening_conf = adapter.apache_conf_dropin_dir / "guardian-apache-hardening.conf"
        tx = ctx.new_transaction(
            service_name="apache-hardening",
            validate_fn=adapter.validate_apache_config,
            reload_fn=lambda: adapter.reload_service(adapter.apache_service_name),
        )
        if cfg.hardening_enabled:
            if cfg.security_headers:
                adapter.enable_apache_modules(["headers"])
            content = build_apache_hardening_conf(cfg)
            changed = tx.stage_write(hardening_conf, content, mode=0o644)
            if changed:
                tx.stage_hook(
                    lambda p=hardening_conf: adapter.enable_apache_conf(p),
                    lambda p=hardening_conf: adapter.disable_apache_conf(p),
                    f"enable {hardening_conf.name}",
                )
        else:
            if hardening_conf.exists():
                tx.stage_hook(
                    lambda p=hardening_conf: adapter.disable_apache_conf(p),
                    lambda p=hardening_conf: adapter.enable_apache_conf(p),
                    f"disable {hardening_conf.name}",
                )
                tx.stage_delete(hardening_conf)

        outcome = tx.commit()
        ctx.record_transaction(outcome)

        # 2. CVE audit & optional security update.
        vulns, osv_err = query_osv_apache(ctx, pkg_name, pkg_ver, ecosystem)
        min_sev_rank = SEVERITY_ORDER.get(cfg.min_alert_severity.lower(), 3)
        actionable_fixable = [v for v in vulns if v.fixed_versions]
        candidate_update = (
            adapter.check_available_security_update(pkg_name)
            if adapter.capabilities.package_management
            else None
        )

        updated_pkg = False
        if (actionable_fixable or candidate_update) and cfg.auto_security_update and adapter.capabilities.package_management:
            if ctx.dry_run or ctx.check_only:
                logger.info(
                    "[DRY-RUN] Mise a jour de securite Apache prevue pour %s (candidat: %s, CVEs avec fix: %d).",
                    pkg_name,
                    candidate_update or "auto",
                    len(actionable_fixable),
                )
                ctx.add_finding(
                    self.name,
                    "drift",
                    f"Mise a jour de securite Apache disponible pour {pkg_name} ({pkg_ver})",
                )
            else:
                logger.info("Application de la mise a jour de securite Apache (%s)...", pkg_name)
                up_ok, up_diag = adapter.upgrade_packages([pkg_name], security_only=True)
                if up_ok:
                    val_ok, val_diag = adapter.validate_apache_config()
                    if val_ok:
                        adapter.reload_service(adapter.apache_service_name)
                        new_pkg_info = adapter.get_installed_package_version(adapter.apache_package_names)
                        if new_pkg_info and new_pkg_info[1] != pkg_ver:
                            pkg_ver = new_pkg_info[1]
                            updated_pkg = True
                            vulns, osv_err = query_osv_apache(ctx, pkg_name, pkg_ver, ecosystem)
                    else:
                        logger.error("apachectl -t echoue apres upgrade Apache : %s", val_diag)
                        ctx.add_alert(
                            AlertItem(
                                issue_type="APACHE_CONFIG_ERROR",
                                target=pkg_name,
                                severity="critical",
                                summary="Validation Apache echouee apres mise a jour du paquet",
                                installed=pkg_ver,
                                reasons=[val_diag],
                            )
                        )
                else:
                    logger.warning("Echec mise a jour Apache %s : %s", pkg_name, up_diag)

        severe_vulns = [
            v for v in vulns if SEVERITY_ORDER.get(v.severity, 2) >= min_sev_rank
        ]

        if severe_vulns and cfg.alert_on_unpatched_cve:
            reasons = [
                f"{v.vuln_id} [{v.severity.upper()}]"
                + (f" (fix: {', '.join(v.fixed_versions[:2])})" if v.fixed_versions else " (aucun fix publie)")
                + (f" - {v.summary}" if v.summary else "")
                for v in severe_vulns[:10]
            ]
            if len(severe_vulns) > 10:
                reasons.append(f"... et {len(severe_vulns) - 10} autre(s) vulnerabilite(s).")
            ctx.add_alert(
                AlertItem(
                    issue_type="APACHE_CVE",
                    target=f"{pkg_name} ({pkg_ver})",
                    severity="critical" if any(v.severity == "critical" for v in severe_vulns) else "high",
                    summary=f"{len(severe_vulns)} vulnerabilite(s) Apache/httpd >= {cfg.min_alert_severity}",
                    installed=pkg_ver,
                    required=", ".join(sorted({fv for v in severe_vulns for fv in v.fixed_versions})[:3]) or "Correctif distro en attente",
                    reasons=reasons,
                )
            )
            ctx.add_finding(
                self.name,
                "vulnerable",
                f"Apache {pkg_ver}: {len(severe_vulns)} CVE >= {cfg.min_alert_severity}",
                {"vulns": [v.vuln_id for v in severe_vulns]},
            )
            return ModuleResult(
                name=self.name,
                status="vulnerable",
                summary=f"{pkg_name} {pkg_ver}: {len(severe_vulns)} CVE non corrigee(s)",
                details={"package": pkg_name, "version": pkg_ver, "vulns": [v.vuln_id for v in severe_vulns]},
            )

        status = "updated" if updated_pkg else ("warning" if osv_err else "ok")
        summary = f"{pkg_name} {pkg_ver} conforme et durci"
        ctx.add_finding(self.name, "ok", summary, {"package": pkg_name, "version": pkg_ver})
        return ModuleResult(
            name=self.name,
            status=status,
            summary=summary,
            details={"package": pkg_name, "version": pkg_ver, "hardening_changed": outcome.changed},
        )
