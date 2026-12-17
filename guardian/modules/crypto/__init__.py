# -*- coding: utf-8 -*-
"""Crypto-agility orchestrator module."""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any, Dict, List

from guardian.modules.base import GuardianModule, ModuleResult
from guardian.modules.crypto.base_target import CryptoTarget, CryptoTargetResult, get_registered_targets

# Import concrete targets so they register automatically via @register_crypto_target.
from guardian.modules.crypto import apache_ssl_target as _apache_ssl_target  # noqa: F401
from guardian.modules.crypto import openvpn_target as _openvpn_target  # noqa: F401
from guardian.modules.crypto import sshd_target as _sshd_target  # noqa: F401

if TYPE_CHECKING:
    from guardian.context import ExecutionContext

logger = logging.getLogger("guardian.modules.crypto")


def _select_targets(ctx: "ExecutionContext") -> List[CryptoTarget]:
    configured = [s.lower() for s in ctx.config.crypto.services]
    all_targets = get_registered_targets()
    if not configured or "auto" in configured:
        return [t for t in all_targets if t.is_applicable(ctx)]
    return [t for t in all_targets if t.service_name in configured]


def collect_crypto_status(ctx: "ExecutionContext") -> Dict[str, Any]:
    """Collect live crypto capability status across all registered targets."""
    report: Dict[str, Any] = {
        "os": ctx.os_adapter.info.pretty_name,
        "profile": ctx.config.crypto.profile,
        "targets": {},
    }
    for target in get_registered_targets():
        report["targets"][target.service_name] = target.inspect_status(ctx)
    return report


class CryptoAgilityModule(GuardianModule):
    """Applies centralized cryptographic agility policies across SSH, Apache mod_ssl, OpenVPN, etc."""

    name = "crypto"

    def is_enabled(self, ctx: "ExecutionContext") -> bool:
        return ctx.config.crypto.enabled and ("crypto" in ctx.config.host.roles)

    def run(self, ctx: "ExecutionContext") -> ModuleResult:
        targets = _select_targets(ctx)
        if not targets:
            return ModuleResult(name=self.name, status="skipped", summary="Aucune cible crypto applicable")

        results: List[CryptoTargetResult] = []
        for target in targets:
            res = target.apply(ctx)
            results.append(res)
            logger.info("[crypto.%s] %s : %s", res.service, res.status.upper(), res.summary)

        statuses = {r.status for r in results}
        if "rolled_back" in statuses or "error" in statuses:
            overall = "error"
            finding_status = "error"
        elif "degraded" in statuses:
            overall = "warning"
            finding_status = "non_compliant" if ctx.config.crypto.profile == "pqc_strict" else "warning"
        elif "updated" in statuses:
            overall = "updated"
            finding_status = "ok"
        else:
            overall = "ok"
            finding_status = "ok"

        summary = "; ".join(f"{r.service}={r.status}" for r in results)
        ctx.add_finding(
            self.name,
            finding_status,
            f"Crypto-agilite ({ctx.config.crypto.profile}): {summary}",
            {"targets": {r.service: {"status": r.status, "summary": r.summary, "details": r.details} for r in results}},
        )
        return ModuleResult(
            name=self.name,
            status=overall,
            summary=summary,
            details={"targets": {r.service: r.details for r in results}},
        )
