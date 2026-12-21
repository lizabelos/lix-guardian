# -*- coding: utf-8 -*-
"""Shared execution context passed to all Guardian modules."""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Set

from guardian.transaction import ConfigTransaction, TransactionOutcome, atomic_write_text

if TYPE_CHECKING:
    from guardian.config.schema import GuardianConfig
    from guardian.os_abstraction.base import OSAdapter
    from guardian.runner import CommandRunner

logger = logging.getLogger("guardian.context")


@dataclass
class AlertItem:
    """Normalized alert entry for deduplicated notification delivery."""

    issue_type: str
    target: str
    severity: str
    summary: str
    installed: str = ""
    required: str = ""
    reasons: List[str] = field(default_factory=list)


@dataclass
class ExecutionContext:
    """Central runtime state for a Guardian run."""

    config: "GuardianConfig"
    os_adapter: "OSAdapter"
    runner: "CommandRunner"
    config_dir: Path
    state_dir: Path
    dry_run: bool = False
    check_only: bool = False
    force_test_maintenance: bool = False
    force_refresh_static: bool = False

    alerts: List[AlertItem] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    findings: List[Dict[str, Any]] = field(default_factory=list)
    transactions: List[TransactionOutcome] = field(default_factory=list)
    blocked_proxy_hosts: Set[str] = field(default_factory=set)
    local_hostnames: Set[str] = field(default_factory=set)
    osv_failed_runs: int = 0
    drift_detected: bool = False
    non_compliant: bool = False

    @property
    def state_file(self) -> Path:
        return self.state_dir / "state.json"

    @property
    def alert_state_file(self) -> Path:
        return self.state_dir / "alert_state.json"

    @property
    def backup_dir(self) -> Path:
        return self.state_dir / "backups"

    @property
    def cache_dir(self) -> Path:
        return self.state_dir / "cache"

    @property
    def staging_dir(self) -> Path:
        return self.state_dir / "staging"

    def load_state(self) -> Dict[str, Any]:
        default = {"php_net": {}, "osv": {}, "osv_apache": {}}
        try:
            if self.state_file.exists():
                data = json.loads(self.state_file.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    for key, val in default.items():
                        data.setdefault(key, dict(val) if isinstance(val, dict) else val)
                    return data
        except Exception as exc:
            logger.warning("Impossible de lire %s : %s", self.state_file, exc)
        return default

    def save_state(self, state: Dict[str, Any]) -> None:
        if self.dry_run or self.check_only:
            return
        try:
            atomic_write_text(
                self.state_file,
                json.dumps(state, indent=2, ensure_ascii=False) + "\n",
                mode=0o644,
            )
        except Exception as exc:
            logger.warning("Impossible d'ecrire %s : %s", self.state_file, exc)

    def new_transaction(
        self,
        service_name: str,
        validate_fn=None,
        reload_fn=None,
    ) -> ConfigTransaction:
        return ConfigTransaction(
            service_name=service_name,
            validate_fn=validate_fn,
            reload_fn=reload_fn,
            backup_root=self.backup_dir,
            dry_run=(self.dry_run or self.check_only),
        )

    def record_transaction(self, outcome: TransactionOutcome) -> None:
        self.transactions.append(outcome)
        if outcome.changed and (self.dry_run or self.check_only):
            self.drift_detected = True
        if outcome.rolled_back:
            self.non_compliant = True
            self.add_alert(
                AlertItem(
                    issue_type="ROLLBACK_TRIGGERED",
                    target=outcome.service_name,
                    severity="critical",
                    summary=f"Rollback automatique declenche pour {outcome.service_name}",
                    reasons=[outcome.error or "Validation ou reload echoue"],
                )
            )

    def add_alert(self, item: AlertItem) -> None:
        self.alerts.append(item)
        if item.severity in ("high", "critical"):
            self.non_compliant = True

    def add_finding(
        self,
        module: str,
        status: str,
        message: str,
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        self.findings.append(
            {
                "module": module,
                "status": status,
                "message": message,
                "details": details or {},
            }
        )
        if status in ("non_compliant", "vulnerable", "error"):
            self.non_compliant = True
        elif status == "drift":
            self.drift_detected = True
