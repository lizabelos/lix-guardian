# -*- coding: utf-8 -*-
"""Base module contract for Guardian protection modules."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Dict

if TYPE_CHECKING:
    from guardian.context import ExecutionContext


@dataclass
class ModuleResult:
    """Normalized execution summary returned by each Guardian module."""

    name: str
    status: str  # ok | updated | warning | vulnerable | non_compliant | error | skipped
    summary: str
    details: Dict[str, Any] = field(default_factory=dict)


class GuardianModule(ABC):
    """Abstract base class for pluggable Guardian security modules."""

    name: str = "base"

    @abstractmethod
    def is_enabled(self, ctx: "ExecutionContext") -> bool:
        """Return True if this module should run under the current host roles and config."""

    @abstractmethod
    def run(self, ctx: "ExecutionContext") -> ModuleResult:
        """Execute audit/remediation/hardening logic and return a ModuleResult."""
