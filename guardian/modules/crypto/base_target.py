# -*- coding: utf-8 -*-
"""Extensible CryptoTarget base class and target registry."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Dict, List, Type

if TYPE_CHECKING:
    from guardian.context import ExecutionContext


@dataclass
class CryptoTargetResult:
    """Normalized execution/status result for a single crypto target service."""

    service: str
    status: str  # ok | updated | degraded | rolled_back | not_applicable | error
    summary: str
    details: Dict[str, object] = field(default_factory=dict)
    warnings: List[str] = field(default_factory=list)


class CryptoTarget(ABC):
    """Abstract target for crypto-agility enforcement (sshd, apache_ssl, openvpn, nginx, postfix, ...)."""

    service_name: str = "base"

    @abstractmethod
    def is_applicable(self, ctx: "ExecutionContext") -> bool:
        """Return True if this service is installed/present on the host."""

    @abstractmethod
    def inspect_status(self, ctx: "ExecutionContext") -> Dict[str, object]:
        """Return live capability & version info for --crypto-status without modifying anything."""

    @abstractmethod
    def apply(self, ctx: "ExecutionContext") -> CryptoTargetResult:
        """Compute capability-safe crypto policy, validate, and atomically apply via ConfigTransaction."""


_TARGET_REGISTRY: List[Type[CryptoTarget]] = []


def register_crypto_target(cls: Type[CryptoTarget]) -> Type[CryptoTarget]:
    """Decorator registering a CryptoTarget implementation."""
    if cls not in _TARGET_REGISTRY:
        _TARGET_REGISTRY.append(cls)
    return cls


def get_registered_targets() -> List[CryptoTarget]:
    """Instantiate all registered CryptoTarget implementations."""
    return [cls() for cls in _TARGET_REGISTRY]
