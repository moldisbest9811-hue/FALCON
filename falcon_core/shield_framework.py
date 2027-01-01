"""Shared lifecycle and execution contract for all 30 FALCON shields."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol

from .shields import SHIELDS, Shield, ShieldStatus


@dataclass(frozen=True)
class ShieldFinding:
    shield_number: int
    severity: str
    code: str
    summary: str
    details: dict[str, Any] = field(default_factory=dict)


@dataclass
class ShieldContext:
    """Per-run inputs supplied by trusted local collectors."""
    data: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ShieldRunResult:
    shield: Shield
    execution_status: str
    findings: tuple[ShieldFinding, ...] = ()
    message: str = ""


class ShieldModule(Protocol):
    shield: Shield

    def run(self, context: ShieldContext) -> ShieldRunResult:
        """Evaluate supplied evidence; implementations must not take actions."""


class PlannedShield:
    """Honest placeholder: registered, but no detection logic is implemented."""

    def __init__(self, shield: Shield) -> None:
        self.shield = shield

    def run(self, context: ShieldContext) -> ShieldRunResult:
        return ShieldRunResult(
            shield=self.shield,
            execution_status="not_implemented",
            message="This shield is registered but has no operational collector yet.",
        )


class ShieldManager:
    """Owns the stable 30-shield registry and dispatches shield modules."""

    def __init__(self, modules: list[ShieldModule]) -> None:
        self._modules = {module.shield.number: module for module in modules}
        expected = {shield.number for shield in SHIELDS}
        if set(self._modules) != expected:
            missing = sorted(expected - set(self._modules))
            extra = sorted(set(self._modules) - expected)
            raise ValueError(f"Shield module registry mismatch; missing={missing}, extra={extra}")

    @property
    def count(self) -> int:
        return len(self._modules)

    def get(self, number: int) -> ShieldModule:
        try:
            return self._modules[number]
        except KeyError as exc:
            raise KeyError(f"Unknown FALCON shield number: {number}") from exc

    def run(self, number: int, context: ShieldContext | None = None) -> ShieldRunResult:
        return self.get(number).run(context or ShieldContext())

    def inventory(self) -> tuple[tuple[Shield, str], ...]:
        rows = []
        for shield in SHIELDS:
            module = self._modules[shield.number]
            operational = not isinstance(module, PlannedShield)
            rows.append((shield, "operational" if operational else "not_implemented"))
        return tuple(rows)
