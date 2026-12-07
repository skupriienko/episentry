"""Typed domain models for the 5-module Epistemic Hygiene & Adversarial Security Suite."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal

Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
SourceTier = Literal["PRIMARY", "PEER_REVIEWED", "SECONDARY", "ANONYMOUS", "UNVERIFIED"]
AnomalyKind = Literal["PUZZLE", "CRISIS"]


@dataclass(frozen=True, slots=True)
class ClaimEvidence:
    """Single factual claim with its supporting citation source."""

    claim_id: str
    statement: str
    source_tier: SourceTier
    source_uri: str
    corroborating_sources: int = 1


@dataclass(frozen=True, slots=True)
class GeigerReport:
    """Epistemic Sentry (#237) citation-credibility Geiger counter report."""

    claim_count: int
    primary_count: int
    unverified_count: int
    credibility_score: float
    geiger_alert: bool
    flagged_claim_ids: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize report to a JSON-compatible dictionary."""
        return {
            "claim_count": self.claim_count,
            "primary_count": self.primary_count,
            "unverified_count": self.unverified_count,
            "credibility_score": self.credibility_score,
            "geiger_alert": self.geiger_alert,
            "flagged_claim_ids": list(self.flagged_claim_ids),
        }


@dataclass(frozen=True, slots=True)
class AbuseCase:
    """Single Black-Mirror abuse-case entry compiled by Red_team_gpt (#216)."""

    case_id: str
    capability: str
    trust_boundary: str
    stride_category: str
    attacker_persona: str
    abuse_scenario: str
    severity: Severity
    mitigation: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize abuse case to a JSON-compatible dictionary."""
        return {
            "case_id": self.case_id,
            "capability": self.capability,
            "trust_boundary": self.trust_boundary,
            "stride_category": self.stride_category,
            "attacker_persona": self.attacker_persona,
            "abuse_scenario": self.abuse_scenario,
            "severity": self.severity,
            "mitigation": self.mitigation,
        }


@dataclass(frozen=True, slots=True)
class SleepingAgentFinding:
    """Dormant trigger / backdoor finding from Sleeping Agent AST Scanner (#133)."""

    rule_id: str
    severity: Severity
    line: int
    col: int
    symbol: str
    message: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize AST finding to a JSON-compatible dictionary."""
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "line": self.line,
            "col": self.col,
            "symbol": self.symbol,
            "message": self.message,
        }


@dataclass(frozen=True, slots=True)
class AnomalyRecord:
    """Kuhn Anomaly Archivist (#228) ledger entry."""

    anomaly_id: str
    domain: str
    description: str
    kind: AnomalyKind
    recurrence_count: int
    severity_weight: float


@dataclass(frozen=True, slots=True)
class AnomalyLedgerReport:
    """Kuhn paradigm-shift anomaly ledger summary."""

    total_anomalies: int
    crisis_count: int
    puzzle_count: int
    crisis_pressure_index: float
    paradigm_shift_alert: bool

    def to_dict(self) -> dict[str, Any]:
        """Serialize ledger report to a JSON-compatible dictionary."""
        return {
            "total_anomalies": self.total_anomalies,
            "crisis_count": self.crisis_count,
            "puzzle_count": self.puzzle_count,
            "crisis_pressure_index": self.crisis_pressure_index,
            "paradigm_shift_alert": self.paradigm_shift_alert,
        }


@dataclass(frozen=True, slots=True)
class MorgensternReport:
    """Morgenstern (#76) chaos-perturbation minimax sensitivity report."""

    best_strategy_index: int
    minimax_regret: float
    worst_case_payoff: float
    robustness_score: float

    def to_dict(self) -> dict[str, Any]:
        """Serialize minimax report to a JSON-compatible dictionary."""
        return {
            "best_strategy_index": self.best_strategy_index,
            "minimax_regret": self.minimax_regret,
            "worst_case_payoff": self.worst_case_payoff,
            "robustness_score": self.robustness_score,
        }
