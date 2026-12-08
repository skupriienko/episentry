"""Epistemic Hygiene & Adversarial Security 5-Module Suite."""

from episentry.engine import (
    ENGINE_VERSION,
    compile_redteam_matrix,
    compute_canonical_receipt,
    evaluate_anomaly_ledger,
    evaluate_epistemic_geiger,
    scan_sleeping_agent_ast,
    score_morgenstern_minimax,
    verify_canonical_receipt,
)
from episentry.license_guard import (
    LicenseError,
    LicenseStatus,
    check_license,
    require_license,
)
from episentry.models import (
    AbuseCase,
    AnomalyKind,
    AnomalyLedgerReport,
    AnomalyRecord,
    ClaimEvidence,
    GeigerReport,
    MorgensternReport,
    Severity,
    SleepingAgentFinding,
    SourceTier,
)

__all__ = [
    "ENGINE_VERSION",
    "AbuseCase",
    "AnomalyKind",
    "AnomalyLedgerReport",
    "AnomalyRecord",
    "ClaimEvidence",
    "GeigerReport",
    "LicenseError",
    "LicenseStatus",
    "MorgensternReport",
    "Severity",
    "SleepingAgentFinding",
    "SourceTier",
    "check_license",
    "compile_redteam_matrix",
    "compute_canonical_receipt",
    "evaluate_anomaly_ledger",
    "evaluate_epistemic_geiger",
    "require_license",
    "scan_sleeping_agent_ast",
    "score_morgenstern_minimax",
    "verify_canonical_receipt",
]

__version__ = "0.1.1"
