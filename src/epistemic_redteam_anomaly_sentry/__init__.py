"""Epistemic Hygiene & Adversarial Security 5-Module Suite."""

from epistemic_redteam_anomaly_sentry.engine import (
    ENGINE_VERSION,
    compile_redteam_matrix,
    compute_canonical_receipt,
    evaluate_anomaly_ledger,
    evaluate_epistemic_geiger,
    scan_sleeping_agent_ast,
    score_morgenstern_minimax,
    verify_canonical_receipt,
)
from epistemic_redteam_anomaly_sentry.license_guard import (
    LicenseError,
    LicenseStatus,
    check_license,
    require_license,
)
from epistemic_redteam_anomaly_sentry.models import (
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
