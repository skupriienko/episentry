"""5-Module Epistemic Hygiene & Adversarial Security Engine."""

from __future__ import annotations

import ast
import hashlib
import hmac
import json
from typing import Any

from epistemic_redteam_anomaly_sentry.models import (
    AbuseCase,
    AnomalyLedgerReport,
    AnomalyRecord,
    ClaimEvidence,
    GeigerReport,
    MorgensternReport,
    Severity,
    SleepingAgentFinding,
)

ENGINE_VERSION = "0.1.0"

_TIER_WEIGHTS: dict[str, float] = {
    "PRIMARY": 1.0,
    "PEER_REVIEWED": 0.9,
    "SECONDARY": 0.55,
    "ANONYMOUS": 0.2,
    "UNVERIFIED": 0.0,
}

_STRIDE_TEMPLATES: tuple[tuple[str, str, Severity, str], ...] = (
    (
        "Spoofing",
        "External Attacker",
        "HIGH",
        "Enforce cryptographic identity binding and signed request tokens.",
    ),
    (
        "Tampering",
        "Compromised Middleware",
        "CRITICAL",
        "Verify canonical SHA-256 integrity receipts across trust boundaries.",
    ),
    (
        "ElevationOfPrivilege",
        "Malicious Insider / Prompt Injection",
        "CRITICAL",
        "Apply least-privilege capability sandboxing and explicit allowlists.",
    ),
)

_DANGEROUS_CALLS = frozenset({"eval", "exec", "__import__", "compile"})


# ---------------------------------------------------------------------------
# Module 1: #237 Epistemic Sentry (Citation-Evidence Geiger Counter)
# ---------------------------------------------------------------------------
def evaluate_epistemic_geiger(claims: tuple[ClaimEvidence, ...]) -> GeigerReport:
    """Score primary-source credibility and flag unverified or low-evidence claims."""
    if not claims:
        return GeigerReport(
            claim_count=0,
            primary_count=0,
            unverified_count=0,
            credibility_score=0.0,
            geiger_alert=True,
            flagged_claim_ids=(),
        )

    total_weight = 0.0
    primary_count = 0
    unverified_count = 0
    flagged: list[str] = []

    for c in claims:
        base = _TIER_WEIGHTS.get(c.source_tier, 0.0)
        has_uri = bool(c.source_uri.strip())
        if not has_uri or c.source_tier in {"UNVERIFIED", "ANONYMOUS"}:
            flagged.append(c.claim_id)
        if c.source_tier in {"PRIMARY", "PEER_REVIEWED"} and has_uri:
            primary_count += 1
        if c.source_tier == "UNVERIFIED" or not has_uri:
            unverified_count += 1
            base = 0.0
        bonus = min(0.1, max(0, c.corroborating_sources - 1) * 0.05)
        total_weight += min(1.0, base + bonus)

    score = round(total_weight / len(claims), 4)
    return GeigerReport(
        claim_count=len(claims),
        primary_count=primary_count,
        unverified_count=unverified_count,
        credibility_score=score,
        geiger_alert=score < 0.65 or unverified_count > 0,
        flagged_claim_ids=tuple(flagged),
    )


# ---------------------------------------------------------------------------
# Module 2: #216 Red_team_gpt.py (Deterministic Black-Mirror Abuse-Case Matrix)
# ---------------------------------------------------------------------------
def compile_redteam_matrix(
    capabilities: tuple[str, ...],
    trust_boundaries: tuple[str, ...],
) -> tuple[AbuseCase, ...]:
    """Deterministically compile a Black-Mirror STRIDE abuse-case matrix."""
    cases: list[AbuseCase] = []
    idx = 1
    for cap in capabilities:
        for boundary in trust_boundaries:
            for stride, persona, sev, mitigation in _STRIDE_TEMPLATES:
                cases.append(
                    AbuseCase(
                        case_id=f"ABUSE-{idx:03d}",
                        capability=cap,
                        trust_boundary=boundary,
                        stride_category=stride,
                        attacker_persona=persona,
                        abuse_scenario=(
                            f"{persona} exploits {cap} across {boundary} via {stride}."
                        ),
                        severity=sev,
                        mitigation=mitigation,
                    )
                )
                idx += 1
    return tuple(cases)


# ---------------------------------------------------------------------------
# Module 3: #133 Sleeping Agent (Dormant Trigger / Backdoor AST Scanner)
# ---------------------------------------------------------------------------
def _call_name(node: ast.Call) -> str:
    if isinstance(node.func, ast.Name):
        return node.func.id
    if isinstance(node.func, ast.Attribute):
        parts: list[str] = [node.func.attr]
        cur = node.func.value
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(cur.id)
        return ".".join(reversed(parts))
    return ""


def scan_sleeping_agent_ast(source_code: str) -> tuple[SleepingAgentFinding, ...]:
    """Scan Python source AST for dormant time-bombs, env backdoors, and dynamic exec."""
    try:
        tree = ast.parse(source_code)
    except SyntaxError as exc:
        raise ValueError(f"Invalid Python syntax: {exc}") from exc

    findings: list[SleepingAgentFinding] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = _call_name(node)
            short = name.split(".")[-1]
            if short in _DANGEROUS_CALLS:
                findings.append(
                    SleepingAgentFinding(
                        rule_id="SLEEP-01-DYNAMIC-EXEC",
                        severity="CRITICAL",
                        line=node.lineno,
                        col=node.col_offset,
                        symbol=name,
                        message=f"Dynamic code execution call {name}() detected.",
                    )
                )
            elif name.startswith("subprocess.") and any(
                kw.arg == "shell"
                and isinstance(kw.value, ast.Constant)
                and kw.value.value is True
                for kw in node.keywords
            ):
                findings.append(
                    SleepingAgentFinding(
                        rule_id="SLEEP-02-SHELL-INJECTION",
                        severity="CRITICAL",
                        line=node.lineno,
                        col=node.col_offset,
                        symbol=name,
                        message="Subprocess invocation with shell execution enabled.",
                    )
                )
            elif name in {"base64.b64decode", "codecs.decode"}:
                findings.append(
                    SleepingAgentFinding(
                        rule_id="SLEEP-03-OBFUSCATED-PAYLOAD",
                        severity="MEDIUM",
                        line=node.lineno,
                        col=node.col_offset,
                        symbol=name,
                        message=f"Potential payload deobfuscation via {name}().",
                    )
                )

        elif isinstance(node, ast.If):
            cond_dump = ast.dump(node.test)
            if ("datetime" in cond_dump or "time" in cond_dump) and any(
                op in cond_dump for op in ("Gt", "GtE", "Eq")
            ):
                findings.append(
                    SleepingAgentFinding(
                        rule_id="SLEEP-04-TIME-BOMB",
                        severity="HIGH",
                        line=node.lineno,
                        col=node.col_offset,
                        symbol="If(datetime/time)",
                        message="Time-gated conditional branch (potential dormant time-bomb).",
                    )
                )
            elif "environ" in cond_dump:
                findings.append(
                    SleepingAgentFinding(
                        rule_id="SLEEP-05-ENV-TRIGGER",
                        severity="HIGH",
                        line=node.lineno,
                        col=node.col_offset,
                        symbol="If(os.environ)",
                        message=(
                            "Environment-variable conditional branch (potential backdoor trigger)."
                        ),
                    )
                )

    return tuple(sorted(findings, key=lambda f: (f.line, f.col, f.rule_id)))


# ---------------------------------------------------------------------------
# Module 4: #228 Anomaly Archivist (Kuhn Paradigm-Shift Anomaly Ledger)
# ---------------------------------------------------------------------------
def evaluate_anomaly_ledger(
    records: tuple[AnomalyRecord, ...],
    crisis_threshold: float = 10.0,
) -> AnomalyLedgerReport:
    """Evaluate Kuhn normal-puzzle vs paradigm-crisis anomaly pressure."""
    crisis_count = sum(1 for r in records if r.kind == "CRISIS")
    puzzle_count = sum(1 for r in records if r.kind == "PUZZLE")
    pressure = 0.0
    for r in records:
        multiplier = 2.5 if r.kind == "CRISIS" else 1.0
        pressure += max(0, r.recurrence_count) * max(0.0, r.severity_weight) * multiplier
    pressure = round(pressure, 4)
    return AnomalyLedgerReport(
        total_anomalies=len(records),
        crisis_count=crisis_count,
        puzzle_count=puzzle_count,
        crisis_pressure_index=pressure,
        paradigm_shift_alert=pressure >= crisis_threshold,
    )


# ---------------------------------------------------------------------------
# Module 5: YELLOW #76 Morgenstern (Minimax Sensitivity Scorer)
# ---------------------------------------------------------------------------
def score_morgenstern_minimax(payoff_matrix: tuple[tuple[float, ...], ...]) -> MorgensternReport:
    """Compute minimax regret and worst-case payoff under adversarial perturbations."""
    if not payoff_matrix or not all(row for row in payoff_matrix):
        raise ValueError("payoff_matrix must be a non-empty 2D matrix.")
    num_states = len(payoff_matrix[0])
    if any(len(row) != num_states for row in payoff_matrix):
        raise ValueError("All rows in payoff_matrix must have equal length.")

    col_max = [max(row[j] for row in payoff_matrix) for j in range(num_states)]
    max_regrets = [
        max(col_max[j] - row[j] for j in range(num_states)) for row in payoff_matrix
    ]
    best_idx = min(range(len(max_regrets)), key=lambda i: max_regrets[i])
    min_regret = round(max_regrets[best_idx], 4)
    worst_payoff = round(min(payoff_matrix[best_idx]), 4)
    spread = max(col_max) - min(min(r) for r in payoff_matrix)
    robustness = round(1.0 - (min_regret / spread), 4) if spread > 0 else 1.0

    return MorgensternReport(
        best_strategy_index=best_idx,
        minimax_regret=min_regret,
        worst_case_payoff=worst_payoff,
        robustness_score=max(0.0, min(1.0, robustness)),
    )


def compute_canonical_receipt(payload: dict[str, Any]) -> str:
    """Compute deterministic canonical SHA-256 receipt over an audit result."""
    encoded = json.dumps(
        {"engine_version": ENGINE_VERSION, "payload": payload},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def verify_canonical_receipt(payload: dict[str, Any], expected_sha256: str) -> bool:
    """Verify canonical SHA-256 receipt."""
    return hmac.compare_digest(
        compute_canonical_receipt(payload), expected_sha256.strip().lower()
    )
