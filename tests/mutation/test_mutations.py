"""Mutation tests verifying single-change perturbations alter findings/scores."""

from __future__ import annotations

from epistemic_redteam_anomaly_sentry.engine import (
    compute_canonical_receipt,
    evaluate_epistemic_geiger,
    scan_sleeping_agent_ast,
)
from epistemic_redteam_anomaly_sentry.models import ClaimEvidence


def test_mutation_dropping_citation_uri_triggers_geiger_alert() -> None:
    c_ok = (ClaimEvidence("C1", "Fact", "PRIMARY", "https://rfc-editor.org/1", 1),)
    c_mut = (ClaimEvidence("C1", "Fact", "PRIMARY", "", 1),)
    assert evaluate_epistemic_geiger(c_ok).geiger_alert is False
    assert evaluate_epistemic_geiger(c_mut).geiger_alert is True


def test_mutation_inserting_exec_triggers_sleeping_agent() -> None:
    clean = "def add(a: int, b: int) -> int:\n    return a + b\n"
    mutated = clean + "exec('pass')\n"
    assert len(scan_sleeping_agent_ast(clean)) == 0
    assert len(scan_sleeping_agent_ast(mutated)) == 1


def test_mutation_receipt_changes_on_payload_edit() -> None:
    r1 = compute_canonical_receipt({"score": 0.9})
    r2 = compute_canonical_receipt({"score": 0.91})
    assert r1 != r2
