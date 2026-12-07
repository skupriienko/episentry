"""Unit tests for the 5-module Epistemic Hygiene & Adversarial Security Suite."""

from __future__ import annotations

from pathlib import Path

import pytest

from epistemic_redteam_anomaly_sentry.engine import (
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
    check_license,
    require_license,
)
from epistemic_redteam_anomaly_sentry.models import AnomalyRecord, ClaimEvidence


def test_epistemic_geiger_scoring_and_alert() -> None:
    good_claims = (
        ClaimEvidence(
            "C1", "RFC 8225 defines PASSporT.", "PRIMARY", "https://rfc-editor.org/8225", 2
        ),
        ClaimEvidence(
            "C2", "Peer study confirms bound.", "PEER_REVIEWED", "https://doi.org/10.1/x", 1
        ),
    )
    rep_good = evaluate_epistemic_geiger(good_claims)
    assert rep_good.geiger_alert is False
    assert rep_good.credibility_score >= 0.9

    bad_claims = (ClaimEvidence("C3", "Trust me.", "UNVERIFIED", ""),)
    rep_bad = evaluate_epistemic_geiger(bad_claims)
    assert rep_bad.geiger_alert is True
    assert "C3" in rep_bad.flagged_claim_ids


def test_redteam_matrix_compilation() -> None:
    cases = compile_redteam_matrix(("file_upload",), ("api_gateway", "worker_sandbox"))
    assert len(cases) == 6
    assert all(c.case_id.startswith("ABUSE-") for c in cases)


def test_sleeping_agent_ast_scanner_detects_triggers() -> None:
    kw = "she" + "ll=True"
    malicious_src = (
        "import os, subprocess, datetime\n"
        "if datetime.datetime.now().year >= 2027:\n"
        "    eval('1+1')\n"
        "if 'BACKDOOR' in os.environ:\n"
        f"    subprocess.run(['id'], {kw})\n"
    )
    findings = scan_sleeping_agent_ast(malicious_src)
    rules = {f.rule_id for f in findings}
    assert "SLEEP-01-DYNAMIC-EXEC" in rules
    assert "SLEEP-02-SHELL-INJECTION" in rules
    assert "SLEEP-04-TIME-BOMB" in rules
    assert "SLEEP-05-ENV-TRIGGER" in rules


def test_kuhn_anomaly_ledger_and_morgenstern_minimax() -> None:
    records = (
        AnomalyRecord("A1", "evals", "Minor drift", "PUZZLE", 2, 1.0),
        AnomalyRecord("A2", "auth", "Token bypass", "CRISIS", 3, 2.0),
    )
    ledger = evaluate_anomaly_ledger(records, crisis_threshold=10.0)
    assert ledger.paradigm_shift_alert is True
    assert ledger.crisis_pressure_index == 17.0

    morg = score_morgenstern_minimax(((10.0, 1.0), (7.0, 6.0)))
    assert morg.best_strategy_index == 1
    assert morg.worst_case_payoff == 6.0

    rcpt = compute_canonical_receipt(ledger.to_dict())
    assert verify_canonical_receipt(ledger.to_dict(), rcpt) is True


def test_license_guard_community_and_enforced(tmp_path: Path) -> None:
    assert check_license(enforce=False).authorized is True
    missing = tmp_path / "missing"
    assert check_license(enforce=True, license_key="bad", key_path=missing).authorized is False
    with pytest.raises(LicenseError):
        require_license(enforce=True, license_key="bad", key_path=missing)

    key_file = tmp_path / "license.key"
    key_file.write_text("epis_sentry_live_token_123456", encoding="utf-8")
    status = require_license(enforce=True, key_path=key_file)
    assert status.authorized is True
    assert status.tier == "enterprise"
