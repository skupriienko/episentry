"""Property-based tests for Geiger bounds, minimax robustness, and receipts."""

from __future__ import annotations

import random

from epistemic_redteam_anomaly_sentry.engine import (
    compute_canonical_receipt,
    evaluate_epistemic_geiger,
    score_morgenstern_minimax,
)
from epistemic_redteam_anomaly_sentry.models import ClaimEvidence


def test_property_geiger_score_bounded_in_zero_one() -> None:
    rng = random.Random(42)
    tiers = ("PRIMARY", "PEER_REVIEWED", "SECONDARY", "ANONYMOUS", "UNVERIFIED")
    for _ in range(30):
        claims = tuple(
            ClaimEvidence(
                claim_id=f"C-{i}",
                statement="Claim",
                source_tier=rng.choice(tiers),  # type: ignore[arg-type]
                source_uri="https://example.org" if rng.random() > 0.3 else "",
                corroborating_sources=rng.randint(1, 4),
            )
            for i in range(rng.randint(1, 8))
        )
        rep = evaluate_epistemic_geiger(claims)
        assert 0.0 <= rep.credibility_score <= 1.0


def test_property_morgenstern_robustness_bounded() -> None:
    rng = random.Random(77)
    for _ in range(25):
        rows = rng.randint(2, 5)
        cols = rng.randint(2, 5)
        matrix = tuple(
            tuple(round(rng.uniform(-10.0, 20.0), 2) for _ in range(cols)) for _ in range(rows)
        )
        rep = score_morgenstern_minimax(matrix)
        assert 0 <= rep.best_strategy_index < rows
        assert 0.0 <= rep.robustness_score <= 1.0


def test_property_canonical_receipt_deterministic() -> None:
    payload = {"a": 1, "b": [2, 3]}
    assert compute_canonical_receipt(payload) == compute_canonical_receipt(payload)
