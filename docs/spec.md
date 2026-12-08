# episentry Technical Specification

**Package:** `episentry` (`episentry`) · **Version:** `0.1.1`

## Problem Statement

Agentic codebases face ungrounded claims, hidden AST triggers, and unquantified adversarial risk.

## Architecture & Modules

- `engine.py` — Epistemic Geiger counter (`evaluate_epistemic_geiger`), sleeping-agent AST scanner (`scan_sleeping_agent_ast`), STRIDE red-team matrix (`compile_redteam_matrix`), Kuhn anomaly archivist (`evaluate_anomaly_ledger`), Morgenstern minimax scorer (`score_morgenstern_minimax`).
- `models.py` — `ClaimEvidence`, `GeigerReport`, `SleepingAgentFinding`, `AbuseCase`, `AnomalyRecord`, `MorgensternReport`.

## Invariants & Verification

- AST scanner operates statically without executing untrusted code.
- Canonical receipts are deterministic SHA-256 digests.
