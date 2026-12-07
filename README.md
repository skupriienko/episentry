# epistemic-redteam-anomaly-sentry

Zero-dependency **5-Module Epistemic Hygiene & Adversarial Security Suite**:
1. **Epistemic Sentry (#237)**: Primary-source credibility & citation-evidence Geiger counter.
2. **Red-Team Abuse Matrix (#216)**: Deterministic Black-Mirror abuse-case matrix compiler.
3. **Sleeping-Agent AST Scanner (#133)**: Python AST scanner for dormant time-bombs, env-var backdoors, dynamic `exec`/`eval`, and unsafe subprocess execution.
4. **Anomaly Archivist (#228)**: Kuhn paradigm-shift anomaly ledger & crisis pressure index.
5. **Morgenstern Scorer (#76)**: Chaos-perturbation minimax regret & robustness scorer.

## CLI Usage

```bash
epistemic-redteam-anomaly-sentry scan-ast path/to/module.py
epistemic-redteam-anomaly-sentry geiger path/to/claims.json
epistemic-redteam-anomaly-sentry redteam path/to/system_spec.json
epistemic-redteam-anomaly-sentry-mcp
```

## Verification

```bash
PYTHONPATH=src pytest -W error
ruff check .
mypy --strict src
```
