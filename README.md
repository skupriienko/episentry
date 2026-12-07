# epistemic-redteam-anomaly-sentry

[![CI](https://github.com/skupriienko/epistemic-redteam-anomaly-sentry/actions/workflows/ci.yml/badge.svg)](https://github.com/skupriienko/epistemic-redteam-anomaly-sentry/actions/workflows/ci.yml) ![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg) ![Zero Dependencies](https://img.shields.io/badge/dependencies-0%20runtime-brightgreen.svg) ![MCP 2026-07-28](https://img.shields.io/badge/MCP-2026--07--28-purple.svg) ![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-green.svg) [![Try Live](https://img.shields.io/badge/Try%20Live-skupriienko.github.io%2F%23ai--lab-teal.svg)](https://skupriienko.github.io/#ai-lab)

Zero-dependency 5-module epistemic hygiene & adversarial security suite: Epistemic Sentry, Red-Team Abuse Matrix, Sleeping-Agent AST Scanner, Kuhn Anomaly Archivist, and Morgenstern Minimax Scorer.

## Why It Exists

Agentic codebases face both epistemic rot (ungrounded claims) and adversarial threats (hidden triggers, unsafe AST patterns). `epistemic-redteam-anomaly-sentry` unifies five deterministic verification gates with cryptographic receipts.

## First-Principles Architecture

- **Epistemic Geiger Audit (`engine.py`)**: Scores `ClaimEvidence` chains (`evaluate_epistemic_geiger`) to flag unsupported assertions (`GeigerReport`).
- **Red-Team Abuse Matrix**: Compiles adversarial `AbuseCase` matrices (`compile_redteam_matrix`) across threat surfaces.
- **Sleeping-Agent AST Scanner**: Statically inspects Python ASTs (`scan_sleeping_agent_ast`) for dormant triggers, dynamic execs, and covert side-effects.
- **Kuhn Anomaly Archivist & Morgenstern Minimax Scorer**: Tracks paradigm-breaking anomalies (`evaluate_anomaly_ledger`) and computes minimax risk bounds (`score_morgenstern_minimax`) with canonical receipts.

## Installation

```bash
pip install "git+https://github.com/skupriienko/epistemic-redteam-anomaly-sentry.git"
```

## CLI Quickstart

Available subcommands: `geiger`, `morgenstern`, `redteam`, `scan-ast`

```bash
epistemic-redteam-anomaly-sentry --help
epistemic-redteam-anomaly-sentry geiger --help
```

## Python API Quickstart

```python
from epistemic_redteam_anomaly_sentry import scan_sleeping_agent_ast

findings = scan_sleeping_agent_ast("x = 1 + 2\n", filename="sample.py")
print(findings)
```

## MCP Server Configuration

Expose this toolkit over stdio JSON-RPC 2.0 (`MCP 2026-07-28`) via `epistemic-redteam-anomaly-sentry-mcp`.

Available MCP tools: `epistemic_geiger_audit`, `compile_redteam_matrix`, `scan_sleeping_agent_ast`, `evaluate_anomaly_ledger`, `score_morgenstern_minimax`

```json
{
  "mcpServers": {
    "epistemic-redteam-anomaly-sentry": {
      "command": "epistemic-redteam-anomaly-sentry-mcp",
      "args": []
    }
  }
}
```

## License

Licensed under **Apache-2.0** for open-source and Community Seed use (free for organizations with `<200` employees and `<$10M` annual revenue). See [LICENSE](LICENSE) and [LICENSE-COMMERCIAL.md](LICENSE-COMMERCIAL.md) for commercial SLA and enterprise licensing terms.
