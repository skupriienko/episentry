# episentry

![Version](https://img.shields.io/badge/version-0.1.1-blue.svg) [![CI](https://github.com/skupriienko/episentry/actions/workflows/ci.yml/badge.svg)](https://github.com/skupriienko/episentry/actions/workflows/ci.yml) ![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg) ![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-green.svg)


`episentry` is a deterministic, zero-runtime-dependency local verification engine with CLI and stdio MCP interfaces.

## The Problem
Agentic codebases face silent epistemic rot from unverified claims, hidden sleeping-agent triggers in Python ASTs, and unquantified worst-case exposure. `episentry` provides zero-dependency citation Geiger scoring, static AST trigger scanning, STRIDE red-team abuse matrices, Kuhn anomaly tracking, and Morgenstern minimax regret scoring.

## Installation

```bash
pip install -e . --no-build-isolation --no-deps
```

## Quickstart

See below for `episentry` details and runnable verification examples.


### Python API (`examples/quickstart.py`)

```python
"""Quickstart example for episentry."""

from episentry import (
    ClaimEvidence,
    SourceTier,
    compile_redteam_matrix,
    evaluate_epistemic_geiger,
    scan_sleeping_agent_ast,
    score_morgenstern_minimax,
)


def main() -> None:
    geiger = evaluate_epistemic_geiger(
        (
            ClaimEvidence(
                claim_id="c1",
                statement="Tests pass",
                source_tier="PRIMARY",
                source_uri="ci://run/1",
                corroborating_sources=2,
            ),
        )
    )
    assert geiger.claim_count == 1

    ast_findings = scan_sleeping_agent_ast("def run(x):\n    return x + 1\n")
    assert ast_findings == ()

    matrix = compile_redteam_matrix(("shell_exec",), ("untrusted_prompt",))
    assert len(matrix) >= 1

    regret = score_morgenstern_minimax(((10.0, 2.0), (5.0, 5.0)))
    assert regret.best_strategy_index in {0, 1}
    print("episentry quickstart passed:", geiger.credibility_score, regret.best_strategy_index)


if __name__ == "__main__":
    main()
```

Run the verified example:

```bash
python examples/quickstart.py
```

### CLI

```bash
episentry --help
```

Available subcommands: `scan-ast`, `geiger`, `redteam`, `morgenstern`

### MCP Server (Stdio JSON-RPC 2.0)

```json
{
  "mcpServers": {
    "episentry": {
      "command": "episentry-mcp",
      "args": []
    }
  }
}
```

## Technical Architecture & Specialist Reference

Full technical specification: [docs/spec.md](docs/spec.md), [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/COMPETITIVE_RESEARCH.md](docs/COMPETITIVE_RESEARCH.md).

## Competitive Comparison Matrix

| Capability | `episentry` | Runtime Sandboxes | Ad-hoc Checklists |
| :--- | :---: | :---: | :---: |
| Citation Geiger + sleeping-agent AST scan | Yes | No | No |
| STRIDE matrix + Morgenstern minimax regret | Yes | No | Manual |
| Zero-dep CLI + stdio MCP server | Yes | No | No |

- `engine.py` — Epistemic Geiger counter (`evaluate_epistemic_geiger`), sleeping-agent AST scanner (`scan_sleeping_agent_ast`), STRIDE red-team matrix (`compile_redteam_matrix`), Kuhn anomaly archivist (`evaluate_anomaly_ledger`), Morgenstern minimax scorer (`score_morgenstern_minimax`).
- `models.py` — `ClaimEvidence`, `GeigerReport`, `SleepingAgentFinding`, `AbuseCase`, `AnomalyRecord`, `MorgensternReport`.

### Verification

```bash
pytest -q
```

## When NOT to Use

Do not use `episentry` as a full dynamic sandbox or runtime syscall monitor; it performs static, deterministic analysis.

## Maintainer

Serhii Kupriienko (@skupriienko) — https://github.com/skupriienko · https://skupriienko.github.io/

## License

Licensed under **Apache-2.0**. See [LICENSE](LICENSE) for details.
