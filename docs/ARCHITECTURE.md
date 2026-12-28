# episentry — Architecture

`episentry` (`v0.1.2`) is a zero-dependency Python `>=3.11` static epistemic-hygiene and adversarial-risk verification engine with a CLI (`episentry`) and stdio MCP server (`episentry-mcp`). It unifies five deterministic evaluators: citation **Epistemic Geiger** scoring, Python **sleeping-agent AST trigger** scanning, **STRIDE** red-team abuse-case matrices, **Kuhn anomaly** ledger tracking, and **Morgenstern minimax regret** strategy selection.

## System Topology & Dataflow

```text
+-------------------------------------------------------------------------+
|              Caller: Developer / CI Gate / AI Safety Agent              |
|   `episentry scan-ast | geiger | redteam | morgenstern`                 |
|   `episentry-mcp` (Stdio JSON-RPC 2.0 MCP server)                       |
+------------------------------------+------------------------------------+
                                     |
                                     v
+-------------------------------------------------------------------------+
|                     src/episentry/models.py                             |
|   ClaimEvidence, SourceTier, GeigerReport, SleepingAgentFinding,        |
|   AbuseCase, AnomalyRecord, MorgensternReport                           |
+------------------------------------+------------------------------------+
                                     |
        +----------------------------+----------------------------+
        |                            |                            |
        v                            v                            v
+------------------+      +---------------------+      +------------------+
|  engine.py:      |      |  engine.py:         |      |  engine.py:      |
|  Geiger & Kuhn   |      |  AST Trigger Scan   |      |  STRIDE &        |
|  - evaluate_     |      |  - scan_sleeping_   |      |  Morgenstern     |
|    epistemic_    |      |    agent_ast()      |      |  - compile_      |
|    geiger()      |      |  - Hidden trigger   |      |    redteam_      |
|  - evaluate_     |      |    detection in     |      |    matrix()      |
|    anomaly_      |      |    Python ASTs      |      |  - score_        |
|    ledger()      |      |                     |      |    morgenstern_  |
|                  |      |                     |      |    minimax()     |
+--------+---------+      +----------+----------+      +--------+---------+
         |                           |                          |
         +-------------+-------------+-------------+------------+
                       |                           |
                       v                           v
             +-----------------------------------------------+
             |  Deterministic Reports & Exit Codes           |
             |  cli.py (`episentry`) & mcp_server.py         |
             +-----------------------------------------------+
```

## Module Breakdown

### 1. `src/episentry/models.py` — Typed Domain Models
- **`ClaimEvidence`**: Represents an atomic claim with `claim_id`, `statement`, `source_tier` (`SourceTier`, e.g., `PRIMARY`), `source_uri`, and `corroborating_sources`.
- **`GeigerReport`**: Summarizes `claim_count`, `credibility_score`, and ungrounded/weak-claim diagnostics.
- **`SleepingAgentFinding`**: Records suspicious Python AST nodes or trigger patterns detected by static inspection.
- **`AbuseCase`**: Represents a structured STRIDE red-team abuse scenario mapping capabilities against untrusted attack surfaces.
- **`AnomalyRecord`**: Tracks persistent Kuhn anomalies and unresolved empirical discrepancies across runs.
- **`MorgensternReport`**: Reports `best_strategy_index` and worst-case regret metrics from a payoff matrix.

### 2. `src/episentry/engine.py` — Five Deterministic Evaluators
- **`evaluate_epistemic_geiger(claims)`**: Computes credibility scores weighted by `SourceTier` and `corroborating_sources` count, surfacing ungrounded or single-source claims before deployment.
- **`scan_sleeping_agent_ast(source_code)`**: Parses Python source via stdlib `ast` to detect dormant/conditional trigger patterns without executing untrusted code.
- **`compile_redteam_matrix(capabilities, untrusted_inputs)`**: Cross-products system capabilities (e.g., `shell_exec`) against untrusted input surfaces (e.g., `untrusted_prompt`) to emit structured `AbuseCase` matrices.
- **`evaluate_anomaly_ledger(records)`**: Tracks accumulated Kuhn anomalies to flag when unresolved contradictions threaten an underlying assumption or design.
- **`score_morgenstern_minimax(payoff_matrix)`**: Computes minimax regret across strategy-by-scenario payoff tuples to select the strategy minimizing worst-case adversarial exposure.

### 3. `src/episentry/cli.py` and `src/episentry/mcp_server.py`
- **`episentry`**: CLI exposing 4 subcommands: `scan-ast`, `geiger`, `redteam`, and `morgenstern`.
- **`episentry-mcp`**: Zero-dependency stdio JSON-RPC 2.0 MCP server so AI coding/safety agents can invoke all evaluators deterministically.

### 4. `examples/quickstart.py` and `tests/`
- `examples/quickstart.py`: Demonstrates `evaluate_epistemic_geiger`, `scan_sleeping_agent_ast`, `compile_redteam_matrix`, and `score_morgenstern_minimax` end to end.
- `tests/`: Automated suite verified with `pytest -ra`, `ruff` (`E`, `F`, `I`, `UP`, `B`, `SIM`, `RUF`), `mypy --strict`, and `mutmut` targeting `src/episentry`.

## Design Invariants

- **Static & Zero-Execution Analysis:** `scan_sleeping_agent_ast()` inspects parsed Python AST nodes exclusively—never imports or executes untrusted modules.
- **Zero Runtime Dependencies:** Built strictly on Python `>=3.11` stdlib (`dependencies = []`) for air-gapped security reviews and CI/CD pipelines.
- **Deterministic Scoring:** Identical claims, ASTs, or payoff matrices always produce identical `GeigerReport`, `AbuseCase`, and `MorgensternReport` outputs.
- **No GPU / No Secondary LLM Calls:** Evaluates epistemic grounding, AST triggers, and minimax regret in sub-millisecond local passes.
- **Strict Typing:** Enforced by `mypy --strict` and `py.typed` PEP 561 marker.

## Verification & Quality Gates

- `pytest -ra` (configured in `pyproject.toml`, `testpaths = ["tests"]`).
- `ruff check src tests` (line-length 100, Python 3.11 target).
- `mypy --strict src/episentry`.
- `mutmut` configured with `paths_to_mutate = ["src/episentry"]`.

## Failure Modes & Effects Analysis (AIAG-VDA FMEA)

| ID | Failure Mode | Potential Effect | Severity (1-10) | Mitigation |
| :--- | :--- | :--- | :---: | :--- |
| **FM-01** | Ungrounded claim accepted as verified | Silent epistemic rot in agent report | 8 | `evaluate_epistemic_geiger()` weights `SourceTier` & corroboration |
| **FM-02** | Hidden conditional trigger in Python script | Delayed malicious behavior | 10 | `scan_sleeping_agent_ast()` parses AST statically pre-execution |
| **FM-03** | Unmapped capability x untrusted input pair | Overlooked prompt-to-shell abuse path | 9 | `compile_redteam_matrix()` enumerates STRIDE combinations |
| **FM-04** | Accumulating anomalies ignored over time | Systemic model/harness failure | 7 | `evaluate_anomaly_ledger()` surfaces unresolved Kuhn anomalies |
| **FM-05** | Optimizing average case over worst case | Catastrophic tail loss under attack | 9 | `score_morgenstern_minimax()` selects minimum worst-case regret |
| **FM-06** | Executing untrusted code to test it | Host compromise during audit | 10 | Strictly static `ast.parse()`; never calls `exec`/`eval` |
| **FM-07** | Heavy ML dependency blocks CI gate | Security check skipped | 6 | Zero runtime dependencies (`dependencies = []`) |

## Operational Boundaries

- **Best Fit:** Pre-deployment epistemic audits, static Python AST trigger screening, STRIDE abuse-case generation, and deterministic worst-case decision scoring.
- **Not a Replacement For:** Dynamic OS sandboxes (`seccomp`/gVisor/Firecracker), runtime syscall monitors, or multi-sample NLI semantic-entropy hallucination detectors.

## Python Package Entrypoints

- `episentry = "episentry.cli:main"` — CLI entrypoint (`pyproject.toml`).
- `episentry-mcp = "episentry.mcp_server:main"` — Stdio MCP server entrypoint (`pyproject.toml`).
- `episentry = ["py.typed"]` — PEP 561 typed package marker.
- `requires-python = ">=3.11"` with `dependencies = []`.

## Related Documentation

- [README.md](../README.md) — Overview, Quickstart, CLI, and MCP usage
- [spec.md](spec.md) — Full technical specification
- [COMPETITIVE_RESEARCH.md](COMPETITIVE_RESEARCH.md) — Ecosystem research, competitor profiles, and primary citations
