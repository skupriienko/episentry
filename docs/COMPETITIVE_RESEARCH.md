# episentry — Competitive Research (2024–2026)

## Executive Summary

Detecting ungrounded claims, dormant triggers, and worst-case adversarial exposure in AI agent workflows typically involves three separate ecosystems: **probabilistic LLM hallucination detectors** (Semantic Entropy, Semantic Entropy Probes, Evidential Semantic Entropy), **dynamic runtime sandboxes** (containers, gVisor, Firecracker), and **manual security checklists** (STRIDE spreadsheets, threat-modeling docs). `episentry` (`v0.1.2`) occupies the **static, deterministic, zero-dependency Python verification niche**—combining citation Geiger scoring, Python AST trigger scanning, STRIDE red-team matrix generation, Kuhn anomaly tracking, and Morgenstern minimax regret scoring inside one CLI and stdio MCP server.

## Key Research & Ecosystem Findings (Cited)

1. **Semantic Entropy (Farquhar et al., *Nature*, 2024):** Detects LLM confabulations by sampling multiple outputs, clustering them by semantic equivalence via bidirectional NLI entailment, and measuring cluster entropy rather than noisy token-level entropy (<https://www.nature.com/articles/s41586-024-07421-0>).
2. **Semantic Entropy Probes (Kossen et al., 2024):** Eliminates the 5–10x multi-sampling inference overhead of Semantic Entropy by training lightweight linear probes on hidden states from a single forward pass (<https://github.com/jlko/semantic_uncertainty>).
3. **Kernel Language Entropy & Semantic Energy (2024–2026):** Recent arXiv work refines meaning-space uncertainty using graded similarity kernels (Nikitin et al.) and penultimate-layer Boltzmann energy distributions (Ma et al.) to capture confidence signals hidden beneath softmax outputs.
4. **Evidential Semantic Entropy (EACL 2026):** Incorporates evidence theory to explicitly account for "total ignorance" from unobserved answer tails during finite sampling (<https://aclanthology.org/>).
5. **Static AST Analysis vs Dynamic Execution:** Running untrusted agent-generated scripts to look for dormant triggers risks host compromise; static `ast.parse()` inspection screens source safely before execution.
6. **STRIDE & Minimax Regret in Security Engineering:** Combining classical threat-modeling matrices (STRIDE) with von Neumann–Morgenstern minimax regret turns qualitative risk discussions into deterministic, reproducible CI/CD artifacts.

## Competitor & Adjacent Ecosystem Profiles

### 1. Semantic Entropy / `jlko/semantic_uncertainty`
- **Stack:** Python / PyTorch / HuggingFace / DeBERTa NLI models.
- **Strengths:** Gold-standard probabilistic detection of LLM confabulations/hallucinations on open-ended question answering without external fact databases.
- **Weaknesses:** Requires GPU access, model weights, and 5–10x sampling overhead (or hidden-state access); does not scan Python ASTs, compile STRIDE matrices, or compute minimax regret.

### 2. Runtime OS Sandboxes (`gVisor` / `Firecracker` / Containers)
- **Stack:** Kernel/hypervisor isolation, syscall filtering (`seccomp`), namespace/cgroup limits.
- **Strengths:** Strongest dynamic defense against compromised or malicious code *during* execution; contains blast radius at the OS boundary.
- **Weaknesses:** Does not audit citation grounding (`GeigerReport`), detect dormant triggers statically before launch, or generate STRIDE abuse matrices.

### 3. Static Python Security Linters (`Bandit` / `Semgrep`)
- **Stack:** Python AST / multi-language pattern-matching rulesets.
- **Strengths:** Mature rule catalogs for common CWEs (SQL injection, hardcoded secrets, insecure subprocess calls).
- **Weaknesses:** Focused on code vulnerabilities rather than epistemic claim grounding, Kuhn anomaly ledgers, or Morgenstern minimax decision scoring.

### 4. Manual Threat-Modeling Checklists & Spreadsheets
- **Stack:** Human-maintained STRIDE documents, risk registers, and decision matrices.
- **Strengths:** Captures nuanced organizational context and business-specific compliance knowledge.
- **Weaknesses:** Non-deterministic, slow to update on every PR, prone to stale drift, and inaccessible to automated CI/CD gates or stdio MCP agents.

## Competitive Comparison Matrix (8 Dimensions)

| Dimension | `episentry` | Semantic Entropy | `gVisor` / Sandbox | `Bandit` / `Semgrep` | `Threat Dragon` |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **1. Runtime Footprint** | Zero deps (Python 3.11+) | PyTorch + GPU + NLI | Kernel / microVM | Python / OCaml CLI | Human effort |
| **2. Citation Geiger Scoring** | Built-in (`evaluate_epistemic_geiger`) | None | None | None | Manual |
| **3. Sleeping-Agent AST Scan** | Built-in (`scan_sleeping_agent_ast`) | None | Dynamic only | General CWEs | Manual |
| **4. STRIDE Red-Team Matrix** | Built-in (`compile_redteam_matrix`) | None | None | None | Manual |
| **5. Kuhn Anomaly Ledger** | Built-in (`evaluate_anomaly_ledger`) | None | None | None | Ad-hoc doc |
| **6. Morgenstern Minimax Regret** | Built-in (`score_morgenstern_minimax`) | None | None | None | Spreadsheet |
| **7. Open-Ended LLM Hallucination** | No (claim metadata only) | Yes (gold standard) | No | No | Human review |
| **8. Built-In Stdio MCP Server** | Native (`episentry-mcp`) | None | None | None | None |

## When Competitors Are Strictly Superior

- **Choose Semantic Entropy / SEPs (`jlko/semantic_uncertainty`)** when detecting live confabulations in open-ended LLM generations where you have GPU access, multiple samples, or model hidden states.
- **Choose `gVisor` / `Firecracker` / containers** when isolating untrusted code *during* runtime execution with hard OS/syscall boundaries.
- **Choose `Bandit` or `Semgrep`** when auditing large multi-language codebases for established CWE vulnerability catalogs.
- **Choose human security architecture reviews** for complex business-logic threat modeling and cross-team sign-off.

## Architectural Deep-Dive: Why Combining Five Evaluators Reduces Blind Spots

Most AI safety tooling isolates one layer—measuring LLM uncertainty while ignoring AST triggers, or running linters while ignoring ungrounded claims. `episentry` pairs five orthogonal deterministic checks inside one zero-dependency package:
1. **`evaluate_epistemic_geiger`**: Scores whether factual claims rest on corroborated `PRIMARY` evidence.
2. **`scan_sleeping_agent_ast`**: Flags suspicious dormant triggers in Python ASTs prior to execution.
3. **`compile_redteam_matrix`**: Enumerates STRIDE abuse paths across capabilities and untrusted inputs.
4. **`evaluate_anomaly_ledger`**: Prevents teams from sweeping recurring empirical contradictions under the rug.
5. **`score_morgenstern_minimax`**: Selects strategies that minimize worst-case adversarial regret rather than brittle average-case utility.

## Threat Model & Non-Goals

- **In Scope:** Ungrounded claim metadata, static Python AST trigger patterns, structured STRIDE abuse-case enumeration, unresolved anomaly tracking, and minimax regret calculation.
- **Out of Scope:** Dynamic syscall sandboxing, live GPU-based LLM hidden-state probing, automated web fact-checking, and exploit execution.

## Adoption & Integration Checklist

1. Install `episentry` (`pip install -e . --no-build-isolation --no-deps`, zero runtime dependencies).
2. Run `python examples/quickstart.py` to exercise all five evaluators locally.
3. Gate agent-generated Python scripts with `episentry scan-ast` before execution inside CI.
4. Score agent research deliverables using `episentry geiger` to flag single-source or ungrounded claims.
5. Generate STRIDE abuse cases via `episentry redteam` whenever adding new tool capabilities.
6. Register `episentry-mcp` in your MCP client config for deterministic safety-agent checks.

## Frequently Asked Architectural Questions

- **Does `episentry` replace Docker, gVisor, or seccomp?** No. It is a static, deterministic pre-flight engine—always pair it with dynamic OS isolation when executing untrusted code.
- **Does `evaluate_epistemic_geiger` call an LLM or search the web?** No. It deterministically scores structured `ClaimEvidence` records (`source_tier`, `source_uri`, `corroborating_sources`).
- **Why zero runtime dependencies?** Security reviewers and air-gapped CI runners can audit and install `episentry` immediately on stock Python `>=3.11`.
- **What does `score_morgenstern_minimax` optimize?** It selects the strategy index minimizing maximum regret across all modeled adversarial scenarios.
- **Which static quality checks are configured?** `pytest -ra`, `ruff`, `mypy --strict`, and `mutmut` targeting `src/episentry`.

## Evidence Notes & Methodology

- Uncertainty-quantification references draw directly from peer-reviewed literature (Farquhar et al., *Nature* 2024; Kossen et al. 2024; EACL 2026) and the official `jlko/semantic_uncertainty` repository.
- Local API symbols and CLI subcommands match `src/episentry/` and `pyproject.toml` (`v0.1.2`).
- No speculative detection rates or unverified benchmarks are claimed.

## Five Evaluators at a Glance

- **`evaluate_epistemic_geiger`**: Weights claims by `SourceTier` and `corroborating_sources` count to surface weak or single-source assertions.
- **`scan_sleeping_agent_ast`**: Walks parsed Python `ast` trees without execution to catch dormant conditional triggers.
- **`compile_redteam_matrix`**: Cross-products capabilities (e.g., `shell_exec`) against untrusted input channels (e.g., `untrusted_prompt`) into STRIDE `AbuseCase` rows.
- **`evaluate_anomaly_ledger`**: Records unresolved Kuhn anomalies so recurring empirical contradictions remain visible across runs.
- **`score_morgenstern_minimax`**: Computes minimax regret over payoff tuples to identify the strategy minimizing worst-case adversarial loss.

## Research Limitations & Future Work

- **Live Fact Verification:** `episentry` scores structured `ClaimEvidence` metadata rather than performing live web or database verification.
- **Cross-Language AST Scanning:** `scan_sleeping_agent_ast()` currently targets Python; JavaScript, TypeScript, and shell scripts require external linters.
- **Adaptive Payoff Estimation:** Payoff matrices passed to `score_morgenstern_minimax()` are caller-supplied; teams can derive them from historical incident data.
- **Dynamic Runtime Containment:** Static trigger scanning must always be paired with OS/container sandboxing when running untrusted code.

## Ecosystem Selection Summary

- **Semantic Entropy / SEPs (`jlko/semantic_uncertainty`)**: Best for GPU-backed detection of live open-ended LLM confabulations.
- **`gVisor` / `Firecracker`**: Best for hard runtime OS/syscall isolation.
- **`Bandit` / `Semgrep`**: Best for broad CWE vulnerability catalogs across multi-language repos.
- **`episentry`**: Best zero-dependency static Python engine combining Geiger, AST trigger scan, STRIDE, Kuhn ledger, and minimax regret.

## Verified Primary Sources (2024–2026)

1. **Farquhar et al., *Detecting hallucinations in large language models using semantic entropy*** (*Nature*, 2024) — <https://www.nature.com/articles/s41586-024-07421-0>
2. **`jlko/semantic_uncertainty`** (Semantic Entropy & Semantic Entropy Probes) — <https://github.com/jlko/semantic_uncertainty>
3. **ACL Anthology** (Evidential Semantic Entropy, EACL 2026) — <https://aclanthology.org/>
4. **PyCQA `Bandit`** (Python AST security linter) — <https://github.com/PyCQA/bandit>
5. **`semgrep/semgrep`** (Static analysis engine) — <https://github.com/semgrep/semgrep>
6. **Python `ast` Module** (Standard library abstract syntax trees) — <https://docs.python.org/3/library/ast.html>

## Related Documentation

- [README.md](../README.md) — Overview, Quickstart, CLI, and MCP usage
- [ARCHITECTURE.md](ARCHITECTURE.md) — System topology, module breakdown, and AIAG-VDA FMEA
- [spec.md](spec.md) — Full technical specification
