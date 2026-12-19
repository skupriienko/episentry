"""Quickstart example for episentry."""

from episentry import (
    ClaimEvidence,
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
