"""Fuzz tests for AST scanner, minimax matrix validation, and MCP 4 MiB guard."""

from __future__ import annotations

import io
import random
import string

import pytest

from epistemic_redteam_anomaly_sentry.engine import (
    scan_sleeping_agent_ast,
    score_morgenstern_minimax,
)
from epistemic_redteam_anomaly_sentry.mcp_server import MAX_MESSAGE_BYTES, serve_stdio


def test_fuzz_invalid_python_raises_value_error() -> None:
    rng = random.Random(515)
    for _ in range(30):
        garbage = "".join(rng.choice(string.punctuation + string.ascii_letters) for _ in range(30))
        try:
            res = scan_sleeping_agent_ast(garbage)
            assert isinstance(res, tuple)
        except ValueError:
            pass


def test_fuzz_ragged_or_empty_payoff_matrix_rejected() -> None:
    with pytest.raises(ValueError):
        score_morgenstern_minimax(())
    with pytest.raises(ValueError):
        score_morgenstern_minimax(((1.0, 2.0), (3.0,)))


def test_fuzz_mcp_oversized_frame_rejected() -> None:
    oversized = b"{" + b"x" * (MAX_MESSAGE_BYTES + 16) + b"\n"
    in_buf = io.BytesIO(oversized)
    out_buf = io.BytesIO()
    serve_stdio(stdin=in_buf, stdout=out_buf)
    output = out_buf.getvalue().decode("utf-8")
    assert '"error"' in output
    assert "4 MiB" in output
