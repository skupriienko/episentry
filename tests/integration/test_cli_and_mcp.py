"""End-to-end integration tests for CLI and MCP 2026-07-28 stdio server."""

from __future__ import annotations

import io
import json
from pathlib import Path

from epistemic_redteam_anomaly_sentry.cli import main as cli_main
from epistemic_redteam_anomaly_sentry.mcp_server import MCP_PROTOCOL_VERSION, serve_stdio


def test_integration_cli_scan_ast_and_geiger(tmp_path: Path, capsys: object) -> None:
    py_file = tmp_path / "clean.py"
    py_file.write_text("def hello() -> str:\n    return 'world'\n", encoding="utf-8")
    assert cli_main(["scan-ast", str(py_file)]) == 0
    out_ast = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
    assert out_ast["clean"] is True

    claims_file = tmp_path / "claims.json"
    claims_file.write_text(
        json.dumps(
            {
                "claims": [
                    {
                        "claim_id": "C-1",
                        "statement": "Verified",
                        "source_tier": "PRIMARY",
                        "source_uri": "https://example.org/spec",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    assert cli_main(["geiger", str(claims_file)]) == 0
    out_geiger = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
    assert out_geiger["geiger_alert"] is False


def test_integration_mcp_stdio_protocol_2026_07_28() -> None:
    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "ping"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "scan_sleeping_agent_ast",
                "arguments": {"source_code": "eval('1+1')"},
            },
        },
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "score_morgenstern_minimax",
                "arguments": {"payoff_matrix": [[10, 1], [7, 6]]},
            },
        },
    ]
    raw_in = "\n".join(json.dumps(r) for r in requests) + "\n"
    in_buf = io.BytesIO(raw_in.encode("utf-8"))
    out_buf = io.BytesIO()
    assert serve_stdio(stdin=in_buf, stdout=out_buf) == 0

    lines = [json.loads(line) for line in out_buf.getvalue().decode("utf-8").splitlines() if line]
    assert len(lines) == 5
    assert lines[0]["result"]["protocolVersion"] == MCP_PROTOCOL_VERSION
    assert lines[1]["result"] == {}
    assert len(lines[2]["result"]["tools"]) >= 4

    ast_res = json.loads(lines[3]["result"]["content"][0]["text"])
    assert ast_res["clean"] is False
    assert ast_res["finding_count"] == 1

    morg_res = json.loads(lines[4]["result"]["content"][0]["text"])
    assert morg_res["best_strategy_index"] == 1
