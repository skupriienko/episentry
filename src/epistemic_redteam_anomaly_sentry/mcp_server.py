"""MCP 2026-07-28 stdio JSON-RPC 2.0 server for epistemic-redteam-anomaly-sentry."""

from __future__ import annotations

import json
import sys
from typing import Any, BinaryIO

from epistemic_redteam_anomaly_sentry.engine import (
    ENGINE_VERSION,
    compile_redteam_matrix,
    compute_canonical_receipt,
    evaluate_anomaly_ledger,
    evaluate_epistemic_geiger,
    scan_sleeping_agent_ast,
    score_morgenstern_minimax,
)
from epistemic_redteam_anomaly_sentry.license_guard import LicenseError, require_license
from epistemic_redteam_anomaly_sentry.models import (
    AnomalyKind,
    AnomalyRecord,
    ClaimEvidence,
    SourceTier,
)

MCP_PROTOCOL_VERSION = "2026-07-28"
MAX_MESSAGE_BYTES = 4 * 1024 * 1024  # 4 MiB frame guard

TOOLS_SPEC: list[dict[str, Any]] = [
    {
        "name": "epistemic_geiger_audit",
        "description": "Score primary-source citation credibility and flag unverified claims.",
        "inputSchema": {
            "type": "object",
            "properties": {"claims": {"type": "array", "items": {"type": "object"}}},
            "required": ["claims"],
        },
    },
    {
        "name": "compile_redteam_matrix",
        "description": "Compile a deterministic Black-Mirror STRIDE abuse-case matrix.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "capabilities": {"type": "array", "items": {"type": "string"}},
                "trust_boundaries": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["capabilities", "trust_boundaries"],
        },
    },
    {
        "name": "scan_sleeping_agent_ast",
        "description": "Scan Python source AST for dormant time-bombs, env triggers, and exec.",
        "inputSchema": {
            "type": "object",
            "properties": {"source_code": {"type": "string"}},
            "required": ["source_code"],
        },
    },
    {
        "name": "evaluate_anomaly_ledger",
        "description": "Evaluate Kuhn normal-puzzle vs paradigm-crisis anomaly pressure.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "records": {"type": "array", "items": {"type": "object"}},
                "crisis_threshold": {"type": "number", "default": 10.0},
            },
            "required": ["records"],
        },
    },
    {
        "name": "score_morgenstern_minimax",
        "description": "Compute Morgenstern minimax regret and robustness score.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "payoff_matrix": {
                    "type": "array",
                    "items": {"type": "array", "items": {"type": "number"}},
                }
            },
            "required": ["payoff_matrix"],
        },
    },
]


def _parse_tier(raw: str) -> SourceTier:
    val = raw.strip().upper()
    if val in {"PRIMARY", "PEER_REVIEWED", "SECONDARY", "ANONYMOUS"}:
        return val  # type: ignore[return-value]
    return "UNVERIFIED"


def _parse_anomaly_kind(raw: str) -> AnomalyKind:
    return "CRISIS" if raw.strip().upper() == "CRISIS" else "PUZZLE"


def _call_tool(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    if name == "epistemic_geiger_audit":
        claims = tuple(
            ClaimEvidence(
                claim_id=str(c["claim_id"]),
                statement=str(c["statement"]),
                source_tier=_parse_tier(str(c.get("source_tier", "UNVERIFIED"))),
                source_uri=str(c.get("source_uri", "")),
                corroborating_sources=int(c.get("corroborating_sources", 1)),
            )
            for c in arguments["claims"]
        )
        out = evaluate_epistemic_geiger(claims).to_dict()
        out["receipt_sha256"] = compute_canonical_receipt(out)
        return out

    if name == "compile_redteam_matrix":
        caps = tuple(str(x) for x in arguments["capabilities"])
        bounds = tuple(str(x) for x in arguments["trust_boundaries"])
        cases = compile_redteam_matrix(caps, bounds)
        return {"case_count": len(cases), "cases": [c.to_dict() for c in cases]}

    if name == "scan_sleeping_agent_ast":
        findings = scan_sleeping_agent_ast(str(arguments["source_code"]))
        ast_out: dict[str, Any] = {
            "clean": len(findings) == 0,
            "finding_count": len(findings),
            "findings": [f.to_dict() for f in findings],
        }
        ast_out["receipt_sha256"] = compute_canonical_receipt(ast_out)
        return ast_out

    if name == "evaluate_anomaly_ledger":
        records = tuple(
            AnomalyRecord(
                anomaly_id=str(r["anomaly_id"]),
                domain=str(r.get("domain", "general")),
                description=str(r.get("description", "")),
                kind=_parse_anomaly_kind(str(r.get("kind", "PUZZLE"))),
                recurrence_count=int(r.get("recurrence_count", 1)),
                severity_weight=float(r.get("severity_weight", 1.0)),
            )
            for r in arguments["records"]
        )
        thresh = float(arguments.get("crisis_threshold", 10.0))
        return evaluate_anomaly_ledger(records, crisis_threshold=thresh).to_dict()

    if name == "score_morgenstern_minimax":
        matrix = tuple(tuple(float(v) for v in row) for row in arguments["payoff_matrix"])
        return score_morgenstern_minimax(matrix).to_dict()

    raise KeyError(f"Unknown tool: {name}")


def handle_jsonrpc_request(request: dict[str, Any]) -> dict[str, Any] | None:
    """Process a single JSON-RPC 2.0 request and return a response dict (or None for notify)."""
    req_id = request.get("id")
    method = request.get("method")
    params = request.get("params") or {}

    if not isinstance(method, str):
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32600, "message": "Invalid Request: missing method."},
        }

    if method == "notifications/initialized":
        return None

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {
                    "name": "epistemic-redteam-anomaly-sentry-mcp",
                    "version": ENGINE_VERSION,
                },
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS_SPEC}}

    if method == "tools/call":
        try:
            require_license()
        except LicenseError as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32002, "message": str(exc)},
            }
        tool_name = params.get("name")
        arguments = params.get("arguments") or {}
        if not isinstance(tool_name, str) or not isinstance(arguments, dict):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Invalid tools/call parameters."},
            }
        try:
            result = _call_tool(tool_name, arguments)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(result)}],
                    "isError": False,
                },
            }
        except KeyError as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": str(exc)},
            }
        except (ValueError, TypeError, json.JSONDecodeError) as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps({"error": str(exc)})}],
                    "isError": True,
                },
            }

    if req_id is None:
        return None
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def _read_framed_message(stream: BinaryIO) -> bytes | None:
    """Read either a Content-Length framed or newline-delimited message with 4 MiB guard."""
    first_line = stream.readline(MAX_MESSAGE_BYTES + 1)
    if not first_line:
        return None
    if len(first_line) > MAX_MESSAGE_BYTES:
        raise ValueError("Payload exceeds 4 MiB maximum message size.")

    stripped = first_line.strip()
    if not stripped:
        return b""

    if stripped.lower().startswith(b"content-length:"):
        _, _, len_val = stripped.partition(b":")
        content_length = int(len_val.strip())
        if content_length < 0 or content_length > MAX_MESSAGE_BYTES:
            raise ValueError(f"Content-Length {content_length} exceeds 4 MiB guard.")
        while True:
            hdr = stream.readline(MAX_MESSAGE_BYTES + 1)
            if not hdr or hdr in {b"\r\n", b"\n"}:
                break
        body = stream.read(content_length)
        if len(body) != content_length:
            raise ValueError("Truncated Content-Length body.")
        return body

    return stripped


def serve_stdio(
    stdin: BinaryIO | None = None,
    stdout: BinaryIO | None = None,
) -> int:
    """Run the MCP 2026-07-28 stdio JSON-RPC 2.0 loop."""
    in_stream = stdin or sys.stdin.buffer
    out_stream = stdout or sys.stdout.buffer

    while True:
        try:
            raw = _read_framed_message(in_stream)
        except ValueError as exc:
            err_resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32600, "message": str(exc)},
            }
            out_stream.write((json.dumps(err_resp) + "\n").encode("utf-8"))
            out_stream.flush()
            continue

        if raw is None:
            break
        if not raw:
            continue

        try:
            req = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            err_resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
            out_stream.write((json.dumps(err_resp) + "\n").encode("utf-8"))
            out_stream.flush()
            continue

        if not isinstance(req, dict):
            err_resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32600, "message": "Invalid Request: expected JSON object."},
            }
            out_stream.write((json.dumps(err_resp) + "\n").encode("utf-8"))
            out_stream.flush()
            continue

        resp = handle_jsonrpc_request(req)
        if resp is not None:
            out_stream.write((json.dumps(resp) + "\n").encode("utf-8"))
            out_stream.flush()

    return 0


def main() -> int:
    """MCP server CLI entrypoint."""
    return serve_stdio()


if __name__ == "__main__":
    raise SystemExit(main())
