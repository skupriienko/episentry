"""Command-line interface for epistemic-redteam-anomaly-sentry."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from epistemic_redteam_anomaly_sentry.engine import (
    ENGINE_VERSION,
    compile_redteam_matrix,
    compute_canonical_receipt,
    evaluate_epistemic_geiger,
    scan_sleeping_agent_ast,
    score_morgenstern_minimax,
)
from epistemic_redteam_anomaly_sentry.license_guard import LicenseError, require_license
from epistemic_redteam_anomaly_sentry.models import ClaimEvidence, SourceTier


def _parse_tier(raw: str) -> SourceTier:
    val = raw.strip().upper()
    if val == "PRIMARY":
        return "PRIMARY"
    if val == "PEER_REVIEWED":
        return "PEER_REVIEWED"
    if val == "SECONDARY":
        return "SECONDARY"
    if val == "ANONYMOUS":
        return "ANONYMOUS"
    return "UNVERIFIED"


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="epistemic-redteam-anomaly-sentry",
        description="5-Module Epistemic Hygiene & Adversarial Security Suite",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {ENGINE_VERSION}")

    sub = parser.add_subparsers(dest="command", required=True)

    p_ast = sub.add_parser("scan-ast", help="Scan a Python file for sleeping-agent triggers.")
    p_ast.add_argument("file", type=Path, help="Path to Python source file.")

    p_geiger = sub.add_parser("geiger", help="Run epistemic citation Geiger counter on JSON.")
    p_geiger.add_argument("file", type=Path, help="Path to claims JSON file.")

    p_rt = sub.add_parser("redteam", help="Compile Black-Mirror abuse-case matrix from JSON.")
    p_rt.add_argument("file", type=Path, help="Path to system spec JSON file.")

    p_morg = sub.add_parser("morgenstern", help="Score minimax regret from payoff matrix JSON.")
    p_morg.add_argument("file", type=Path, help="Path to payoff matrix JSON file.")

    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        require_license()
    except LicenseError as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 2

    if args.command == "scan-ast":
        try:
            src = args.file.read_text(encoding="utf-8")
            findings = scan_sleeping_agent_ast(src)
        except (OSError, ValueError) as exc:
            print(json.dumps({"clean": False, "error": str(exc)}))
            return 1
        payload = {
            "clean": len(findings) == 0,
            "finding_count": len(findings),
            "findings": [f.to_dict() for f in findings],
        }
        payload["receipt_sha256"] = compute_canonical_receipt(payload)
        print(json.dumps(payload, indent=2))
        return 0 if len(findings) == 0 else 1

    if args.command == "geiger":
        try:
            data = json.loads(args.file.read_text(encoding="utf-8"))
            claims = tuple(
                ClaimEvidence(
                    claim_id=str(c["claim_id"]),
                    statement=str(c["statement"]),
                    source_tier=_parse_tier(str(c.get("source_tier", "UNVERIFIED"))),
                    source_uri=str(c.get("source_uri", "")),
                    corroborating_sources=int(c.get("corroborating_sources", 1)),
                )
                for c in data.get("claims", [])
            )
            rep = evaluate_epistemic_geiger(claims)
        except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
            print(json.dumps({"error": str(exc)}))
            return 1
        out = rep.to_dict()
        out["receipt_sha256"] = compute_canonical_receipt(out)
        print(json.dumps(out, indent=2))
        return 0 if not rep.geiger_alert else 1

    if args.command == "redteam":
        try:
            data = json.loads(args.file.read_text(encoding="utf-8"))
            caps = tuple(str(x) for x in data.get("capabilities", []))
            bounds = tuple(str(x) for x in data.get("trust_boundaries", []))
            cases = compile_redteam_matrix(caps, bounds)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            print(json.dumps({"error": str(exc)}))
            return 1
        out = {"case_count": len(cases), "cases": [c.to_dict() for c in cases]}
        print(json.dumps(out, indent=2))
        return 0

    if args.command == "morgenstern":
        try:
            data = json.loads(args.file.read_text(encoding="utf-8"))
            matrix = tuple(tuple(float(v) for v in row) for row in data["payoff_matrix"])
            morg_rep = score_morgenstern_minimax(matrix)
        except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
            print(json.dumps({"error": str(exc)}))
            return 1
        print(json.dumps(morg_rep.to_dict(), indent=2))
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
