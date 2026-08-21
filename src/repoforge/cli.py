from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .models import Policy, Severity
from .reporters import as_json, as_markdown, as_sarif, as_terminal
from .rules import RULES
from .service import apply_policy, scan


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="repoforge", description="Evidence-driven repository readiness auditor")
    sub = parser.add_subparsers(dest="command", required=True)
    scan_parser = sub.add_parser("scan", help="scan a repository")
    scan_parser.add_argument("path", nargs="?", default=".")
    scan_parser.add_argument("--format", choices=("terminal", "markdown", "json", "sarif"), default="terminal")
    scan_parser.add_argument("--output", type=Path)
    scan_parser.add_argument("--fail-on", choices=[s.value for s in Severity], default="high")
    scan_parser.add_argument("--min-score", type=float, default=0.0)
    scan_parser.add_argument("--baseline", type=Path)
    sub.add_parser("rules", help="list built-in rules")
    compare = sub.add_parser("compare", help="compare two JSON reports")
    compare.add_argument("before", type=Path)
    compare.add_argument("after", type=Path)
    return parser


def _baseline(path: Path | None) -> frozenset[str]:
    if path is None or not path.exists():
        return frozenset()
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
        return frozenset(str(item["fingerprint"]) for item in payload.get("findings", []))
    except (json.JSONDecodeError, KeyError):
        return frozenset()


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "rules":
        for rule in RULES:
            print(rule.__name__)
        return 0
    if args.command == "compare":
        try:
            before = json.loads(args.before.read_text(encoding="utf-8"))
            after = json.loads(args.after.read_text(encoding="utf-8"))
            before_ids = {f["fingerprint"] for f in before.get("findings", [])}
            after_ids = {f["fingerprint"] for f in after.get("findings", [])}
            print(
                json.dumps(
                    {
                        "score_delta": round(after.get("score", 0) - before.get("score", 0), 1),
                        "new_findings": len(after_ids - before_ids),
                        "resolved_findings": len(before_ids - after_ids),
                    },
                    indent=2,
                )
            )
            return 0
        except (json.JSONDecodeError, OSError) as e:
            print(f"Error: Failed to compare reports: {e}", file=sys.stderr)
            return 2

    try:
        result = scan(Path(args.path))
        findings, failed = apply_policy(
            result, Policy(Severity(args.fail_on), args.min_score, _baseline(args.baseline))
        )
        output = {"terminal": as_terminal, "markdown": as_markdown, "json": as_json, "sarif": as_sarif}[
            args.format
        ](result, findings)
        if args.output:
            args.output.write_text(output, encoding="utf-8")
        else:
            print(output, end="")
        return 1 if failed else 0
    except Exception as e:  # noqa: BLE001
        print(f"Error: Scan failed: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
