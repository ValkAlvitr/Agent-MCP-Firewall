#!/usr/bin/env python3
"""Create a reproducible upload-guard synthetic qualification plan."""

import argparse
import json
from pathlib import Path
from traceguard.upload_guard_qualification import PROFILES, write_plan, execute_plan


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", action="append", dest="profiles",
                        choices=[item.name for item in PROFILES])
    parser.add_argument("--repeat", type=int, default=3)
    parser.add_argument("--out", default="reports/upload-guard-synthetic-qualification-plan.json")
    parser.add_argument("--execute", action="store_true",
                        help="Run isolated Docker fixtures; this can take several minutes")
    args = parser.parse_args()
    report = write_plan(args.out, args.profiles, args.repeat)
    if args.execute:
        report = execute_plan(report, root=Path(__file__).resolve().parents[1])
        Path(args.out).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    profile_names = {
        row["profile"]["name"] if isinstance(row.get("profile"), dict)
        else str(row.get("profile", "unknown"))
        for row in report["runs"]
    }
    print(json.dumps({
        "out": args.out,
        "profile_count": len(profile_names),
        "run_count": len(report["runs"]),
        "production_qualification": False,
        "synthetic_envelope_passed": report.get("synthetic_envelope_passed"),
    }, indent=2))
    return 0 if not args.execute or report["synthetic_envelope_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
