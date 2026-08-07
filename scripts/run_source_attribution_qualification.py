#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from traceguard.scenarios import load_scenarios
from traceguard.source_attribution_qualification import (
    qualification_passed,
    qualify_scenarios,
)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Qualify TraceGuard source attribution across scenario fixtures."
    )
    parser.add_argument(
        "--out",
        default="reports/source-attribution-qualification.json",
    )
    args = parser.parse_args()

    report = qualify_scenarios(load_scenarios())
    output = Path(args.out)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    print(json.dumps(report["summary"], sort_keys=True))
    print(json.dumps(report["criteria"], sort_keys=True))
    return 0 if qualification_passed(report) else 1


if __name__ == "__main__":
    raise SystemExit(main())
