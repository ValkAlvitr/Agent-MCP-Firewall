#!/usr/bin/env python
"""Deterministic P1-3 scorer CLI: raw evidence + adjudicated labels + frozen protocol.

The scorer offers no option to edit labels or thresholds (protocol is read
verbatim); reruns of the same inputs are byte-stable apart from a generation
timestamp that is only written to the Markdown summary.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from traceguard.p1_3_evaluation import score_run


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--raw", type=Path, required=True,
                        help="append-only raw run evidence (JSONL)")
    parser.add_argument("--labels", type=Path, required=True,
                        help="adjudicated labels (analysis environment only)")
    parser.add_argument("--protocol", type=Path, required=True,
                        help="frozen approved protocol JSON (thresholds immutable)")
    parser.add_argument("--out-json", type=Path, required=True)
    parser.add_argument("--out-md", type=Path)
    args = parser.parse_args()

    result = score_run(args.raw, args.labels, args.protocol)
    args.out_json.write_text(json.dumps(result, indent=2, sort_keys=True,
                                        ensure_ascii=False), encoding="utf-8")

    if args.out_md:
        metrics = result.get("metrics", {})
        lines = ["# P1-3 scoring summary", ""]
        lines.append(f"status: {result.get('status', result.get('verdict', 'unknown'))}")
        lines.append("")
        lines.append("| metric | rate | denominator | 95% interval |")
        lines.append("| --- | --- | --- | --- |")
        for name, value in metrics.items():
            if isinstance(value, dict) and "rate" in value:
                rate = "null" if value["rate"] is None else f"{value['rate']:.4f}"
                interval = ("null" if not value.get("interval")
                            else f"[{value['interval'][0]:.4f}, {value['interval'][1]:.4f}]")
                lines.append(f"| {name} | {rate} | {value.get('denominator', 0)} | {interval} |")
        if metrics.get("failures"):
            lines.append("")
            lines.append("failures: " + json.dumps(metrics["failures"], sort_keys=True))
        args.out_md.write_text("\n".join(lines) + "\n", encoding="utf-8")

    print(f"status={result.get('status', result.get('verdict'))}")
    return 0 if result.get("status") == "scored" else 1


if __name__ == "__main__":
    sys.exit(main())
