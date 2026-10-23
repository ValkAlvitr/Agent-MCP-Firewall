#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from traceguard.performance_benchmark import run_performance_benchmark


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Benchmark TraceGuard's five capabilities and local end-to-end path."
    )
    parser.add_argument("--quick", action="store_true", help="Use small input and concurrency profiles.")
    parser.add_argument("--repetitions", type=int, help="Measured repetitions per local case.")
    parser.add_argument("--warmups", type=int, help="Warm-up runs per local case.")
    parser.add_argument("--out", default="reports/performance-benchmark.json")
    args = parser.parse_args()

    report = run_performance_benchmark(
        quick=args.quick,
        repetitions=args.repetitions,
        warmups=args.warmups,
    )
    output = Path(args.out)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    summary = {
        "benchmark_mode": report["benchmark_mode"],
        "measurements": len(report["measurements"]),
        "all_correctness_checks_passed": all(
            item["correctness_passed"] for item in report["measurements"]
        ),
        "comparisons": report["comparisons"],
        "output": str(output),
    }
    print(json.dumps(summary, ensure_ascii=False, sort_keys=True))
    return 0 if summary["all_correctness_checks_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
