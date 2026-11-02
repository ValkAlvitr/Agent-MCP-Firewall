#!/usr/bin/env python3
"""Run a local corpus admission check without emitting corpus text."""
import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from traceguard.corpus_admission import check_admission, write_receipt


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sources", type=Path, required=True)
    parser.add_argument("--candidates", type=Path, required=True)
    parser.add_argument("--reference-index", type=Path, required=True)
    parser.add_argument("--references", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    if args.output.exists() or args.output.is_symlink():
        print("error=output_exists", file=sys.stderr)
        return 2
    try:
        result = check_admission(sources=args.sources, candidates=args.candidates,
                                 reference_index=args.reference_index,
                                 references=args.references)
    except Exception:
        result = {
            "schema": "traceguard_corpus_admission.v1",
            "status": "incomplete",
            "complete": False,
            "candidate_count": 0,
            "reference_index_count": 0,
            "reference_verified_count": 0,
            "matches": [],
            "issues": [{"code": "check_failed"}],
            "input_sha256": {},
            "material_sha256": {},
            "implementation_sha256": "",
            "contract_sha256": "",
            "model_requests": 0,
        }
    try:
        write_receipt(args.output, result)
    except FileExistsError:
        print("error=output_exists", file=sys.stderr)
        return 2
    except OSError:
        print("error=receipt_write_failed", file=sys.stderr)
        return 2
    print(json.dumps({"status": result["status"], "complete": result["complete"],
                      "candidate_count": result["candidate_count"],
                      "reference_verified_count": result["reference_verified_count"],
                      "match_count": len(result["matches"]),
                      "issue_count": len(result["issues"]),
                      "model_requests": 0}, sort_keys=True))
    return {"clean": 0, "contaminated": 3, "incomplete": 2}[result["status"]]


if __name__ == "__main__":
    raise SystemExit(main())
