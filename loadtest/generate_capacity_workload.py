#!/usr/bin/env python3
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from traceguard.capacity import write_workload


parser = argparse.ArgumentParser()
parser.add_argument("--out", default="loadtest/capacity_workload.json")
parser.add_argument("--seed", type=int, default=20260730)
parser.add_argument("--sessions", type=int, default=50)
parser.add_argument("--requests-per-session", type=int, default=1)
args = parser.parse_args()
document = write_workload(args.out, seed=args.seed, sessions=args.sessions, requests_per_session=args.requests_per_session)
print(f"wrote {args.out} ({len(document['workload'])} requests, sha256={document['sha256']})")
