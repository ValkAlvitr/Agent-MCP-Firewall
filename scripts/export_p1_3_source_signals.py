#!/usr/bin/env python3
"""Read-only export CLI for this run's gateway_source_scan audit events."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from traceguard.source_signals import export_source_events  # noqa: E402


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", required=True)
    parser.add_argument("--request-file", required=True,
                        help="JSON list of {session_id, request_id} for this run")
    parser.add_argument("--out", required=True, help="output path, or - for stdout")
    args = parser.parse_args()
    request_keys = json.loads(Path(args.request_file).read_text(encoding="utf-8"))
    try:
        events = export_source_events(args.db, request_keys)
    except (ValueError, OSError) as exc:
        print(str(exc), file=sys.stderr)
        return 1
    document = {"schema_version": "traceguard_p1_3_source_export.v1", "events": events}
    serialized = json.dumps(document, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    if args.out == "-":
        sys.stdout.write(serialized)
        return 0
    out = Path(args.out)
    out.write_text(serialized, encoding="utf-8")
    out.chmod(0o600)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
