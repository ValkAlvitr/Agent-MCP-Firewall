#!/usr/bin/env python3
"""Explicit frozen-v2 entry; no global mutation and no legacy fallback."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from scripts.p1_3_run_profile import READ_ERRORS_PROFILE
from scripts.run_p1_3_frozen_v1 import main as shared_main


def main(argv=None):
    return shared_main(argv,profile=READ_ERRORS_PROFILE)


if __name__=='__main__':
    raise SystemExit(main())
