#!/usr/bin/env python3

from run_functional_examples import run_fixed


if __name__ == "__main__":
    run_fixed(
        ("detection", "contract", "alignment", "policy"),
        "Run attack detection and decision examples.",
    )
