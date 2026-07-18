from __future__ import annotations

import argparse
import sys

from .target_parser import parse_targets, targets_to_json


def main() -> int:
    parser = argparse.ArgumentParser(description="Parse discovery targets.")
    parser.add_argument("input", help="Target input string")
    args = parser.parse_args()

    try:
        targets = parse_targets(args.input)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2

    print(targets_to_json(targets))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
