#!/usr/bin/env python3
"""Generate the synthetic normal/anomalous request dataset."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from src.dataset_generator import (  # noqa: E402
    DEFAULT_ANOMALOUS_COUNT,
    DEFAULT_NORMAL_COUNT,
    generate_dataset,
)


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate synthetic API traffic.")
    parser.add_argument("--normal", type=int, default=DEFAULT_NORMAL_COUNT)
    parser.add_argument("--anomalies", type=int, default=DEFAULT_ANOMALOUS_COUNT)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    counts = generate_dataset(args.normal, args.anomalies, args.seed)
    print(f"Generated {counts['normal']:,} normal and {counts['anomalous']} anomalous requests.")


if __name__ == "__main__":
    main()
