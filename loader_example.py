#!/usr/bin/env python3
"""Minimal zero-dependency loader for HearthAV-Research-Data shards."""
from __future__ import annotations

import csv
import gzip
import json
from pathlib import Path
from typing import Iterator


def iter_ml_rows(root: str | Path = ".", *, side: str | None = None, distro: str | None = None) -> Iterator[dict[str, str]]:
    """Stream all ML feature/verdict CSV rows lazily from gzipped shards."""
    base = Path(root) / "data" / "ml_tables"
    for p in sorted(base.rglob("features_part_*.csv.gz")):
        parts = p.relative_to(base).parts
        if side and parts[0] != side:
            continue
        if distro and parts[1] != distro:
            continue
        with gzip.open(p, "rt", encoding="utf-8") as fh:
            yield from csv.DictReader(fh)


def iter_deep_probes(root: str | Path = ".", *, side: str | None = None, distro: str | None = None) -> Iterator[dict]:
    """Stream HearthProbe Deep v1 + counterfactual provenance JSONL rows lazily."""
    base = Path(root) / "data" / "shards"
    for p in sorted(base.rglob("deep_probes_part_*.jsonl.gz")):
        parts = p.relative_to(base).parts
        if side and parts[0] != side:
            continue
        if distro and parts[1] != distro:
            continue
        with gzip.open(p, "rt", encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    yield json.loads(line)


if __name__ == "__main__":
    n = sum(1 for _ in iter_ml_rows())
    print(f"Loaded {n:,} ML feature rows cleanly.")
