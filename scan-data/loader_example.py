#!/usr/bin/env python3
"""Minimal zero-dependency streaming loader for HearthAV `scan-data/` shards.

Works identically whether invoked from the repository root
(`python3 -B scan-data/loader_example.py`) or from inside `scan-data/`
(`python3 -B loader_example.py`).
"""
from __future__ import annotations

import csv
import gzip
import json
from pathlib import Path
from typing import Iterator

DEFAULT_ROOT = Path(__file__).resolve().parent


def _match_shard(path: Path, base: Path, side: str | None, distro: str | None) -> bool:
    parts = path.relative_to(base).parts
    if side and parts[0] != side:
        return False
    if distro and parts[1] != distro:
        return False
    return True


def iter_ml_rows(
    root: str | Path = DEFAULT_ROOT,
    *,
    side: str | None = None,
    distro: str | None = None,
) -> Iterator[dict[str, str]]:
    """Stream all 119-column ML feature/verdict CSV rows lazily from gzipped shards."""
    base = Path(root) / "data" / "ml_tables"
    for p in sorted(base.rglob("features_part_*.csv.gz")):
        if not _match_shard(p, base, side, distro):
            continue
        with gzip.open(p, "rt", encoding="utf-8") as fh:
            yield from csv.DictReader(fh)


def iter_deep_probes(
    root: str | Path = DEFAULT_ROOT,
    *,
    side: str | None = None,
    distro: str | None = None,
) -> Iterator[dict]:
    """Stream HearthProbe Deep v1 + counterfactual provenance JSONL rows lazily."""
    base = Path(root) / "data" / "shards"
    for p in sorted(base.rglob("deep_probes_part_*.jsonl.gz")):
        if not _match_shard(p, base, side, distro):
            continue
        with gzip.open(p, "rt", encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    yield json.loads(line)


def iter_census(
    root: str | Path = DEFAULT_ROOT,
    *,
    side: str | None = None,
    distro: str | None = None,
) -> Iterator[dict]:
    """Stream all regular-file census JSONL rows lazily from gzipped shards."""
    base = Path(root) / "data" / "shards"
    for p in sorted(base.rglob("census_part_*.jsonl.gz")):
        if not _match_shard(p, base, side, distro):
            continue
        with gzip.open(p, "rt", encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    yield json.loads(line)


def iter_packages(
    root: str | Path = DEFAULT_ROOT,
    *,
    side: str | None = None,
    distro: str | None = None,
) -> Iterator[dict]:
    """Stream per-package aggregate JSONL rows lazily."""
    base = Path(root) / "data" / "packages"
    for p in sorted(base.rglob("packages.jsonl.gz")):
        if not _match_shard(p, base, side, distro):
            continue
        with gzip.open(p, "rt", encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    yield json.loads(line)


if __name__ == "__main__":
    n = sum(1 for _ in iter_ml_rows())
    print(f"Loaded {n:,} ML feature rows cleanly.")
