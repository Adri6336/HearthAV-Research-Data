#!/usr/bin/env python3
"""Pure Python stdlib loader & integrity check for HearthAV `ambient-data/`."""
from __future__ import annotations

import csv
import gzip
import json
from pathlib import Path


def _find_root() -> Path:
    here = Path(__file__).resolve().parent
    if (here / "data" / "time_series").is_dir():
        return here
    cand = Path.cwd() / "ambient-data"
    if (cand / "data" / "time_series").is_dir():
        return cand
    return Path.cwd()


def main() -> int:
    root = _find_root()
    ts_files = sorted((root / "data" / "time_series").glob("*/*.csv.gz"))
    im_files = sorted((root / "data" / "immune_16ch").glob("*/*.csv.gz"))
    sw_files = sorted((root / "data" / "syscall_windows").glob("*/*.csv.gz"))
    pl_files = sorted((root / "data" / "process_lifecycle").glob("*/*.jsonl.gz"))
    pe_files = sorted((root / "data" / "provenance_edges").glob("*/*.jsonl.gz"))

    ts_rows = 0
    for p in ts_files:
        with gzip.open(p, "rt", encoding="utf-8") as fh:
            ts_rows += sum(1 for _ in csv.DictReader(fh))
    im_rows = 0
    for p in im_files:
        with gzip.open(p, "rt", encoding="utf-8") as fh:
            im_rows += sum(1 for _ in csv.DictReader(fh))
    sw_rows = 0
    for p in sw_files:
        with gzip.open(p, "rt", encoding="utf-8") as fh:
            sw_rows += sum(1 for _ in csv.DictReader(fh))
    pl_rows = 0
    for p in pl_files:
        with gzip.open(p, "rb") as fh:
            for ln in fh:
                if ln.strip():
                    json.loads(ln)
                    pl_rows += 1
    pe_rows = 0
    for p in pe_files:
        with gzip.open(p, "rb") as fh:
            for ln in fh:
                if ln.strip():
                    json.loads(ln)
                    pe_rows += 1

    print(
        f"Loaded ambient-data cleanly: ts={ts_rows:,} immune_16ch={im_rows:,} "
        f"syscall_windows={sw_rows:,} proc_lifecycle={pl_rows:,} provenance_edges={pe_rows:,}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
