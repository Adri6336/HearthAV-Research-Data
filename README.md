# HearthAV Research Data — Air-Gapped Linux ISO Static Deep-Probing Corpus

Machine-learning-ready, **fully defanged**, deeply sharded (`<= 20 MiB`/file) static analysis telemetry acquired inside hardware-isolated, air-gapped QEMU/KVM guests (`-nic none`, `noexec`, `NoNewPrivs=1`, `uid=1000`) across **4 benign Linux distributions** and **2 red-team security distributions** (including full Kali Everything 2026.4 & Parrot Security 7.5).

> **ClamAV is intentionally excluded.** Every score, verdict, feature, and counterfactual probe reflects HearthAV's custom zero-execution detection engines (`HearthProbe-Py v4`, Rust `hearth-probe`, `HearthProbe Deep v1`, `inspection.py`, and HearthShell specialists) designed for novel, unsigned threats.
>
> **Safety guarantee:** Zero raw file bytes, binaries, scripts, webshells, source snippets, decoded literals, or credentials are stored in this repository. All files pass a fail-closed safety & SHA-256 manifest gate (`verify_dataset_safety.py`).

## At a Glance

- **Total regular files censused:** `1,860,401`
- **Unique `(content_sha256, ext)` feature/verdict rows:** `1,515,403`
- **Unique global `content_sha256` blobs:** `1,065,702`
- **Deep probes (with `iso` / `cf_unowned` / `cf_tampered` counterfactual triplets):** `290,638`
- **Distributions probed:** `6`
- **Rust `hearth-probe` active:** `True`

## Directory Layout

| Path | Contents |
| :--- | :--- |
| `data/ml_tables/<side>/<distro>/features_part_*.csv.gz` | 119-column fixed-schema ML feature + multi-engine verdict tables (with leakage-free `ml_split` & `cv_fold`) |
| `data/shards/<side>/<distro>/census_part_*.jsonl.gz` | Complete 100% file census (path, package, provenance, stratum, `content_sha256`) |
| `data/shards/<side>/<distro>/deep_probes_part_*.jsonl.gz` | `HearthProbe Deep v1` + HearthShell specialists + counterfactual provenance triplets |
| `data/packages/<side>/<distro>/packages.jsonl.gz` | Per-package file/byte/flagged/error summaries |
| `data/cross_distro/content_index_part_*.csv.gz` | Global `content_sha256` cross-distro overlap & deduplication index |
| `reports/SUMMARY_REPORT.md` | Full scientific metrology report (Clopper–Pearson CIs, AM-07 PPV, AM-23 latency, AM-24 Py↔Rs parity) |
| `reports/metrics_summary.json` | Machine-readable statistical summary |
| `manifests/run_provenance.json` | ISO SHA-256 hashes, HearthAV commit, guest kernel/Landlock ABI, error counts |
| `manifests/MANIFEST.sha256` | SHA-256 integrity manifest over every file in this repository |
| `SCHEMA.json`, `DATASET_CARD.md`, `METHODOLOGY.md`, `loader_example.py` | Schema, documentation, and zero-dependency streaming loader |

## Quick Start

```python
from loader_example import iter_ml_rows, iter_deep_probes

for row in iter_ml_rows(side="benign", distro="linuxmint-27-cinnamon"):
    # Access 65+ numeric features, stratum, ml_split, py_score, rs_score, ...
    break
```
