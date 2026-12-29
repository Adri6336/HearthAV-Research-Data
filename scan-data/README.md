# `scan-data/` — HearthAV Air-Gapped Linux ISO Static Deep-Probing Corpus (v1)

Machine-learning-ready, **fully defanged**, deeply sharded (`<= 16.32 MiB`/file) static file-analysis telemetry acquired strictly inside ephemeral, hardware-isolated, air-gapped QEMU/KVM guests (`-nic none`, `noexec`, `NoNewPrivs=1`, `uid=1000`) across **4 benign Linux distributions** and **2 red-team security distributions** (including full **Kali Linux 2026.4 Everything** and **Parrot Security 7.5**).

> **ClamAV is intentionally excluded.** Every score, verdict, feature, and counterfactual probe reflects HearthAV's custom zero-execution static detection engines (`HearthProbe-Py v4`, Rust `hearth-probe`, `HearthProbe Deep v1`, `inspection.py`, and HearthShell specialists), built to protect users from **novel, unsigned threats** rather than known signatures.
>
> **Safety guarantee:** Zero raw file bytes, binaries, scripts, webshells, source snippets, decoded literals, or credentials are stored in this directory. Every file passed a fail-closed safety & SHA-256 manifest gate (`error_count: 0`, `4,748,129` verified data rows).

---

## Corpus at a Glance

| Metric | Value |
| :--- | ---: |
| Total regular files censused (`census_part_*.jsonl.gz`) | **`1,860,401`** |
| Unique `(content_sha256, ext)` ML feature/verdict rows (`features_part_*.csv.gz`) | **`1,515,403`** |
| Unique global `content_sha256` blobs (`content_index_part_*.csv.gz`) | **`1,065,702`** |
| Cross-distro shared content blobs (`n_distros >= 2`) | **`261,554`** |
| Paired Python ↔ Rust `hearth-probe` full scans | **`1,203,502`** |
| `HearthProbe Deep v1` records w/ 3-way counterfactual provenance triplets | **`290,638`** |
| Ephemeral air-gapped KVM VM runs (all succeeded, `0` `.deb` errors) | **`27`** (`5.43` h total) |
| Total compressed size on disk (65 data shards + docs/manifests/reports) | **`381.23 MiB`** (`max 16.32 MiB`/file) |
| Source HearthAV commit | [`4128dcd0`](manifests/run_provenance.json) |
| Generated UTC | `2026-12-29T09:34:31Z` |

---

## Per-Distribution Breakdown

| Side | Distribution | Census Files | Unique Feats | Full Scanned | Deep Probes | Py Detected | Rs Detected | IO Errors (`uid=1000`) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `benign` | `debian-13.8-netinst` | 55,927 | 45,178 | 40,811 | 7,870 | 209 | 203 | 0 |
| `benign` | `linuxmint-27-cinnamon` | 267,287 | 208,869 | 172,078 | 25,688 | 618 | 523 | 32 |
| `benign` | `pop-os-26.04` | 148,128 | 123,076 | 98,364 | 13,773 | 354 | 389 | 36 |
| `benign` | `ubuntu-26.04.1-desktop` | 223,221 | 162,971 | 132,466 | 21,238 | 462 | 451 | 74 |
| `redteam` | `kali-2026.4-everything` | 769,533 | 659,462 | 529,683 | 166,780 | 4,644 | 6,202 | 0 |
| `redteam` | `parrot-security-7.5` | 396,305 | 315,847 | 230,100 | 55,289 | 976 | 1,136 | 71 |
| **Total** | **6 distributions** | **1,860,401** | **1,515,403** | **1,203,502** | **290,638** | **7,263** | **8,904** | **213 (`0.011%`)** |

---

## Headline Scientific Results

- **`AM-07` Wild Benign Base-Rate PPV** (`N = 269,478` unique `benign_os_base` + `benign_dev_docs` files — 9× Axelsson's `29,957` floor):
  - Python `hearthprobe`: `1,148` FPs → **`0.4260%` FPR** (95% Clopper–Pearson CI `[0.4018%, 0.4513%]`), projected PPV **`17.46%`** at `π = 10⁻³` / **`2.07%`** at `π = 10⁻⁴` (assuming TPR `= 0.90`).
  - Rust `hearth-probe`: `1,038` FPs → **`0.3852%` FPR**.
- **`AM-24` Python ↔ Rust Parity** (`1,203,502` paired evaluations):
  - **`99.590%` agreement** (Cohen's κ = **`0.6928`**): `5,617` both, `1,646` Python-only, `3,287` Rust-only.
- **`AM-23` Static Latency (ms/file):**
  - Python: `p50 = 2.514`, `p95 = 42.707`, `p99 = 171.183`, `p99.9 = 663.321`, `max = 11,559.045` (`6,918` files `> 250 ms`).
  - Rust: `p50 = 0.386`, `p95 = 7.079`, `p99 = 23.269`, `p99.9 = 214.090`, `max = 5,381.548` (`1,158` files `> 250 ms` — **6.5× faster p50, 7.4× faster p99**).
- **Counterfactual Provenance Calibration (`290,638` triplets):**
  - Mean `risk_score_100`: **`24.84`** (`iso` genuine) → **`55.79`** (`cf_unowned`) → **`88.69`** (`cf_tampered`).
  - Mean Subjective Logic dissonance on verified OS files: **`0.9062`** (flagged) vs. **`0.0017`** (clean).
- **Full report & backlog:** See [`reports/SUMMARY_REPORT.md`](reports/SUMMARY_REPORT.md).

---

## Directory Layout

| Path | Shards | Size | Contents |
| :--- | ---: | ---: | :--- |
| `data/ml_tables/<side>/<distro>/features_part_*.csv.gz` | 17 | `226.89 MiB` | Fixed-schema 119-column ML feature + multi-engine verdict tables (with leakage-free `ml_split` & `cv_fold`). |
| `data/shards/<side>/<distro>/census_part_*.jsonl.gz` | 25 | `89.54 MiB` | 100% regular-file census (path, package, source package, provenance, stratum, `content_sha256`). |
| `data/shards/<side>/<distro>/deep_probes_part_*.jsonl.gz` | 8 | `20.80 MiB` | `HearthProbe Deep v1` + HearthShell specialists + `iso`/`cf_unowned`/`cf_tampered` counterfactual triplets. |
| `data/packages/<side>/<distro>/packages.jsonl.gz` | 6 | `0.39 MiB` | Per-package file, byte, flagged, and error aggregates. |
| `data/cross_distro/content_index_part_*.csv.gz` | 9 | `43.51 MiB` | Global `content_sha256` deduplication & cross-distro overlap index. |
| `reports/SUMMARY_REPORT.md` & `reports/metrics_summary.json` | 2 | — | Human-readable & machine-readable scientific metrology reports. |
| `manifests/run_provenance.json` & `manifests/MANIFEST.sha256` | 2 | — | ISO SHA-256 hashes, KVM/Landlock metadata, per-batch telemetry, and integrity manifest. |
| [`METHODOLOGY.md`](METHODOLOGY.md) | — | — | Full scientific, air-gap isolation, sampling, and metrology protocol. |
| [`DATASET_CARD.md`](DATASET_CARD.md) | — | — | Intended use, evaluation hygiene, limitations, and safety boundaries. |
| [`FEATURE_REFERENCE.md`](FEATURE_REFERENCE.md) | — | — | Complete column/field dictionary for all 5 data tables. |
| [`SCHEMA.json`](SCHEMA.json) | — | — | Machine-readable schema and stratum definitions. |
| [`loader_example.py`](loader_example.py) | — | — | Zero-dependency Python stdlib streaming loader. |

---

## Quick Start

### Pure Python (Zero Dependencies)

```python
from pathlib import Path
import sys
sys.path.insert(0, "scan-data")
from loader_example import iter_ml_rows, iter_deep_probes, iter_census, iter_packages

# Stream benign Linux Mint feature rows
for row in iter_ml_rows(side="benign", distro="linuxmint-27-cinnamon"):
    if row["full_scanned"] == "1" and row["py_detected"] == "1":
        print(row["rel_path"], row["stratum"], row["py_signal_codes"])
        break

# Stream counterfactual provenance triplets
for rec in iter_deep_probes(side="redteam", distro="kali-2026.4-everything"):
    if rec["stratum"] == "redteam_offensive_payload" and rec["py_detected"] == 1:
        print(rec["rel_path"], rec["iso"]["risk_score_100"], rec["cf_unowned"]["risk_score_100"])
        break
```

### DuckDB (Fast SQL Over Compressed Shards)

```sql
SELECT stratum,
       COUNT(*) AS n_scanned,
       SUM(py_detected) AS py_hits,
       ROUND(100.0 * AVG(py_detected), 3) AS py_pct,
       ROUND(100.0 * AVG(CASE WHEN rs_detected = 1 THEN 1.0 ELSE 0.0 END), 3) AS rs_pct
FROM read_csv_auto('scan-data/data/ml_tables/*/*/features_part_*.csv.gz')
WHERE full_scanned = 1
GROUP BY stratum
ORDER BY stratum;
```

### Polars / Pandas

```python
import polars as pl

df = pl.read_csv(
    "scan-data/data/ml_tables/benign/*/features_part_*.csv.gz",
    infer_schema_length=10000,
)
train_df = df.filter((pl.col("full_scanned") == 1) & (pl.col("ml_split") == "train"))
test_df = df.filter((pl.col("full_scanned") == 1) & (pl.col("ml_split") == "test"))
```
