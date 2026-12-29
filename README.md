# HearthAV Research Data

Curated, **fully defanged**, machine-learning-ready research datasets produced to harden, calibrate, and audit **HearthAV**'s custom zero-execution Linux defense engines against novel and unsigned threats.

> **Safety & Ethics Guarantee:** Zero raw untrusted binaries, scripts, webshells, exploit PoCs, decoded literals, source snippets, or credentials are stored anywhere in this repository. Every dataset passes a fail-closed safety, schema, encoding, size-cap (`<= 25 MiB`/file), and SHA-256 manifest verification gate prior to publication.

## Datasets in This Repository

| Directory | Dataset | Scale | Summary |
| :--- | :--- | :--- | :--- |
| [`scan-data/`](scan-data/README.md) | **Air-Gapped Linux ISO Static Deep-Probing Corpus (v1)** | `1,860,401` files · `1,515,403` ML rows · `290,638` counterfactual deep probes · `381 MiB` | Static multi-engine telemetry (Python `HearthProbe-Py v4`, Rust `hearth-probe`, `HearthProbe Deep v1`, `inspection.py`, HearthShell specialists — **ClamAV excluded**) collected across 4 benign Linux distros and 2 red-team security distros inside hardware-isolated, air-gapped QEMU/KVM guests. |
| [`ambient-data/`](ambient-data/README.md) | **Air-Gapped Benign Ambient Runtime Telemetry Corpus (v1)** | `4 × 1 hour` (`14,427` 1 Hz rows · `281,268` 16-ch samples · `3,067,623` `tracefs` events · `0` drops · `2.52 MiB`) | Synchronized 5-stream runtime telemetry (`time_series_1hz`, `HearthImmune ML v2` exact 16-ch + `HearthMem`, 5 s syscall histograms, process lifecycle, defanged provenance edges — **ClamAV excluded**) across Debian 13.8, Linux Mint 27, Pop!_OS 26.04, and Ubuntu 26.04.1 running 12-phase simple-user and developer workloads. |

## Key Documentation (`ambient-data/`)

- [`ambient-data/README.md`](ambient-data/README.md) — Executive summary, stream layout, headline totals, and quick-start commands.
- [`ambient-data/METHODOLOGY.md`](ambient-data/METHODOLOGY.md) — Peer-reviewed literature grounding (LID-DS 2021, ADFA-LD, BETH 2021, TESSERACT 2019, Axelsson 2000, NoDoze/UNICORN/KAIROS/FLASH, NCP/Liquid ODE/Delta-LIF/Conformal PID/e-processes), air-gapped KVM privilege split, 12-phase schedule, toolchain provenance, and anti-leakage temporal splits.
- [`ambient-data/DATASET_CARD.md`](ambient-data/DATASET_CARD.md) — Intended uses, evaluation hygiene, limitations, biases, and ethical boundaries.
- [`ambient-data/FEATURE_REFERENCE.md`](ambient-data/FEATURE_REFERENCE.md) — Exact 16-channel `HearthImmune ML v2` vector and exhaustive schemas for all 5 telemetry streams.
- [`ambient-data/reports/SUMMARY_REPORT.md`](ambient-data/reports/SUMMARY_REPORT.md) — Exact Clopper–Pearson 95% CIs (`0/281,268` M1/M2/`HearthMem` false alerts), Delta-LIF calm-skip ratio (`64.33%`), Bateman ODE cooldown decay, and syscall/edge totals.
- [`ambient-data/SCHEMA.json`](ambient-data/SCHEMA.json), [`ambient-data/manifests/run_provenance.json`](ambient-data/manifests/run_provenance.json) & [`ambient-data/manifests/MANIFEST.sha256`](ambient-data/manifests/MANIFEST.sha256) — Machine-readable schema, ISO provenance, and integrity manifest.

## Key Documentation (`scan-data/`)

- [`scan-data/README.md`](scan-data/README.md) — Executive summary, directory layout, headline results, and Python / Pandas / Polars / DuckDB quick-start examples.
- [`scan-data/METHODOLOGY.md`](scan-data/METHODOLOGY.md) — Full scientific and security methodology: ISO cryptographic provenance, air-gapped KVM threat model, multi-engine pipeline, sampling protocol, anti-leakage ML splits, statistical metrology, and defanging guarantees.
- [`scan-data/DATASET_CARD.md`](scan-data/DATASET_CARD.md) — Intended uses, evaluation hygiene, known limitations, biases, and ethical boundaries.
- [`scan-data/FEATURE_REFERENCE.md`](scan-data/FEATURE_REFERENCE.md) — Exhaustive reference for all `119` ML table columns, plus `census`, `deep_probes`, `packages`, and `content_index` schemas.
- [`scan-data/reports/SUMMARY_REPORT.md`](scan-data/reports/SUMMARY_REPORT.md) — Auto-generated scientific metrology report (exact Clopper–Pearson 95% CIs, `AM-07` PPV, `AM-23` latency quantiles, `AM-24` Python↔Rust parity, counterfactual provenance calibration, top FP/TP signals).
- [`scan-data/SCHEMA.json`](scan-data/SCHEMA.json) — Machine-readable schema, stratum definitions, and split policy.
- [`scan-data/manifests/run_provenance.json`](scan-data/manifests/run_provenance.json) & [`scan-data/manifests/MANIFEST.sha256`](scan-data/manifests/MANIFEST.sha256) — Cryptographic provenance and integrity manifest.

## Quick Verification & Loading

```sh
# Verify SHA-256 integrity of every file under scan-data/
(cd scan-data && sha256sum -c manifests/MANIFEST.sha256)

# Stream all 1,515,403 ML feature/verdict rows using pure Python stdlib
python3 -B scan-data/loader_example.py
```

## License

Licensed under the terms in [`LICENSE`](LICENSE).
