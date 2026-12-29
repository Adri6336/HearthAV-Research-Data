# HearthAV Ambient Benign Runtime Telemetry Corpus (`ambient-data/`, v1)

Four **full 1-hour (`3,600 s`)** synchronized, air-gapped, fully defanged **ambient benign runtime** telemetry captures across four Linux distributions:

- `debian-13.8-netinst` (offline unpacked base `.deb` userland)
- `linuxmint-27-cinnamon` (`casper/filesystem.squashfs`)
- `pop-os-26.04` (`casper_pop-os_26.04_.../filesystem.squashfs`)
- `ubuntu-26.04.1-desktop` (3-layer `minimal` + `standard` + `standard.live` overlayfs)

Each capture executes a deterministic **12-phase simple-user + developer workload schedule** (plus continuous ambient background log/index daemons) strictly unprivileged (`uid=1000`, `gid=1000`, `NoNewPrivs=1`, `nosuid,nodev`) inside hardware-isolated, networkless (`-nic none`, loopback `lo` only) QEMU/KVM guests. **ClamAV is strictly excluded.**

## Headline Totals

| Stream | Directory | Format | Total Rows |
| :--- | :--- | :--- | ---: |
| 1 Hz system / kernel / `inotify` / `HearthImmune` summary | `data/time_series/<distro>/` | `.csv.gz` | `14,427` |
| 2 s per-process exact 16-ch `HearthImmune ML v2` + `HearthMem` | `data/immune_16ch/<distro>/` | `.csv.gz` | `281,268` |
| 5 s aggregated syscall-class histograms | `data/syscall_windows/<distro>/` | `.csv.gz` | `9,564` |
| Process lifecycle (`exec` / `fork` / `exit`) | `data/process_lifecycle/<distro>/` | `.jsonl.gz` | `41,059` |
| Defanged causal provenance graph edges | `data/provenance_edges/<distro>/` | `.jsonl.gz` | `63,385` |

- **Kernel `tracefs` events captured:** `3,067,623` (`dropped`: `0`)
- **`inotify` filesystem mutations:** `36,307`
- **Delta-LIF calm-skip ratio:** `64.33%`
- **Benign M1+ false-alert rate:** 0/281,268 (0.0000%; 95% CI [0.0000%, 0.0013%])
- **Benign M2+ false-alert rate:** 0/281,268 (0.0000%; 95% CI [0.0000%, 0.0013%])

## Documentation Index

- [`METHODOLOGY.md`](METHODOLOGY.md) — Peer-reviewed scientific grounding (LID-DS 2021, ADFA-LD, BETH 2021, TESSERACT 2019, Axelsson 2000, NoDoze/UNICORN/KAIROS/FLASH, NCP/Liquid ODE/Delta-LIF/Conformal PID/e-processes), threat model, KVM privilege split, 12-phase schedule, toolchain provenance, anti-leakage splits, and defanging guarantees.
- [`DATASET_CARD.md`](DATASET_CARD.md) — Intended uses, evaluation hygiene, known limitations, biases, and ethical boundaries.
- [`FEATURE_REFERENCE.md`](FEATURE_REFERENCE.md) — Exhaustive column/field definitions for all 5 streams and the exact 16-channel `HearthImmune ML v2` vector.
- [`reports/SUMMARY_REPORT.md`](reports/SUMMARY_REPORT.md) — Exact Clopper–Pearson 95% CIs, Bateman ODE cooldown decay, per-phase bursts, syscall/edge distributions.
- [`SCHEMA.json`](SCHEMA.json) — Machine-readable schema, phase schedule, and temporal split specification.
- [`manifests/run_provenance.json`](manifests/run_provenance.json) & [`manifests/MANIFEST.sha256`](manifests/MANIFEST.sha256) — Cryptographic ISO provenance and SHA-256 integrity manifest.

## Quick Start

```sh
# Verify SHA-256 integrity
(cd ambient-data && sha256sum -c manifests/MANIFEST.sha256)

# Stream summary & verify schema using pure Python stdlib
python3 -B ambient-data/loader_example.py
```
