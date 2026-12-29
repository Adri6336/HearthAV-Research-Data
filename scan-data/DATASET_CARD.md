# Dataset Card — HearthAV `scan-data/` (v1)

## Summary

A defanged, cross-distribution static analysis telemetry corpus covering **`1,860,401` regular files** (`1,515,403` unique ML feature/verdict rows, `290,638` counterfactual `HearthProbe Deep v1` records) drawn from 4 benign Linux distributions (`debian-13.8-netinst`, `linuxmint-27-cinnamon`, `pop-os-26.04`, `ubuntu-26.04.1-desktop`) and 2 red-team security distributions (`parrot-security-7.5`, `kali-2026.4-everything`). All telemetry was collected exclusively inside hardware-isolated, air-gapped QEMU/KVM guests with **ClamAV excluded**.

## Intended Uses

- **Benign False-Positive Hardening:** Identify and suppress high-volume heuristic FPs on real Linux OS binaries, debug symbols, firmware blobs, bootloaders, docs, and developer runtimes (e.g., `elf.rwx_segment_wx_violation`, `linux-firmware*`, `syslinux-common`, `code-oss`, `openjdk-*`).
- **Novel-Threat & Dual-Use Capability Evaluation:** Measure recall and review precision across stratified offensive payloads (`webshells`, `exploitdb`, `metasploit`, `nishang`, `powersploit`, `peass`, `poshc2`) without contaminating benign FPR baselines.
- **ML Training & Confidence Calibration (`AM-14`):** Train lightweight tabular classifiers, anomaly detectors, rankers, and probability calibrators over 119 fixed-schema static features using leakage-free source-package-grouped splits.
- **Subjective Logic & Provenance Calibration:** Evaluate how `(b, d, u, a, dissonance)` and `risk_score_100` shift across `iso` (verified OS package), `cf_unowned` (simulated `/tmp` drop), and `cf_tampered` (simulated modified OS binary) hypotheses.
- **Python ↔ Rust Parity Auditing (`AM-24`):** Diagnose the `4,933` verdict divergences (`1,646` Python-only, `3,287` Rust-only) across `1,203,502` paired evaluations.
- **Parser & Tail-Latency Profiling (`AM-23`):** Target the `6,918` Python / `1,158` Rust files exceeding `250 ms` and fix misclassifications (e.g., Ruby `.gem` archives currently tagged `media_font`).

## Recommended Evaluation Hygiene

1. **Always use the provided splits (`ml_split` / `cv_fold`):** Do not randomly re-split rows. Random splits leak identical binaries across distros and sibling binaries from the same Debian `source_pkg`.
2. **Respect `full_scanned == 1`:** Rows with `full_scanned == 0` were scanned by **Rust `probe_cli`** and feature extractors only (Python `hearthprobe` was skipped for low-risk doc/media sampling). Filter `WHERE full_scanned = 1` when computing Python metrics or Python↔Rust parity.
3. **Use `content_index_part_*.csv.gz` for global deduplication:** `261,554` content blobs appear in multiple distros. Join/deduplicate on `content_sha256` before reporting global cross-distro unique-file rates.
4. **Never treat Kali or Parrot wholesale as benign:** Compute `AM-07` benign FPR/PPV strictly on `benign_os_base` + `benign_dev_docs` (and optionally `redteam_os_base` as a cross-check), never on `redteam_dual_use_tool` or `redteam_offensive_payload`.
5. **Handle sentinel values explicitly:** See [`FEATURE_REFERENCE.md`](FEATURE_REFERENCE.md) for `-1` / `-1.0` sentinels on unscanned fields and `|`-delimited multi-label string columns.

## Out-of-Scope / Known Limitations

- **No end-user home files:** Does not cover personal PDFs, Office documents, browser caches/extensions, SSH keys, or user-authored source repositories.
- **No live wild malware corpus:** `redteam_offensive_payload` consists of packaged security-distro offensive tools, webshells, and exploit PoCs — not a chronologically split wild malware feed (does not satisfy TESSERACT `AM-11` longitudinal drift testing on its own).
- **No dynamic/runtime telemetry:** Strictly static zero-execution analysis; no eBPF, `/proc`, syscall, memory, or network pcap observations.
- **No ClamAV verdicts:** Excluded intentionally to focus on HearthAV's novel-threat detection engines.
- **Heuristic stratification:** The 8 strata are assigned via transparent deterministic rules (`stratify.py`); edge-case dual-use tools can contain both benign admin utilities and offensive modules inside the same Debian package.
- **Permission gaps:** `213` of `1,860,401` files (`0.011%`) were unreadable by unprivileged `uid=1000` inside mounted SquashFS images (`prov_status = "io_error"`).
- **Binary sample caps:** Full engine scans inspect up to `16 MiB` prefix per file (`truncated = 1` flags larger files); ML statistical features inspect up to `2 MiB` (`128 KiB` for deep info theory); text regexes inspect up to `256 KiB`.

## Safety, Privacy & Ethical Boundaries

- Zero raw file bytes, binaries, scripts, shellcode, webshells, exploit source code, decoded literals, or rule `detail` excerpts are included.
- Zero personal user data or private credentials are present (source ISOs are public Linux distributions).
- All string fields are sanitized against ANSI escapes, BiDi overrides, combining-mark bombs, control chars, and length-capped.
- Every shard is verified fail-closed (`verify_dataset_safety.py`, `error_count: 0`) and SHA-256 checksummed in [`manifests/MANIFEST.sha256`](manifests/MANIFEST.sha256).
