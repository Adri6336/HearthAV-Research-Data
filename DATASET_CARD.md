# Dataset Card — HearthAV-Research-Data

## Intended Use
- Hardening HearthAV's zero-execution static threat detection engines against **real-world false positives** on benign Linux OS distributions.
- Evaluating **novel/unsigned threat recall** across stratified offensive payloads, webshells, and exploit templates shipped by security distributions (Kali / Parrot) — **without conflating dual-use tools or offensive packages with benign OS noise**.
- Training, calibrating (`AM-14`), and benchmarking ML models (gradient-boosted trees, calibration curves, anomaly detectors, Subjective Logic belief heads) using leakage-free source-package-grouped splits.
- Measuring **Python↔Rust parity (`AM-24`)**, **tail latency (`AM-23`)**, and **dpkg provenance / dissonance calibration**.

## Out-of-Scope / Known Limitations
- Does **not** include end-user home-directory files (personal PDFs, Office docs, browser extensions/caches, or user-built developer repos).
- Does **not** include dynamic runtime/eBPF/network behavior telemetry.
- Does **not** include ClamAV verdicts (explicitly excluded by design).
- Stratification labels are transparent heuristic rules (`stratify.py`) based on Debian package ownership, section metadata, and canonical path prefixes. Some dual-use security tools legitimately exhibit malicious-looking capabilities (e.g., raw sockets, exploit templates).

## Defanging & Safety
- All raw file bytes, source excerpts, decoded literals, and rule `detail` strings are stripped inside the air-gapped KVM guest prior to emission.
- Strings are sanitized against ANSI escapes, BiDi overrides, control characters, and length-capped.
- Every shard is verified by a fail-closed scanner checking file sizes, allowed extensions, schema validity, NUL bytes, and secret patterns.
