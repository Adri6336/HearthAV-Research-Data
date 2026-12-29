# Scientific & Air-Gapped Acquisition Methodology

This document records the complete scientific protocol, isolation architecture, sampling strategy, stratification taxonomy, statistical metrology, and defanging guarantees used to build the **HearthAV Air-Gapped Linux ISO Static Deep-Probing Corpus (v1)**.

- **Source HearthAV commit:** `4128dcd02e970e4bf35655395ef1f08a0d5b3b58`
- **Acquisition completed UTC:** `2026-12-29T09:34:31Z`
- **ClamAV excluded:** `true`
- **Rust `hearth-probe` (`probe_cli`) active:** `true`
- **KVM image tag:** `hearthav-iso-probe-kvm:v1` (`Linux 6.8.0-163-generic`, `LANDLOCK_ABI=4`)
- **Total ephemeral VM runs:** `27` (`19,531.4 s` / `5.43 h` aggregate wall time, `0` failed batches, `0` `.deb` extraction errors)

---

## 1. Scientific Objective & Why ClamAV Is Excluded

HearthAV is designed to protect Linux users — especially non-technical and elder desktop users — from **novel, unsigned, and AI-assisted threats** rather than simply matching historical signature hashes. Evaluating HearthAV's custom engines exclusively on synthetic lab fixtures risks severe optimistic bias (the *Synthetic-to-Wild Transfer Gap*, metric `AM-72`).

This dataset provides an independently sourced, real-world, cross-distribution static stress corpus targeting five core scientific goals:

1. **Wild Benign Base-Rate False-Positive Measurement (`AM-07`):** Quantify exact false-positive rates and Axelsson base-rate Positive Predictive Value (`PPV`) across hundreds of thousands of real, unexecuted OS files (`N = 269,478` unique benign files, `9×` the `N >= 29,957` zero-failure sample threshold).
2. **Stratified Dual-Use & Offensive Payload Evaluation:** Separate standard Debian/desktop base OS files from dual-use security tools and literal offensive payloads/webshells/exploits shipped by Kali and Parrot — preventing offensive packages from corrupting benign FP baselines while surfacing real detection gaps.
3. **Python ↔ Rust Parity Auditing (`AM-24`):** Measure exact verdict agreement and Cohen's κ across `1,203,502` paired evaluations of `HearthProbe-Py v4` and zero-unsafe Rust `hearth-probe`.
4. **Real-World Parser & Tail-Latency Profiling (`AM-23`):** Capture wall-clock `p50`/`p95`/`p99`/`p99.9`/`max` distributions and surface pathological real-world archives, debug binaries, and scripts exceeding the `250 ms` budget.
5. **ML Feature Extraction & Subjective Logic Calibration (`AM-14`):** Supply `1,515,403` fixed-schema 119-column feature vectors and `290,638` three-way counterfactual provenance triplets (`iso` / `cf_unowned` / `cf_tampered`) with leakage-free, source-package-grouped splits.

**ClamAV is intentionally excluded.** No `clamscan`, `hearth-engine`, `libclamav`, or `scanner.py` ClamAV path was ever packed, imported, or executed inside any VM. Every in-guest run explicitly asserted that no module containing `"clam"` or `"scanner"` existed in `sys.modules`.

---

## 2. Source ISO Inventory & Cryptographic Provenance

All six ISOs were hashed whole-file on the host (`sha256sum`, read-only) and verified verbatim in [`manifests/run_provenance.json`](manifests/run_provenance.json).

| Side | Dataset Distro ID | ISO Filename | Size | SHA-256 | Mount Mode | Batches | Wall Time |
| :--- | :--- | :--- | ---: | :--- | :--- | ---: | ---: |
| `benign` | `debian-13.8-netinst` | `debian-13.8.0-amd64-netinst.iso` | `758 MiB` | `3770c7a54890f7574a68a8b402e553806a81d6bccfb379554caad3a9a857931e` | `deb_pool_only` (`725` `.deb`/`.udeb`) | 1 | `504.3 s` |
| `benign` | `linuxmint-27-cinnamon` | `linuxmint-27-cinnamon-64bit.iso` | `3.1 GiB` | `ec7a7bf20016d2fcc571f3ab677a153086d190c2a956fd15d85e822f48aabbec` | `single_squashfs` (`casper/filesystem.squashfs`) + `.deb` pool | 3 | `1,522.0 s` |
| `benign` | `pop-os-26.04` | `pop-os_26.04_amd64_generic_9.iso` | `2.9 GiB` | `6be1bc1aec9a623d3c2ef766ef6a985eca24915b2f62f3cf4aff5c1032450e11` | `single_squashfs` (`casper/filesystem.squashfs`) + `.deb` pool | 3 | `1,187.4 s` |
| `benign` | `ubuntu-26.04.1-desktop` | `ubuntu-26.04.1-desktop-amd64.iso` | `6.1 GiB` | `601e30fbf5d97759367c632e2c33630665039b7e2158fd068403da3ccf1bda1f` | `layered_overlay` (`minimal` + `standard` + `standard.live`) + `.deb` pool | 3 | `1,358.1 s` |
| `redteam` | `parrot-security-7.5` | `Parrot-security-7.5_amd64.iso` | `7.3 GiB` | `37336807e077fa709fb4d8db75ada9dce0316b64e0badb046d21e0e99c369f97` | `single_squashfs` (`live/filesystem.squashfs`) + `.deb` pool | 5 | `2,432.7 s` |
| `redteam` | `kali-2026.4-everything` | `kali-linux-2026.4-installer-everything-amd64.iso` | `15 GiB` | `456814f1425500932c934c8d2476cecdff85b73803461b1b6bee50fa0fe8dd42` | `deb_pool_only` (`5,986` `.deb`/`.udeb`) | 12 | `12,526.9 s` |

> **Honest provenance note — Ubuntu 26.04.1:** A stale `.aria2` control file was present alongside `ubuntu-26.04.1-desktop-amd64.iso` before probing. Inside KVM, all three SquashFS layers (`casper/minimal.squashfs`, `casper/minimal.standard.squashfs`, `casper/minimal.standard.live.squashfs`) mounted cleanly as a read-only `overlayfs` with `mount_errors: ""`, `0` `.deb` extraction errors, and only `74` unprivileged `uid=1000` permission denials across `223,221` files (`0.033%`), confirming the image contents read cleanly.

---

## 3. Hardware-Isolated Air-Gapped KVM Threat Model & Architecture

Because Kali Everything and Parrot Security contain real exploits, webshells, post-exploitation payloads, and potentially malformed packages, every ISO was treated as **fully untrusted input**:

```text
Host OS (never mounts, unpacks, or executes ISO content; read-only sha256sum + :ro bind only)
  └─ Docker Container (`--network none --cap-drop ALL --security-opt no-new-privileges:true`)
       └─ QEMU/KVM Hardware Guest (`-accel kvm -cpu host -nic none`, Linux 6.8.0-163-generic, Landlock ABI 4)
            ├─ /dev/vda  guest rootfs.ext4 (ro + RAM tmpfs overlayfs; SUID/SGID stripped)
            ├─ /dev/vdb  payload.ext4      (ro + RAM tmpfs overlayfs; HearthAV Python + lab scripts ONLY)
            ├─ /dev/vdc  /out              (rw,nosuid,nodev,noexec; uid=1000; gzipped defanged JSONL only)
            ├─ /dev/vdd  /scratch          (rw,nosuid,nodev,noexec; uid=1000; ephemeral single-.deb unpack)
            └─ /dev/vde  target.iso        (readonly=on, raw)
                 ├─ /iso                   (iso9660/udf, ro,nosuid,nodev,noexec)
                 └─ /target_rootfs         (squashfs or multi-lowerdir overlayfs, ro,nosuid,nodev,noexec)
```

### Enforced Isolation Controls

1. **Zero host extraction or mounting:** The host only computed whole-file SHA-256 checksums and passed the ISO read-only (`-v <iso>:/iso/target.iso:ro` → QEMU `readonly=on`).
2. **Double air-gap:** Docker runs `--network none` and QEMU runs `-nic none`. Only loopback `lo` exists inside the guest; outbound TCP/UDP fails immediately with `ENETUNREACH` (`errno 101`).
3. **Immutable `noexec` mounts:** `/iso`, `/target_rootfs`, `/scratch`, and `/out` all enforce `nosuid,nodev,noexec`. Execution attempts on `/scratch` and `/out` were verified to fail with `EACCES`.
4. **Unprivileged execution:** In-guest probing runs via `setpriv --reuid=1000 --regid=1000 --clear-groups --no-new-privs` with `CapEff=0000000000000000`.
5. **Zero untrusted execution:** No binary, script, interpreter, or `.deb` maintainer script (`preinst`/`postinst`/etc.) from any ISO is ever executed. Packages are unpacked strictly via `dpkg-deb --control` + `dpkg-deb -x` into `noexec` `/scratch`.
6. **Symlink & special-file resistance:** Every file walk uses `followlinks=False`, every open pins the terminal inode via `O_PATH | O_NOFOLLOW` + `S_ISREG` + `O_RDONLY | O_NONBLOCK | O_CLOEXEC`. When results exit the guest via userspace `debugfs -R "rdump"`, all symlinks, device nodes, FIFOs, and sockets are deleted.
7. **Pre-airgap Rust compilation:** The zero-unsafe Rust `hearth-probe` `probe_cli` release binary (`3.0 MiB`) was compiled in a separate build container **with zero ISOs mounted**, then baked into the offline-built `hearthav-iso-probe-kvm:v1` image (`docker build --network=none`).
8. **Pre-campaign isolation gate (`smoke_iso_kvm.py`):** Verified all controls above inside KVM (`uid=1000`, `gid=1000`, `groups=[]`, `NoNewPrivs=1`, `CapEff=0`, `net_ifaces=["lo"]`, `noexec` on `/scratch` and `/out`, `clam_modules_loaded=[]`, `rust_probe_present=true`, `rc=0`) before any real ISO was attached.

### Guest Execution Reliability & Scalability

- **SquashFS mode** (Mint, Pop!_OS, Ubuntu, Parrot): Pre-loads `/target_rootfs/var/lib/dpkg/status` and all `info/*.md5sums` (handling merged-`/usr` aliases) and shards files deterministically via `blake2b(rel_path) % shard_total` across `2` shards (Mint/Pop!_OS/Ubuntu) or `4` shards (Parrot). Each shard processes `250`-file chunks across `8` worker processes using `as_completed`.
- **`.deb` pool mode** (Debian netinst, Kali Everything, plus live-ISO `pool/` supplements): Uses a **2-phase scheduler** so giant packages never stall a single core:
  - *Phase 1 (small/medium `.deb`s `<= 10 MiB`):* Unpacked and probed in parallel across `8` workers (`chunk_size=2`), immediately deleting each unpacked package directory after probing.
  - *Phase 2 (giant `.deb`s `> 10 MiB`, e.g., `code-oss`, `exploitdb`, `dradis`, `defectdojo`, `firmware-*`, `openjdk-*`):* Unpacked one at a time into `/scratch/giant_pkg/` and fanned out across **all `8` workers** in `250`-file chunks, then wiped immediately.
- **Per-file `SIGALRM` timeout guards:** `15 s` for Python `hearthprobe`, `10 s` for `inspection.py`, and `15 s` for `HearthProbe Deep v1` so pathological files are recorded cleanly instead of hanging a worker.

---

## 4. Multi-Engine Static Analysis Pipeline

Every probed file is analyzed using only HearthAV's zero-execution static engines (zero ClamAV):

| Engine | Role | Caps / Mode |
| :--- | :--- | :--- |
| **`hearthprobe_deep_rules`** | Higher-order entropy (`H0`, `H1`, `H2`, `H∞`, Rényi spread, even/odd/non-zero), Miller-Madow lag-1 MI, zlib/NCD, Friedman IoC, Mantovani low-entropy packing, b64-cipher/XOR, LangSec 3-window nature + chameleon classifier, zero-exec Pickle/PyTorch ZIP/Safetensors/GGUF auditors. | Feature extraction on `<= 2 MiB` prefix (`<= 128 KiB` for info theory); text regexes on `<= 256 KiB`. |
| **Rust `hearth-probe` (`probe_cli`)** | Zero-unsafe multi-stage static engine (`#![forbid(unsafe_code)]`) run in batched `--manifest-jsonl` mode in **both** `hinted` (with filename) and `content_only` (empty hint) modes. | `<= 16 MiB` (`--max-bytes 16777216`), `O_PATH \| O_NOFOLLOW`. |
| **Python `hearthprobe` (v4 Stages 0–4B)** | Container carving/polyglots (Stage 0), normalization & multi-codec/XOR deobfuscation (Stage 1), language-agnostic Abstract Capability Graph (Stage 2), zero-symbol ELF/bytecode analysis (Stage 3), statistical unknown-threat obfuscation scorer (Stage 4B), calibrated fusion (Stage 4). | `<= 16 MiB` prefix buffer; `15 s` per-file alarm. |
| **`inspection.py`** | Pure static rules for ELF (`binary`: memfd/WX/packed/IMDS/secret-stores) and scripts (`imds_harvest`, `reverse_shell`, `has_inplace_crypto_rewrite`). | `<= 8 MiB` ELF / `<= 1 MiB` script; `10 s` per-file alarm. |
| **`HearthProbe Deep v1` + HearthShell Specialists** | Cross-engine fusion with `hearthprobe_deep_rules` + `HearthShell` AST/PS/PDG/binary specialists + Subjective Logic `(b, d, u, a, dissonance)` opinion & anytime-valid `e_deep` value. | Computed once per selected file; counterfactuals fused in `O(1)`. |

---

## 5. Census, Deduplication, Sampling & Counterfactual Provenance Protocol

1. **100% Regular-File Census (`census_part_*.jsonl.gz`):** Every readable regular file across all 6 ISOs receives a full metadata, package, `dpkg` MD5 verification status (`verified` / `tampered` / `owned_no_md5` / `unowned` / `io_error`), stratum, SHA-256, and ML split row.
2. **Per-Distro Content Deduplication (`features_part_*.csv.gz`):** Within each distro, features and engine verdicts are emitted once per unique `(content_sha256, ext)` pair (`1,515,403` rows), avoiding redundant computation and skewing from duplicate assets. Across all 6 distros, `content_index_part_*.csv.gz` links all `1,065,702` unique global SHA-256 blobs (`261,554` shared across distros).
3. **100% Rust Scan + Priority-Complete Python Full Scan:**
   - **Rust `probe_cli`** runs on **100%** of unique `(content_sha256, ext)` files (`1,515,403` scans).
   - **Python `hearthprobe` + `inspection.py`** runs on **100%** of:
     - Any file flagged by Rust `probe_cli` (`rust_detected == 1`),
     - Any file in `redteam_offensive_payload`, `redteam_dual_use_tool`, or `benign_security_admin`,
     - Any ELF, PE/MZ, script, non-doc-`.gz` archive, ML artifact, chameleon, executable-bit file, or high-entropy file (`H1 >= 7.2` and `size >= 512 B`).
   - Low-risk pure data/docs/media/doc-`.gz` manuals fall through to a deterministic `blake2b(sha256) % 100` stratified sample (`10%` on SquashFS/Kali, `15%` on smaller `.deb` pools), recorded explicitly in `scan_reason`.
   - Total full-scanned by **both** Python and Rust: **`1,203,502`** unique files (`79.4%` of all unique blobs).
4. **Counterfactual Provenance Triplets (`deep_probes_part_*.jsonl.gz`):**
   - Run on **100%** of all flagged files (Python, Rust, or `inspection.py`), all ML artifacts, polyglots, chameleons, and high-priority payload directories (`/usr/share/webshells/`, `/usr/share/metasploit-framework/modules/payloads/`, `/usr/share/nishang/`, `/usr/share/powersploit/`), plus `25%` deterministic sampling of unflagged massive payload archives (e.g., `exploitdb`, `nuclei-templates`), `15%` of high-entropy opaque files (`H1 >= 7.5`), and a `5–10%` stratified baseline of unflagged full-scanned files.
   - To avoid `3×` redundant scanning while remaining **bit-for-bit identical**, bytes are inspected once and fused through `hearthprobe_deep._fuse_and_build` under three provenance hypotheses:
     - `iso` — Genuine package ownership & MD5 verification status from the source ISO.
     - `cf_unowned` — Same exact bytes treated as an unowned file (simulating a drop in `/tmp`).
     - `cf_tampered` — Same exact bytes treated as a modified OS package binary (`provenance:tampered_os_package`).

---

## 6. Ground-Truth 8-Stratum Taxonomy & Anti-Leakage ML Splits

Kali and Parrot ship literal webshells, exploit PoCs, and dual-use penetration-testing frameworks alongside ordinary Debian desktop packages. Every file is deterministically classified by `stratify.py` using normalized POSIX paths, Debian package name, `Source` package name, `Section`, and file extension:

| Stratum | Side | Definition | Intended Evaluation Role |
| :--- | :--- | :--- | :--- |
| `benign_os_base` | Benign | Standard Debian/Ubuntu/Mint/Pop!_OS binaries, libs, scripts, configs. | **Primary FP / `AM-07` PPV baseline** |
| `benign_dev_docs` | Benign | Docs, manpages, info, locales, fonts, icons, themes, media on benign distros. | **Primary FP / `AM-07` PPV baseline** |
| `benign_security_admin` | Benign | Dual-use admin/crypto/network tools shipped on benign distros (`nmap`, `tcpdump`, `openssl`, `john`, `yara`, etc.). | Secondary dual-use friction audit |
| `redteam_os_base` | Red-team | Standard Debian/desktop base packages inside Kali/Parrot. | Cross-distro benign consistency check |
| `redteam_dev_docs` | Red-team | Docs, manpages, fonts, media, and locales on Kali/Parrot. | Non-payload red-team noise check |
| `redteam_wordlist_data` | Red-team | Passive wordlists and dictionaries (`rockyou`, `wordlists`, `seclists` outside `Payloads/`/`Web-Shells/`). | Data-vs-payload separation check |
| `redteam_dual_use_tool` | Red-team | Pentest, recon, forensics, wireless, and reversing packages (`impacket`, `scapy`, `radare2`, `ghidra`, `sqlmap`, etc.). | Dual-use review & dissonance evaluation |
| `redteam_offensive_payload` | Red-team | Literal offensive payloads, webshells, exploit PoCs, and C2 templates (`webshells`, `exploitdb`, `metasploit` payloads/exploits, `nishang`, `powersploit`, `beef-xss`, `peass`, `seclists/Payloads/`, `seclists/Web-Shells/`). | **Novel-threat / offensive capability recall** |

### Leakage-Free ML Splitting

Train/Validation/Test (`70 / 15 / 15`) and 5-fold cross-validation (`cv_fold` in `{0, 1, 2, 3, 4}`) are assigned deterministically via:

```text
val = uint64_be(blake2b(key=(source_pkg or content_sha256), digest_size=8))
ml_split = "train" if (val % 100) < 70 else ("val" if (val % 100) < 85 else "test")
cv_fold  = val % 5
```

Grouping strictly on Debian `source_pkg` (falling back to `content_sha256` when unowned) guarantees that binaries compiled from the same upstream package or identical content shared across distros **never leak** between train, validation, and test splits.

---

## 7. Statistical Metrology & Epistemic Honesty

All summary statistics in [`reports/SUMMARY_REPORT.md`](reports/SUMMARY_REPORT.md) and [`reports/metrics_summary.json`](reports/metrics_summary.json) are computed using HearthAV's zero-dependency statistical library (`HearthAV/tools/audit_lab/stats.py`):

- **Exact Binomial CIs:** Two-sided 95% **Clopper–Pearson** confidence intervals (via regularized incomplete beta / Lentz continued fraction).
- **Axelsson `AM-07` Base-Rate PPV:** Projected strictly over unique `benign_os_base` + `benign_dev_docs` files (`N = 269,478`), assuming `TPR = 0.90`, at prevalences `π = 10⁻³` and `π = 10⁻⁴`.
- **`AM-23` Tail Latency:** Empirical order-statistic quantiles (`p50`, `p95`, `p99`, `p99.9`, `max`) and count of files exceeding `250 ms`.
- **`AM-24` Python ↔ Rust Parity:** Confusion matrix `[both, py_only; rs_only, neither]`, exact agreement rate, and chance-corrected **Cohen's κ**.
- **Error Transparency:** All `213` IO errors (`0.011%` of `1,860,401` files) occurred exclusively in SquashFS live images when unprivileged `uid=1000` encountered restricted `0600`/`0700` files (e.g., system shadow/private-key files). `.deb` extraction errors: **`0` across all 6 ISOs**.

---

## 8. Defanging, Safety & Fail-Closed Publication Gate

1. **In-guest defanging:** Raw file bytes, decoded literals, source excerpts, `stdout`/`stderr`, and rule `detail` substrings are never written to output streams. Only canonical signal IDs, MITRE ATT&CK codes, numeric features, and hashes are emitted.
2. **String sanitization:** Paths, package names, and rule identifiers pass through `hearthprobe_deep_rules.sanitize_display_text` (NFKC normalization, combining-mark cap, ANSI escape stripping, BiDi override escaping, control-char stripping, length capping).
3. **GitHub-safe sharding:** All tabular data files are gzip-9 compressed and rotated cleanly below `18 MiB` (`max` observed shard: **`16.32 MiB`**).
4. **Fail-closed verification (`verify_dataset_safety.py`):** Every file under `scan-data/` passed:
   - Size cap `<= 25 MiB` (`max_file_mib: 16.32`)
   - Strict extension allowlist (`.md`, `.json`, `.py`, `.sha256`, `.jsonl.gz`, `.csv.gz`)
   - Zero symlinks, zero forbidden raw column/field names (`raw_bytes`, `content`, `payload`, `decoded_literal`, `source_code`, `detail`, etc.)
   - Streaming decompression & JSON/CSV structural validation across all **`4,748,129` data rows**
   - Zero NUL bytes, PEM private keys, AWS keys, GitHub PATs, ANSI escapes, or BiDi override sequences
   - Exact SHA-256 verification against [`manifests/MANIFEST.sha256`](manifests/MANIFEST.sha256)

---

## 9. Reproducibility & Verification Commands

```sh
# 1. Verify SHA-256 integrity of every file in scan-data/
(cd scan-data && sha256sum -c manifests/MANIFEST.sha256)

# 2. Verify streaming loader reads all 1,515,403 ML rows cleanly
python3 -B scan-data/loader_example.py

# 3. Reproduce acquisition from the main HearthAV repository (at commit 4128dcd0)
#    (Requires the 6 ISOs placed in research/corpus/{benign,redteam}/ and /dev/kvm)
python3 -B research/iso_corpus_lab/smoke_iso_kvm.py
python3 -B research/iso_corpus_lab/run_acquisition.py
python3 -B research/iso_corpus_lab/build_dataset.py
python3 -B research/iso_corpus_lab/verify_dataset_safety.py research/iso_corpus_lab/export_repo/scan-data
```
