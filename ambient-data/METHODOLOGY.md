# Methodology — Air-Gapped Ambient Benign Runtime Telemetry (`ambient-data/`)

## 1. Scientific Motivation & Peer-Reviewed Literature Grounding

Static file corpora (such as `../scan-data/`) cannot capture **temporal process dynamics, benign syscall burstiness, filesystem churn, memory-mapping evolution, or idle-to-work-to-idle recovery** required to calibrate host-based anomaly detectors, provenance IDS (PIDS), and liquid neural sentinels without flooding users with false positives.

The telemetry schema, sampling cadences, workload mix, and split discipline of `ambient-data/` are explicitly grounded in the following peer-reviewed literature:

1. **Host-Based IDS & Syscall Context**
   - **LID-DS 2021** — Grimmer, Kaelble, Nirsberger, Schulze, Rucks, Hoffmann, Rahm (*CRITIS / Springer 2021*; and *Improving Host-based Intrusion Detection Using Thread Information*, 2021): Demonstrates the necessity of pairing syscall sequences with **thread counts, timing, and process metadata** to eliminate blind spots in pure syscall n-grams. Captured in `syscall_windows.csv.gz` + `immune_16ch_samples.csv.gz` (`threads`, `open_fds`, `sockets`, `comm`, `benign_role`).
   - **ADFA-LD** — Creech & Hu (*WCNC 2013; IEEE Trans. on Computers 2014*): Establishes normal Linux syscall baseline traces under realistic user/server tasks as the reference distribution for anomaly detection.
   - **BETH Dataset** — Highnam, Arulkumaran, Hanif, Jennings (*CAMLIS 2021, CEUR-WS*): Over 8M eBPF/kernel process events collected for unsupervised out-of-distribution (OoD) anomaly detection; informs our structured per-process `exec`/`fork`/`exit` schema (`process_lifecycle.jsonl.gz`) and `lineage_depth`.

2. **Experimental Hygiene, Anti-Leakage Splits & Base-Rate Fallacy**
   - **TESSERACT** — Pendlebury, Pierazzi, Jordaney, Kinder, Cavallaro (*USENIX Security 2019*): Identifies severe inflation of reported ML accuracy caused by random shuffling across time. `ambient-data/` mandates **strict contiguous chronological splits** (`0–40 min` `train`, `40–50 min` `val`, `50–60 min` `test`) AND supports **leave-one-distro-out** cross-OS generalization testing.
   - **Axelsson** (*ACM TISSEC 2000*): Formalizes the **base-rate fallacy** in intrusion detection. Even a 0.1% benign false-positive rate destroys positive predictive value (PPV) at realistic malware prevalence. We therefore report **exact finite-sample Clopper–Pearson 95% confidence intervals** (never asymptotic Wald intervals) across tens of thousands of benign runtime samples.

3. **Causal Provenance Graph Modeling (PIDS)**
   - **NoDoze** (Hassan et al., *NDSS 2019*), **UNICORN** (Han et al., *NDSS 2020*), **KAIROS** (Cheng et al., *IEEE S&P 2024*), **FLASH** (Rehman et al., *IEEE S&P 2024*): Demonstrate that correlating lightweight causal edges (`spawn`, `exec`, `file_create`, `file_write`, `file_rename`, `file_unlink`, `vma_rwx`) with **contextual benign-role tagging** (`build`, `backup`, `pkg`, `ide`, `server`, `shell`, `user_app`) drastically reduces alert fatigue while preserving sensitivity to multi-stage attacks. Captured in `provenance_edges.jsonl.gz`.

4. **HearthAV Liquid Sentinel & Conformal Metrology Foundations**
   - **Neural Circuit Policies (NCP)** — Lechner et al. (*Nature Machine Intelligence 2020*): 4-pillar sparse behavioral circuits preventing benign cross-talk.
   - **Liquid Time-Constant / Closed-Form Continuous-Depth ODEs** — Hasani et al. (*AAAI 2021; Nature Machine Intelligence 2022*): Dual-scale exact Bateman liquid dynamics verified across `P11_mixed_multitask` → `P12_cooldown_idle`.
   - **Delta-LIF Quiescent Gating** — Neil et al. (*ICML 2017*): Risk-weighted event-driven skipping of calm daemons (`skipped_quiescent`).
   - **Global Feature Monotonicity** — You et al. (*NeurIPS 2017*): Exact 16-channel monotone feature ordering in `FEATURE_NAMES`.
   - **Anchor-Bounded Conformal PID & Anytime-Valid e-Processes** — Angelopoulos et al. (*NeurIPS 2023*), Gibbs & Candès (*JMLR 2024*), Ramdas et al. (*Statistical Science 2023*): Tracked per-tick via `e_value`, `threshold_m1`, `threshold_m2`.

## 2. Air-Gapped KVM Isolation & Privilege Split

All four benign ISOs were processed inside ephemeral hardware-isolated QEMU/KVM guests (`hearthav-ambient-kvm:v1`, built strictly offline `--network=none` from `hearthav-iso-probe-kvm:v1`):

- **Host never mounts, extracts, or executes any ISO contents.** Each ISO is attached read-only (`:ro` Docker bind + QEMU `readonly=on`).
- **Zero external networking:** Docker `--network none` + QEMU `-nic none` (only loopback `lo` exists; verified programmatically in `run_meta.json`).
- **Container hardening:** `--cap-drop ALL` (with minimal `CHOWN`, `FOWNER`, `DAC_OVERRIDE` strictly for ext4 staging) and `--security-opt no-new-privileges:true`.
- **Guest privilege split:**
  - Outer telemetry supervisor runs inside the ephemeral KVM guest rootfs **only** to mount `tracefs`, read `trace_pipe` + `inotify` + `/proc`, and write defanged telemetry to `/out` (`rw,nosuid,nodev,noexec`).
  - Target OS userland binaries run inside `chroot /target_rw` (`nosuid,nodev`) strictly unprivileged via `setgroups([])`, `setgid(1000)`, `setuid(1000)`, and `prctl(PR_SET_NO_NEW_PRIVS, 1)` — verified before every run (`target_chroot_ok: true`).
- **ClamAV strictly excluded:** Zero ClamAV binaries, signatures, or hooks are present.
- **Red-team ISOs strictly refused:** `ambient_vm_runner.py` fails closed if any ISO path contains `redteam`, `kali`, or `parrot`.

## 3. Target Distro RootFS Construction & Toolchain Provenance

| Distro | ISO RootFS Mode | Execution Source | Compiler Note (`P06_dev_c_build_make`) |
| :--- | :--- | :--- | :--- |
| `debian-13.8-netinst` | `deb_pool_only` | Essential `.deb` packages unpacked offline via `dpkg-deb -x` inside `/scratch/debian_rootfs` (SUID/SGID stripped) | `kvm_host_gcc_ro` (`/opt/host_gcc`) |
| `linuxmint-27-cinnamon` | `single_squashfs` | `casper/filesystem.squashfs` ro lower + `/scratch` overlayfs upper | `kvm_host_gcc_ro` (`/opt/host_gcc`) |
| `pop-os-26.04` | `single_squashfs` | `casper_pop-os_.../filesystem.squashfs` ro lower + `/scratch` overlayfs upper (native `git` exercised in `P07`) | `kvm_host_gcc_ro` (`/opt/host_gcc`) |
| `ubuntu-26.04.1-desktop` | `layered_overlay` | 3-layer `minimal` + `standard` + `standard.live` ro lowers + `/scratch` overlayfs upper | `kvm_host_gcc_ro` (`/opt/host_gcc`) |

> **Transparency Note:** `debian-13.8-netinst` (base `.deb` pool) and `ubuntu-26.04.1-desktop` omit `gcc`/`make` from their default live/netinst images, while `linuxmint-27-cinnamon` and `pop-os-26.04` include `gcc`/`make`. For uniform cross-OS comparability, `P06_dev_c_build_make` invokes a read-only `/opt/host_gcc` toolchain (copied from the KVM base image's `gcc-13` + `binutils` + `libc6-dev`) strictly as `uid=1000` with `NoNewPrivs=1`, and **explicitly labels every affected row** with `toolchain_source="kvm_host_gcc_ro"` (`exe_bucket="opt_host_gcc"`).

## 4. Deterministic 12-Phase 3,600 s Workload Schedule

| Phase ID | Duration | Category | Default Benign Role | Workload Activities |
| :--- | ---: | :--- | :--- | :--- |
| `P01_cold_idle` | `300 s` | `idle` | `system_idle` | Baseline calm idle + background heartbeat log & index daemons |
| `P02_simple_docs` | `300 s` | `simple` | `user_app` | Markdown notes, CSV budget tables, `grep`/`sed`/`awk` searches |
| `P03_simple_files_downloads` | `300 s` | `simple` | `user_app` | Local bundle staging, `tar.gz`/`zip`/`zstd`/`xz`/`bzip2`, SHA-256 verification |
| `P04_simple_backup_crypto` | `300 s` | `simple` | `backup` | Incremental backup tarballs, `openssl dgst` & AES-256-CBC PBKDF2 round-trip |
| `P05_dev_python_project` | `360 s` | `dev` | `ide` | Multi-module Python package, `py_compile`, `unittest`, gzip JSONL outputs |
| `P06_dev_c_build_make` | `360 s` | `dev` | `build` | C11 multi-file library + `Makefile` (`gcc -O2 -Wall`, `ar`, `ld`, test binary run) |
| `P07_dev_vcs_patch_diff` | `240 s` | `dev` | `ide` | `diff -u` / `patch`, plus `git init/add/commit/log/diff` where distro ships `git` |
| `P08_dev_sqlite_data` | `300 s` | `dev` | `ide` | SQLite WAL-mode bulk inserts, indexed queries, aggregations, `DELETE`+`VACUUM` |
| `P09_dev_local_http_ipc` | `240 s` | `dev` | `server` | Loopback `127.0.0.1` HTTP server/client + `AF_UNIX` echo socket IPC |
| `P10_sys_pkg_audit` | `240 s` | `system` | `pkg` | Read-only `dpkg-query`, `/usr/share/doc` walk, `df`/`ps`/`uname` checks |
| `P11_mixed_multitask` | `360 s` | `mixed` | `build` | Rapidly interleaved docs, Python, SQLite, HTTP/IPC, backup, VCS tasks |
| `P12_cooldown_idle` | `300 s` | `idle` | `system_idle` | Return to calm idle (measures Bateman ODE decay & Delta-LIF recovery) |

Background ambient daemons run concurrently during idle/mixed phases (periodic JSON heartbeat log writer every `15–35 s` and local file-index refresh every `30–55 s`) to verify that benign cron-like chatter never accumulates into false alerts.

## 5. Defanging & Privacy Guarantees

Every emitted record is strictly sanitized before leaving the guest:
- **Zero raw command lines** — only `argv_shape_hash` (12-hex SHA-256 of structural token classes: `bin`, `flag`, `path`, `num`, `arg`).
- **Zero raw file paths or user filenames** — mapped to coarse `path_bucket` (`home_docs`, `home_downloads`, `home_py_proj`, etc.) + normalized extension class.
- **Zero raw file contents, memory dumps, or cryptographic keys.**
- **Zero ANSI escapes, bidi overrides, NUL bytes, or forbidden field names.**
- All output shards are capped at `<= 16 MiB` (target) / `<= 25 MiB` (hard gate) and verified by `verify_dataset_safety.py`.

## 6. Recommended Anti-Leakage Splits

- **Temporal (primary, TESSERACT-compliant):** Use the built-in `split` column (`train`: `0–40 min`, `val`: `40–50 min`, `test`: `50–60 min`). Note that `P11_mixed_multitask` and `P12_cooldown_idle` fall inside `test`, directly evaluating out-of-phase generalization and calm recovery.
- **Leave-One-Distro-Out (secondary):** Train on 3 distros, test on the held-out 4th distro to measure cross-OS robustness (e.g., Debian 13.8 `python3.13` vs Ubuntu/Mint/Pop!_OS `python3.14`).
