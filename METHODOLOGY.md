# Scientific & Air-Gapped Acquisition Methodology

## Isolation Architecture
Every untrusted ISO was analyzed exclusively inside an ephemeral, hardware-accelerated QEMU/KVM guest (`hearthav-iso-probe-kvm:v1`, Linux 6.8 KVM, Landlock ABI v4):
1. **Zero host mounting/extraction:** The host only computed whole-file SHA-256 digests and attached each ISO strictly read-only (`:ro` + QEMU `readonly=on`).
2. **Air-gapped network:** Docker `--network none` and QEMU `-nic none` (only loopback `lo` exists inside the guest).
3. **Immutable `noexec` mounts:** `/iso`, `/target_rootfs` (SquashFS or read-only multi-layer `overlayfs`), `/scratch`, and `/out` are all mounted `nosuid,nodev,noexec`.
4. **Unprivileged execution:** In-guest probing runs as `tester` (`uid=1000`, `gid=1000`, `--clear-groups`, `--no-new-privs`, `CapEff=0`).
5. **Userspace extraction:** Results leave the guest via userspace `debugfs -R "rdump"`, with all symlinks, FIFOs, sockets, and device nodes deleted.
6. **Zero untrusted execution:** No binary, script, or `.deb` maintainer script from any ISO is ever executed; files are pinned via `O_PATH | O_NOFOLLOW` + `S_ISREG`.

## Ground-Truth Stratification & Anti-Leakage ML Splits
- Every file is assigned to one of 8 deterministic strata (`benign_os_base`, `benign_security_admin`, `benign_dev_docs`, `redteam_os_base`, `redteam_dual_use_tool`, `redteam_offensive_payload`, `redteam_wordlist_data`, `redteam_dev_docs`).
- Train/Val/Test (`70/15/15`) and 5-fold CV indices are assigned deterministically via `blake2b(source_pkg or content_sha256)` so identical content or binaries from the same Debian source package never leak across splits.

## Statistical Metrology
- Binomial rates report exact two-sided 95% **Clopper–Pearson** confidence intervals via `HearthAV/tools/audit_lab/stats.py`.
- `AM-07` base-rate PPV is projected at real-world prevalence `pi = 1e-3` and `1e-4` strictly over `benign_os_base` + `benign_dev_docs` (never red-team tools).
- Latency distributions report `p50`, `p95`, `p99`, `p99.9`, and `max` wall-clock milliseconds per file.
- Python↔Rust parity (`AM-24`) reports exact agreement rate and Cohen's kappa across every unique file scanned by both engines.
