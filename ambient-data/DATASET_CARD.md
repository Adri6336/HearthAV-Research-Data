# Dataset Card — `ambient-data/` (HearthAV Ambient Benign Runtime Telemetry v1)

## Intended Uses
- Calibrating benign false-positive rates and exact Clopper–Pearson upper bounds for host-based anomaly detectors, `HearthImmune ML v2` (M10f liquid sentinel), and `HearthMem`.
- Training and evaluating unsupervised / one-class benign temporal models (liquid ODEs, Transformers, GNN/PIDS models, autoencoders, e-process change detectors).
- Studying cross-distribution invariance across Debian 13.8, Linux Mint 27, Pop!_OS 26.04, and Ubuntu 26.04.1.
- Benchmarking Delta-LIF calm-skip power savings and Bateman ODE cooldown dynamics.

## Out-of-Scope Uses
- Do NOT use as a standalone classifier benchmark without pairing against held-out malicious/red-team traces (all rows in `ambient-data/` are **benign**).
- Do NOT claim desktop GUI browser/GPU coverage (these are headless air-gapped KVM sessions executing CLI/userland/developer workloads without X11/Wayland rendering or external internet).

## Known Limitations & Biases
1. **Headless CLI / synthetic workloads:** No interactive human mouse/keyboard jitter, browser WebGL/V8 JIT, or live internet downloads.
2. **Compiler toolchain provenance:** `P06_dev_c_build_make` uses read-only `/opt/host_gcc` (`toolchain_source="kvm_host_gcc_ro"`) uniformly across all 4 distros because `debian-13.8-netinst` and `ubuntu-26.04.1-desktop` omit `gcc`/`make` by default.
3. **Tracefs ring-buffer & per-second emit caps:** Per-second caps (`120` lifecycle events/s, `150` provenance edges/s) prevent extreme bursts from exploding shard sizes; aggregate syscall counts in `time_series_1hz.csv.gz` and `syscall_windows.csv.gz` are **uncapped**, and exact kernel ring-buffer drops are transparently tracked in `trace_dropped_cum`.
4. **Synthetic heuristic features:** Channels `persist_surface_touch` and `cred_or_decoy_touch` are `0.0` in pure benign sessions (no persistence/credential attacks executed). `write_entropy_shift` reflects benign `openssl enc` activity when active in `P04`.

## Ethical Boundaries
- Generated exclusively from publicly distributed benign Linux ISOs under air-gapped isolation.
- Zero personally identifiable information (PII), zero credentials, zero third-party network traffic, zero offensive payloads.
