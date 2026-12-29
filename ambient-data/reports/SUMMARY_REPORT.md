# Ambient Runtime Telemetry — Scientific Metrology Report (`ambient-data/`)

Generated: `2026-12-29T14:34:36Z` | Benign Distros: **4** | Duration: **3,600 s (1 full hour) per OS** | ClamAV: **Strictly Excluded**

## 1. Corpus Totals & Exact Benign False-Positive Bounds

| Metric | Value |
| :--- | :--- |
| Total 1 Hz system/kernel rows | `14,427` |
| Total 2 s `HearthImmune ML v2` 16-ch samples | `281,268` |
| Total 5 s syscall histogram rows | `9,564` |
| Total process lifecycle events (`exec`/`fork`/`exit`) | `41,059` |
| Total defanged provenance graph edges | `63,385` |
| Total kernel `tracefs` events observed | `3,067,623` |
| Total `inotify` filesystem mutations | `36,307` |
| Delta-LIF calm-skip ratio (all 4 OSes) | `64.33%` (`180,929/281,268`) |
| `HearthImmune ML v2` M1+ benign alert rate | 0/281,268 (0.0000%; 95% CI [0.0000%, 0.0013%]) |
| `HearthImmune ML v2` M2+ benign alert rate | 0/281,268 (0.0000%; 95% CI [0.0000%, 0.0013%]) |
| `HearthMem` VMA RWX/memfd benign findings | 0/281,268 (0.0000%; 95% CI [0.0000%, 0.0013%]) |

## 2. Per-Distro Runtime & Alert Summary

| Distro | 1 Hz Rows | 16-ch Samples | `tracefs` Events | Dropped | `inotify` Events | Calm-Skip % | M1+ Rate (95% CI) | M2+ Rate (95% CI) | `HearthMem` Findings |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- | :--- | ---: |
| `debian-13.8-netinst` | `3,607` | `70,317` | `651,017` | `0` | `8,895` | `63.83%` | 0/70,317 (0.0000%; 95% CI [0.0000%, 0.0052%]) | 0/70,317 (0.0000%; 95% CI [0.0000%, 0.0052%]) | `0` |
| `linuxmint-27-cinnamon` | `3,607` | `70,317` | `807,597` | `0` | `9,124` | `64.71%` | 0/70,317 (0.0000%; 95% CI [0.0000%, 0.0052%]) | 0/70,317 (0.0000%; 95% CI [0.0000%, 0.0052%]) | `0` |
| `pop-os-26.04` | `3,607` | `70,317` | `817,919` | `0` | `9,143` | `64.92%` | 0/70,317 (0.0000%; 95% CI [0.0000%, 0.0052%]) | 0/70,317 (0.0000%; 95% CI [0.0000%, 0.0052%]) | `0` |
| `ubuntu-26.04.1-desktop` | `3,606` | `70,317` | `791,090` | `0` | `9,145` | `63.85%` | 0/70,317 (0.0000%; 95% CI [0.0000%, 0.0052%]) | 0/70,317 (0.0000%; 95% CI [0.0000%, 0.0052%]) | `0` |

## 3. Bateman Dual-Scale Liquid ODE Cooldown Decay (`P11` → `P12`)

Compares active mixed multitasking (`P11_mixed_multitask`) to subsequent calm idle (`P12_cooldown_idle`) to verify Lyapunov-stable non-growth and post-work recovery of the M10f sentinel.

| Distro | `P11` Mean Score | `P12` Mean Score | `P11` Max State Norm | `P12` Max State Norm |
| :--- | ---: | ---: | ---: | ---: |
| `debian-13.8-netinst` | `0.010912` | `0.010721` | `0.982850` | `0.977840` |
| `linuxmint-27-cinnamon` | `0.010981` | `0.010833` | `0.987390` | `0.982140` |
| `pop-os-26.04` | `0.011010` | `0.010820` | `0.994800` | `0.993880` |
| `ubuntu-26.04.1-desktop` | `0.011058` | `0.010778` | `0.977080` | `0.969630` |

## 4. Per-Phase Telemetry Breakdown (Aggregated Across 4 Distros)

| Phase | Rows | Mean CPU % | `tracefs` Events | `inotify` Events | Max 2s Burst | Max 10s Burst | Max 120s Burst | Calm-Skip % | M1+ Alerts |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `P01_cold_idle` | `1,204` | `0.95%` | `132,885` | `28` | `7` | `7` | `7` | `95.73%` | `0` |
| `P02_simple_docs` | `1,203` | `1.23%` | `199,681` | `2,752` | `8` | `24` | `280` | `42.89%` | `0` |
| `P03_simple_files_downloads` | `1,201` | `1.45%` | `224,002` | `17,053` | `75` | `209` | `1862` | `0.00%` | `0` |
| `P04_simple_backup_crypto` | `1,204` | `1.49%` | `176,359` | `2,656` | `12` | `132` | `1812` | `59.68%` | `0` |
| `P05_dev_python_project` | `1,442` | `4.41%` | `298,638` | `0` | `0` | `22` | `264` | `95.96%` | `0` |
| `P06_dev_c_build_make` | `1,440` | `2.59%` | `616,757` | `5,302` | `16` | `46` | `453` | `48.76%` | `0` |
| `P07_dev_vcs_patch_diff` | `961` | `1.23%` | `154,086` | `0` | `0` | `30` | `437` | `96.24%` | `0` |
| `P08_dev_sqlite_data` | `1,203` | `1.21%` | `134,813` | `3,800` | `15` | `37` | `389` | `42.69%` | `0` |
| `P09_dev_local_http_ipc` | `964` | `1.26%` | `114,688` | `698` | `13` | `35` | `376` | `64.05%` | `0` |
| `P10_sys_pkg_audit` | `961` | `2.13%` | `595,676` | `2` | `2` | `8` | `88` | `95.59%` | `0` |
| `P11_mixed_multitask` | `1,442` | `2.75%` | `287,730` | `4,005` | `13` | `32` | `344` | `47.29%` | `0` |
| `P12_cooldown_idle` | `1,202` | `0.97%` | `132,052` | `11` | `11` | `32` | `344` | `95.82%` | `0` |

## 5. Syscall Class & Provenance Edge Totals

### Syscall Classes (`sys_enter_*` via `tracefs`)

| Syscall Class | Total Count |
| :--- | ---: |
| `openat` | `2,499,339` |
| `mmap` | `367,597` |
| `mprotect` | `88,199` |
| `execve` | `18,822` |
| `fork_clone` | `13,953` |
| `unlink` | `12,522` |
| `rename` | `9,926` |
| `socket` | `8,126` |
| `connect` | `7,176` |
| `memfd` | `0` |
| `ptrace` | `0` |
| `bpf` | `0` |

### Provenance Graph Edges

| Edge Kind | Total Count |
| :--- | ---: |
| `spawn` | `13,968` |
| `exec` | `13,110` |
| `file_write` | `10,817` |
| `file_create` | `10,244` |
| `file_rename` | `9,752` |
| `file_unlink` | `5,494` |

### Process Lifecycle Events

| Event | Total Count |
| :--- | ---: |
| `fork` | `13,968` |
| `exit` | `13,968` |
| `exec` | `13,110` |
