# Feature Reference — `ambient-data/`

## 1. Exact 16-Channel `HearthImmune ML v2` Vector (`[0.0, 1.0]`, globally monotone)

Matches `HearthAV/src/immune/hearth_immune_ml.py` (`FEATURE_NAMES`) verbatim:

| Index | Channel Name | Runtime Signal Definition |
| ---: | :--- | :--- |
| 0 | `download` | Executed/staged from Downloads download-origin heuristic |
| 1 | `volatile` | Exe residing in `tmp_volatile` or `memfd` |
| 2 | `deleted` | Exe or executable VMA marked `(deleted)` |
| 3 | `executable_maps` | `clamp01(vma_exec / 48.0)` |
| 4 | `writable_code` | `clamp01(vma_rwx / 4.0)` |
| 5 | `private_code` | `clamp01(vma_anon_exec / 4.0)` |
| 6 | `mapped_temp` | `clamp01(vma_memfd / 2.0)` |
| 7 | `read_delta` | `clamp01(log1p(io_rchar_delta) / 18.0)` |
| 8 | `write_delta` | `clamp01(log1p(io_wchar_delta) / 18.0)` |
| 9 | `sockets` | `clamp01(sockets / 16.0)` |
| 10 | `threads` | `clamp01(max(0, threads - 1) / 16.0)` |
| 11 | `new_code` | `clamp01(vma_anon_exec / 8.0)` |
| 12 | `rename_unlink_rate` | `clamp01((inotify_rename + inotify_unlink) / 25.0)` |
| 13 | `write_entropy_shift` | Benign encrypted-backup activity indicator (`0.45` during `openssl enc`, else `0.0`) |
| 14 | `persist_surface_touch` | `0.0` (reserved; no persistence edits in benign baseline) |
| 15 | `cred_or_decoy_touch` | `0.0` (reserved; no credential/decoy access in benign baseline) |

## 2. Stream Schemas

### `data/time_series/<distro>/*.csv.gz` (1 Hz)
- **Context:** `t_rel_s`, `ts_epoch`, `distro`, `phase_id`, `phase_category`, `benign_role`, `split`, `toolchain_source`
- **System:** `cpu_user_pct`, `cpu_sys_pct`, `cpu_iowait_pct`, `cpu_idle_pct`, `ctxt_per_s`, `mem_used_mb`, `mem_cached_mb`, `mem_avail_mb`, `load1`, `procs_running`, `procs_total`, `io_read_kb_s`, `io_write_kb_s`, `lo_rx_bytes_s`, `lo_tx_bytes_s`
- **Kernel & FS:** `trace_events_s`, `trace_dropped_cum`, `proc_exec_s`, `proc_fork_s`, `proc_exit_s`, `inotify_total_s`, `inotify_create_s`, `inotify_write_s`, `inotify_rename_s`, `inotify_unlink_s`, `burst_2s`, `burst_10s`, `burst_120s`, `edges_emitted_s`
- **HearthImmune & HearthMem:** `immune_procs_sampled`, `immune_calm_skips`, `immune_m1_alerts`, `immune_m2_alerts`, `immune_max_score`, `immune_mean_score`, `immune_max_evalue`, `immune_max_state_norm`, `mem_findings_s`, `vma_rwx_count`, `vma_anon_exec_count`, `open_fds_sum`, `threads_sum`, `active_sockets_sum`
- **Syscall rates (12 cols):** `sc_<class>_s` for `execve`, `fork_clone`, `openat`, `unlink`, `rename`, `mmap`, `mprotect`, `socket`, `connect`, `memfd`, `ptrace`, `bpf`
- **Channel means (16 cols):** `ch_mean_<channel>` for all 16 `FEATURE_NAMES`

### `data/immune_16ch/<distro>/*.csv.gz` (2 s per-process)
- Context + `pid`, `ppid`, `comm`, `exe_bucket`, `dpkg_pkg`, `lineage_depth`
- VMA/IO/FD/CPU: `vma_total`, `vma_exec`, `vma_rwx`, `vma_anon_exec`, `vma_deleted`, `vma_memfd`, `threads`, `open_fds`, `sockets`, `rss_kb`, `io_rchar_delta`, `io_wchar_delta`
- Sentinel & `HearthMem`: `score`, `raw_prob`, `recommended_level`, `e_value`, `threshold_m1`, `threshold_m2`, `skipped_quiescent`, `state_norm`, `mem_findings_count`, `mem_top_rule`
- Exact 16 channels: `download, volatile, deleted, executable_maps, writable_code, private_code, mapped_temp, read_delta, write_delta, sockets, threads, new_code, rename_unlink_rate, write_entropy_shift, persist_surface_touch, cred_or_decoy_touch`

### `data/syscall_windows/<distro>/*.csv.gz` (5 s aggregated)
- `window_start_s`, `window_end_s`, `distro`, `phase_id`, `phase_category`, `split`, `comm`, `benign_role`, `total_syscalls`, plus 12 syscall class count columns.

### `data/process_lifecycle/<distro>/*.jsonl.gz`
- `t_rel_s`, `event` (`exec`/`fork`/`exit`), `distro`, `phase_id`, `phase_category`, `split`, `pid`, `ppid`, `comm`, `exe_bucket`, `dpkg_pkg`, `benign_role`, `lineage_depth`, `argv_shape_hash`.

### `data/provenance_edges/<distro>/*.jsonl.gz`
- `t_rel_s`, `edge_kind` (`spawn`/`exec`/`file_create`/`file_write`/`file_rename`/`file_unlink`/`vma_rwx`), `distro`, `phase_id`, `split`, `src_pid`, `dst_pid`, `comm`, `benign_role`, `target_bucket`, `ext`.
