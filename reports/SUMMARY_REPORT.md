# HearthAV ISO Deep-Probing Corpus — Scientific Summary Report

- **Generated UTC:** `2026-12-29T09:34:31Z`
- **ClamAV Excluded:** `True` (100% custom HearthAV zero-execution engines)
- **Total Regular Files Censused:** `1,860,401`
- **Unique `(sha256, ext)` Feature Rows:** `1,515,403`
- **Unique Global `content_sha256` Blobs:** `1,065,702`
- **Cross-Distro Shared Content Blobs:** `261,554`
- **Deep Probes (with counterfactual provenance triplets):** `290,638`

## 1. Per-Distribution Telemetry

| Side | Distro | Census Files | Unique Feats | Full Scanned | Py Detected | Rs Detected | IO Errors |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `benign` | `debian-13.8-netinst` | 55,927 | 45,178 | 40,811 | 209 | 203 | 0 |
| `benign` | `linuxmint-27-cinnamon` | 267,287 | 208,869 | 172,078 | 618 | 523 | 32 |
| `benign` | `pop-os-26.04` | 148,128 | 123,076 | 98,364 | 354 | 389 | 36 |
| `benign` | `ubuntu-26.04.1-desktop` | 223,221 | 162,971 | 132,466 | 462 | 451 | 74 |
| `redteam` | `kali-2026.4-everything` | 769,533 | 659,462 | 529,683 | 4,644 | 6,202 | 0 |
| `redteam` | `parrot-security-7.5` | 396,305 | 315,847 | 230,100 | 976 | 1,136 | 71 |

## 2. Stratified Detection & False-Positive Rates (Exact 95% Clopper–Pearson CIs)

| Stratum | Full Scanned (unique) | Py Detected | Py Rate | 95% CI | Rs Detected | Rs Rate |
| :--- | ---: | ---: | ---: | :--- | ---: | ---: |
| `benign_dev_docs` | 151,632 | 392 | 0.259% | [0.234%, 0.285%] | 407 | 0.196% |
| `benign_os_base` | 290,189 | 1,201 | 0.414% | [0.391%, 0.438%] | 1,125 | 0.340% |
| `benign_security_admin` | 1,898 | 50 | 2.634% | [1.961%, 3.458%] | 34 | 1.791% |
| `redteam_dev_docs` | 231,452 | 850 | 0.367% | [0.343%, 0.393%] | 826 | 0.249% |
| `redteam_dual_use_tool` | 42,144 | 521 | 1.236% | [1.133%, 1.346%] | 470 | 1.115% |
| `redteam_offensive_payload` | 85,778 | 2,408 | 2.807% | [2.698%, 2.920%] | 2,238 | 2.609% |
| `redteam_os_base` | 397,265 | 1,780 | 0.448% | [0.427%, 0.469%] | 3,746 | 0.744% |
| `redteam_wordlist_data` | 3,144 | 61 | 1.940% | [1.487%, 2.485%] | 58 | 0.480% |

## 3. AM-07 Wild Benign Base-Rate PPV (Strict `benign_os_base` + `benign_dev_docs`)

- Unique benign files full-scanned by Python `hearthprobe`: **`269,478`**
- Python detections (false positives): **`1,148`** (FPR `0.4260%`, 95% CI `[0.4018%, 0.4513%]`)
- Projected PPV at `pi = 1e-3` (assuming TPR=0.90): **`17.46%`**
- Projected PPV at `pi = 1e-4` (assuming TPR=0.90): **`2.07%`**
- Rust `hearth-probe` detections on same benign set: **`1,038`** (FPR `0.3852%`)

## 4. AM-23 Static Latency Quantiles (ms per unique file)

| Engine | N | p50 | p95 | p99 | p99.9 | Max | > 250 ms |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `python_hearthprobe` | 1,203,502 | 2.514 | 42.707 | 171.183 | 663.321 | 11559.045 | 6,918 |
| `rust_hearth_probe` | 1,515,403 | 0.386 | 7.079 | 23.269 | 214.090 | 5381.548 | 1,158 |

## 5. AM-24 Python ↔ Rust `hearth-probe` Parity

- Paired evaluations: **`1,203,502`**
- Exact verdict agreement: **`99.590%`** (Cohen's kappa = **`0.6928`**)
- Python-only hits: **`1,646`** | Rust-only hits: **`3,287`** | Both: **`5,617`**

## 6. Counterfactual Provenance Calibration (`HearthProbe Deep v1`)

- Deep-probed records with complete triplets: **`290,638`**
- Mean `risk_score_100` (`iso` genuine / `cf_unowned` / `cf_tampered`): **`24.84` / `55.79` / `88.69`**
- Mean dissonance (`iso` verified+flagged vs unflagged): **`0.9062`** vs **`0.0017`**
- `microvm_recommended` counts (`iso` / `cf_unowned` / `cf_tampered`): **`645` / `40,082` / `47`**

## 7. Top Benign False-Positive Signals (Hardening Backlog)

| Signal Code | Benign Hits (`benign_os_base` + `benign_dev_docs`) |
| :--- | ---: |
| `elf.rwx_segment_wx_violation` | 325 |
| `ACG_STAGED_REMOTE_EXEC` | 181 |
| `ACG_PERSIST_CLASSIC` | 170 |
| `elf.rwx_packed_morphology` | 165 |
| `elf.anomalous_init_array` | 139 |
| `elf.anomalous_fini_array` | 137 |
| `ACG_COVERT_DNS_EXFIL` | 128 |
| `carve.embedded_elf` | 91 |
| `ACG_FILELESS_MEMFD_EXEC` | 85 |
| `ACG_OBFUSCATED_EXEC` | 70 |
| `ACG_CTYPES_DIRECT_SYSCALL` | 66 |
| `ACG_PERSIST_SYSTEMD_GEN` | 53 |
| `ACG_PERSIST_LOADER_HIJACK` | 50 |
| `ACG_PERSIST_SCHEDULED_LINK` | 34 |
| `ACG_NETWORK_SHELL` | 23 |
| `obf.shell_var_concat` | 15 |
| `ACG_PERSIST_UDEV_RULE` | 15 |
| `ACG_CRED_REMOTE_EXEC` | 15 |
| `obf.escaped_payload` | 12 |
| `ACG_CRED_EXFIL` | 12 |
| `elf.exec_stack_rwx` | 11 |
| `pyc.suspicious_exec_bytecode` | 11 |
| `pyc.cred_egress_bytecode` | 10 |
| `obf.compressed_encoded_payload` | 9 |
| `elf.xor_rodata_iocs` | 6 |

## 8. Top Benign Packages Triggering Reviews

| Package | Unique Flagged Files |
| :--- | ---: |
| `__unowned__` | 201 |
| `linux-firmware-qualcomm-misc` | 150 |
| `syslinux-common` | 148 |
| `linux-firmware` | 133 |
| `libc6-dbg` | 50 |
| `linux-firmware-qualcomm-graphics` | 38 |
| `wget` | 36 |
| `pix-dbg` | 35 |
| `manpages-dev` | 31 |
| `perl-modules-5.40` | 28 |
| `passwd` | 28 |
| `cron` | 24 |
| `login.defs` | 22 |
| `firmware-sof-signed` | 20 |
| `gnupg-l10n` | 17 |
| `linux-headers-7.0.0-30` | 17 |
| `manpages` | 16 |
| `systemd` | 16 |
| `linux-firmware-qualcomm-wireless` | 16 |
| `linux-headers-7.0.0-48` | 16 |
| `linux-headers-7.2.15-76070215` | 16 |
| `grub-efi-amd64-signed` | 13 |
| `grub-efi-amd64-unsigned` | 13 |
| `linux-libc-dev` | 13 |
| `vim-runtime` | 13 |

## 9. Top Red-Team Signals (`redteam_offensive_payload`)

| Signal Code | Payload Hits |
| :--- | ---: |
| `ACG_STAGED_REMOTE_EXEC` | 1,191 |
| `ACG_OBFUSCATED_EXEC` | 789 |
| `ACG_NETWORK_SHELL` | 461 |
| `obf.xor_multibyte_recovered` | 221 |
| `obf.escaped_payload` | 180 |
| `ACG_PERSIST_LOADER_HIJACK` | 59 |
| `obf.shell_var_concat` | 57 |
| `ACG_PERSIST_CLASSIC` | 52 |
| `elf.rwx_segment_wx_violation` | 40 |
| `ACG_CRED_EXFIL` | 36 |
| `archive.path_traversal` | 35 |
| `obf.utf16_encoded_command` | 23 |
| `ACG_COVERT_DNS_EXFIL` | 22 |
| `ACG_CTYPES_DIRECT_SYSCALL` | 19 |
| `obf.compressed_encoded_payload` | 11 |
| `ACG_CRED_REMOTE_EXEC` | 10 |
| `jvm.runtime_exec_implant` | 9 |
| `ACG_PERSIST_SCHEDULED_LINK` | 9 |
| `ACG_LD_PRELOAD_ROOTKIT` | 8 |
| `ACG_FILELESS_MEMFD_EXEC` | 8 |
| `obf.encoded_elf_payload` | 6 |
| `polyglot.ext_magic_masquerade` | 6 |
| `obf.xor_single_byte_recovered` | 5 |
| `obf.reversed_string` | 4 |
| `elf.raw_syscall_net_shell` | 4 |

## 10. Slowest Real-World Files (`py_elapsed_ms`)

| Distro | Path | Size (B) | Nature | `py_elapsed_ms` |
| :--- | :--- | ---: | :--- | ---: |
| `kali-2026.4-everything` | `/usr/share/exploitdb-bin-sploits/bin-sploits/5622.tar.bz2` | 50,226,987 | `archive_comp` | 11559.05 |
| `kali-2026.4-everything` | `/usr/share/exploitdb-bin-sploits/bin-sploits/5632.tar.bz2` | 30,493,326 | `archive_comp` | 9470.56 |
| `kali-2026.4-everything` | `/usr/share/exploitdb-bin-sploits/bin-sploits/32225.zip` | 534,743 | `archive_comp` | 5238.33 |
| `kali-2026.4-everything` | `/usr/share/texlive/texmf-dist/scripts/minted/pygments-2.19.2-py3-none-any.whl` | 1,225,217 | `archive_comp` | 4669.35 |
| `kali-2026.4-everything` | `/usr/lib/dradis/ruby/3.3.0/cache/capybara-3.40.0.gem` | 384,000 | `media_font` | 4427.82 |
| `kali-2026.4-everything` | `/usr/share/gocode/src/github.com/klauspost/compress/flate/testdata/fuzz/FuzzEncoding.zip` | 1,213,291 | `archive_comp` | 4400.85 |
| `kali-2026.4-everything` | `/usr/lib/dradis/ruby/3.3.0/cache/jquery-rails-4.6.1.gem` | 523,776 | `media_font` | 4054.98 |
| `kali-2026.4-everything` | `/usr/lib/dradis/ruby/3.3.0/cache/rack-mini-profiler-2.3.4.gem` | 411,136 | `media_font` | 3948.75 |
| `kali-2026.4-everything` | `/usr/share/ghidra/Ghidra/Debug/Debugger-rmi-trace/pypkg/dist/psutil-5.9.8.tar.gz` | 503,230 | `archive_comp` | 3911.97 |
| `kali-2026.4-everything` | `/usr/share/ghidra/Ghidra/Debug/Debugger-rmi-trace/pypkg/dist/setuptools-80.9.0-py3-none-any.whl` | 1,201,420 | `archive_comp` | 3891.61 |
| `kali-2026.4-everything` | `/usr/share/exploitdb-bin-sploits/bin-sploits/21596.tgz.tar` | 2,400,704 | `archive_comp` | 3812.87 |
| `kali-2026.4-everything` | `/usr/share/python-wheels/setuptools-84.2.0-py3-none-any.whl` | 876,465 | `archive_comp` | 3705.45 |
| `kali-2026.4-everything` | `/usr/share/dotnet/templates/6.0.8/microsoft.dotnet.web.projecttemplates.6.0.6.0.8.nupkg` | 5,493,486 | `archive_comp` | 3613.36 |
| `kali-2026.4-everything` | `/usr/lib/dradis/ruby/3.3.0/cache/ffi-1.16.3.gem` | 999,936 | `media_font` | 3527.88 |
| `kali-2026.4-everything` | `/usr/share/python-wheels/pip-26.3-py3-none-any.whl` | 1,463,732 | `archive_comp` | 3276.86 |
| `kali-2026.4-everything` | `/usr/lib/monodoc/sources/Mono.zip` | 706,737 | `archive_comp` | 3272.08 |
| `kali-2026.4-everything` | `/usr/lib/monodoc/sources/netdocs.zip` | 16,723,111 | `archive_comp` | 3251.57 |
| `kali-2026.4-everything` | `/usr/share/gocode/src/github.com/klauspost/compress/zstd/testdata/fuzz/decode-corpus-encoded.zip` | 2,238,358 | `archive_comp` | 3159.97 |
| `parrot-security-7.5` | `/usr/share/neo4j/lib/neo4j-browser-5.0.0.jar` | 7,785,246 | `archive_comp` | 3138.20 |
| `kali-2026.4-everything` | `/usr/share/go-1.27/lib/fips140/v1.26.0.zip` | 676,132 | `archive_comp` | 3096.51 |
