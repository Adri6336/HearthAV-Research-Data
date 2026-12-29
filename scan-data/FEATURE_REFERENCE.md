# Feature & Schema Reference — `scan-data/` (v1)

Complete dictionary for all 5 data tables under `scan-data/data/`. Machine-readable column list and stratum definitions live in [`SCHEMA.json`](SCHEMA.json).

---

## 1. ML Feature & Verdict Table (`data/ml_tables/<side>/<distro>/features_part_*.csv.gz`)

- **Format:** Gzip-9 CSV with header, `119` columns, `1,515,403` rows total across `17` shards (`<= 16.32 MiB` each).
- **Row grain:** One row per unique `(content_sha256, ext)` pair within each distribution.
- **Sentinels:** `-1` / `-1.0` indicates a field was not evaluated (e.g., `rs_detected = -1` if Rust unavailable, `py_rs_parity_agree = -1` when `full_scanned == 0`). Multi-label string columns (`py_signal_codes`, `py_mitre`, `py_limits`, `insp_hits`) are `|`-delimited sorted unique tokens (empty string when none).

### A. Identity, Provenance, Stratification & ML Splits (13 columns)

| # | Column | Type | Description |
| ---: | :--- | :--- | :--- |
| 1 | `content_sha256` | hex64 | Full-file SHA-256 digest (joins with `census`, `deep_probes`, and `content_index`). |
| 2 | `distro` | str | Distribution ID (`debian-13.8-netinst`, `linuxmint-27-cinnamon`, `pop-os-26.04`, `ubuntu-26.04.1-desktop`, `parrot-security-7.5`, `kali-2026.4-everything`). |
| 3 | `side` | str | `benign` or `redteam`. |
| 4 | `rel_path` | str | Sanitized representative POSIX path inside the target OS rootfs (first encountered for this hash in distro). |
| 5 | `package` | str | Owning Debian binary package name (empty if unowned). |
| 6 | `source_pkg` | str | Owning Debian `Source` package name (falls back to `package`). Grouping key for anti-leakage splits. |
| 7 | `section` | str | Debian `Section` control metadata field. |
| 8 | `stratum` | str | Deterministic 8-class ground-truth stratum (see [`METHODOLOGY.md`](METHODOLOGY.md#6-ground-truth-8-stratum-taxonomy--anti-leakage-ml-splits)). |
| 9 | `prov_status` | str | `verified`, `tampered`, `owned_no_md5`, or `unowned`. |
| 10 | `ml_split` | str | Leakage-free split: `train` (70%), `val` (15%), or `test` (15%), grouped by `(source_pkg, content_sha256)`. |
| 11 | `cv_fold` | int | Leakage-free 5-fold cross-validation index (`0..4`). |
| 12 | `full_scanned` | `0\|1` | `1` if scanned by Python `hearthprobe` + `inspection.py`; `0` if skipped (low-risk sampling; Rust still ran). |
| 13 | `scan_reason` | str | Why Python full scan ran or was skipped (`rust_flagged`, `security_stratum`, `executable_or_container`, `nature_priority`, `ext_priority`, `exec_bit`, `high_entropy`, `stratified_sample_10pct`, `low_risk_doc_gz`, `low_risk_data`). |

### B. File Geometry & LangSec Nature (8 columns)

| # | Column | Type | Description |
| ---: | :--- | :--- | :--- |
| 14 | `size_bytes` | int | True regular-file size in bytes. |
| 15 | `ext` | str | Lowercase file extension (up to 16 chars; empty if none). |
| 16 | `mode_oct` | str | 4-digit octal POSIX permission bits (e.g., `0755`). |
| 17 | `is_exec` | `0\|1` | `1` if any execute bit (`0o111`) is set. |
| 18 | `file_nature` | str | LangSec 3-window nature classification (`elf_bin`, `shared_lib`, `script`, `config_text`, `archive_comp`, `media_font`, `ml_artifact`, `unknown`). *(Known v1 quirk: Ruby `.gem` archives label as `media_font`.)* |
| 19 | `nature_conf` | float | Classifier confidence `[0.0..1.0]`. |
| 20 | `nature_method` | str | Classification method (`langsec_magic`, grammar/extension fallback). |
| 21 | `chameleon` | `0\|1` | `1` if head/mid/tail 4 KiB windows disagree structurally (potential polyglot/masquerade). |

### C. Byte Statistics, Information Theory & Window Entropy (35 columns)

| # | Column | Type | Description |
| ---: | :--- | :--- | :--- |
| 22 | `h0` | float | Hartley entropy ($\log_2$ unique byte count, `<= 128 KiB`). |
| 23 | `h1` | float | Shannon entropy (bits/byte, `[0.0..8.0]`). |
| 24 | `h2` | float | Rényi collision entropy ($\alpha = 2$). |
| 25 | `h_inf` | float | Min-entropy ($\alpha = \infty$, $-\log_2 p_{\max}$). |
| 26 | `renyi_spread` | float | `h1 - h_inf` spread reported by `analyze_block_info_theory`. |
| 27 | `h_even` | float | Shannon entropy of even-indexed bytes. |
| 28 | `h_odd` | float | Shannon entropy of odd-indexed bytes. |
| 29 | `h_nz` | float | Shannon entropy excluding NUL (`0x00`) bytes. |
| 30 | `h1_minus_h2` | float | `h1 - h2` asymmetry feature. |
| 31 | `h1_minus_hinf` | float | `h1 - h_inf` skew feature. |
| 32 | `chi2_uniform` | float | Chi-square statistic against uniform 256-byte distribution. |
| 33 | `dominant_byte` | int | Most frequent byte value (`0..255`). |
| 34 | `dominant_byte_ratio` | float | Fraction of sample equal to `dominant_byte`. |
| 35 | `null_ratio` | float | Fraction of `0x00` bytes (`<= 2 MiB` sample). |
| 36 | `printable_ratio` | float | Fraction of printable ASCII + `\t\n\r` bytes. |
| 37 | `whitespace_ratio` | float | Fraction of space/tab/CR/LF bytes. |
| 38 | `high_byte_ratio` | float | Fraction of bytes `>= 0x80`. |
| 39 | `utf8_valid` | `0\|1` | `1` if leading `4 KiB` window decodes cleanly as UTF-8. |
| 40 | `lag1_mm_mi` | float | Miller-Madow bias-corrected lag-1 bigram mutual information (bits). |
| 41 | `comp_ratio_deep` | float | Compression ratio computed by `analyze_block_info_theory`. |
| 42 | `zlib_ratio` | float | `len(zlib.compress(sample[:64KiB], level=1)) / len(sample[:64KiB])`. |
| 43 | `ncd_random_16k` | float | Normalized Compression Distance against deterministic 16 KiB SHAKE-256 random reference. |
| 44 | `ioc_ratio` | float | Peak Friedman lag Index-of-Coincidence ratio (repeating-key XOR signal). |
| 45 | `mantovani_low_ent` | `0\|1` | `1` if byte-stuffing / nibble-packing low-entropy obfuscation heuristic fired. |
| 46 | `b64_cipher` | `0\|1` | `1` if high-entropy base64-encoded ciphertext block heuristic fired. |
| 47 | `xor_detected` | `0\|1` | `1` if info-theory XOR indicator fired. |
| 48 | `packed_or_opaque` | `0\|1` | `1` if block classified as packed or opaque high-entropy content. |
| 49 | `is_opaque` | `0\|1` | `1` if Aghakhani-safe headerless opaque block indicator fired. |
| 50 | `entropy_head_4k` | float | Shannon entropy of first `4 KiB`. |
| 51 | `entropy_mid_4k` | float | Shannon entropy of midpoint `4 KiB`. |
| 52 | `entropy_tail_4k` | float | Shannon entropy of final `4 KiB`. |
| 53 | `entropy_var_windows` | float | Variance across head/mid/tail `4 KiB` entropies. |
| 54 | `js_head_mid` | float | Jensen-Shannon divergence between head and mid `4 KiB` byte histograms `[0.0..1.0]`. |
| 55 | `js_mid_tail` | float | Jensen-Shannon divergence between mid and tail `4 KiB` byte histograms. |
| 56 | `js_head_tail` | float | Jensen-Shannon divergence between head and tail `4 KiB` byte histograms. |

### D. ELF Structural Features (16 columns)

| # | Column | Type | Description |
| ---: | :--- | :--- | :--- |
| 57 | `is_elf` | `0\|1` | `1` if valid `\x7fELF` header present. |
| 58 | `elf_bits` | int | `0`, `32`, or `64`. |
| 59 | `elf_type` | int | ELF `e_type` (`2`=EXEC, `3`=DYN, `1`=REL, etc.). |
| 60 | `elf_machine` | int | ELF `e_machine` (`62`=x86_64, `183`=aarch64, `3`=i386, etc.). |
| 61 | `elf_phnum` | int | Program header entry count. |
| 62 | `elf_shnum` | int | Section header entry count. |
| 63 | `elf_rwx_load` | `0\|1` | `1` if any `PT_LOAD` segment has `PF_R\|PF_W\|PF_X` (`0x7`). |
| 64 | `elf_has_interp` | `0\|1` | `1` if `PT_INTERP` present. |
| 65 | `elf_has_fdo_note` | `0\|1` | `1` if `PT_NOTE` contains FDO packaging metadata (`FDO\x00`). |
| 66 | `elf_is_stripped` | `0\|1` | `1` if no `SHT_SYMTAB` section present (when section table parsed). |
| 67 | `elf_execstack` | `0\|1` | `1` if `PT_GNU_STACK` has `PF_X`. |
| 68 | `elf_has_dt_audit` | `0\|1` | `1` if `DT_AUDIT` marker appears in leading `128 KiB`. |
| 69 | `elf_has_init_fini` | `0\|1` | `1` if `.init_array`/`.fini_array`/`.ctors`/`.dtors` or `SHT_INIT_ARRAY`/`SHT_FINI_ARRAY` present. |
| 70 | `elf_max_sec_ent` | float | Highest Shannon entropy across `SHT_PROGBITS` sections (first `64 KiB` each). |
| 71 | `elf_text_ent` | float | Shannon entropy of `.text` section. |
| 72 | `elf_rodata_ent` | float | Shannon entropy of `.rodata` section. |

### E. PE/MZ Structural Features (4 columns)

| # | Column | Type | Description |
| ---: | :--- | :--- | :--- |
| 73 | `is_pe` | `0\|1` | `1` if valid `MZ` + `PE\x00\x00` header (many Kali tools bundle Windows binaries). |
| 74 | `pe_is_64` | `0\|1` | `1` if machine is `AMD64` (`0x8664`) or `ARM64` (`0xAA64`). |
| 75 | `pe_is_dll` | `0\|1` | `1` if `IMAGE_FILE_DLL` (`0x2000`) characteristic bit is set. |
| 76 | `pe_sections` | int | COFF `NumberOfSections`. |

### F. Script & Text Obfuscation Features (18 columns, computed on printable/script files `<= 256 KiB`)

| # | Column | Type | Description |
| ---: | :--- | :--- | :--- |
| 77 | `is_script` | `0\|1` | `1` if shebang present or script extension (`.sh`, `.py`, `.pl`, `.rb`, `.php`, `.js`, `.ps1`, etc.). |
| 78 | `shebang_kind` | str | Detected interpreter (`python`, `bash`, `dash`, `sh`, `zsh`, `perl`, `ruby`, `node`, `php`, `pwsh`, `awk`, `lua`, `other`, or empty). |
| 79 | `line_count` | int | Number of lines in leading `256 KiB`. |
| 80 | `max_line_len` | int | Longest line length (bytes). |
| 81 | `mean_line_len` | float | Mean line length (bytes). |
| 82 | `ident_count` | int | Identifier token matches (`[A-Za-z_][A-Za-z0-9_]{5,48}`). |
| 83 | `high_ent_ident_count` | int | Unique mixed-case+digit underscore-free identifiers (`>= 10` chars) with Shannon entropy `>= 3.30`. |
| 84 | `hex_obf_ident_count` | int | Count of `_0x...` hex-mangled identifiers. |
| 85 | `num_array_count` | int | Dense integer/hex array literal matches (`>= 32` elements). |
| 86 | `dyn_exec_sink_count` | int | Matches for `exec(`, `eval(`, `compile(`, `__import__(`, `loadstring(`, `IEX`, `system(`, `popen(`. |
| 87 | `reflection_sink_count` | int | Matches for `__builtins__`, `getattr(`, `import_module(`, `globals()[`, `globalThis[`, `Reflect.`. |
| 88 | `decode_call_count` | int | Matches for `b64decode`, `b85decode`, `a85decode`, `b32decode`, `fromhex`, `FromBase64String`, `atob`, `base64 -d`. |
| 89 | `decompress_call_count` | int | Matches for `decompress`, `gzinflate`, `gunzip`, `inflateSync`, `zlib.`, `gzip.`. |
| 90 | `high_ent_blob_count` | int | Quoted base64-alphabet blobs of length `64..4096`. |
| 91 | `zero_width_count` | int | Occurrences of UTF-8 zero-width / soft-hyphen / BOM marks. |
| 92 | `bidi_char_count` | int | Occurrences of UTF-8 BiDi override/isolate controls (Trojan Source indicators). |
| 93 | `url_count` | int | Count of `http://` or `https://` URL occurrences (counts only — zero URLs stored). |
| 94 | `ip_literal_count` | int | Count of dotted-quad IPv4-shaped literals (counts only — zero IPs stored). |

### G. Archive, Polyglot & AI/ML Supply-Chain Features (5 columns)

| # | Column | Type | Description |
| ---: | :--- | :--- | :--- |
| 95 | `is_archive` | `0\|1` | `1` if archive extension or magic (`ZIP`, `GZIP`, `BZ2`, `XZ`, `ZSTD`, `AR`, `7z`, `RAR`, `CPIO`). |
| 96 | `polyglot_flag` | `0\|1` | `1` if ELF contains embedded ZIP or image/PDF carrier contains embedded ELF/ZIP in leading `256 KiB`. |
| 97 | `is_ml_artifact` | `0\|1` | `1` if `GGUF`, `safetensors`, `pickle`, `pytorch_zip`, or `onnx`. |
| 98 | `ml_format` | str | `gguf`, `safetensors`, `pickle`, `pytorch_zip`, `onnx`, or empty. |
| 99 | `ml_danger_flag` | `0\|1` | `1` if zero-exec ML auditor flagged suspicious opcodes, trailing data, overlap, or SSTI. |

### H. Python `HearthProbe-Py v4` & `inspection.py` Outputs (11 columns)

| # | Column | Type | Description |
| ---: | :--- | :--- | :--- |
| 100 | `py_verdict` | str | `clean`, `review`, `malicious`, `limit`, `error`, `timeout`, or `skipped`. |
| 101 | `py_tier` | str | Confidence tier: `T0`..`T4`. |
| 102 | `py_score` | float | Calibrated fused score `[0.0..10.0]`. |
| 103 | `py_detected` | `0\|1` | `1` if `score >= 1.0` (`T1+`). |
| 104 | `py_elapsed_ms` | float | Wall-clock duration in milliseconds (`0.0` if skipped). |
| 105 | `py_signal_count` | int | Count of unique triggered signal codes. |
| 106 | `py_signal_codes` | str | `\|`-delimited sorted canonical signal IDs (max 32). |
| 107 | `py_mitre` | str | `\|`-delimited sorted MITRE ATT&CK IDs (max 16). |
| 108 | `py_limits` | str | `\|`-delimited sorted coverage/timeout/error limit codes (max 24). |
| 109 | `insp_hit_count` | int | Count of `inspection.py` static rule hits. |
| 110 | `insp_hits` | str | `\|`-delimited sorted `inspection.py` rule names. |

### I. Rust `hearth-probe` (`probe_cli`) & Parity Outputs (9 columns)

| # | Column | Type | Description |
| ---: | :--- | :--- | :--- |
| 111 | `rs_detected` | `-1\|0\|1` | Filename-hinted Rust detection (`-1` if unavailable). |
| 112 | `rs_tier` | str | Rust confidence tier (`T0`..`T4`). |
| 113 | `rs_score` | float | Rust fused score (`-1.0` if unavailable). |
| 114 | `rs_top_signal` | str | Highest-severity Rust signal code (empty if none). |
| 115 | `rs_incomplete` | `-1\|0\|1` | `1` if Rust reported any coverage gap or reader cap. |
| 116 | `rs_elapsed_ms` | float | Rust library call time in milliseconds (`-1.0` if unavailable). |
| 117 | `rs_co_detected` | `-1\|0\|1` | Content-only (empty filename hint) Rust detection verdict. |
| 118 | `rs_co_score` | float | Content-only Rust fused score. |
| 119 | `py_rs_parity_agree` | `-1\|0\|1` | `1` if `py_detected == rs_detected` (when `full_scanned == 1` and Rust ran); else `-1`. |

---

## 2. Full File Census (`data/shards/<side>/<distro>/census_part_*.jsonl.gz`)

25 shards (`89.54 MiB`, `1,860,401` rows). Fields: `distro`, `side`, `rel_path`, `package`, `source_pkg`, `section`, `stratum`, `size_bytes`, `mode_oct`, `content_sha256`, `prov_status`, `truncated` (`0|1`), `ml_split`, `cv_fold` (plus optional `io_error` when `prov_status == "io_error"`).

---

## 3. Deep Probes & Counterfactual Triplets (`data/shards/<side>/<distro>/deep_probes_part_*.jsonl.gz`)

8 shards (`20.80 MiB`, `290,638` rows). Top-level fields:
`content_sha256`, `distro`, `side`, `rel_path`, `package`, `stratum`, `prov_status`, `file_nature`, `ml_split`, `cv_fold`, `iso`, `cf_unowned`, `cf_tampered`, `py_detected`, `py_score`, `py_signal_codes`, `rs_detected`, `rs_score`, `rs_top_signal`, `insp_hits`.

Each of `iso`, `cf_unowned`, and `cf_tampered` is a structured object with:

| Field | Type | Description |
| :--- | :--- | :--- |
| `detected` | bool | Whether `mal_evidence >= 1.0`. |
| `tier` | str | `T0`..`T4`. |
| `score` | float | Fused score `[0.0..10.0]`. |
| `risk_score_100` | float | Monotone projected risk score `[0.0..100.0]`. |
| `b`, `d`, `u`, `a` | float | Subjective Logic belief, disbelief, uncertainty, and base rate (`b + d + u = 1.0`). |
| `dissonance` | float | Conflicting-evidence metric (`2 min(b,d)/(b+d)`). |
| `e_deep` | float | Anytime-valid e-value bridge (`exp(min(2.15, 0.55 * mal_evidence))`). |
| `microvm_recommended` | bool | `true` when `u >= 0.65`, unverified provenance, and opaque/binary/archive/ML artifact. |
| `coverage_pct` | float | Percentage of declared file bytes inspected `[0.0..100.0]`. |
| `specialists` | list[str] | Engines/specialists executed (e.g., `hearthprobe`, `hearthprobe_deep_rules`, HearthShell specialists). |
| `findings` | list[str] | Canonical finding codes (max 48, zero raw content). |
| `limits` | list[str] | Limit/truncation tags (max 24). |
| `elapsed_ms` | float | Fusion/analysis time in milliseconds. |

---

## 4. Package Aggregates (`data/packages/<side>/<distro>/packages.jsonl.gz`)

6 files (`0.39 MiB`). Fields: `distro`, `side`, `package`, `source_pkg`, `version`, `section`, `priority`, `deb_file` (in `.deb` pool mode), `files`, `bytes`, `flagged`, `errors`.

---

## 5. Cross-Distro Content Index (`data/cross_distro/content_index_part_*.csv.gz`)

9 shards (`43.51 MiB`, `1,065,702` unique SHA-256 blobs). Columns:
`content_sha256`, `size_bytes`, `n_distros`, `in_benign`, `in_redteam`, `distros` (`|`-delimited), `strata` (`|`-delimited), `py_detected_any` (`-1|0|1`), `rs_detected_any` (`-1|0|1`).
