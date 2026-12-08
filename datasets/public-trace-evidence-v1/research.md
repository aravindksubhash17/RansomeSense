# Public filesystem attack-trace compatibility audit

Research date: 2026-12-07 UTC / 2026-12-08 India. Read-only public-source research; no malware binaries downloaded or executed, no authors contacted. Parent task captures real benign application activity separately.

**Finding: no directly compatible, publicly downloadable genuine-ransomware dataset was verified in this bounded search.** A public source may be real malware telemetry while still being incompatible with the native Windows sensor. No external source below should silently enter native training or justify a real-world accuracy claim.

## Admission tiers

- **A — direct native:** Windows filesystem notification events with timestamp, operation, source path, rename destination, directory flag, and compatible first-64-KiB entropy/baseline measurements. No verified match.
- **B — external/proxy trace:** Genuine execution provenance and useful operation/time/path information, but different event semantics or missing native signals. Keep in a separately named external dataset or explicit replay evaluation. REPROD is the best verified public candidate; one bounded raw DOT member was acquired and audited.
- **C — non-equivalent or unavailable:** Aggregate-only, different platform/layer, synthetic-only, undocumented provenance, or inaccessible raw data. No native admission.

## Candidate table

| Source | Public artifact and provenance | Coverage / compatibility | Admission |
|---|---|---|---|
| [REPROD v1](https://zenodo.org/records/8123115), SRI/LUMS | Published dataset contains 405 ProcMon PML recordings and 861 SPADE DOT subgraphs from ransomware executions. Files identify the MalwareBazaar sample SHA-256. CC BY 4.0 on record. One raw member acquired and locally hash-verified. | Selected graph has 805 file-artifact edges with time/operation/path information, mixed processes and no entropy samples. ProcMon calls and inferred graph edges are not ReadDirectoryChanges/watchdog notifications. No per-edge attack labels or document-encryption proof. | **B**, separate external analysis only. |
| [Mahboubi et al., WISE 2024](https://link.springer.com/chapter/10.1007/978-981-96-0576-7_16) | Abstract reports a Watchdog monitor and 20 ransomware families. Publisher page is subscription preview. | Promising sensor description, but no public raw dataset, schema, collection configuration, entropy definition or data license verified. No downloadable data link found on publisher/university pages or targeted searches. | **C/unavailable**, not an acquired dataset. |
| [nadirhussainnn/ransomware-detector](https://github.com/nadirhussainnn/ransomware-detector) | Public raw CSV is 2,537,456 bytes. README explicitly describes simulated benign and ransomware-like behaviors. Repository metadata has no license. CSV and monitor code read via GitHub connector. | Watchdog operation/time stream, but CSV omits paths, rename destinations, identity and directory flags. Entropy reads first 8 KiB and rounds to 3 decimals; missing/unreadable is 0. No baseline delta. | **C/simulation**, cannot be represented as real malware or native-compatible. |
| [pyrzerkm/ransomwaredetector](https://github.com/pyrzerkm/ransomwaredetector) | MIT; sample_dataset.csv is 807 bytes. README explicitly describes harmless attack simulation. | Aggregated counts/rates; no per-event path/destination or native entropy measurements. | **C/simulation**; demonstration only. |
| [Arányi et al., 2026 server-side logs](https://link.springer.com/article/10.1186/s13635-026-00229-7) | Real ransomware families run against a Samba share; article says dataset available from corresponding author upon request. | Published database attributes are UTC timestamp, nc/nr/nu counts and binary att, aggregated per second. No public raw data verified; Samba operations differ from local Windows notifications. | **C/unavailable**, no contact made. |
| [GuardFS](https://doi.org/10.1016/j.jisa.2025.104078) | Linux/FUSE-oriented detection study with real malware and proof-of-concept workloads. | Described exported features count system calls and summarize buffer entropy in 2/5/10s buckets; time, paths and PID are removed. Buffer entropy is not file-prefix entropy. | **C/non-equivalent**; no need to acquire for native training. |
| [TraceHunter](https://github.com/Viriliter/TraceHunter) | Public implementation documents rich filesystem events. Repository tree was inspected. | No raw CSV/JSONL/log dataset found outside implementation fixtures/configuration; included attack tooling is simulation. | **C/no dataset**. |

## REPROD exact identifiers and reachability

- Record: https://zenodo.org/records/8123115
- Text summary: https://zenodo.org/records/8123115/files/summary.csv?download=1
- ZIP listing: https://zenodo.org/records/8123115/preview/dots.zip?include_deleted=0
- DOT archive: https://zenodo.org/records/8123115/files/dots.zip?download=1
- Published DOT archive MD5: `d9e3f24ba36a9b9503a55eb1cf677345`; archive is approximately 10.9 GB. This is a publisher-provided hash, not a locally verified full-archive hash.
- Published summary MD5: `b4e44a883dd702cb95be5ab270c96da9`; approximately 102.9 kB.
- Summary schema directly inspected: `sha256,n.fileops,delta.density,n.newfiles,anomalous.screenshot,failed.pml.extract`.
- Summary is **run-level metadata**, not an event stream. Density change is not a native per-event Shannon prefix-entropy delta. Some ransomware-tagged runs have no observed density change; do not assume each run has successful encryption.
- ZIP listing includes `dots/000ec059ab4eaefd2591449c6581b34748d3f90ef1688b9ec6daf5ab58d5da73.dot` (displayed 1.3 MB) and `dots/003a903cbab3e91ef22602624645342e81b30ec6263f1e62165abd479c48942e.dot` (115.5 kB).
- `dots/01157c3e056d2040250598bc9b4aac8b4ad8b7f2c595381d320290dd79b8317d.dot` is displayed as 3.7 MB; its summary row has 8,194 fileops, zero density change/newfiles/screenshot/extraction failure.
- [Author paper](https://www.csl.sri.com/users/gehani/papers/CSET-2023.Ransomware.pdf), Figure 2, demonstrates a DOT graph with process and file artifact nodes and WriteFile/CreateFile edges with time/duration annotations. This is evidence of intended schema; it does not substitute for checking the selected raw member.
- Orchestration-code repository resolved through GitHub search: https://github.com/muhammad-musa-ml/reprod ; tree SHA `95dee620aa32d1b78205d1e2bbe50f2f206f99ce`. No code executed. The paper references the older organization URL https://github.com/REPROD-prov.

The script `inspect_reprod_range.py` uses standard-library ZIP parsing through HTTP byte ranges. It refuses non-206 responses before reading bodies; permits at most 10 MiB total downloaded data and 5 MiB expanded text; accepts only an exact `dots/<sha256>.dot` member; writes to a fixed local text filename; never uses archive paths as filesystem destinations. Parent ran it successfully with network permission: 275,133 total network bytes yielded the selected 1,331,914-byte text member. The full 10,928,971,753-byte archive was not downloaded; its published MD5 was not verified. The recorded central directory contains 862 members, consistent with one directory plus 861 DOT files.

### Acquired REPROD sample: observed schema and label limits

Selected member: `dots/000ec059ab4eaefd2591449c6581b34748d3f90ef1688b9ec6daf5ab58d5da73.dot`.

Local file: `reprod-sample/sample.dot.txt`, 1,331,914 bytes, 4,305 lines. Independently recomputed SHA-256: `03144bb2928142101baafc948bdde426c88d638c7f22cf98b77e62941bf52b9d`, matching the fetch metadata. `audit_reprod_sample.py` parsed every quoted DOT statement without rejected lines. Detailed results are in `reprod-sample/schema-audit.json`; the concise admission artifact is `reprod-compatibility-report.json`.

The graph contains 607 nodes (138 process nodes, 468 artifacts, one agent) and 3,693 edges. Artifacts include 340 registry nodes and 128 file-related nodes (72 tagged File System, 56 tagged subtype file). There are 805 edges touching file-related artifacts, including 59 WriteFile, 137 ReadFile, one CreateFile, 269 SetBasicInformationFile and 57 Load Image edges. All 805 resolve a file path through their endpoint node and have both an original date/time and subsecond time string. These counts are graph/API observations, not native notification counts or unique physical-file counts.

Observed edge fields are `category`, `datetime`, `detail`, `duration`, `operation`, `time`, and `type`. All 3,693 edges have date/time fields, although 14 provenance relation edges have no operation field. Timestamps range from `1/13/2023 6:57:54 PM` / `6:57:54.9255799 PM` through `1/13/2023 7:08:29 PM` / `7:08:29.6959479 PM`. The timezone is absent. DOT statement order is not chronological; original strings must be preserved before any explicit sorting. There are no notification receipt timestamps, per-file entropy samples/baselines, file contents, universal directory flags or paired rename destinations. No rename/delete operation occurs in the selected graph.

**The sample is mixed-process telemetry, not a table of attacks.** The first process node is a Microsoft Edge update helper. Other nodes include EdgeUpdate, svchost, VBoxService, Procmon, OneDrive and many more. These names do not independently certify benign activity, but they demonstrate that run membership is insufficient to label every edge malicious. The source's defensible label is the ransomware-tagged specimen execution/run. No ransomware-family label, per-edge malicious label or positive document-encryption label is supplied by this member.

The exact specimen filename matches process PID 6480 (node `689c7831143911e20965eb07c7566ff2`, source line 51). Of 805 file edges, 457 touch that process and 348 do not. Its 41 WriteFile calls all target `C:\Users\Public\conlhost.exe`; the sole CreateFile edge at line 4299 targets the same file and specifically includes `OpenResult: Created`. A `conlhost.exe` process node at line 130 has PID 7312 and PPID 6480, but has zero file-artifact edges in this graph. The observed behavior supports attribution of executable creation/writes to the specimen; it does **not** establish bulk document encryption. Process attribution is also not an action-level attack label. The graph's transformation and selection can omit activity, so zero observed descendant file edges must not be interpreted as proof of no descendant activity.

## Verified Watchdog candidate identifiers

Repository commit: `4c322d375a030aab71dd69a6402806d27d5d2d1f` (2025-01-30).

- [Pinned raw CSV](https://raw.githubusercontent.com/nadirhussainnn/ransomware-detector/4c322d375a030aab71dd69a6402806d27d5d2d1f/raw_data.csv), Git blob SHA-1 `42a5301bffe642a7456ce46944a0d6b983f14131`.
- [Pinned monitor](https://github.com/nadirhussainnn/ransomware-detector/blob/4c322d375a030aab71dd69a6402806d27d5d2d1f/monitor.py), Git blob SHA-1 `16969cf3e7090edcd6a5bd4e045d8caff6153ca5`.
- [Pinned provenance description](https://github.com/nadirhussainnn/ransomware-detector/blob/4c322d375a030aab71dd69a6402806d27d5d2d1f/README.md), Git blob SHA-1 `29d7e1d25afe5f5eecc5e5ab9b743b59a77f3f95`.
- Detailed schema/admission metadata saved to `watchdog-candidate-metadata.json`. The data were inspected through the connector, not imported into the product or training corpus.

## Integration constraints

Do not fill missing paths, destinations, timestamps, receipt windows or entropy with invented values. Do not map ProcMon CreateFile directly to notification `created` (CreateFile also opens existing files), equate calls with notifications, or assume one API call becomes one native event. A transformed/replayed external trace must retain original source, operation, timestamp and mapping caveats, plus an explicit external/replay provenance label. Real application native captures can safely expand benign coverage, but public incompatible attack rows cannot validate native real-ransomware accuracy.
