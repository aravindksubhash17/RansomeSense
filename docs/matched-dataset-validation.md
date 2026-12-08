# Collector dataset validation

The dataset changes add a reusable Windows recording workflow, exact native feature exports, explicit controlled-workload labels, family-disjoint partitions and a read-only integrity verifier. Live detection, the server and the earlier public IRP model were not modified.

## Test evidence

On 7 December 2026, the full project suite passed **166 tests**, with **2 skipped**, in **77.22 seconds**. The skipped tests require creating a hard link and a directory junction, which this host sandbox denied. A separate always-running test verifies that the guarded file handle rejects a link count greater than one. Real junction/hard-link setup still needs verification in an appropriate Windows VM.

```powershell
.\.venv\Scripts\python.exe -u -m pytest -q -ra --tb=short --basetemp C:/path/to/short/test-temp -o faulthandler_timeout=45
.\.venv\Scripts\python.exe -m compileall -q monitor
.\.venv\Scripts\python.exe -m pip check
```

The compile check passed and the dependency check reported no broken requirements. Local API/loopback tests required network permission in the host sandbox; the initial restricted run stalled and was stopped. Dataset generation itself does not use the internet.

The new dataset tests cover actual collector entropy change after baseline warmup, all ten guarded workloads, file replacement and occupied destinations, missing entropy, interval boundaries, replay/delay exclusions, source labels, family splits, bad health, duplicate events, altered artifacts, publication failure and output preservation.

An independent review identified recording-end/liveness, clock consistency, provenance and fixture-root pin ordering issues. Regression tests reproduced these before their fixes. The final implementation pins the root before creating child directories, records exact monotonic measurement intervals, audits shutdown callbacks separately, checks collection-thread liveness before shutdown and validates nested workload declarations. Verification also rejects undeclared artifact files.

The initial recording batch is retained as audit-only. The final `sentinel-local-v2` batch is recorded afresh because pre-shutdown health cannot be reconstructed from older captures. This adds recording time and retains extra generated fixtures; it avoids inventing evidence for old recordings.

## Scope of this evidence

Passing these tests verifies the collection/export workflow, not real ransomware detection accuracy. All positive examples remain clearly labeled simulations. Real application recordings, independently reviewed attack captures and additional machines/time periods are still needed before deployment evaluation.

The final batch passed an independent read-only recomputation from its raw records:

| Measurement | Verified result |
| --- | --- |
| Recordings | 30 across 10 workload families |
| Recorded events | 2,224 |
| Complete feature windows | 150, all eligible; 15 features each |
| Labels | 90 controlled benign, 58 attack simulation, 2 controlled idle |
| Train / validation / test | 90 / 30 / 30 windows, with no shared workload family |
| Recording duration | Exactly 12 seconds per capture |
| Liveness / late callbacks | All observer, emitter and worker checks passed; zero late callbacks |
| Real ransomware captures | 0 |

The 150 windows overlap; the dataset has 30 recordings, not 150 independent experiments. Train targets contain 62 normal/idle and 28 simulated-positive windows; validation and test each contain 15 of each. Raw sample statuses contain 1,712 `ok`, 485 `not_sampled` and 27 `superseded` events. Those 27 historical sampling issues are retained in the audit, with no active sampling errors at capture end; no recovered-sample event was observed in this batch. Missing values were preserved.

The complete machine-readable inspection is in [matched-dataset-summary.json](matched-dataset-summary.json). The final dataset's `manifest.json` and `DATASET_CARD.md` carry its artifact hashes and usage limitations.
