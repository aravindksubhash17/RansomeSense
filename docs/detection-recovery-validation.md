# Detection and sampling recovery — 7 December 2026

This is the preceding milestone. See [baseline persistence and startup coverage](baseline-persistence-validation.md) for the latest implementation and verification results.

The requested fixes are implemented in this extracted project. The original ZIP remains the baseline; this folder is not a Git repository.

## Behavior changes

- Bulk in-place modifications with measured entropy rises can alert without renames or deletions. The additional signal requires at least 20 distinct modified files and qualifying entropy rises on at least five distinct modified files. Repeated notifications from one file cannot supply the five-file requirement.
- Detection evaluates trailing 10-second intervals across closure boundaries. Thirty renames split 15/15 across a boundary now produce a 75-point alert. Events more than ten seconds apart remain separate.
- Already-alerted evidence is consumed by receipt time, preserving correctness when requests commit out of timestamp order. Legacy fixed-window alerts retain their half-open boundary semantics.
- Unavailable samples retry after 0.1, 0.25 and 0.5 seconds without blocking unrelated notifications. Exhaustion and shutdown preserve metadata. Deleting a file or replacing a rename destination cancels stale retries, avoiding attribution of replacement bytes to an older event.
- Active sampling issues and recovered samples persist independently of cumulative collection errors. Recovery clears the active warning while retaining history. Startup scans unresolved paths in bounded pages rather than permanently ignoring paths beyond the first 1,000.

## Verification

The final complete suite passed **72 tests**, with **1 skipped** because this sandbox denies creation of the junction used by the existing Windows junction test. There are **31 new regression cases** across `test_detection_regressions.py` and `test_sampling_recovery.py`.

The reproduced detection and recovery failures were observed before their fixes. A fresh review found three additional issues (receipt/commit order, replacement-destination retries and recovery scan tail starvation); each was reproduced by a failing regression and then fixed. All regressions and the complete suite pass after those changes. Python compilation, dashboard JavaScript syntax, and dependency consistency checks also passed.

Commands, from the project folder:

```powershell
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m compileall -q monitor tests
node --check monitor/server/static/app.js
.\.venv\Scripts\python.exe -m pip check
```

## Live local check

The updated server and agent were restarted at `http://127.0.0.1:8766`. Only newly generated disposable files were used.

| Check | Observed result |
| --- | --- |
| Baselines collected before overwriting 60 files | All 60 files sampled |
| In-place overwrite with higher-entropy test bytes | Alert score 60; observed after 5.953 seconds |
| Briefly exclusive-locked file | Successful sample after retry |
| Endpoint state | Online, connected, not degraded |
| Pending queue / dropped events | 0 / 0 |
| Unresolved samples / recovered paths | 0 / 1 |
| Historical collection errors | 6, retained rather than reset |
| Browser | Updated health labels visible; warning hidden; no captured console errors/warnings |

The raw local evidence is in `runtime/fix-verification.json`. Session/password files remain in `runtime`; do not include that directory when sharing source.

## Practical limits

Entropy changes still require an earlier successful sample. Exhausted sample retries retain unavailable metadata; later activity or an agent restart can recheck health. These fixes do not establish real-world ransomware accuracy, Windows guest validation, crash durability for raw notifications before spool insertion, or offline detection. No ML, containment or account-administration features were added.
