# Milestone 1 validation

For the latest 7 December 2026 results (101 passed, 1 skipped), see [baseline persistence and startup coverage validation](baseline-persistence-validation.md). Earlier [detection and sampling recovery validation](detection-recovery-validation.md) and the original milestone record below are preserved as historical evidence.

Date: 22 October 2026. Execution environment: Windows development host, bundled Python 3.12.14, exact dependency versions in `requirements-lock.txt`.

## Confirmed results

- **41 tests passed; 1 skipped.** No failing tests in the final full run.
- Python source compilation passed; dashboard JavaScript syntax check passed.
- Installation of `requirements-lock.txt` succeeded in a fresh second virtual environment.
- Real Windows filesystem watcher captured create, modify, move and delete operations.
- Real loopback HTTP integration used two logical agents with separate credentials and spools.
- Ordinary five-file edits generated **zero alerts** in the integration scenario.
- The disposable 60-file rename burst generated **one alert**, scoring **75/100**, observed after **10.782 seconds** in the final measured run.
- Integration captured **130 events** across both logical agents. These are actual filesystem notifications, including repeated notifications, not 130 unique files.
- Authentication rejection, operator sessions, cross-origin rejection, throttling, identity isolation, history pagination, duplicate acknowledgement, delayed-event exclusion, restart persistence, queue limits, and rule boundaries are covered by tests.
- Fault injection verifies alert insertion failure rolls back window closure.
- Independent review findings on fixture substitution and shutdown loss were fixed and regression tested. See [code review](code-review.md).

The measured run is saved as [end-to-end evidence](end-to-end.json). It is a controlled benign workload, not a ransomware efficacy evaluation. The latency is one local demonstration result, not a service-level guarantee.

## Unverified items — required before calling this milestone fully accepted

1. **Actual Windows 10 VM deployment:** not accessed in this session. Follow [VM setup](vm-setup.md), record OS/build/network details, and execute the checklist.
2. **Junction integration test:** the sandbox returned “Access is denied” when creating the test junction. The test is explicitly skipped. Open-handle containment is unit-tested; actual junction creation and refusal must be rerun in the guest.
3. **Browser rendering and interaction:** the in-app browser could not reach the sandboxed loopback server (connection refusal/timeouts). Dashboard API behavior and JavaScript syntax were checked, but visual layout, browser sign-in/filter/error flows, and screenshots have **not** been verified. Launch the app outside the sandbox using the README and check these flows. No fabricated screenshots are supplied.
4. **Production suitability:** no field false-positive study, performance soak, model validation, signed installer, service/tamper hardening, credential rotation workflow, or industry deployment audit has been performed.

## Implementation decisions

- A new project repository was initialized on `milestone-1`; there was no existing repository or base branch to merge into. Source is preserved locally, with no remote push or publication.
- PowerShell-compatible bookkeeping replaced the skill's POSIX helper scripts; test results and Git history record progress.
- Replay is explicitly history-only. It cannot be used to claim a successful live-detection demonstration.
- Guarded demo mutation is Windows-only, matching the target platform. It fails closed on other operating systems.
- Remaining checks are disclosed instead of treating host tests as guest/browser evidence.

## Reproduce

```powershell
.\scripts\setup.ps1
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m compileall monitor
```

The test suite launches temporary loopback HTTP services and uses only newly generated disposable files. It can take roughly a minute because real 10-second windows are exercised.
