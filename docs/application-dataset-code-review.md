# Application dataset review and validation decisions

Date: 2026-12-08 (Asia/Calcutta).

A separate reviewer inspected the application runners, capture/export verification, public parser and tests. The review was
read-only. Ten regression cases reproduced the substantive findings before the implementation was corrected.

Corrections verified in this change:

- Windows directory pins now request FILE_LIST_DIRECTORY. A direct experiment showed that zero-access handles allowed
  renames even without share-delete; list-directory handles blocked them with WinError32. A regression attempts replacement
  while a real Robocopy command runs. Per-round output directories and existing Git directories stay pinned.
- Capture metadata, incremental command outcomes and attempt records are written atomically inside the pinned evidence
  directory. SQLite setup and health reads stay inside the owned workspace lock.
- Git inherits a small system-variable allowlist. Caller trace/config/namespace overrides are excluded; home, config and
  temporary paths belong to the generated session. Hooks are disabled for the fixture repository.
- Every application round must produce the expected generated file hashes. Robocopy's no-copy exit code is rejected.
  Git revisions alternate, and the expected revision content is checked. Command success alone cannot establish completion.
- The upstream Watchdog dispatcher queue is measured alongside the collector queue. Missing or nonzero upstream measurements
  exclude a capture. Observer/emitter/worker liveness is checked before shutdown, and late callbacks remain audited.
- Preparation/interruption failures leave explicit incomplete attempts; directory publication refuses to omit them silently.
  Successful commands before a later failure remain in incremental evidence.
- Subprocess output is drained into bounded memory tails. An output cap terminates excessive output, and failure/timeout/
  incomplete pipe drain blocks eligibility. Runtime is bounded.
- The occupied-destination test now passes in isolation with a cold discovery cache: destinations are checked before probing
  program versions.

The full regression result after these changes was **202 passed, 2 skipped in 122.34 seconds**. The skips are host restrictions
on filesystem-link tests. `pip check` found no broken requirements; `compileall` completed successfully. The original v2
dataset still verifies as 30 recordings and 150 eligible windows. No live rule or model was changed.

```powershell
.\.venv\Scripts\python.exe -m pytest -q --tb=short --basetemp C:/Users/aravi/Documents/Codex/2026-12-07/e/work/final-app-regression
.\.venv\Scripts\python.exe -m pip check
.\.venv\Scripts\python.exe -m compileall -q monitor
```

Decisions and their consequences:

- Record the three verified CLI applications. Chrome was blocked by the host sandbox; Office scripting was denied and Word
  was unlicensed. Unverified Office/browser runners are disabled. Coverage is narrower until safe process isolation and
  application availability are verified. The Office worker was removed because an empty document collection did not prove
  ownership of a process that automation might close.
- Keep the first nine recordings as superseded audit evidence and collect replacements. The first batch cannot establish
  previously unmeasured upstream queues or per-round output checks. It contributes no rows to the delivered expansion.
- Admit zero public genuine-attack recordings to the native profile. Missing sensor semantics and labels cannot be invented.
  The separate REPROD evidence supports parser/compatibility experiments, not native real-ransomware accuracy.
- Retain generated workspaces and the execution ledger for inspection. This extracted project has no Git history; retention
  costs disk space but keeps the original recording evidence available.
- Do not claim unrestricted Office/browser behavior, production accuracy, cross-machine generalization or real ransomware
  coverage. Those were not measured. File hashes prove integrity relative to a manifest, not authenticity against wholesale
  replacement of both evidence and manifest.

One minor limitation is deferred: the standalone external-trace parser CLI can leave a partial output if interrupted.
Inspect/remove that file or choose a fresh path before retrying. The delivered external JSONL was fully re-derived and
verified, and cannot be imported into native feature windows.
