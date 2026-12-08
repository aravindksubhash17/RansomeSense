# Detection and Recovery Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** Fix the two reproduced detection gaps and recover from temporary sampling failures with regression coverage.

**Architecture:** Keep the existing collector, spool and server. Add correlated modification scoring and rolling evidence selection within current closure transactions. Schedule bounded sample retries and persist active sampling issues independently of historical counters.

**Tech Stack:** Python 3.12+, SQLite, watchdog, FastAPI, pytest; no new dependencies.

**Spec:** `docs/superpowers/specs/2026-12-07-detection-recovery-design.md`

## Global Constraints

- Preserve authenticated local monitoring, durable delivery and historical data.
- Use Python 3.12+ and existing dependencies.
- Changes are in the extracted standalone project; it has no Git repository. Preserve the source archive as the baseline and work in place.
- The user has authorized these fixes and tests; execute inline with regression-first checks.

## Review Focus

- Adjacent windows/restarts must not reuse already-alerted evidence (Task 1).
- Delayed/replay data and different endpoints cannot supply missing threshold counts (Task 1).
- Sampling retries must not stall unrelated events or manufacture duplicate notifications (Task 2).
- Shutdown and retry exhaustion must retain metadata, including original observation times (Task 2).
- Health must distinguish historical errors from unresolved paths, including restart recovery and deleted files (Task 2).

### Task 1: Detection coverage

**Files:** `monitor/server/{rules,features,db,detection}.py`, `config/server.example.toml`, `tests/test_detection.py`, `tests/test_detection_regressions.py`.

**Interfaces:** `RuleConfig.modified_files=20`; `extract_features` includes distinct `modified_files` and per-file entropy increases; `Store.close_due_windows` keeps its return/API and stores selected interval evidence. New alert payloads carry `last_event_seq` as an audit/format marker; deduplication uses the evidence receipt-time endpoint, with a half-open fallback for pre-upgrade alerts.

- [x] Add failing regression tests for the 60-file overwrite and boundary split, plus benign/repeated/isolated/slow/excluded controls and restart deduplication.
- [x] Run `python -m pytest tests/test_detection_regressions.py -q`; confirm the reproduced cases fail.
- [x] Add correlated modification scoring and exact trailing-window selection, keeping closure and alert creation in one transaction.
- [x] Run detection, window, ingestion, atomicity and view tests; expect all passing.

### Task 2: Sampling retries and health recovery

**Files:** `monitor/agent/{collector,spool,transport,cli}.py`, `monitor/contracts.py`, `tests/test_sampling_recovery.py`, existing transport/end-to-end tests.

**Interfaces:** optional `Collector(..., sample_report=spool.record_sample)`; `Spool.record_sample(path, status)` tracks unresolved paths and recovered count; `Spool.sampling_issues()` supplies paths for bounded startup recovery. `Heartbeat` adds defaulted `active_sampling_errors` and `recovered_samples`.

- [x] Add failing tests covering transient/missing/unsafe samples, independent progress, shutdown, timestamps, health and restart recovery.
- [x] Run the new recovery tests; confirm missing recovery behavior fails.
- [x] Implement a bounded worker retry heap with three delays; persist sampling issue state and wire the production agent/heartbeat.
- [x] Run collector, sampling, spool, transport and recovery tests; expect all passing.

### Task 3: Integration, documentation and review

**Files:** dashboard JS/HTML labels, README, validation notes, test evidence.

- [x] Update visible descriptions to explain rolling evidence and current versus historical health.
- [x] Run the complete pytest suite, compilation and JS syntax checks; retain output.
- [x] Obtain a fresh code review and address material findings with regression tests.
- [x] Restart the existing local server and agent, verify authenticated health and a harmless live workload, and inspect the dashboard.
