# Baseline Persistence Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans inline. Follow regression-first checks.

**Goal:** Cover existing files at startup, persist validated baselines across restarts, and prevent stale/replaced-file comparisons.

**Architecture:** Fingerprinted stable samples; a session-scoped memory/SQLite baseline cache; cooperative startup scanning alongside live notifications; explicit coverage health.

**Tech Stack:** Existing Python 3.12, SQLite, watchdog, FastAPI and pytest; no new dependencies.

**Spec:** `docs/superpowers/specs/2026-12-07-baseline-persistence-design.md`.

## Constraints

Work in the extracted project, which has no Git repository. Preserve the original ZIP and snapshot current source under `work/baseline-fix/`. User authorization covers this implementation; proceed through all tasks without approval pauses. No raw content or fingerprints sent to the server. Keep all former detection/recovery behavior.

## Tasks

### 1. Regression tests

- [x] Add `tests/test_baseline_persistence.py` using real files, Collector, Spool and server scoring. Verify cold-start and restarted 60-file overwrites produce entropy deltas of 8 and score 60; startup alone produces no events.
- [x] Verify persisted reuse, replacement IDs, offline version/digest changes, root scoping, deletion cleanup, cache eviction and delayed retry ordering.
- [x] Add stable-read and warmup concurrency/health tests. Run the tests and record expected failures.

### 2. Sampling and persistence

- [x] Extend `SampleResult` with a fingerprint; `sample_file(root, relative_path)` validates stable handle metadata and path identity after reading.
- [x] Add `monitor/agent/baselines.py`: `Baseline` record and `Baselines(root, spool=None)` with `get`, `prior`, `put`, `discard`, progress and finish operations. Only current-generation records supply live deltas; memory is bounded, disk lookup retains coverage beyond the cache.
- [x] Migrate Spool with root-scoped baseline records and singleton scan progress; add coverage fields to stats.
- [x] Pass sampling and persistence regressions.

### 3. Startup and live integration

- [x] Add lazy safe traversal and cooperative scan steps to Collector; watch before scan, prioritize live queue and interleave scan work, preserve retry/shutdown behavior.
- [x] Seed/revalidate baselines silently; reject identity changes; clean stale records after enumeration; recover missing baselines without invented events.
- [x] Wire `baseline_store=spool` in agent CLI and integration test; expose coverage in heartbeat and dashboard.
- [x] Pass targeted regressions, then full `python -m pytest -q`.

### 4. Review and validation

- [x] Request one independent final review of source changes and regression evidence, then fix material findings with regression-first tests.
- [x] Run full suite, compileall, JavaScript syntax check and dependency check after final source edits.
- [x] Restart the local app, verify coverage and a disposable overwrite burst after restart, document results and limitations.

## Review Focus

- Samples must never cross file identities, roots or unvalidated sessions.
- Same-size/restored-mtime offline changes must not reuse stale sampled contents.
- Scan/retry ordering must not overwrite a later observation or turn startup into live telemetry.
- Live events must continue during warmup; skipped/locked/unsafe paths must not claim full coverage.
- SQLite migration, bounded cache fallback, pruning and interrupted scans must preserve restart behavior.
