# Matching dataset implementation plan

> Execute inline with superpowers:executing-plans, test-driven development, and one independent final review.

**Goal:** Create and verify actual local collector recordings and an explicitly labeled starter dataset compatible with Sentinel feature extraction.

**Architecture:** A read-only native feature/export layer; guarded disposable workloads; local recorder/builder; integrity verifier and dataset card. Existing live monitoring and public IRP training stay separate.

**Stack:** Existing Python 3.12, Collector, Spool, Event, server feature extractor, Windows handle helpers; standard library only, no new dependencies.

**Spec:** ../specs/2026-12-07-matched-dataset-design.md

## Global constraints

- Operate only on generated owned files. No real malware or personal-folder collection.
- Preserve controlled benign/simulation provenance; do not call simulation labels ransomware ground truth.
- Fifteen fixed scalar features; null entropy remains null.
- Complete ten-second rolling windows, recording-local receipt timestamps, 0.5 second stride.
- Ten families x three variants; family-disjoint partitions. Publish without overwriting.

## Tasks

1. `monitor/dataset/schema.py`, `tests/test_dataset_schema.py`: versioned native feature conversion, raw record validation, windowing, label/provenance rules and deterministic family partitions. RED->GREEN tests for feature equality, boundaries, delayed/replay exclusions, nulls and split isolation.
2. `monitor/dataset/workloads.py`, `tests/test_dataset_workloads.py`: owned Windows fixtures, bounded mutations, ten declared workloads. RED->GREEN tests for path escape, replaced files, occupied destinations, hard links, and real safe operations. Context-aware handle retry for transient sharing violations.
3. `monitor/dataset/build.py`, `tests/test_dataset_build.py`: baseline warmup, real watcher recordings, metadata-only raw output, health gates, atomic dataset export and independent verify CLI. RED->GREEN tests for real event capture, provenance, tamper rejection, failed publication and no overwrite.
4. Run the initial thirty-recording build; verify from raw records; inspect feature/label balance and missingness; document limitations and commands; full suite, dependency check and one independent review. Fix material review findings with regression tests.

## Review focus

- Directory/file replacement or hard links during generated workloads cannot mutate outside owned fixtures (task 2 safety tests).
- Early/late/delayed events never masquerade as a full healthy window (tasks 1/3 boundary and health tests).
- Closely related variants/windows stay in one split; missing data is not filled with invented zeros (task 1 tests).
- Simulated positives cannot be reported as real ransomware evidence or mixed with IRP features (tasks 1/3 provenance tests).
- Interrupted output or corrupt raw events cannot produce an apparently verified dataset (task 3 failure and tamper tests).
