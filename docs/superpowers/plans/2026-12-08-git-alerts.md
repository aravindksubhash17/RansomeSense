# Git False Alerts Implementation Plan

> Use superpowers:executing-plans inline, followed by one fresh independent review.

Goal: remove the measured Git false alerts while preserving attack-like detection.
Spec: ../specs/2026-12-08-git-alerts-design.md
Stack: existing Python/Event/Store/rule pipeline; no dependencies or collector changes.

Global constraints: preserve raw feature extractor and dataset hashes; ten-second/eligible/endpoint boundaries remain intact.
Use generated or previously recorded metadata only. No .git blanket exclusion or global threshold increases.

- [x] Write tests/test_git_detection.py using actual Git replay and synthetic maintenance plus malicious activity. Watch the
  Git and repeated-path regression cases fail; characterize positive capture detection before changes.
- [x] Add monitor/server/rule_evidence.py: rule_features(events), preserving extract_features output plus distinct rule counts
  and narrowly recognized maintenance context. Integrate in detection.py; score derives counts only when supplied.
  Version the policy; update fixed-window diagnostic tool to use the same rule evidence. Run targeted tests.
- [x] Replay all native captures, verify original datasets, run full tests/dependency/compile checks. One read-only final
  review; substantive findings get reproducing tests and one fix pass. Write a before/after validation report.
- [x] Activate the corrected local server while retaining its existing state and agent delivery. Verify readiness and
  policy version without printing credentials. Report results and remaining limits.

Review focus/tests: incomplete or cross-repository pack pairs; replay/delayed/other-endpoint context cannot suppress live
deletions; attacks inside .git and alongside real Git activity still alert; modified/recreated object paths are not treated
as cleanup; raw features/dataset hashes remain unchanged and policy identifiers distinguish historical decisions.
