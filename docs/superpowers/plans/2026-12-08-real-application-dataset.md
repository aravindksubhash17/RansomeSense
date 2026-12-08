# Real application dataset expansion implementation plan

> Use superpowers:executing-plans for inline implementation and one final fresh-context review. Public-source research is an independent read-only parallel task.

Goal: produce a larger sensor-matched laboratory dataset from actual applications and an evidence-based public attack admission report.
Spec: ../specs/2026-12-08-real-application-dataset-design.md
Stack: existing Python 3.12/Watchdog/SQLite; installed Windows applications; PowerShell COM for Office; no new Python dependencies initially.

## Global constraints

- Do not change current collector/server features or original v2 dataset verification.
- Fresh generated data only; hidden owned processes, explicit argv, fixed bounds and cleanup.
- Exact monotonic intervals, native missing values, full capture/app health gate, source labels and family-disjoint splits.
- Reject unsupported public data for native real-attack training. Preserve independently auditable sources; never execute downloaded code or malware.

## Tasks

- [ ] 1. Implement `monitor/dataset/applications.py` and optional Office worker script with guarded workspace, application discovery/version hashes and bounded real-process runners. Tests first: unknown app/root replacement/occupied destinations/argv bounds, genuine 7-Zip or Git outputs, unsuccessful executable results. Probe Office/browser support using generated data only.
- [ ] 2. Implement `monitor/dataset/application_capture.py`: record actual application sessions using canonical Collector with exact clock and before-stop health, persist outcome evidence, and fail closed on timeout/drops/late callbacks/failed workloads. Tests first: successful actual application event capture, failed app exclusions, fixed interval/provenance checks.
- [ ] 3. Implement `monitor/dataset/expand.py`: combine verified v2 captures with application captures, native feature extraction/source labeling, app-family holdouts, staged publication and read-only recomputation verification. Tests first: v2 preservation, missingness, labels, failed attempts, duplicate IDs, family leakage, tamper/inventory and atomic failure.
- [ ] 4. Record three 60-second sessions per supported application, inspect events/health/coverage and rule false alarms. Resolve material failures; retain failed attempts honestly.
- [ ] 5. Integrate public-source research and bounded raw text evidence with explicit compatibility decisions. Add acceptance tests rejecting unknown/incompatible sensor profiles and unsupported label claims; admit matching genuine traces only if source evidence supports it.
- [ ] 6. Run full regression, dependency/compile checks, final independent review and one regression-tested fix pass. Verify/inspect actual outputs, document measured counts and remaining gaps, package deliverables.

## Review focus

- Program callbacks cannot touch a user's existing Office/browser session or write outside fresh generated roots through arguments/path replacement.
- A successful collector with failed/no-op application work cannot be labeled an eligible real application capture.
- Existing v2 artifacts/feature schema retain their validation semantics; variants and overlapping windows cannot leak across splits.
- Public IRP/Sysmon/buffer entropy cannot masquerade as the collector's notifications/prefix entropy; labels never infer attack truth from predictions or filenames alone.
- Fixed interval, queued/late events, subprocess failure, interrupted publication and unlisted artifacts remain auditable and fail closed.
