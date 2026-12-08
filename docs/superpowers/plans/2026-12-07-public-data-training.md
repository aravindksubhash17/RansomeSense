# Public-data training plan

User request: start training with a recommended model; find a compatible public dataset.

## Design

Use CPU XGBoost as the first offline classifier for numeric file-operation summaries. Use the published MarauderMap ICSE 2024 enhancement experiment's **text IRP logs only**, with published benign/ransomware capture labels. Save source URLs, source revision where available, byte sizes, SHA-256 hashes, selection policy, and label limitations. Do not download or execute ransomware binaries.

The public IRP traces are related to Sentinel's behavior telemetry but are not an exact sensor match. IRP create also means opening a file; buffer entropy is not Sentinel's sampled file entropy. Exclude both, along with process names, paths, timestamps, capture IDs, and identifiers from classifier inputs. Use ten-second counts of writes/rename flags/delete flags and distinct changed files/directories. Paths are used only to compute counts. Capture labels inherited by windows are weak labels, not individually verified attack activity.

The result is a research model with `live_compatible: false`; do not connect it to server scoring. Live deployment requires matching-sensor labeled data and validation. Existing rules remain running.

## Tasks

1. Acquire a bounded, deterministic subset of public text logs; record manifest and source/selection limitations. Inspect schema and operation semantics before preprocessing.
2. Add tested strict streaming IRP parsing, fixed ten-second aggregation, manifest/hash validation, and capture-disjoint splitting. Test boundaries, unsorted events, invalid input, and duplicate captures. Preserve realistic duplicate feature vectors; audit cross-split overlap rather than hiding ambiguity.
3. Add tested XGBoost training with training-only class weights, validation-only early stopping and threshold selection, isolated test evaluation, model JSON, feature schema, split manifest, metrics, and reproducible configuration. Test model reload predictions and malformed data handling.
4. Run real training, inspect metrics, run full regression suite and dependency checks, get one independent review, fix material findings with regression tests, document results and limitations.

## Acceptance

Real source data trained; model reload verified; metrics based on held-out captures; no fabricated labels, demo evaluation claims, source identifier features, or automatic live activation. Optional dependencies keep core monitoring separate. Report poor results honestly.

## Review focus

Inspect timestamp units, window boundaries, operation mapping, weak-label reporting, trace leakage/duplicate files, validation/test separation, hash/path validation, feature order and artifact persistence, and separation from live monitoring.
