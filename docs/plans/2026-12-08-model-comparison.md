# Model comparison and training

## Design and authorization

The user requests necessary model changes and actual training. Implement locally using the existing Python ML environment. Choose reproducible bounded comparisons, not an unsupported claim of global optimality. Existing live detection remains rule based; offline model promotion requires independent operational evidence that this task cannot manufacture.

Two feature contracts remain separate: native filesystem windows (`sentinel_collector_v1`) and Kaggle static executable metadata (`static_pe_v1`). Incident-history records cannot train either detector. Keep source datasets and previous artifacts immutable.

Native: preserve capture/family train-validation-test assignments. Compare Random Forest and XGBoost, with all features and with directory count excluded. Equal base influence per capture, then training-only class balancing. Select on validation capture recall, window recall and log loss at zero observed validation false positives. Test and Office results are historical benchmarks, already examined previously, and never selection inputs in this run.

Static PE: invert source Benign labels explicitly. Exclude identifiers. Group by the float32 feature vector used by the estimators, retaining conflicting-label groups. Fixed seeded five-fold grouped allocation gives train/validation/test partitions; three-fold grouped CV inside training selects hyperparameters and algorithm. Use a predeclared 1% empirical false-positive budget for this research track. Freeze model and validation threshold before final test scoring. This is general malicious-vs-benign classification, without independently verified ransomware families.

Serialize XGBoost with its native JSON and Random Forest with a validated non-executable JSON tree representation. Require explicit profile and feature order, validate artifact hashes, and verify reloaded predictions. Publish complete experiments atomically, with source hashes, split assignments, comparison results and limitations.

## Implementation tasks

1. Data contracts: write failing tests for label inversion, strict inputs, float32-equivalent group isolation, deterministic allocation and source integrity. Implement `monitor/ml/benchmark_data.py`. Verify tests pass and audit actual data.
2. Portable artifacts: write failing tests for real fitted-model round trips, NaN routing, profile mismatch, corrupted hashes and malformed tree graphs. Implement `monitor/ml/model_artifact.py`; verify tests pass.
3. Training: write failing tests for float32-safe budget thresholds, test-label independence, grouped weighting, actual RF/XGB fitting, atomic publication and immutable output. Implement `monitor/ml/benchmark.py`; verify tests pass. Train bounded native and static comparisons, evaluate frozen native models on verified Office captures, and record all results.
4. Verification: run complete test suite, independently verify saved artifacts and dataset hashes, obtain one fresh-context review, fix important findings with regression tests, and publish concise usage/results documentation.

## Completion criteria

Both model families actually trained and compared on appropriate datasets; selected artifacts reload and reproduce predictions. Data never crosses feature contracts or groups. Test labels cannot affect model/threshold selection. Meaningful regression tests pass. Reports give observed false positives, recall and limitations, including native simulated positives and already-seen holdouts. No claim of deployment readiness or global optimality.
