# Trained model comparison — 8 December 2026

Random Forest and XGBoost have now both been trained on the appropriate datasets. The comparison improves the training and verification pipeline; it does not establish a globally optimal or production-ready detector. Keep the existing native XGBoost candidate as the reference. The live application still uses its rule engine.

## Actual results

The native experiment uses 1,059 windows from 39 captures: 393 training windows, 333 validation windows and 333 test windows. Captures and scenario/application families remain disjoint. Positive windows are controlled simulations. The existing test and Office recordings have been examined previously, so these are historical regression results rather than fresh independent evidence.

| Native model | Positive test windows detected | Benign test windows flagged | Attack captures detected | Word / Excel windows flagged |
|---|---:|---:|---:|---:|
| Retrained XGBoost | 14/15 (93.33%) | 0/318 | 3/3 | 0/558 / 0/476 |
| Random Forest challenger | 15/15 (100%) | 81/318 (25.47%) | 3/3 | 41/558 / 40/476 |

Random Forest won the **validation** comparison but failed the historical holdout and Office checks. Its selection is recorded honestly; it is rejected as a replacement. XGBoost reproduces the previous native behavior. Its frozen threshold is `0.9409690499305725`, with 199 trees, depth 3, minimum child weight 5 and L2 regularization 1. The comparison has not improved native holdout recall over the prior model.

The separate Kaggle static executable experiment uses **62,485 rows**, with 37,491 for training, 12,497 for validation and 12,497 for testing. Source `Benign=0` is mapped to positive/malicious. These are static executable properties, not live filesystem events or independently verified ransomware-family labels.

| Static PE model | Test accuracy | Malicious recall | Precision | Benign false-positive rate | Test errors |
|---|---:|---:|---:|---:|---|
| Random Forest | 99.05% | 99.17% | 99.15% | 1.11% | 59 missed, 60 benign flagged |
| XGBoost | 99.00% | 98.88% | 99.35% | 0.85% | 79 missed, 46 benign flagged |

Random Forest won training-only grouped cross-validation: 200 trees, depth 10, minimum leaf size 2 and square-root feature sampling. Its validation-selected threshold is `0.6503468155860901`. Its 1.11% test false-positive rate exceeds the experiment's 1% budget, so it fails that observed check. XGBoost satisfies the observed budget but remains a separate research finalist, not a retrospectively declared cross-validation winner. Neither is enabled live. Test results were not used to change thresholds or retrain candidates.

## Changes made

- Explicit, incompatible native and static-PE feature contracts prevent accidental mixing of their two different 15-feature vectors. File names and MD5 identifiers are excluded from predictors. Incident-history records are excluded from detector training.
- All **32,248 distinct float32 PE patterns** stay within one partition, eliminating identical-pattern overlap between training and test. Eight conflicting-label pattern groups, totaling 66 rows, are retained together rather than silently discarded.
- Three grouped CV folds within the static training partition compare four settings per algorithm. Native training compares the same eight settings with and without directory count: 16 candidates. Directory ablation did not beat the corresponding all-feature finalists on the declared validation criteria.
- Training weights give each capture or PE pattern equal base influence, followed by class balancing computed only from fitting rows. Hyperparameter selection, early stopping and threshold selection exclude final test scores.
- Scores and thresholds use a consistent float32 comparison contract. Saved XGBoost and Random Forest models reproduce their original predictions exactly after reload. Random Forest uses a validated JSON tree format rather than executable object deserialization.
- A separate assessment rejects failed false-positive or Office checks without changing the recorded selection. Passing this limited assessment does not approve live deployment.

## Artifacts and reproduction

The [native experiment](../models/sentinel-model-comparison-v1/report.json) and [static PE experiment](../models/static-pe-model-comparison-v1/report.json) contain candidate rankings, splits, source hashes, feature importance and test predictions. Each contains `random_forest/` and `xgboost/` model artifacts. Source packages and previous models remain unchanged.

The [training source snapshot](../models/model-comparison-training-source-v1/README.md) preserves the exact module hashes recorded by those experiments. Subsequent review added preflight protection for immutable inputs and Office family separation, without changing model fitting or retuning the saved models.

Read the [native assessment](native-model-comparison-assessment.json) and [static PE assessment](static-pe-model-comparison-assessment.json) alongside the reports. A report's `selected_algorithm` is the pre-test selection, not permission to deploy it.

With the pinned ML dependencies installed, run from the project root. Use a **new** output directory; the commands reject existing experiment paths.

```powershell
.venv/Scripts/python.exe -m monitor.ml.benchmark --profile native --dataset datasets/sentinel-apps-v3 --office datasets/office-smoke-v1 --output models/native-new-run
.venv/Scripts/python.exe -m monitor.ml.benchmark --profile static-pe --dataset datasets/kaggle-review-v1 --output models/static-new-run
.venv/Scripts/python.exe -m monitor.ml.assess models/native-new-run --output docs/native-new-assessment.json
.venv/Scripts/python.exe -m monitor.ml.assess models/static-new-run --output docs/static-new-assessment.json
.venv/Scripts/python.exe -m pytest -q
```

For offline inference, call `monitor.ml.model_artifact.load_artifact(directory, expected_profile=..., feature_names=...)`, then `predict_scores(matrix)` or `predict(matrix)`. Provide the full ordered input schema even for a model trained with an internal feature mask. There is no live PE collector or automatic model promotion in this change.

In a Windows sandbox, the full suite needs local socket access for the async test client and HTTP/watcher integration test. If the sandbox assigns very long temporary paths, supply a fresh, short pytest `--basetemp` directory inside your workspace; pytest manages and clears that directory. The model-only tests require neither a Kaggle connection nor API credentials.

## What is still needed

Native coverage needs varied directories, more independent hosts and application sessions, and compatible genuine attack telemetry. Both native finalists still rely heavily on directory count and entropy; removing one feature alone did not solve the small dataset's coverage problem. Office has one verified session per application, and overlapping windows are correlated.

The PE dataset lacks trustworthy family, time and host split metadata. Grouping identical patterns is stronger than the source notebook's random row split, but related files and near-duplicate patterns can remain. More tuning on the same test sets would not establish deployment accuracy. A newly collected, independently labeled benchmark is the next necessary step.

## Verification completed

The full suite passed on 8 December 2026: **335 passed, 2 skipped in 139.30 seconds**, including 34 new model/data/assessment tests. The two skips are the existing host-restricted hard-link and junction checks. The final run used local network permission and a short owned temporary directory; earlier sandbox socket and path-length failures are documented in the task ledger.

The [full test log](model-comparison-tests.txt) includes live watcher/HTTP integration, existing Git false-alert and attack-detection regressions, native restart coverage, strict dataset ingestion, test-label independence, RF/XGBoost reloads, failed-publication cleanup, and Office/input-output separation checks. The [artifact verification](model-comparison-verification.json) independently recomputes all four saved models' test predictions and confusion matrices, verifies disjoint groups, rechecks Office flags and confirms the original model/dataset hashes are unchanged.

One fresh-context review found two important rerun guards (Office family overlap and output paths inside immutable inputs). Both were reproduced with failing tests and fixed. The review's smaller test/evidence findings were also addressed: unequal class weighting, failure after real serialization, and nonempty Office evidence. These changes did not retune the trained artifacts or alter the recorded pre-test selections.
