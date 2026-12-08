# Kaggle 80% training / 20% test: measured results

Run on 8 December 2026 using the three user-supplied Kaggle datasets. This report describes **static executable classification**, not the live behavior monitor's ransomware-detection accuracy. Machine-readable metrics: [kaggle-80-20.json](kaggle-80-20.json).

## Which data could be used

| Dataset | Downloaded version / measured size | Role |
| --- | --- | --- |
| [joebeachcapital/ransomware-attacks](https://www.kaggle.com/datasets/joebeachcapital/ransomware-attacks) | v1; 358 incident records | Audited; not trained. No benign controls or filesystem/PE features. |
| [amdj3dax/ransomware-detection-data-set](https://www.kaggle.com/datasets/amdj3dax/ransomware-detection-data-set) | v1; 62,485 rows, 18 columns | Used for the 80/20 classification experiments. |
| [cybermaxtools/kevscope-cve-kev-epss-daily](https://www.kaggle.com/datasets/cybermaxtools/kevscope-cve-kev-epss-daily) | v34; 1,814 KEV CSV entries, 18,798 recent CVE CSV entries | Audited; not trained as a ransomware detector. Vulnerability records are not file-level labels. |

All three were downloaded with `kagglehub.dataset_download` using pinned versions that were current when checked. The CVE package also contains parquet files and a metadata summary reporting 419,895 EPSS records; the CSV files and metadata were inspected, not a newly trained EPSS model. Its KEV field has **362 Known** and **1,452 Unknown** ransomware-use entries. Unknown does **not** mean benign, so making those negative ransomware labels would invalidate the experiment.

The fresh PE download matches the SHA-256 of the previously audited source: `6cb5c20f345d6e4f7f8d8ad09fce444c0ab2687a5c4c22aa4eee5aac49ccb2ac`. Dataset versions and all audited CSV hashes are recorded in the JSON report. The PE source describes malicious software generally, without independently verified ransomware-family labels.

## Features, labels and split

- Label mapping: source `Benign=1` becomes negative class 0; `Benign=0` becomes positive **malicious** class 1.
- Predictors: the 15 numeric PE fields. `FileName`, `md5Hash`, and the target column are excluded from inputs.
- Missing/invalid numeric features and duplicate file identities are rejected, not silently filled or dropped. All 62,485 supplied rows were retained.
- Exact stratified split with seed **42**: **49,988 training (80%)**, **12,497 test (20%)**.
- Training labels: **21,694 benign / 28,294 malicious**. Test labels: **5,424 benign / 7,073 malicious**.
- There is no file-hash overlap between training and test.
- Tree hyperparameters and threshold 0.5 were fixed before these tests. The autoencoder fits **only benign rows in the training portion**; its reconstruction threshold is the training-error 99th percentile. No test labels select model parameters, features or thresholds.
- XGBoost: 128 trees, maximum depth 4, learning rate 0.1, histogram method, one thread.
- Random Forest: 128 trees, maximum depth 10, minimum leaf size 2, one thread.
- Autoencoder: 15 inputs/outputs, hidden layers 16 → 6 → 16, log1p and standardization fitted on benign training data, maximum 150 iterations. Both runs converged. Training-error thresholding is less robust than independent benign calibration; the separate live bundle uses validation calibration instead.
- ML agreement: at least two of the three models flag a file. Behavioral rules cannot be evaluated from these PE fields and are not fabricated for this experiment.

## Exact stratified 80/20 test

| Model | Accuracy | Precision | Recall | F1 | False-positive rate |
| --- | ---: | ---: | ---: | ---: | ---: |
| XGBoost | **99.57%** | 99.49% | 99.75% | 99.62% | 0.66% |
| Random Forest | 99.41% | 99.23% | 99.73% | 99.48% | 1.01% |
| Autoencoder | 64.79% | 97.95% | 38.60% | 55.38% | 1.05% |
| ML agreement | 99.53% | 99.51% | 99.66% | 99.58% | 0.65% |

Confusion counts, with malicious as the positive class:

| Model | True benign (TN) | Benign flagged (FP) | Malicious missed (FN) | Malicious detected (TP) |
| --- | ---: | ---: | ---: | ---: |
| XGBoost | 5,388 | 36 | 18 | 7,055 |
| Random Forest | 5,369 | 55 | 19 | 7,054 |
| Autoencoder | 5,367 | 57 | 4,343 | 2,730 |
| ML agreement | 5,389 | 35 | 24 | 7,049 |

Accuracy is `(TP+TN)/all test rows`; recall is `TP/(TP+FN)`; false-positive rate is `FP/(FP+TN)`, not the fraction of alerts that are false. The JSON also records ROC-AUC, average precision, training/scoring times, majority-class accuracy and row-level Wilson 95% accuracy intervals. Those intervals do not account for correlated feature patterns.

## Stricter check: keep identical patterns together

In the exact row split, **6,693 of 12,497 test rows (53.56%)** have an identical numeric feature pattern somewhere in training. Distinct file hashes alone do not remove this overlap.

The second experiment uses the first fold of seeded `StratifiedGroupKFold(5)` and groups identical float32 predictor vectors together. No retry selects a favorable split. It also yielded 49,988 training / 12,497 test rows in this run, with the same class counts, but **zero shared feature-pattern groups**. In other data versions the group constraint can make the row ratio approximate rather than exactly 80/20.

| Model | Accuracy | Precision | Recall | F1 | False-positive rate |
| --- | ---: | ---: | ---: | ---: | ---: |
| XGBoost | **99.49%** | 99.34% | 99.76% | 99.55% | 0.87% |
| Random Forest | 99.25% | 99.10% | 99.58% | 99.34% | 1.18% |
| Autoencoder | 79.67% | 98.86% | 64.82% | 78.30% | 0.98% |
| ML agreement | 99.42% | 99.44% | 99.55% | 99.49% | 0.74% |

| Model | TN | FP | FN | TP |
| --- | ---: | ---: | ---: | ---: |
| XGBoost | 5,377 | 47 | 17 | 7,056 |
| Random Forest | 5,360 | 64 | 30 | 7,043 |
| Autoencoder | 5,371 | 53 | 2,488 | 4,585 |
| ML agreement | 5,384 | 40 | 32 | 7,041 |

These results do not establish ransomware-family generalization: family/time labels are absent, and the data can contain collection artifacts. Grouping by numeric features also does not identify every related malware family. The autoencoder is substantially weaker on recall, and the ensemble does not outperform XGBoost here. None of these test results were used to replace the native behavioral bundle.

## Saved artifacts and reproduction

Both experiments are under [models/kaggle-80-20-v1](../models/kaggle-80-20-v1). Each contains safe tree artifacts, autoencoder parameters, a complete `split.csv`, per-test-row `test-predictions.csv`, and its own report. Confusion matrices and accuracies were independently recomputed from the saved predictions and matched the reports.

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements-hybrid-lock.txt
.\.venv\Scripts\python.exe -m pip install kagglehub==1.0.3
.\.venv\Scripts\python.exe scripts/download-kaggle.py
# Use a fresh output directory; existing experiments are not overwritten.
.\.venv\Scripts\python.exe -m monitor.ml.kaggle_experiment --out runtime/kaggle-80-20-repeat --report runtime/kaggle-80-20-repeat.json
```

The dashboard loads `docs/kaggle-80-20.json` after a server restart. Live detection latency, recall, false positives and damage timing use the separate [behavioral evaluation](hybrid-detection.md); static PE accuracy cannot be substituted for them.
