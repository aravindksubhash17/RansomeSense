# Offline public-data training

The first model uses **XGBoost on CPU** for numerical file-operation summaries. Its outputs are research artifacts. Live Sentinel alerts continue to use the existing rules; the offline model is not loaded by the agent or server.

## Data and compatibility

Source: [MarauderMap, ICSE 2024](https://github.com/m1-llie/MarauderMap-code), accompanying [An Empirical Study of Data Disruption by Ransomware Attacks](https://doi.org/10.1145/3597503.3639090). The initial experiment uses the text IRP logs in `3-Enhancement-experiment` at revision `34ee5d7add2b73673953fddabca3316f9151bb1c`. No ransomware executable is downloaded or run.

All four ransomware text logs and all 100 benign text fragments available in that GitHub revision are used. The larger linked Drive mirror was not used because of slow transfers. Benign fragments are merged by application (7-Zip, Edge, Firefox, Notepad, WinRAR, Windows Media Player), including windows spanning fragment boundaries. An application group is kept entirely within one partition. This deliberately avoids assuming that numbered files are independent recordings. File hashes and URLs are retained in the source manifest.

The prediction label means **a window from a capture labeled ransomware or benign by the source**. It does not prove that ransomware was active in every positively labeled window. Background activity is included. These are weak capture-level labels.

The sensor is a Windows kernel IRP logger, whereas Sentinel uses filesystem notifications. Both concern file mutations, but event counts and collection scope differ. `IRP_MJ_CREATE` also means opening a file, so it is not mapped to Sentinel's `created`. Buffer entropy is not file-prefix entropy, so neither entropy nor entropy delta is used. This is an offline file-operation prototype, not a directly compatible live classifier.

## Features

Profile `maraudermap_irp_mutations_v1` uses fixed 10-second windows of Windows FILETIME (100 ns units), with eight features in a saved order:

| Feature | Definition |
| --- | --- |
| `modified` | Nonempty `IRP_MJ_WRITE` operations |
| `renamed` | `IRP_MJ_SET_INFORMATION` operations with rename flag |
| `deleted` | `IRP_MJ_SET_INFORMATION` operations with delete flag |
| `modified_files` | Distinct write paths |
| `renamed_files` | Distinct rename paths |
| `deleted_files` | Distinct delete paths |
| `unique_files` | Union of those paths |
| `directories` | Distinct parent directories of those paths |

Only windows containing these mutations are included. Flags record the logger's information, not independent proof of a successful operation. Windows path normalization merges case variations. Paths, application names, timestamps, hashes and group IDs are never model inputs.

## Training and evaluation

Captures are split reproducibly with seed `20261207`, separately within each class, targeting 60/20/20 and reserving at least one group each for validation and test. With only four malicious groups, the actual allocation is two for training, one for validation and one for testing. The six benign application groups allocate four/one/one. The holdout is therefore extremely small.

Training gives each training capture equal total weight and calculates class weights from training data only. CPU histogram trees use a depth of 3, learning rate 0.05, up to 400 trees, and 30-round early stopping on validation log loss. The threshold maximizes validation recall subject to an empirical 5% false-positive-rate budget; ties prefer precision then a higher threshold. Test data is used only after fitting and threshold selection. That budget is not a guarantee on test data or real deployments.

The report includes window precision, recall, F1, false-positive rate, ROC AUC, average precision, confusion matrix, constant-baseline comparison, and capture-level results where any positive window flags a capture. It records repeated aggregate feature vectors across partitions instead of removing naturally ambiguous behavior to inflate scores. A test verifies that changing test labels cannot alter the saved model or threshold.

## Run again

From the project directory in PowerShell:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements-ml-lock.txt
.\.venv\Scripts\python.exe -m monitor.ml.train --manifest runtime/training/maraudermap/manifest.json --output models/maraudermap-xgb-next
.\.venv\Scripts\python.exe -m pytest tests/test_ml_data.py tests/test_ml_training.py -q
```

Choose a new output directory for every experiment; existing results are never overwritten. The locally downloaded source logs are under `runtime/training/maraudermap`. Source hashes are checked before parsing. The source manifest records public URLs for reacquisition. Keep the manifest with the matching log files and directory layout.

Artifacts include `model.json` (native XGBoost JSON), `metadata.json` (completion marker, parameters, metrics, threshold, hashes, package versions), `source-manifest.json`, `splits.json`, `features.csv`, `training-history.json`, `test-predictions.csv`, and `test-captures.json`. Reloaded model predictions are compared with the original before the completion marker is written. The complete experiment is staged in an owned sibling directory, then published; a failed write leaves no partial final directory, and an existing destination is preserved. Artifacts are not pickle files. See the saved [verified training report](../models/maraudermap-xgb-v2/report.md).

## What is still needed before live ML

This experiment cannot establish reliable ransomware detection accuracy: only four malicious captures, six benign application groups, weak labels, and one malicious holdout group. It does not measure unseen-family or future-time performance, probability calibration, or false alarms per endpoint-day. No explicit dataset license was found in the repository; its public availability does not establish commercial or redistribution rights.

Expand independently labeled captures and ransomware families, obtain matching notification/sampling telemetry, validate difficult benign workloads such as backup and bulk edits, and evaluate later-time/family holdouts. Only then consider adding model scores alongside the existing rules. The artifact explicitly declares `live_compatible: false`.

Implementation references: [XGBoost CPU installation](https://xgboost.readthedocs.io/en/stable/install.html), [XGBoost Python interface](https://xgboost.readthedocs.io/en/stable/python/python_intro.html), and [grouped validation](https://scikit-learn.org/stable/modules/cross_validation.html#cross-validation-iterators-for-grouped-data).
