# First public-data training result

Trained on 7 December 2026 with **XGBoost 3.4.1, CPU**. The model and training pipeline work, but this first model is **not ready for live detection**. It remains separate from Sentinel's live rules.

## Actual held-out results

| Measurement | Result |
| --- | --- |
| Recall on ransomware-labeled windows | **85.7% — 6 of 7** |
| False-positive rate on benign windows | **12.8% — 16 of 125** |
| Precision | **27.3% — 6 of 22 positive predictions** |
| F1 | 0.414 |
| ROC AUC | 0.878 |
| Average precision | 0.809 |
| Threshold, selected on validation only | 0.4400048553943634 |
| Saved trees | 26 (best iteration 25) |

Confusion matrix: TN 109, FP 16, FN 1, TP 6. The held-out benign application is Firefox. At the capture level, the model flagged **both** the ransomware capture and Firefox, so its benign capture false-positive result is **1 out of 1**. These are window/capture-label results, not a verified real-world attack detection rate.

The validation set had zero false positives out of 19 benign windows and detected 7 of 11 ransomware-labeled windows. The worse held-out false-positive rate demonstrates that the validation budget did not generalize. No threshold or hyperparameters were changed after seeing the test results.

Raw accuracy is not a useful success measure here: predicting every test window benign achieves 94.7% accuracy while detecting no ransomware-labeled windows; this model has 87.1% accuracy. The thresholded classifier does not meet a practical false-alarm goal.

## Data and split

Public source: [MarauderMap ICSE 2024](https://github.com/m1-llie/MarauderMap-code), Git revision `34ee5d7add2b73673953fddabca3316f9151bb1c`. Used the four ransomware IRP text files and 100 benign text fragments published in GitHub. No executable malware was downloaded or run. The larger Drive collection was excluded from this first run because transfers were too slow. Benign fragments and concatenated recordings were merged by application before aggregation and kept together across splits.

| Partition | Groups | Benign windows | Ransomware-labeled windows | Total |
| --- | ---: | ---: | ---: | ---: |
| Training | 6 | 292 | 20 | 312 |
| Validation | 2 | 19 | 11 | 30 |
| Test | 2 | 125 | 7 | 132 |
| All | 10 | 436 | 38 | 474 |

There are only **four malicious capture groups and six benign application groups**. Test includes one malicious capture and one benign application, so results are highly uncertain and cannot establish detection accuracy or unseen-family generalization. The source labels apply to captures and may include background or pre-attack windows. Four test count vectors also appear in training/validation; identical aggregate counts can occur in unrelated activity and were retained and disclosed.

## Compatibility and next work

The eight inputs count writes, rename/delete flags, distinct changed paths and directories in active ten-second windows. These are kernel IRP summaries. They are not the same measurements as the live agent's filesystem notifications. Opens, buffer entropy, process names, raw paths, sample hashes and timestamps are excluded from classifier inputs. Artifact status is `offline_research_only`, with `live_compatible: false`.

Next, expand independently labeled captures and benign workloads, obtain telemetry with the same sensor as the live agent, and validate false alarms on later-time and unseen-family holdouts. The current model's high Firefox false-positive rate and very small holdout prevent deployment. The public source has no explicit dataset license in the inspected repository; public availability does not establish redistribution/commercial rights.

## Artifacts and verification

- [Saved model](model.json), [full metrics and parameters](metadata.json), [source manifest](source-manifest.json), [capture splits](splits.json).
- [Held-out predictions](test-predictions.csv), [per-capture outcomes](test-captures.json), [derived feature rows](features.csv), [training history](training-history.json).
- Saved/reloaded model produced identical test probabilities (maximum absolute difference 0).
- 21 dedicated ML tests passed, including timestamp/window boundaries, headerless and concatenated logs, fragment merging, hash/path checks, disjoint partitions, validation threshold selection, and test-label independence.
- [Training instructions and limitations](../../docs/ml-training.md).

Model SHA-256: `8d3ef9b8cc30912c1fcfeb5be64b57e6eb7e3bb4d2ac4ac757d5b11ca394fdcd`.
