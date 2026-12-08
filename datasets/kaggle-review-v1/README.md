# Kaggle notebook and dataset review

Retrieved 8 December 2026 using Kaggle's public read-only API from the two references supplied by the user.
Both notebook sources and both underlying CSVs were downloaded successfully. No API credential was needed for these requests.
The notebook cells were inspected as source text, not executed. No model was trained, replaced or enabled by this import.

| User notebook reference | Linked dataset | Saved data |
| --- | --- | --- |
| [joebeachcapital/ransomware-attacks-data-import](https://www.kaggle.com/code/joebeachcapital/ransomware-attacks-data-import) (version 1) | [joebeachcapital/ransomware-attacks](https://www.kaggle.com/datasets/joebeachcapital/ransomware-attacks) (version 1) | [Incident CSV](incident-history/Ransomware%20Attacks%20-%20Ransomware%20Attacks.csv): 358 rows, 29 columns |
| [salsabillafatika/ransomware](https://www.kaggle.com/code/salsabillafatika/ransomware) (version 2) | [amdj3dax/ransomware-detection-data-set](https://www.kaggle.com/datasets/amdj3dax/ransomware-detection-data-set) (version 1) | [Executable-feature CSV](static-pe/data_file.csv): 62,485 rows, 18 columns |

Each source folder contains the notebook, Kaggle notebook/dataset metadata, original downloaded ZIP, extracted expected CSV
and provenance with versioned download URLs and SHA-256 hashes. The listed dataset licenses are preserved in that metadata:
Apache 2.0 for the executable-feature dataset; Database: Open Database, Contents: Database Contents for incident history.
Those are Kaggle's listed terms, not an independent licensing determination.

## Executable-feature data

The CSV contains two identifiers (`FileName`, `md5Hash`), the target `Benign`, and 15 numerical features:

`Machine`, `DebugSize`, `DebugRVA`, `MajorImageVersion`, `MajorOSVersion`, `ExportRVA`, `ExportSize`, `IatVRA`,
`MajorLinkerVersion`, `MinorLinkerVersion`, `NumberOfSections`, `SizeOfStackReserve`, `DllCharacteristics`,
`ResourceSize`, `BitcoinAddresses`.

The source documentation defines **Benign=1 as benign** and **Benign=0 as malicious**. Counts are 27,118 benign and
35,367 malicious rows. No missing values, invalid numeric features, invalid MD5 formats or duplicate MD5 hashes were found.
The title uses ransomware, but the current source description identifies malicious software generally. No ransomware-family
label or independent per-file ground-truth verification is supplied in the CSV. Report a future experiment using the exact
source label meaning, rather than asserting proven ransomware-specific coverage.

There are 32,248 distinct numerical feature vectors, with 30,237 repeated-vector rows beyond the first occurrence.
Eight feature-vector groups contain both labels, covering 66 rows. These are different file hashes with indistinguishable
selected features; this is ambiguity in the features, not evidence that the same file was necessarily mislabeled.

Reproducing only the supplied notebook's `train_test_split(test_size=0.2, random_state=42)` gives 49,988 training rows and
12,497 test rows. There are **zero file hashes shared between train and test**, but **6,666 test rows (53.34%) have an
identical feature vector in training**. This does not by itself prove duplicate-file leakage, but the split does not
demonstrate performance on entirely unseen feature patterns. The saved notebook accuracy values were not reproduced by
this audit and are not directly comparable to the native model's behavioral benchmark.

This dataset supports a separate static executable-classification experiment, including Random Forest versus XGBoost.
A meaningful comparison should preserve raw data, exclude names/hashes from predictors, explicitly map labels, keep
identical feature patterns in one partition for a stricter held-out comparison, and retain/disclose ambiguous groups.
Choose parameters and thresholds using validation data only, then report class-specific recall, false-positive rate,
precision, inference time and the limitations of the available grouping. Family/time generalization cannot be established
without the corresponding metadata. The notebook's row split can be reported separately as a reproduction baseline.

## Incident history

The 358 rows describe targets, sectors, organization sizes, revenue, dates, ransom costs, ransomware names and source URLs.
They contain many missing values, including two completely empty columns. This is suitable for incident statistics or a
research dashboard. It has neither benign control activity nor the live collector's filesystem measurements, so it is not
training data for a file-behavior detector.

## Compatibility with the existing project

The current `sentinel-native-xgb-v2` model expects filesystem event counts, rates, sampled entropy changes and comparable
samples. Static PE header fields and organization-level incident fields measure different phenomena. Having 15 numerical
features in both the static CSV and the native model does not make their schemas interchangeable.

**Neither imported dataset is admitted to the native training corpus.** The original `sentinel-apps-v3` corpus and saved
native model remain unchanged. Using static predictions in the application would require a separate feature extractor,
model contract and evaluation before integration. No malware executable was downloaded; the downloaded dataset ZIPs
contain the expected CSV files.

The [audit JSON](audit.json) records measured counts and checks. The [manifest](manifest.json) records the complete package
inventory and hashes. Hashes establish integrity against this manifest, not independent authenticity of source labels.
