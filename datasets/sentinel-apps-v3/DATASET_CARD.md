# Native application expansion

39 recordings, 9 from real installed applications, 6121 raw events,
1059 overlapping feature windows (1059 eligible), 15 minutes.

This is a Windows laboratory dataset. Actual installed applications run controlled tasks on generated files.
Application launches, versions, executable hashes, command outcomes, generated output hashes and collector health are recorded.
It does not represent normal human use over a working day. Filesystem events have no process attribution;
application labels describe the controlled session. Zero genuine ransomware captures are included.

The original v2 controlled workloads and simulated attacks retain their original rows, labels and partitions.
New application families have fixed, separate partitions: archive/browser train, Git/spreadsheet validation,
backup/word-processing test. Only installed, successfully recorded applications contribute rows.
All captures currently come from one host; this is not machine-independent or future-time validation.
Repeated sessions and overlapping ten-second windows are correlated, not independent examples.

Use only the 15 feature names in schema.json as inputs. Metadata, labels, application names and split identifiers
must never be model features. Missing entropy stays null/empty. Failed applications, late events, sampling errors,
dropped events, incomplete baseline or stopped collector threads make captures ineligible. All attempts remain auditable.
features.csv contains all windows; train.csv, validation.csv and test.csv contain eligible windows only.
Labels distinguish real_application_benign, real_application_idle, controlled_benign, controlled_idle and attack_simulation.
Simulation labels do not establish real ransomware detection accuracy.

This dataset uses the native collector and canonical feature extractor. Local receipt times omit network delay.
Fixed half-second measurement checkpoints differ from the running server's rule-selected intervals.
The separate public-source audit contains foreign-sensor evidence; none is silently converted into native training rows.
No new model is trained or activated. The earlier IRP model uses a different feature profile.

Verify from the project directory:
`python -m monitor.dataset.expand verify --dataset datasets/sentinel-apps-v3`

The verifier checks all file hashes, original v2 source hashes, provenance/health gates, family splits,
duplicate event IDs, exact recomputed features and summaries. Hashes establish integrity relative to a manifest,
not independent authenticity if the entire manifest and evidence were maliciously rewritten.
