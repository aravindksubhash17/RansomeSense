# Dataset matched to the local collector

The dataset builder records real Windows file notifications from generated disposable files using this project's collector, persistent baseline store and canonical server feature extractor. It provides a controlled starter dataset for training-pipeline development. **It contains no real ransomware captures and cannot establish production detection accuracy.**

## Contents

The initial build uses ten workload families with three independently generated fixtures per family. Six families represent controlled normal behavior: document edits, copies, same-extension renames, ZIP creation, backup-style overwrites and cache creation/deletion. Four simulate attack-like behavior: random overwrites, overwrite-plus-rename, delete-and-recreate and partial writes beyond the sampled file prefix. No malware is executed and no personal files are used.

Each recording warms its baseline before workload activity. Complete ten-second receipt-time windows are measured every half second. Receipts and the exact measurement endpoint use one monotonic clock anchored to UTC; shutdown time cannot extend the interval. Observer, emitter and worker liveness are checked before stopping. Late callbacks are retained in `post_interval_events` and exclude the capture from training. Related variants of a workload family stay together in training, validation or test; overlapping windows are not independent examples. The manifest reports the actual recording and row counts, health checks and partition membership.

The 15 inputs in `schema.json` are event counts, distinct-file/directory counts, modification and rename rates, extension changes, mean entropy, positive entropy change, comparable sample counts and the count of modified files whose entropy rose by at least 1.0. Missing entropy is preserved as null in JSON and an empty field in CSV. Use only `feature_names` as model inputs: scenario names, split names, provenance and targets are metadata, not predictive features.

`target_behavior=0` means controlled normal/idle activity; `1` means an observed attack-like simulation. `label_provenance` and `source_kind` preserve that distinction even when a simulation has an idle window. These are workload labels, not verified malware diagnoses.

## Files and commands

- `datasets/sentinel-local-v2/DATASET_CARD.md`: measured counts, intended use and limitations.
- `features.csv`: every measured window, including excluded recordings for audit.
- `train.csv`, `validation.csv`, `test.csv`: only eligible windows.
- `raw/`: canonical event metadata and local receipt timestamps; no file contents.
- `captures/`: scenario, seed, fixture count and collection health.
- `schema.json`, `manifest.json`: feature contract, provenance and SHA-256 hashes.

From the project directory:

```powershell
.\.venv\Scripts\python.exe -m monitor.dataset.build verify --dataset datasets/sentinel-local-v2
.\.venv\Scripts\python.exe -m monitor.dataset.build build --output datasets/sentinel-local-next --workdir runtime/dataset-work-next --repeats 3
```

Building requires Windows and the project's existing dependencies; no plugin or new package is required. Each recording takes approximately 12 seconds plus baseline warmup. The builder refuses to overwrite existing output. Generated fixtures and individual recording checkpoints remain under `runtime/dataset-work` for inspection. It does not send events to the running dashboard or change the enabled detector.

Verification checks the complete artifact inventory and hashes, recomputes every feature row from raw events, rejects duplicate event IDs and contradictory workload labels, derives eligibility from recorded health, and checks summaries and family-disjoint exports. Hashes establish consistency with the manifest, not authenticity if an attacker rewrites every artifact and its manifest.

Use the final `sentinel-local-v2` batch. The preliminary `sentinel-local-v1` batch used an earlier recording protocol without the pre-shutdown liveness evidence and is retained only for audit; the current verifier rejects that older schema.

## What still needs collecting

These controlled workloads cover useful measurement cases, including legitimate high-entropy data and the collector's prefix-sampling blind spot. They do not represent the range of real browser, Office, development, backup and synchronization workloads. Local receipt times also omit network batching and delay; these fixed checkpoints differ from the server's rule-selected alert intervals.

Before deployment training, add independently labeled real application recordings and vetted attack traces collected with the same sensor, across independent machines and time periods. Keep simulation provenance distinct, fit preprocessing on training data only, choose thresholds on validation data, and reserve independent captures for final false-positive and detection evaluation.

The earlier MarauderMap XGBoost model uses an incompatible IRP feature profile. This task does not retrain or activate that model; these CSVs must not be passed into its existing eight-feature inference contract.

See [validation evidence](matched-dataset-validation.md) for test results, the independent review fixes and the two host-restricted filesystem checks.
