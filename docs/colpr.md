# CoLPR-inspired extension

Implemented 8 December 2026. The model is functional and integrated, but **has not improved detection on the available held-out data**. It is a research extension, not validated ransomware prevention.

## What this implements

[The CoLPR publication summary](https://signalprocessingsociety.org/publications-resources/ieee-transactions-information-forensics-and-security/2026/09/system-wide-ransomware-attack-detection-perturbation-resilient-representation-learning) describes contrastive representations trained from concurrent application combinations. RansomeSense instead observes activity in a selected folder and lacks those paired system-wide traces. Our explicitly labelled adaptation uses synthetic perturbations of native feature windows; it does **not** implement the paper's Inborn data collection or reproduce its reported metrics. The available primary-source abstract does not establish the paper's detailed architecture, so none is claimed here.

The input is the same ordered 15-feature collector contract used by the other live models. An encoder maps 15 features through a 32-unit ReLU layer into an 8-dimensional normalized embedding. Symmetric NT-Xent learns consistency between two independently masked/jittered views of a training window. A balanced logistic regression head then learns benign versus simulated-attack labels from the frozen embeddings. There is no GPU or PyTorch dependency.

Training uses log1p and train-only standardization, clipping standardized inputs to [-8,8]. Each view masks 10% of features and adds Gaussian noise with standard deviation 0.05. These transformations are assumptions about robustness, not measured application interference. Encoder training uses Adam, learning rate 0.003, temperature 0.2, batches of at most 64 paired windows, 120 epochs and seed 20261208. Numeric gradients are checked against finite differences in tests.

## Training boundaries

The existing verified `datasets/sentinel-apps-v3` capture/family partitions are retained. Of 305 active training windows, 146 distinct feature patterns train the self-supervised encoder; all 305 training windows fit the balanced logistic head (C=1). Encoder fitting never sees labels. Preprocessing never sees validation or test values. Only 252 active benign validation windows select the decision threshold, **0.9681213659528812**, using the existing <=1% empirical false-positive budget. The 248 test windows are evaluated only after training. No test-driven threshold tuning was performed.

The input dataset contains controlled simulations and limited benign applications, not real ransomware captures. Overlapping windows are correlated; they do not provide 248 independent experiments. The static PE and CVE Kaggle tables are not substituted for these behavioral features.

## Live integration

The default bundle is `models/hybrid-colpr-v1`, version hash `865ce7ca43faffdc`. Its three original model files are byte-identical to the preserved `hybrid-v1` baseline. The extra `colpr.json` is 31,559 bytes. JSON parameters are hash-checked and validated for feature order, dimensions and finite values. Both bundle formats remain supported.

XGBoost, Random Forest, autoencoder and CoLPR-inspired all score every active fixed 10-second bucket on the host. Empty buckets skip inference. The VM collector is unchanged. Rules retain rolling evidence and cannot be vetoed. CoLPR-inspired can add an elevated alert only alongside a positive XGBoost or Random Forest score; CoLPR-inspired alone, or with only an autoencoder anomaly, cannot create an alert. Existing model votes remain unchanged.

Alerts, incidents and window records retain the new score/threshold/flag. The dashboard shows the actual enabled models, contrastive evidence, per-model test results and a comparison with its vote disabled. TreeSHAP still explains only the two tree models. The contrastive score is neither a SHAP attribution nor a calibrated real-world ransomware probability. Model errors keep rule detection active and expose a degraded status.

## Held-out results

Complete results: [hybrid-colpr-evaluation.json](hybrid-colpr-evaluation.json).

| Measure | CoLPR-inspired alone | Full hybrid | Same hybrid without CoLPR vote |
| --- | ---: | ---: | ---: |
| Accuracy | 93.95% | 97.98% | 97.98% |
| Attack-window recall | **0% (0/15)** | 80% (12/15) | 80% (12/15) |
| Benign-window false-positive rate | 0% (0/233) | 0.86% (2/233) | 0.86% (2/233) |

The contrastive model's accuracy comes entirely from classifying benign windows: it missed every held-out attack window at the chosen threshold. It provides **no demonstrated benefit** in this evaluation. Do not present its 93.95% accuracy as successful attack detection. Capture-level full-hybrid recall was 3/3 attacks, with 2/6 benign captures falsely flagged. The aggregate rules reference alone had 80% window recall and no false-positive windows.

## Controlled live tests

One benign edit sequence and three attack-like sequences ran through the real local watcher, Store and four-model bundle on freshly generated disposable files. All three attack-like sequences alerted, but so did the benign sequence. Detection latency was 6.18 s for rename, 10.78 s for overwrite and 5.37 s for deletion (mean 7.44 s). All three alerts arrived after the 16-of-80-file mutation damage proxy; 60 files had already changed at detection in each attack-like run. No real malware was run.

These tests do not establish early protection or a population false-positive rate. Timing depends on bucket phase and workload. They bypass VM/HTTP transport and check closure every 250 ms instead of the normal server's 1 s. They must not be compared to the previous run as a controlled speed improvement or regression.

## CPU and reproduction

Inference caches small NumPy arrays and shares the existing one-thread limit. There is no live training. The machine-readable report includes standalone per-window wall latency and aggregate CPU measurements; model loading is excluded. Windows CPU timers are coarse, so small individual CPU measurements can be zero without implying zero work. This extension adds a small inference cost; it does not establish reduced CPU consumption versus rules alone.

In the recorded run, CoLPR-inspired alone took **0.026 ms median / 0.194 ms p95 wall time** across 248 windows. Aggregate CPU cost was **0.025 ms per prediction** across 4,960 repeated single-window calls. The complete hybrid, including applicable SHAP explanations, took 1.87 ms median / 2.69 ms p95 wall time and 1.83 ms mean thread CPU per window. These are local measurements, not guarantees across machines or loads.

Restart the existing **host** server from the project directory:

```powershell
.\.venv\Scripts\python.exe -m monitor.server.cli serve --host 192.168.56.1 --allow-isolated-http
```

If using `--config`, set its `[hybrid] bundle` to `"../models/hybrid-colpr-v1"` relative to the config file. Existing credentials and agent configuration continue to work. The old bundle can still be explicitly selected for comparison. The dashboard marks reports whose model hash differs from the active bundle.

The CLI selects the matching saved report by the bundle's manifest hash, including the older shipped three-model bundle. Custom bundles without a matching saved report retain the explicit mismatch notice.

Reproduce in a **new** output directory:

```powershell
.\.venv\Scripts\python.exe -m monitor.ml.hybrid --dataset datasets/sentinel-apps-v3 --out runtime/retrained-colpr --colpr
.\.venv\Scripts\python.exe -m monitor.ml.evaluate_hybrid --bundle runtime/retrained-colpr --dataset datasets/sentinel-apps-v3 --simulate --out runtime/colpr-evaluation.json
```

Further validation needs more diverse capture-level train/validation/test data, concurrent benign workloads and independent attack-like families. Exact CoLPR reproduction additionally needs its full method and matching system-wide paired telemetry.

## Implementation verification

Final full suite: **364 passed, 2 skipped in 137.53 seconds** on 8 December 2026. The two skips are existing Windows hard-link and junction tests denied by the host sandbox; those require a suitable Windows/VM run. JavaScript syntax, dependency consistency and whitespace checks passed.

Tests exercise real contrastive training/reload, finite-difference gradients, test-partition isolation, malformed model parameters, singleton calibration rounding, corroborated fusion, persisted incident evidence, legacy bundle/report selection and standalone/ablation evaluation. Independent review found the calibration-rounding and legacy-report issues; both received failing regression tests before their fixes. Training after the fix reproduced the shipped model payload exactly. Benign validation flags are 2/252 under the configured 1% empirical budget.

Chrome rendering checks passed for sign-in, the four-model status, CoLPR-inspired incident evidence, retained TreeSHAP evidence, incident history, evaluation tables and 390px mobile width, with no JavaScript errors. Desktop and mobile screenshots were visually inspected. These checks use intercepted responses generated by the real authenticated FastAPI app, because this sandbox previously prevented direct browser access to its server. They do not verify the host-to-VM network connection.
