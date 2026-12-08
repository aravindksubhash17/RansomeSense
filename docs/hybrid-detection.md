# Hybrid detection: implementation and evaluation

This document records the three-model `hybrid-v1` baseline. The current default also includes the [CoLPR-inspired extension](colpr.md), with its own [evaluation](hybrid-colpr-evaluation.json); the baseline artifacts/results below are preserved for comparison.

Implemented 8 December 2026. This is an experimental research build. It includes all requested components but measured false positives and late alerts prevent a production-readiness claim.

## Runtime behavior

The Windows agent retains the existing read-only telemetry collection and persistent delivery queue. ML runs on the central host, not on the VM agent. Every nonempty fixed 10-second bucket of eligible live events is evaluated by XGBoost, Random Forest and the autoencoder. Replayed/delayed events remain excluded. Behavioral rules independently retain their rolling 10-second evidence; an ML-only alert cannot consume future rule evidence.

Fusion preserves every rule alert. Two supervised positives produce a high alert; one supervised positive plus an autoencoder anomaly produces an elevated alert. Autoencoder-only anomalies are advisory and remain in window history. Each window stores model scores, thresholds, model version, timing and fusion reasons. A failed inference produces a visible degraded status and rule detection continues. A corrupt explicitly selected model bundle fails startup rather than silently impersonating a working hybrid detector.

The models use the collector's ordered 15-feature contract. Static PE and vulnerability fields are never substituted for filesystem features. The bundle consists of JSON parameters with size, hash, topology and feature validation; it contains no executable pickle artifacts. Missing entropy is imputed to zero consistently with training. This loses the distinction between missing and genuinely zero entropy, which remains a modeling limitation.

## Training

`models/hybrid-v1` is trained on the verified `sentinel-apps-v3` dataset. Existing capture/family partitions remain disjoint: 305 active training windows, of which 277 benign windows train the autoencoder; 252 active benign validation windows calibrate individual thresholds. Held-out test data are not used to train or set thresholds.

XGBoost uses 64 depth-3 trees. Random Forest uses 64 trees with maximum depth 6. The autoencoder has hidden layers 16 → 6 → 16, with a 15-feature input/output, ReLU hidden activations and log1p/standardization learned from benign training data. It learns reconstruction of benign inputs; reconstruction error is not a class probability. Thresholds target at most 1% empirical false positives per model on benign validation windows; this is not a guarantee on another workload. The autoencoder converged in 100 iterations in this run.

## Explanations and incidents

Real TreeSHAP is used for both tree models. XGBoost contributions add to its raw log-odds output; Random Forest contributions add to its malicious-class probability. The dashboard shows six largest absolute contributions, their signed effects and baseline; all 15 remain in the API. Additivity is tested against model predictions. Explanations are associated with the model's fixed bucket; rolling rule evidence can have different bounds, which the UI identifies.

Incident correlation requires the same endpoint, at least one shared parent directory and an inter-alert gap no larger than 120 seconds, bounded to 30 minutes total. It does not claim process attribution or a common malware family. Path summaries are bounded; raw events and linked alerts preserve evidence. Correlation, alert insertion and window closure commit atomically. Existing alerts migrate individually because their old payloads lack adequate path context. Correlation survives restart and retained alert counts follow retention.

## CPU controls

Models/explainers load once; BLAS/OpenMP and tree inference are limited to one thread. Empty buckets do no ML inference. Explanations run for flagged activity, with a 128-entry cache. Cleanup now runs once per minute instead of each second; closure batches are limited to 32 windows. There is no model training in the live server or ML work on the VM agent.

The measured hybrid cost was approximately **2.14 ms mean CPU per evaluated window**, **2.13 ms median wall time**, and **3.34 ms p95 wall time** across 248 held-out windows, including flagged-window explanations. Windows CPU clocks are quantized; zero individual measurements do not mean zero work. These measurements are not an overall CPU reduction versus rules alone. The local live tests averaged about 2.8–7.1% of one CPU core for the combined collector, database, workload and detection process. VM/network latency was not included.

## Results and limitations

The complete machine-readable result is [hybrid-evaluation.json](hybrid-evaluation.json).

| Evaluation | Result |
| --- | --- |
| Held-out active windows | 248: 233 benign, 15 simulated-attack |
| Hybrid window recall / false-positive rate | 80% / 0.86% |
| Held-out captures | 9: 6 benign, 3 simulated-attack |
| Hybrid capture recall / false-positive rate | 100% / 33.33% (2 of 6 benign captures flagged) |
| Aggregate rules reference | 80% window recall, 0% window false positives |
| Standalone RF / autoencoder held-out recall | Both 0% at their validation-selected thresholds |
| Live controlled scenarios | One benign, one rename burst, one overwrite burst, one deletion burst |
| Live attack-like detection | 3 of 3 detected; mean 5.60 s, maximum 8.89 s |
| Live benign false positives | 1 of 1 benign scenario flagged |
| Detection before damage proxy | 0 of 3 attack-like scenarios |

The live damage proxy is 16 of 80 disposable files mutated (20%). Lead time is signed: damage-threshold time minus the time an alert is first readable after commit. Negative means detection was late. Missed attacks retain null latency and count as misses, never zero-latency successes. All 60 affected files had changed by detection in this run. The original files are generated under a new temporary directory; no real malware or personal files are used. Mutation is not proof of encryption or recoverability loss.

The held-out CSV windows overlap and must not be treated as independent observations. Their aggregate-rule reference cannot reconstruct all live rolling/Git context. Live simulations exercise the real OS watcher and Store locally but bypass HTTP transport. The simulation checks closure every 250 ms; the normal server checks every second, which can add scheduling delay. A single benign simulation is not a reliable population false-positive estimate. The dataset has no genuine ransomware captures; good static PE results do not repair these behavioral limitations. Test data were not used to retune the published bundle.

## Run and reproduce

On the existing host (no reinitialization):

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements-hybrid-lock.txt
.\.venv\Scripts\python.exe -m monitor.server.cli serve --host 192.168.56.1 --allow-isolated-http
```

The existing VM agent continues using its base dependencies. The dashboard reports hybrid status, correlated incidents, explanations and saved evaluations. Restart the server after regenerating a report. Optional missing/corrupt reports cannot prevent monitoring startup.

```powershell
# Train to a NEW output directory (existing artifacts are not overwritten).
.\.venv\Scripts\python.exe -m monitor.ml.hybrid --dataset datasets/sentinel-apps-v3 --out runtime/new-hybrid
# Offline metrics plus local live disposable-file simulations.
.\.venv\Scripts\python.exe -m monitor.ml.evaluate_hybrid --bundle models/hybrid-v1 --dataset datasets/sentinel-apps-v3 --simulate --out docs/hybrid-evaluation.json
```

For a custom bundle, set `[hybrid] bundle="../runtime/new-hybrid"` in the server configuration. Reports carry model-version hashes; the dashboard warns if they do not match the active bundle.

## Implementation validation

Tests cover real model training/reload, SHAP additivity, calibration boundaries, inference-failure fallback, rule evidence across bucket boundaries, incident isolation/restart/atomicity, authentication, and evaluation treatment of misses/late detections. The final test run is recorded in [implementation-validation.md](implementation-validation.md).

Chrome checks used API responses produced by the real FastAPI app through browser request interception because this sandbox blocked direct cross-process localhost browser navigation. Sign-in, hybrid status, SHAP evidence, linked-history persistence, dataset tables and a 390px mobile layout passed; screenshots were visually inspected. This is not a full VM/browser/network acceptance test.

Reference APIs: [SHAP TreeExplainer](https://shap.readthedocs.io/en/latest/generated/shap.TreeExplainer.html), [custom tree models in SHAP](https://shap.readthedocs.io/en/latest/example_notebooks/tabular_examples/tree_based_models/Example%20of%20loading%20a%20custom%20tree%20model%20into%20SHAP.html), [scikit-learn MLPRegressor](https://scikit-learn.org/stable/modules/generated/sklearn.neural_network.MLPRegressor.html).
