# Office verification and native model experiment

Verified on 8 December 2026 on this Windows machine. Word and Excel can create, save, reopen, edit and resave generated
local files. A new native-feature XGBoost candidate was trained and evaluated. It remains an offline laboratory model;
these results do not establish an optimal or production-ready ransomware detector.

## Office checks

| Check | Word | Excel |
| --- | --- | --- |
| Installed executable version | 16.0.20625.20174 | 16.0.20625.20174 |
| Create/save/close/reopen/edit/resave/close | Passed | Passed |
| Independent content verification | Initial and resave markers in DOCX XML | Formula result 60, then 70 after reopen/edit |
| Native events recorded | 36 | 28 |
| Recording duration | 288.532 seconds | 247.578 seconds |
| All overlapping windows / nonempty windows | 558 / 103 | 476 / 99 |
| Model flags, all / nonempty | 0 / 0 | 0 / 0 |
| Production-rule replay alerts | 0 | 0 |
| Historical transient sampling errors | 14 | 18 |
| Dropped events / unresolved sampling errors | 0 / 0 | 0 / 0 |

Both collectors finished with a ready baseline, drained queues and completed shutdown. Short-lived Office files may
disappear or become unavailable before sampling; their measurements remain missing. Historical error counts were retained.
The 1,034 windows overlap every half-second and include 832 empty windows. The 202 nonempty windows come from just two
short desktop sessions, so they are not 202 independent Office trials.

The [immutable smoke bundle](../datasets/office-smoke-v1/manifest.json) includes raw events, collection health, operation
evidence and the final generated documents. Its `native_office_ui_smoke_v1` protocol differs from the automated v3 corpus.
`training_admitted` is false: these Office sessions were an external holdout, used only after the model and threshold
were frozen. They were not used to fit or select this model. Filesystem events do not identify the process that caused them.

[Office COM activation](office-com-check.json) still returns `80070005 E_ACCESSDENIED` for both applications. The desktop also shows a subscription
sign-in warning. Local editing was verified; subscription status and unattended automation were not fixed or certified.
The unsupported COM runners remain disabled. No credentials, licensing or security settings were changed.

## Training and held-out results

Training used the verified `sentinel-apps-v3` native corpus: 39 captures, 1,059 windows and 15 collector-compatible features.
Missing entropy remains NaN for XGBoost. Metadata, application names, capture IDs, partitions and labels are excluded from
inputs. Existing scenario/application-family partitions remain fixed: 393 train, 333 validation and 333 test windows.
Overlapping windows and entire capture/family groups stay in their partition. All recordings are from one machine.

Six predetermined CPU XGBoost candidates compared depths 2/3 and three child-weight/regularization pairs. Training uses
equal total base sample weight per capture, followed by training-only class balancing (positive multiplier 2.75).
Thus final effective weights are not equal between positive and benign captures. Validation controls early stopping and candidate/threshold
selection. Thresholds must produce zero benign validation flags; ranking then maximizes positive-session recall,
positive-window recall and finally minimizes validation log loss. Test and Office results never change the selection.

The selected candidate has depth 3, minimum child weight 5, L2 regularization 1, learning rate 0.1, and 199 retained trees.
The fixed seed is 20261208. The v2 threshold is **0.9409690499305725**; this score is not a calibrated infection probability.

| Evaluation | Detected positive windows | Benign false flags | Detected positive sessions | Benign sessions flagged |
| --- | --- | --- | --- | --- |
| Validation | 10 / 15 | 0 / 318 | 3 / 3 | 0 / 6 |
| Held-out test | 14 / 15 | 0 / 318 | 3 / 3 | 0 / 6 |
| External Word + Excel smoke holdout | Not applicable | 0 / 1,034 (0 / 202 nonempty) | Not applicable | 0 / 2 |

Held-out positive-window recall is **93.33%**, precision **100%**, and F1 **96.55%** on this small simulated benchmark.
The test has 248 nonempty windows (233 benign and 15 positive); its nonempty false-positive count is also zero.
One positive window was missed even though every positive test session had another detected positive window.
A constant-benign classifier already gets 95.50% overall accuracy because the classes are imbalanced, so overall accuracy
alone is not useful evidence. Saved/reloaded predictions matched exactly (maximum absolute error 0).

The [current model artifact](../models/sentinel-native-xgb-v2/metadata.json) contains all candidate results, fixed parameters,
feature importance, split assignments, versions and limitations. Sibling files retain dataset provenance, exported inputs,
test predictions, per-capture results and training history. Model SHA-256:
`65a1d82f97bc99d60a1bbe49560f2e4cea252d203559844bcb2bb4965f0e3fb2`.
The [machine-readable Office evaluation](office-model-validation-v2.json) records both capture and model hashes.
The first v1 run and its original evaluation remain archived. Its threshold advanced by one float64 step, which can
round onto the benign maximum when compared directly with XGBoost's default float32 score vector. The corrected v2
uses the next representable float32 threshold. A regression reproduced the one benign flag in v1 and verifies zero in v2
for both default float32 and float64 consumers. The same validation policy was rerun without tuning on test/Office results;
the selected candidate and saved tree bytes are unchanged, hence the same model SHA-256. Use v2 metadata with the model.

## Test evidence

The final full regression suite passed **301 tests**, with **2 skipped** in **139.04 seconds**. The skips are Windows host
sandbox restrictions on hard-link and junction creation; these checks still need a suitable VM. See the
[saved test output](office-native-tests.txt) and [verification record](office-native-verification.json).
Compilation, dependency consistency, original v2/v3 dataset integrity and final model/evaluation hashes also passed.

The new native-model and Office files contain **38 passing cases** within that suite. They check native null handling, capture/family leakage rejection, invalid
measurements, validation false-positive constraints, unchanged model/selection when test labels change, model reload,
failed-write cleanup, corrupted/unverified Office captures, dropped/pending events, incompatible feature order/profile,
model hash and threshold checks, and simultaneous attack-like event replay. Initial failures were observed before fixes.
The full-suite check also exposed an existing demo/startup-reader locking race. Three real-file regression tests cover
temporary reader recovery, bounded failure for a persistent lock and rejection of a file replaced during retry. The demo
now retries only transient sharing/lock violations while acquiring its guarded handles, before any changes to files.
The demo and two-agent HTTP integration checks passed **8 tests** in 39.08 seconds, then passed again in the final full run.
One independent review was completed; the issues below were reproduced and corrected in one fix pass, then verified by
the final suite. The code and trained artifact were not changed after that suite began.

The independent review identified and reproduced three issues: float32 threshold portability, insufficient corroboration
of Office save/resave evidence, and optional-dependency handling in tests. Five numeric-boundary cases, eight malformed
Office evidence cases and the frozen-artifact boundary regression were added. Office verification now requires program
identity, initial digest/size/content evidence and ordered native target-file samples matching the initial and final sizes.
The fixed Office-fixture test also asserts zero per-application model flags and rule alerts; deliberately forcing all
scores positive made this assertion fail. A base-install probe blocks the optional ML imports and verifies that evidence
checks still run while model-dependent checks skip with an installation hint: **18 passed, 20 skipped** in 3.22 seconds.
It does not claim a fresh-machine install.

One minor review item remains: the metadata string `equal capture influence` is shorthand for equal base sample weights
before class balancing. The exact weighting sequence is explained above; changing that metadata wording is deferred.

Reproduce from the project directory, choosing new output paths because publication refuses overwrite:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements-ml-lock.txt
.\.venv\Scripts\python.exe -m monitor.ml.native --dataset datasets/sentinel-apps-v3 --output models/sentinel-native-next
.\.venv\Scripts\python.exe -m monitor.ml.office_check --captures datasets/office-smoke-v1 --model models/sentinel-native-next --scratch runtime/office-evaluation --output docs/office-evaluation-next.json
.\.venv\Scripts\python.exe -m pytest -q
```

## What still limits the model

There are no genuine ransomware captures in the native corpus. Only three independent simulated-attack sessions occur
in each held-out partition, all on one host; overlapping windows cannot replace independent cases. Multi-machine,
future-time and long ordinary-use validation remain necessary. The older public IRP model and foreign public traces
have incompatible features and were not silently merged into this training set.

Directory count supplies approximately 52.9% of this model's normalized split-gain importance, which raises a workload
shortcut concern: it may learn laboratory layout differences. Feature importance is diagnostic, not proof of causation.
Next data collection should vary directory layouts, file types, edit sizes and application workloads across hosts, then
use genuinely new held-out captures. Do not keep tuning against this test set. Collect additional benign Office sessions
before using Office data for fitting or selection, while reserving separate future Office holdouts.

The collector still samples only the first 64 KiB; later-only partial overwrites may have no measured entropy change.
This task does not remove that sensor limitation or the previously recorded controlled-workload rule false alerts.
Zero Office flags in these smoke sessions is not a guarantee for normal working-day activity. The existing live rules
remain active; `live_enabled=false` and `promotion_ready=false` are explicit in the new candidate artifact.
