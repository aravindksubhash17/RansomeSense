# Native XGBoost candidate v2

Trained 8 December 2026 on the verified native `sentinel-apps-v3` corpus using its fixed family partitions and 15 native
features. Six predetermined candidates were compared using validation only. Missing entropy remains missing.

Held-out simulated-attack results: **14/15 positive windows** detected, **0/318 benign windows** flagged,
**3/3 positive sessions** detected, **0/6 benign sessions** flagged. External generated Word and Excel smoke recordings
produced 0 flags on 202 nonempty windows (1,034 including idle) and 0 production-rule replay alerts. Neither Office session
was used for fitting or selection. Two short sessions do not establish normal working-day Office coverage.

This version fixes the frozen threshold's float32 portability. The threshold is **0.9409690499305725**, a float32-representable
value above every benign validation score, and works for both default XGBoost output and float64 consumers. The selected
trees are identical to v1; the metadata threshold is corrected. v1 remains archived and superseded.

The model is **offline, uncalibrated and not production ready**. Positive data is simulated, all captures are from one
machine, and directory-layout shortcuts are a concern. Live rules remain active. See the
[complete verification report](../../docs/office-native-model-validation.md) for methods, tests, Office COM/sign-in
limitations and remaining data requirements. `metadata.json`, `provenance.json`, `splits.json`, `training-history.json`,
`test-captures.json`, `test-predictions.csv` and `features.csv` retain the training evidence.
