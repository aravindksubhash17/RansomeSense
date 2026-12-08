# Native XGBoost candidate v1

**Superseded by [v2](../sentinel-native-xgb-v2/report.md).** Preserve this run for audit only. Its double-precision threshold
can round onto the benign maximum when compared directly with default float32 XGBoost scores, producing one benign
validation flag. The original metrics below used float64 comparison. Use the corrected v2 model/metadata package.

Trained 8 December 2026 using the verified native `sentinel-apps-v3` corpus and its fixed family partitions.
Selected from six bounded candidates using validation only. The 15 native features preserve missing entropy.

Held-out simulated-attack results: 14/15 positive windows detected, 0/318 benign windows flagged;
3/3 positive sessions detected, 0/6 benign sessions flagged. External Word and Excel smoke recordings produced
0 model flags across 202 nonempty windows (1,034 including idle windows) and 0 production-rule replay alerts.
Only two short generated-document Office sessions were checked; none was used for fitting or selection.

The candidate is **offline, uncalibrated and not production ready**. There are no genuine ransomware samples,
all captures come from one machine, and directory-layout shortcuts are a concern. Live rules remain active.
See the [complete verification report](../../docs/office-native-model-validation.md) for methods, tests, exact metrics,
Office COM/sign-in limitations and next data requirements. `metadata.json` and the sibling provenance/prediction files
contain the machine-readable training evidence.
