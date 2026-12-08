# Office checks and native model experiment

User asked to verify repaired Word/Office and test cases toward an optimal trained model. Existing Word/Excel COM launches
still return E_ACCESSDENIED in this workspace. Word desktop opens an editable blank document with a subscription sign-in
warning. Do not change authentication, licensing, security settings, or manipulate user documents. Use generated local files.

Implementation choice: verify local Office edit/save/reopen through the supported desktop API; record native sensor events
as a separate smoke-test holdout with explicit provenance and collection health. Do not relabel it as the automated v3
application protocol or admit incomplete operations as training data. Keep unsupported COM runners disabled.

Train a new offline native XGBoost candidate using the verified 15-field sentinel_collector_v1 dataset. The older public
IRP model cannot be fitted to this profile. Use existing fixed scenario/application-family partitions, no random window
split, only eligible rows, native null measurements, equal capture influence plus training-only class balancing.
Compare six predeclared small CPU XGBoost configurations; early stopping and threshold/model selection use validation only.
Require zero false-positive benign validation captures for threshold selection; maximize positive capture recall then
positive-window recall, with log loss as the candidate tie-break. Score test data and Office smoke captures after selection.
Never tune to test results. Report window and capture metrics, nonempty windows, class baseline and dataset hashes.

Alternatives considered: rerunning public IRP training does not evaluate the live sensor; merging incompatible public
traces would invent missing features. Both rejected. Native training is useful as a laboratory experiment, with genuine
attack, multi-host and longer human-use coverage still missing. Save a reload-verified candidate and honest limitations;
do not automatically replace working live rules or claim production optimality from simulated attacks.

No Git repository is present. Existing datasets/models remain intact. New artifacts publish to new directories only.
