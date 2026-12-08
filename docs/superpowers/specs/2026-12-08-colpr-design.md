# CoLPR-inspired behavioral extension

Continue the approved direct implementation in the existing checkout. The original milestone specifies CoLPR-inspired contrastive learning. The user explicitly selected “Add the CoLPR-inspired extension (recommended)” when offered adaptation versus exact reproduction. No new push is authorized.

The published CoLPR learns representations from actual concurrent application combinations. This project has selected-folder event windows, not system-wide telemetry or the paper's Inborn pairs. Implement a small contrastive encoder using two perturbed views of each native training window. Call it **CoLPR-inspired**, never an exact reproduction. Do not reuse paper accuracy claims.

Use the existing 15 native features, NumPy and scikit-learn. Fit log1p preprocessing on active training windows only. Deduplicate training patterns before self-supervised NT-Xent learning with a 15 → 32 → 8 encoder, ReLU hidden layer and normalized embedding. Views use 10% feature masking and Gaussian noise with standard deviation 0.05 in standardized space; these are synthetic tabular perturbations, not measured concurrency. A balanced logistic head uses training labels. Calibrate its threshold only on active benign validation windows at the existing 1% empirical FPR budget. Test partitions remain untouched until evaluation.

Run the trained model on every active bucket on the host. Keep rules and existing votes unchanged; a CoLPR-inspired positive plus a positive tree classifier may produce an elevated alert. It cannot alert alone or veto rules. Keep TreeSHAP for trees; do not label latent encoder output as SHAP. Show its score, threshold and experimental provenance in evidence, plus standalone metrics and an ablation without its vote.

Export bounded, hash-checked JSON parameters with no executable serialization. Preserve compatibility with three-model v1 bundles. Ship a new four-model bundle and matching report; leave previous artifacts/reports intact. No training in the live process, no GPU dependency and no VM agent changes. Record measured overhead and limitations, including synthetic attacks and overlapping windows. Re-run controlled disposable-file evaluation and existing application tests.

Alternatives considered: exact paper reproduction requires unavailable telemetry/pairing data and full method details; a heavy GPU encoder adds dependencies without evidence this small dataset needs it. A CPU NumPy adaptation fits the original plan and hardware, with explicit limitations.
