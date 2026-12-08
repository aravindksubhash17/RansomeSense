# Training source snapshot

These five files are the exact `monitor/ml/` module versions used for the two `*-model-comparison-v1` experiments. Their SHA256 hashes match each report's `code_sha256` records. They are retained as reproducibility evidence, not a second installed package.

The current modules subsequently gained preflight guards against writing outputs inside immutable inputs and against reusing Office families in fitting/selection. The static dataset provenance now also records its resolved input directory. These changes do not alter estimators, training rows, weights, hyperparameters, thresholds or stored model predictions. The separate assessment command also requires nonempty Office evidence. No retuning or test-based reselection occurred after observing results.
