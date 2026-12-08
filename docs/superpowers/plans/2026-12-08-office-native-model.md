# Office checks and native training implementation plan

> Execute inline with superpowers:executing-plans, then one independent final review.

Goal: verify Office behavior and publish a reproducible native model experiment with meaningful tests.
Spec: ../specs/2026-12-08-office-native-model-design.md

- [x] Record generated Word and Excel desktop smoke tests using native collector telemetry. Verify saved/reopened content,
  immutable output hashes, collection health and false alerts. Label separately from the v3 automated corpus.
- [x] Add monitor/ml/native.py plus tests/test_native_training.py. Loader verifies original dataset before reading eligible
  rows and uses only native feature names; fit validates split-group/capture isolation and values. Train six bounded seeded
  candidates, validation-only selection, final test scoring, JSON reload, atomic artifact publication with hashes.
- [x] Train on sentinel-apps-v3, evaluate Office holdout, run full regression and integrity checks. Independent read-only
  review, reproduce/fix substantive issues, save report with actual results and remaining readiness limits.

Review focus: null entropy preserved; no label/provenance leakage; all recordings/families stay in their partitions; changing
test labels cannot change model/threshold; failed artifact writes leave no partial final run; Office incomplete/blocked
operations cannot become verified benign evidence. No live model activation or credential changes.

Completed: native v2 corrects float32 threshold portability, Office program/save telemetry validation is enforced, and
optional ML tests skip on the base install. Full suite301passed/2host-linkskips in139.04s. Office/model results and remaining
limitations are recorded in ../../office-native-model-validation.md. The final review also prompted explicit Office false-alert
assertions; a demo lock race found by the full suite was reproduced and fixed without weakening identity checks.
