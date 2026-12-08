# Hybrid and dataset implementation validation

8 December 2026, Windows host, project `.venv` (Python 3.12).

- Final complete test suite: **350 passed, 2 skipped**, 142.09 seconds.
- Skips: `test_dataset_workloads.py` hard-link creation denied by sandbox; `test_sampling.py` junction creation denied by sandbox. Rerun those checks in the Windows VM with suitable privileges.
- An earlier full run had one failure in `test_real_git_activity_stays_in_generated_repository`: the sandbox's temporary path exceeded Git's path limit. The final run used a new, shorter temporary directory under the writable Codex workspace; the real Git fixture then passed. No global Git configuration was changed.
- Python compile check, JavaScript syntax check, `git diff --check`, and `pip check` passed.
- Real training/reload tests cover all three native models; SHAP contributions reconstruct tree outputs within tolerance. Inference failure preserves rule alerts. ML alerts do not suppress cross-boundary rule evidence.
- Incident grouping tests cover independent endpoints, different directories, time gaps, restart persistence, linked history, authentication and retained raw alerts. Existing SQLite transaction-abort tests continue to pass.
- Both fresh Kaggle 80/20 experiments completed. All four sets of predictions per experiment were independently recounted and matched reported confusion matrices and accuracies. Fresh PE source bytes match the previously audited source hash.
- Local live simulations exercised the OS watcher, feature extraction, hybrid inference, database persistence and incident correlation on generated disposable fixtures. Actual measured misses, false positives, latency and late-detection damage lead are in `hybrid-evaluation.json`.
- Chrome UI checks passed for sign-in, hybrid status, SHAP evidence, incident history surviving refresh, dataset results, and 390px mobile layout; screenshots were inspected. Because direct browser navigation to the temporary localhost server timed out in the sandbox, browser requests were fulfilled with fixtures captured from the actual FastAPI app. This does not verify VM networking or the user's currently running server.
- Read-only independent review identified and led to fixes for rule-evidence consumption, incident-history refresh, alert timing, optional malformed-report startup failure, and quantized CPU measurement presentation.

The implementation is functional, but the native bundle's measured false positives and late detection are unresolved effectiveness limitations. Static executable accuracy does not establish industry-ready ransomware prevention. No real malware was downloaded or executed; no personal watched folder was used for simulations. Existing runtime credentials were not read, replaced, or committed.
# CoLPR extension validation update — 8 December 2026

The later CoLPR-inspired extension completed **364 passed, 2 skipped in 137.53 s** after independent review fixes. See [CoLPR implementation verification and measured limitations](colpr.md#implementation-verification). The earlier hybrid/Kaggle validation above is retained as its historical record.

## Publication verification — 8 December 2026

- The current source passed **364 tests, with 2 skipped, in 140.30 seconds**. The skips remain the sandbox-restricted hard-link and junction checks. This run used an isolated, shorter temporary directory to avoid Windows path-length limits.
- Headless Chrome checks passed for the inline password eye icon, keyboard access, value preservation, quiet signed-out page, specific login errors, clearing errors while typing, submit/loading behavior, password masking, logout and a 390px mobile layout. These browser checks use the actual frontend with intercepted API responses; they do not establish that the existing host server has been restarted.
- JavaScript syntax and installed dependency checks passed. Eleven staged model artifact checksums were verified, and the CoLPR evaluation report matches bundle version `865ce7ca43faffdc`.
- The host launcher uses the project's existing `runtime/server` directory and the configured VirtualBox host-only address `192.168.56.1`. Stop the existing server before launching it; operator credential changes require a server restart.
- Saved operator passwords, session keys, agent credentials and runtime databases are excluded from Git. A scan of the files prepared for publication found none of the current private credentials.
