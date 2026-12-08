# Git false-alert correction — verified results

Date: 2026-12-08 (Asia/Calcutta).

The three recorded Git checkout/repack sessions now produce **zero alerts**, down from **13** under the previous rules.
A newly collected one-minute Git session also produces zero alerts. All **nine previously detected native attack-simulation
recordings still alert**. The complete suite passes **260 tests**, with two host-restricted link-creation tests skipped.

## What changed

Deletion evidence now counts distinct paths; rename and extension-change evidence count distinct source/destination pairs.
Repeated notifications from one file no longer act like mutations of many files. Canonical raw counters, entropy features,
history and dataset files are preserved.

Eligible events in each existing ten-second candidate interval can establish a narrow Git maintenance context: sampled,
nonempty staged pack and index installations must match both repository and object hash. That context can explain Git
object pruning, matching staging renames, temporary locks and observed metadata replacements. Empty, unknown-size,
incomplete, cross-repository, cross-endpoint, delayed, future, replay and out-of-window evidence cannot establish it.

Ordinary files, unknown `.git` paths, extension-changing attacks and entropy-based modification signals keep their evidence.
Object deletion followed by creation or an ordinary/inbound move back to that path remains suspicious. Measured entropy
changes or conflicting successfully sampled object sizes also retain the deletion evidence. Reinstalling a fully matched
staged pack/index pair remains recognized maintenance: repeated real Git rounds reuse these names.

The policy is `distinct_mutations_git_maintenance_v1`; the default rule/configuration identifier is `17efb84261fd`.
Decisions record both identifiers. Existing historical decisions remain stored with their original identifiers.

Git's documented [repository layout](https://git-scm.com/docs/gitrepository-layout) describes loose objects and pack/index
files; [git repack](https://git-scm.com/docs/git-repack) documents removal of redundant packs and loose objects. The rule
uses observed behavior, not a trusted process identity or validation of Git file contents.

## Replay evidence

| Recording group | Recordings | Previous native alerts | Final native alerts |
|---|---:|---:|---:|
| Git checkout/repack | 3 | 13 | 0 |
| 7-Zip archive/extraction | 3 | 0 | 0 |
| Robocopy backup | 3 | 0 | 0 |
| Random overwrite simulation | 3 | All 3 detected | All 3 detected |
| Overwrite/rename simulation | 3 | All 3 detected | All 3 detected |
| Delete/recreate simulation | 3 | All 3 detected | All 3 detected |
| Fresh Git checkout/repack | 1 | Not a baseline recording | 0 |

All 39 existing native recordings and the fresh Git recording were replayed through isolated production `Store` databases.
Original receipt times were preserved, with equal receipt timestamps grouped together. This verifies the actual rolling
evidence, scoring and alert-consumption path, but does not reproduce network delivery timing.

The fresh capture `25fa483f98244cd185b6478a64728206` contains 619 native events. It completed with a ready baseline, zero
dropped events, no unresolved samples, no pending queue/tasks and complete shutdown. Its 174 historical sampling errors
from transient files remain recorded. Raw SHA-256: `e1b17b5bd1fed2cd482140f9fdc67a00532c0b05cf503674efd0933f08eda999`.
It uses the same automated workload on the same host, not independent human-workday coverage.

The [machine-readable replay report](git-false-alert-validation.json) contains capture IDs, hashes, health and per-scenario
results. The [previous application report](application-dataset-evaluation.json) retains the original 13-alert baseline.

## Regression checks and independent review

The 58 added tests include actual Git replay, all nine detectable attack captures, attacks inside Git directories,
simultaneous real Git plus encryption-like changes, object deletion/recreation, bulk extension renames, repeated-path
notifications, incomplete/malformed maintenance context, lifecycle ordering and eligibility/endpoint boundaries.

The Git false-alert cases failed before the correction. One independent review identified three additional gaps: moved
object replacements, size changes with equal entropy and empty installation members. Their reproductions produced eight
failures before the fixes and passed afterward. A separate reinstallation regression prevented the protection from
misclassifying legitimate successive repacks. The final targeted run passed 61 tests: 58 new tests plus three API auth tests.

Final full command:

```powershell
.venv/Scripts/python.exe -m pytest -q --tb=short -ra -o faulthandler_timeout=90 --basetemp C:/Users/aravi/Documents/Codex/2026-12-07/e/work/git-alert-fix/full-final
```

Result: **260 passed, 2 skipped in 142.16 seconds**. Skips: hard-link creation in `test_dataset_workloads.py` and junction
creation in `test_sampling.py`; both need the Windows VM run. The initial API run stalled in Python's Windows socket-pair
creation under network restrictions. After loopback access was granted, the API and full tests completed normally.
Dependency checking and Python compilation passed. Both v2 and v3 dataset integrity checks passed. Comparison with the prior
archive confirmed unchanged `features.py` and all 165 existing dataset files.

## Limits and decisions

- The rule recognizes interval-local maintenance, not causality or authenticated Git execution. Adjacent rounds overlap
  intervals. Requiring each cleanup observation to follow the specific matching installation reintroduced a false alert in
  each recorded Git session. The bounded match was retained. Malicious object deletions batched with a convincingly matching
  installation or reinstallation can therefore remain ambiguous. Earlier separately received attack evidence still alerts.
- First-64-KiB sampling remains unchanged. The three beyond-prefix partial-overwrite simulations still produce no alert;
  they are not counted among the nine retained detections. There are no genuine ransomware captures in the native dataset.
- Other controlled benign workloads still alert: three bulk-rename recordings, two backup-overwrite recordings and three
  cache-churn recordings. The Git correction does not establish a production false-positive rate or universal attack coverage.
- Minor review follow-up deferred: add a fixed expected-capture-count guard to the dynamically parameterized replay tests.
  The current capture counts and hashes were independently verified for this run.

Live activation evidence is recorded separately in [the local server check](git-false-alert-live-check.json).
