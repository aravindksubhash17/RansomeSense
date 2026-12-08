# Real application dataset expansion — verified results

Date: 2026-12-08 (Asia/Calcutta).

The native dataset now contains **39 recordings, 6,121 raw events, 1,059 eligible overlapping feature windows and 15 minutes
of measured intervals**. Nine new one-minute recordings use installed 7-Zip, Git and Robocopy. They add 3,897 native events
and 909 windows to the original v2 corpus. All nine completed six validated application rounds.

The original 30 recordings and 150 rows are preserved, with their original labels and partitions. They remain controlled
benign workloads and attack-like simulations. The expansion has **zero genuine ransomware captures**. It is useful for
controlled Windows laboratory tests and false-alarm investigation; it does not establish production detection accuracy.

## Real application measurements

| Application | Sessions / measured time | Native events | Feature windows / nonempty windows | Alerting measurement windows | Alerts in offline native-server replay |
|---|---:|---:|---:|---:|---:|
| 7-Zip archive and extraction | 3 / 3 minutes | 883 | 303 / 217 | 0 | 0 |
| Git checkout and repack | 3 / 3 minutes | 1,862 | 303 / 237 | 215 | 13 |
| Robocopy backup copying | 3 / 3 minutes | 1,152 | 303 / 218 | 0 | 0 |

The 13 Git alerts occur across all three benign Git sessions. This demonstrates a false-alarm problem with the current
rules on generated repository operations. It is a concrete next detection issue to investigate. Rules were not tuned on these
results, and no new model was trained or enabled.

The two alert columns use different units. Feature windows overlap every half-second and are correlated; they are not 215
independent alerts. The offline native replay uses the actual Store ingestion, rolling evidence selection, alert threshold
and evidence-consumption code in isolated scratch databases. It preserves local receipt times, with no network delivery or
batching. It does not send events to the running dashboard. These measurements are not a production false-positive rate.

## Health, provenance and partitions

Every new capture had a ready baseline, zero dropped events, zero unfinished collector/upstream Watchdog tasks at the
boundary, zero pending samples or unresolved sampling errors, no late callbacks, and live observer/emitter/sampler threads
before shutdown. Work completed within the interval and shutdown completed.

Git produced 516 historical sampling errors across the three captures as short-lived files disappeared. There were 1,095
events with missing entropy, including event kinds that are not sampled; these counts are not interchangeable. No unresolved
errors remained at shutdown. Missing measurements stay null rather than being invented as zero.

Program versions/hashes, explicit command results, per-round generated output hashes, attempt identities, raw Event metadata,
UTC-anchored monotonic receipt times and host-group metadata accompany the data. Only generated files were used. This is
real installed-application activity under controlled automation, not a recording of ordinary human use.

Labels: 672 real-application benign windows, 237 real-application idle windows, 90 controlled-benign windows, 2 controlled-idle
windows and 58 attack-simulation windows. There are 1,001 negative and 58 simulated-positive targets. This imbalance and the
overlap mean a headline accuracy percentage would be misleading.

Partitions contain 393 train, 333 validation and 333 test rows. Entire application families remain together: 7-Zip in train,
Git in validation, Robocopy in test. Original v2 scenario partitions are unchanged. The current corpus is from one host and
does not establish generalization to independent hosts, future time periods or unseen ransomware families.

The first nine application recordings were superseded because their recorder did not measure the upstream queue or validate
every round. They contribute no rows to v3. Their [audit](application-initial-batch-audit.json) and original generated workspaces
are retained. The delivered nine recordings were recollected after the stricter checks passed.

## Public attack evidence

The separate [public evidence package](../datasets/public-trace-evidence-v1/README.md) contains an original, hash-verified
REPROD text graph and 805 derived external file-operation records. [REPROD](https://zenodo.org/records/8123115) is published
as ProcMon/SPADE provenance from ransomware execution runs under CC BY 4.0; attribution is included.

**No directly compatible public genuine-attack trace was verified or admitted to native training.** This graph has a different
observation layer, no matching file-prefix entropy/baselines or receipt clock, no timezone, and no per-action attack labels.
The selected specimen's file writes do not establish bulk document encryption. Original timestamps and operations remain
unchanged; timezone and attack labels remain unknown. Other public candidates and their admission decisions are documented
in the source audit. No malware binaries were downloaded or executed.

## Verification and reproduction

- Full regression after the review fixes: **202 passed, 2 skipped**. The skips are host-restricted filesystem-link tests.
- Dependency check and compilation passed.
- Native export verifier recomputed all 1,059 rows, checked provenance/health, source hashes, complete inventory, duplicates
  and family splits. The original v2 artifact independently still verifies as 30 recordings and 150 eligible rows.
- The external package's complete inventory and hashes passed; all 805 derived records exactly matched a fresh parse.
- The live endpoint remained online with a ready baseline, empty queue, no dropped events and no active sampling errors.

See the [collection guide](application-dataset.md), [machine-readable evaluation](application-dataset-evaluation.json),
[code review and decisions](application-dataset-code-review.md), and [dataset card](../datasets/sentinel-apps-v3/DATASET_CARD.md).

From the project directory:

```powershell
.\.venv\Scripts\python.exe -m monitor.dataset.expand verify --dataset datasets/sentinel-apps-v3
.\.venv\Scripts\python.exe -m tools.evaluate_application_captures --dataset datasets/sentinel-apps-v3 --scratch runtime/rule-audit-next --output docs/application-evaluation-next.json
```

Remaining coverage: Office/browser activity (runners unavailable), longer ordinary workloads on multiple hosts/time periods,
and independently labeled genuine attack recordings using the same collector and sampling configuration. Guarded application
workspaces are not a malware sandbox. One tooling limitation remains: interrupted standalone external JSONL exports need a
fresh output path or removal of the inspected partial file before retrying.
