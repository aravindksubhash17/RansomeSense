# Sentinel — file behavior monitoring

A working research prototype for **Ransomware Early Detection Using File Behavior Monitoring**. A Windows agent monitors a selected folder, sends metadata to a central server, and displays explained rule alerts in a browser dashboard.

The live monitoring path provides file telemetry, behavioral rules, XGBoost, Random Forest, a small autoencoder, a **CoLPR-inspired contrastive model**, TreeSHAP explanations and correlated incidents. All four models run on the host for every active 10-second bucket; the VM agent stays lightweight. The dashboard includes measured evaluation results and a separate Kaggle 80/20 static-executable benchmark. The contrastive extension is a tabular adaptation, not a reproduction of the published system-wide CoLPR method. PID attribution, malware prevention and automatic containment are not implemented; the project is not production certified.

See [CoLPR-inspired operation and test results](docs/colpr.md), [hybrid operation and measured limitations](docs/hybrid-detection.md) and [Kaggle 80/20 test details](docs/kaggle-80-20.md). The current behavioral bundle produces false alarms in evaluation; adding models has not established an improvement over rules. CoLPR-inspired standalone recall is 0% on the 15 held-out simulated-attack windows at its validation threshold. Static executable accuracy must not be presented as the live monitor's accuracy.

## Run locally first

Use Windows 10/11 and Python **3.12+**. Install Python from [python.org](https://www.python.org/downloads/windows/) if needed. Open PowerShell in this project folder. Installation downloads pinned dependencies from PyPI; no administrator privileges are needed for normal folder monitoring.

```powershell
.\scripts\setup.ps1 -Hybrid
# If Python is not on PATH:
# .\scripts\setup.ps1 -Hybrid -Python 'C:/path/to/python.exe'

.\.venv\Scripts\python.exe -m monitor.server.cli init
Copy-Item config/server.example.toml config/server.toml
.\.venv\Scripts\python.exe -m monitor.server.cli provision --endpoint-id vm-01 --out runtime/vm-01.agent.secret
.\scripts\start-server.ps1
```

The init command asks for your own operator password (12+ characters). No default password is shipped. Visit **http://127.0.0.1:8765** and sign in. Keep that PowerShell window running. If script execution policy blocks a `.ps1` file, run its Python commands manually; changing execution policy is not required.

For an existing host installation, install `requirements-hybrid-lock.txt` with its `.venv` Python and restart the server; **do not initialize again**. `models/hybrid-colpr-v1` is the default included bundle; the previous `models/hybrid-v1` remains supported. If your server TOML explicitly selects that older bundle, change `[hybrid] bundle` to `"../models/hybrid-colpr-v1"` (path relative to the config). To explicitly use rules only, set `[hybrid] enabled=false`. On the VM agent, use the base setup without `-Hybrid`; no ML dependencies or GPU are needed there.

In another PowerShell window, create a disposable fixture folder:

```powershell
.\.venv\Scripts\python.exe -m monitor.demo.runner create --parent runtime/demos
Copy-Item config/agent.example.toml config/agent.toml
```

The fixture command prints a new folder path. Edit `config/agent.toml`: set `root` to that **exact absolute path**, using forward slashes. Keep `state` outside that folder. Then:

```powershell
.\scripts\start-agent.ps1
```

The dashboard should show `vm-01` online. Agent and server stay in their own terminal windows. Stop the agent with Ctrl+C for a final bounded delivery attempt; unsent queue entries remain on disk.

## Demonstrate ordinary and suspicious-looking activity

In a third terminal, replace the example path with your generated fixture folder:

```powershell
.\.venv\Scripts\python.exe -m monitor.demo.runner run --root 'C:/your/generated/folder' --scenario benign --report runtime/benign.json
# Wait at least 12 seconds, then inspect closed windows and confirm no alert.
.\.venv\Scripts\python.exe -m monitor.demo.runner run --root 'C:/your/generated/folder' --scenario burst --report runtime/burst.json
```

The burst renames 60 disposable files from `.txt` to `.demo`. It does not encrypt anything. Within a connected rolling 10-second interval, 30 distinct paths + 20 renames + 10 extension changes score 75. The server checks intervals across closure boundaries and publishes the strongest evidence when each 10-second bucket closes. Generate a new fixture folder for another burst; the runner refuses reused destinations. Never point the demo at personal files.

Bulk in-place edits can also alert: at least 20 distinct modified files with entropy rises of at least 1.0 on five distinct modified files add 25 points. Together with 30 distinct files (25 points), this exceeds the alert threshold of 40. The general entropy signal can add another 10 points. Repeated notifications on one file do not satisfy the distinct-file requirement. A previous successful sample is needed to measure an entropy change. The agent now seeds existing files during startup and validates persisted baselines on every restart, so their first subsequent modification can have a delta.

Wait for **Baseline coverage: ready** before running an overwrite demonstration. The watcher starts immediately and the startup scan runs alongside notifications. A file changed before its baseline is established has no earlier comparison sample. Startup reads are never presented as file events or retrospective detections.

For a full automated local demonstration, including measured latency:

```powershell
$env:SENTINEL_REPORT = (Join-Path (Get-Location) 'runtime/end-to-end.json')
.\.venv\Scripts\python.exe -m pytest tests/test_end_to_end.py -q
```

This starts temporary test endpoints and a server; it is separate from your open demo console. Test data is not real ransomware ground truth.

## Move to your Windows 10 VM

Follow [VM setup and acceptance checklist](docs/vm-setup.md). Start with an isolated host-only network, one endpoint credential per VM, and no public exposure. For deployment beyond an isolated lab, configure HTTPS and properly managed certificates. The application enforces explicit opt-in for remote unencrypted HTTP. Do not turn off Windows Defender.

## What the dashboard means

- **Online / stale / offline:** heartbeat age at most 30 seconds / above 30 / above 60. An endpoint never contacted is marked `never seen`.
- **Risk score:** rules retain their original points; agreement between the supervised models, or one supervised model and the autoencoder, can also elevate an alert. Separate rule scores and model scores/thresholds are retained. Neither the risk score nor an anomaly score is a ransomware probability.
- **SHAP:** signed feature contributions explain each tree model's output (XGBoost log-odds, Random Forest probability). Explanations are computed only for flagged activity and cached. Autoencoder reconstruction error is displayed separately.
- **Incidents:** alerts on the same endpoint sharing a parent directory within 120 seconds are grouped, with a maximum 30-minute span. Every alert remains accessible. Opening linked history pauses history refresh until Refresh is pressed.
- **Rolling evidence:** a closed row shows the strongest trailing 10-second interval ending at a live receipt timestamp in its closure bucket. Events already used by an alert are not reused for a later alert. New activity can produce a new alert. Event history remains available independently of this evidence selection.
- **Delayed / excluded:** observation more than 30 seconds behind receipt, more than 30 seconds ahead, replay, or late arrival after window closure. These events remain history but do not cause live alerts. Detection is unavailable during network disconnection.
- **Queue:** pending durable events. Capacity is 10,000; overflow is counted explicitly. Collector worker capacity is 1,000, with up to 1,000 pending sampling retries. Drops and collection errors are cumulative across restarts. Unresolved samples and recovered samples are shown separately; resolved historical sampling errors do not permanently mark an endpoint degraded. Dropped events still require investigation.
- **Baseline coverage:** warming up / ready / partial / interrupted, with covered-file, scanned-file, reused-baseline and scan-error counts. The startup scan validates each file's identity, metadata and sampled-prefix digest. Files changed or replaced while the agent was stopped are freshly seeded; they do not inherit stale entropy evidence. A completed scan with unreadable files/directories remains partial. Ready describes the completed scan, not an atomic filesystem snapshot or a guarantee that every future notification is captured.
- **Entropy:** approximate Shannon entropy of the first 64 KiB. An uncovered file's first sample has no delta; locked or missing files have no sample. Compressed/encrypted legitimate files can have high entropy. Online replacements never compare against the old occupant of the same path.
- **Events versus files:** filesystem notifications may repeat. Modification/rename rates count notifications; deletion rules use distinct paths and rename rules use distinct source/destination pairs, with Windows case normalization. Raw counts remain visible. This is not a complete audit of all system I/O.
- **Git maintenance:** matching sampled, nonempty staged pack/index installations provide bounded context for Git object cleanup and associated metadata replacements. Ordinary files and unknown `.git` paths retain their evidence. Object recreation, measured entropy changes and conflicting sampled object sizes remain suspicious, except for a matched staged pack reinstallation. This is a behavioral pattern, not process attribution; exact imitation can remain ambiguous. See [Git fix validation](docs/git-false-alert-validation.md).
- **Pagination:** loading older rows pauses live history replacement. Press Refresh to resume live updates; endpoint health continues refreshing.

## Data and access

The agent sends relative filenames, event times, operation types, optional size and sampled entropy numbers, never file contents. File identity, version metadata and SHA-256 digests of sampled prefixes stay in the agent's SQLite state and are not transmitted. Baselines are scoped to the watched root; the in-memory cache holds at most 4,096 files and SQLite retains coverage beyond that cache. The scan enumerates lazily without a total file-count cutoff, reading at most 64 KiB per file; large roots can take time to warm up. It cannot determine the process responsible for a file change. Server history defaults to seven days. Only the operator session can read telemetry; each endpoint secret can submit only for its provisioned ID.

`runtime/server/server.secret` holds the operator password hash and session key. `*.agent.secret` contains an endpoint bearer secret. Keep runtime/config files private and out of version control. SQLite stores event metadata in plaintext on disk; apply appropriate Windows account and disk protection for real data. Runtime directories are not production secret management.

One server worker only. Start another agent with its own credential, state directory and selected root. Reusing a state directory for another identity/root is rejected. Multi-user roles, enrollment/rotation UI, signed installers, Windows service deployment, long-running production load testing and tamper resistance remain future work.

## Tests and project structure

```powershell
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m compileall monitor
```

| Path | Purpose |
| --- | --- |
| `monitor/agent/` | Collector, read-only sampler, SQLite spool, HTTP sender and agent CLI |
| `monitor/server/` | Auth, storage, window features/rules, API, dashboard and server CLI |
| `monitor/demo/` | Restricted disposable-file workloads and explicitly labeled JSONL replay |
| `monitor/ml/` | Live hybrid bundle, controlled evaluation, separate 80/20 static-PE experiments and historical offline comparisons |
| `monitor/dataset/` | Collector-matched controlled workloads, labeled dataset exports and integrity verification |
| `tests/` | Functional, boundary, recovery, path safety and real loopback integration checks |
| `config/` | Commented configuration templates |
| `docs/validation.md` | Actual test evidence and remaining guest checks |

## Troubleshooting

**Agent offline:** check server URL and VM routing, per-endpoint credentials, TLS trust and startup errors. A host `127.0.0.1` URL points back to the VM when used inside the VM.

**Queue grows:** events are preserved while the server is unavailable. A `rejected_401` status means credentials need correction; `rejected_413/422` means payload/schema rejection. Fix configuration before restarting; do not delete the spool to hide an error.

**Sample errors:** the file may have disappeared or be locked before sampling. Unavailable samples are retried after 0.1, 0.25 and 0.5 seconds while other events continue processing. A notification is delivered once, with its original observation time. Exhausted retries retain metadata with missing entropy. Successful later sampling or file removal resolves the active issue; restarting the agent scans persisted unresolved paths in bounded pages. Historical counters are retained. Unsafe paths are never retried, and every sampling attempt still verifies containment and rejects reparse points.

**Baseline coverage partial:** inspect unresolved samples and scan errors. A file changed during a read is retried rather than trusted as a baseline. Correct directory access or file locks, then restart for a fresh scan if necessary. Interrupted scans retain previous records for validation on the next start. Completed scans remove unvalidated records; offline changes are not turned into live alerts.

Latest verification: [baseline persistence and startup coverage](docs/baseline-persistence-validation.md), including 101 passing tests and a live restart/overwrite check.

**No burst alert:** inspect the endpoint filter, observation lag and rolling evidence. Events must reach the server within the same trailing 10-second horizon; events farther apart are not combined. Replay is always excluded from live scoring. These rules remain experimental and require evaluation on representative workloads.

**Login blocked:** five failures per source address trigger a five-minute cooldown. Sessions expire after eight hours. Stop and reconfigure deliberately if your operator password is lost; no password bypass is provided.

## References used during implementation

- [FastAPI lifespan testing](https://fastapi.tiangolo.com/advanced/testing-events/)
- [Watchdog documentation](https://python-watchdog.readthedocs.io/en/latest/)

Research-paper claims in the earlier conversation have not been used as evidence of this implementation's performance.

## Optional offline model training

The latest [trained RF/XGBoost comparison](docs/model-comparison.md) includes 16 native candidates and an eight-candidate, three-fold grouped Kaggle experiment. Native XGBoost retains 14/15 positive test windows detected with zero benign/Office flags. The native RF challenger regresses on false alerts and is rejected. Static-PE RF achieves 99.05% test accuracy but slightly exceeds its 1% false-positive target; static XGBoost records 0.85% false positives. These remain offline experiments, with complete model artifacts, source hashes and explicit acceptance assessments.

An [XGBoost training pipeline](docs/ml-training.md) uses published MarauderMap text file-operation logs, capture-disjoint partitions, validation-only threshold selection, and saved model/provenance artifacts. It is an initial research experiment with very limited independent captures. Its kernel event features differ from the live agent's notifications; it does not replace live rules. See the [verified training report](models/maraudermap-xgb-v2/report.md) for actual results and limitations.

A separate [collector-matched dataset builder](docs/matched-dataset.md) records controlled normal workloads and clearly labeled attack-like simulations using the live collector's native features. The [verified dataset card](datasets/sentinel-local-v2/DATASET_CARD.md) documents its contents and limitations. It contains no real ransomware captures and does not automatically train or enable a model.

The [real application expansion](docs/application-dataset.md) adds native recordings of installed 7-Zip, Git and Robocopy on generated files, with per-round output checks and collection health gates. Its [validation report](docs/application-dataset-validation.md) records actual coverage and false-alarm diagnostics. [Public attack-trace evidence](datasets/public-trace-evidence-v1/README.md) stays separate because no directly compatible public genuine-attack capture was verified. Broader Office/browser and cross-machine coverage remain pending.

The [native model and Office verification](docs/office-native-model-validation.md) adds a separate collector-compatible
XGBoost candidate selected from six bounded configurations. Held-out simulations: 14/15 positive windows and 3/3 positive
sessions detected, with 0/318 benign windows flagged. Independent generated-file Word/Excel desktop smoke sessions
passed create/save/reopen/edit/resave and produced no model flags or rule alerts. These sessions are held out from training;
COM automation remains denied. The candidate is offline and not production ready; the live rule engine remains active.
