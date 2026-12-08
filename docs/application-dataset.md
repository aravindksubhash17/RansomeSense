# Real application dataset collection

The native expansion combines the verified v2 controlled corpus with actual installed applications operating on generated files.
Its purpose is laboratory pipeline testing and investigation of false alarms. It is not a production accuracy benchmark.
The [evaluation report](application-dataset-validation.md) gives measured counts and results for the delivered batch.

Supported automated workloads are 7-Zip archive/extraction, Git checkout/repack and Robocopy backup copying. Each capture
uses a fresh generated workspace, fixed measurement interval and the real collector. Source files are prepared before recording.
Six application rounds are spread through each one-minute session, followed by a quiet drain period. Program versions and
hashes, command results, per-round output hashes, collector health and raw event receipt times are retained.

Word and Excel local create/save/reopen/edit/resave now pass through the desktop UI; see the separate
[Office smoke and native model evaluation](office-native-model-validation.md). Those two recordings are external holdouts,
not additions to this automated v3 corpus. Office COM scripting remains denied and a subscription sign-in warning remains.
Chrome's local probe was blocked by the host sandbox. The unverified Office/browser automated runners stay disabled.
Office must have a positively owned, isolated process before automation may hide or close it; an empty document collection
is insufficient.

From the project directory, use a fresh work and output directory:

```powershell
.\.venv\Scripts\python.exe -m monitor.dataset.application_capture --workdir runtime/application-recordings-next --apps seven_zip git_checkout robocopy --repeats 3 --seconds 60
.\.venv\Scripts\python.exe -m monitor.dataset.expand publish --base datasets/sentinel-local-v2 --captures runtime/application-recordings-next --output datasets/sentinel-apps-next
.\.venv\Scripts\python.exe -m monitor.dataset.expand verify --dataset datasets/sentinel-apps-next
```

The recorder needs Windows and the requested programs. Installation is discovered; an executable's presence does not imply
its runner is supported. It creates no user documents outside its generated workspace and makes no network requests.
Git runs with isolated configuration, hooks, traces, home and temporary directories. Directory handles prevent replacement
while applications work; preexisting links and unexpected output paths are rejected. These guards are not a security sandbox
for running untrusted programs or malware. Never replace the known applications with untrusted executables.

The collector requires a ready baseline, live observer/emitter/sampler threads, drained collector and upstream Watchdog queues,
no remaining sampling errors, no dropped events, no late callbacks, and complete successful application rounds. Short-lived
Git lock files can disappear before sampling; their entropy stays missing and historical error counts remain visible.
Raw notification counts differ from application operations and are not a count of unique changes.

Every generated session has an attempt record. Failed completed recordings remain auditable and excluded from eligible CSVs.
Interrupted/preparation-failed sessions prevent directory publication rather than silently disappearing. Completed command
outcomes are checkpointed incrementally. Generated files are retained for inspection; publication does not delete them.

The fixed split keeps an entire application family together: archive activity in train, Git in validation and backup in test.
Original v2 partitions and rows remain unchanged. All captures use one machine; these splits do not establish cross-machine
generalization. Windows overlap every half-second and must not be randomly reassigned or counted as independent trials.
Idle windows remain explicitly labeled; consult nonempty-window counts before interpreting a false-positive percentage.

Only the 15 fields in schema.json are model inputs. Never include application names, capture IDs, provenance or partitions.
The old public IRP XGBoost model has a different feature profile. No model is trained or enabled by this expansion.

The [public evidence package](../datasets/public-trace-evidence-v1/README.md) includes a licensed original REPROD graph,
805 derived external file-operation records, a source audit and compatibility decisions. None is admitted as native attack
training data. Missing native entropy, receipt times, notification semantics and action labels cannot be reconstructed
reliably from these graphs. A replay or simulation remains labeled as such.

Next data coverage needed: longer ordinary application sessions on multiple machines/time periods, broader Office and
verified browser activity, and independently labeled attack recordings using the same sensor and sampling configuration
in an isolated test lab. The separate native model experiment does not change this dataset's original manifest or partitions.
