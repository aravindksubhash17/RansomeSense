# Sentinel collector dataset

This is a **controlled starter dataset**, recorded through Sentinel's actual Windows collector. It contains real filesystem notifications from generated files, with baseline entropy sampling and recovery. It contains **zero real ransomware captures**. Positive targets describe attack-like simulations; they are not real malware ground truth.

- Recordings: 30; feature windows: 150; eligible windows: 150.
- Feature profile: `sentinel_collector_v1`; 15 scalar inputs from the canonical server extractor and its per-file entropy-increase list.
- Source labels: controlled benign workloads, simulated attack-like workloads, and controlled idle windows.
- Related variants of each scenario family stay in one partition. Windows overlap and are not independent samples.
- Measurement intervals have exact monotonic-clock boundaries anchored to UTC. Observer, emitter and sampler-worker liveness are checked before shutdown. Late callbacks remain in the capture audit and make that capture ineligible for training.
- CSV files: `features.csv` includes all windows; `train.csv`, `validation.csv`, `test.csv` include only eligible windows. Read only the columns listed in `schema.json` as model inputs. Metadata and labels must never become features.
- JSONL in `raw/` stores metadata-only Event records and local receipt times. `captures/` stores scenario, seed and collection health. No user file contents were recorded.

## What this improves

The measurements use the same collector and feature calculations as the project, including missing entropy values. Benign bulk operations and high-entropy cache/backup writes are included to challenge simple burst/entropy heuristics. Partial-overwrite simulations retain the collector's actual prefix-sampling blind spot instead of inventing an entropy signal.

## Limits

All recordings are controlled workloads on one Windows host and generated files; they are not representative recordings of Firefox, Office, backups or other real applications. Local receipt times omit network batching/delay, and sampling windows are fixed measurement checkpoints rather than the server's rule-selected best interval. Scenario labels do not prove causally attributable malware behavior. The dataset is suitable for pipeline development and controlled experiments, not a deployment accuracy claim. Synthetic positives must remain separately identified when adding independently reviewed real attack captures.

The existing public IRP model expects a different feature schema and must not be used with these CSVs. No new model is trained or enabled by this builder. Before production training, collect independently labeled real application activity and vetted attack traces with this same sensor, use independent machines/time periods/families, and validate false alarms on realistic workloads.

## Rebuild and verify

From the project directory:

```powershell
.\.venv\Scripts\python.exe -m monitor.dataset.build build --output datasets/sentinel-local-next --workdir runtime/dataset-work --repeats 3
.\.venv\Scripts\python.exe -m monitor.dataset.build verify --dataset DATASET_DIRECTORY
```

Use this dataset directory in place of `DATASET_DIRECTORY`. The verifier checks the complete artifact inventory and hashes, recomputes every feature row from raw events, derives eligibility from recorded health, and checks split exports. Hashes detect modification relative to the manifest, not authenticity against a maliciously rewritten manifest. Generated fixture folders are retained under the chosen work directory for inspection. The running monitoring dashboard receives none of these training events.
