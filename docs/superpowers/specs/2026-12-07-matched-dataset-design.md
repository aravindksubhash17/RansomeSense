# Dataset matching Sentinel's collector

User request: build the dataset needed for the project's next training stage.

The implemented public IRP experiment does not match the live sensor and its small weakly labeled holdout has excessive false positives. Build a reusable local dataset builder using the actual Collector, persistent baselines and canonical server feature extractor. Create an initial controlled dataset now. Real ransomware labels cannot be manufactured: all attack-like workloads must be identified as simulations. This is a starter dataset, not proof of real-world effectiveness.

## Approach chosen by implementation judgment

Record actual events while benign and attack-like workloads operate only on newly generated disposable files. This gives matching notifications, entropy sampling, missing values and recovery behavior. Do not generate artificial feature numbers or relabel the existing IRP data. Leave the public dataset/model intact and separate. Reading personal folders or executing malware is not part of this task.

Initial batch: ten scenario families, three seeded variants each, twelve seconds of measured time per recording. Six benign families cover edits, bulk copy, bulk rename, archive creation, backup overwrite, and cache create/delete. Four simulation families cover high-entropy overwrite, overwrite plus extension change, delete/recreate, and partial overwrite beyond the sampled prefix. Seeds vary counts, sizes, contents and operation order. Keep all variants of a scenario family in one train/validation/test partition. Overlapping windows are explicitly not independent observations.

Feature profile `sentinel_collector_v1`: reuse monitor.server.features.extract_features for total, created, modified, modified_files, deleted, renamed, unique_files, directories, modification_rate, rename_rate, extension_changes, entropy_mean, positive_entropy_delta, comparable_samples. Preserve null entropy values. Add the deterministic count of modified paths whose maximum entropy increase is >=1.0, derived from the extractor's per-file list. Never use scenario, label, seed, paths or capture IDs as model features.

Store raw Event JSON and collector delivery times. Produce complete trailing ten-second windows ending at ten seconds and then every 0.5 seconds through the recording end. Use receipt-time inclusion `[end-10,end]`, the same interval rule as server rolling evidence, and exclude replay or >30 second observation/receipt lag. Local receipt is not HTTP batching; record that remaining difference and do not claim complete server-decision parity. Labels come from declared controlled workload, not rule score. Empty windows are labeled controlled idle; simulations remain simulation provenance even for idle windows.

Guard all mutations with owned-root and owned-file identity checks, no reparse points or hard links, pinned Windows directories and handles. Destinations must stay in owned fixed directories; never overwrite an unregistered destination. Keep fixture files in runtime/dataset-work. Store raw events and artifacts outside the watched folder to avoid recording the recorder. Do not send this dataset to the running dashboard.

Warm baselines before each recording. Capture failures, drops, unfinished queues and sampling health. Exclude unhealthy captures from training CSV while preserving a quality report. Validate duplicate event IDs, finite fields, event schema, feature schema/order, hashes, source-label distinction and disjoint groups. Publish a new output directory atomically with a manifest written last; never overwrite existing artifacts.

Deliver raw JSONL, feature CSV, separate train/validation/test CSVs, schema JSON, manifest with hashes, quality summary and dataset card. Add a read-only verify command that recomputes features and checks provenance/splits. Do not train or activate a new detector automatically; the existing IRP trainer has a different feature contract and must not silently accept this dataset.
