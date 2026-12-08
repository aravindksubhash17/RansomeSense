# Startup coverage and persistent baselines

The user authorized baseline persistence and startup coverage, including tests for detection after restarts and replaced or stale files. Current baselines are a 4,096-entry in-memory map populated only by notifications. Existing files therefore have no comparison sample at startup, and every restart loses coverage.

## Approach

Keep the agent's SQLite spool and bounded in-memory cache. Start the watcher before a cooperative startup scan, interleave scanning with notifications, and sample at most the existing 64 KiB per file. Persist baseline metadata locally, scoped to the canonical watched root. There is no arbitrary total file-count cutoff; enumeration is lazy and the cache is bounded. This is the implementation choice under the user's existing authorization.

Alternatives considered: only persisting the old map would leave first-run coverage and stale/replaced files unresolved. Scanning synchronously before starting the watcher would introduce a notification gap and delay startup on large trees. A new database/service is unnecessary.

## Validity and event semantics

- A baseline contains entropy, file identity (device, inode/file ID, birth time where supported), size, nanosecond modification/change timestamps, a SHA-256 digest of the sampled prefix, and the comparison observation time. Neither file bytes nor the digest leave the agent.
- On startup, validate by sampling again. Reuse only a matching identity, version metadata, and digest. Otherwise seed the current contents as a new baseline. Offline changes do not create events or entropy-rise evidence.
- Only baselines validated in this collector session can be used for live deltas. Changed files encountered before their scan turn seed a baseline without a delta. Expose warming/partial coverage instead of claiming instant complete protection.
- During live monitoring, compare only the same file identity. A replacement, delete/recreate, or rename destination never inherits the previous occupant's baseline. Older retries cannot overwrite newer baselines.
- Detect changes during a sample using pre/post handle metadata and the path's final identity. An unstable read remains unavailable and uses the existing retry policy.
- Purge unvalidated/missing records after a completed scan. Interrupted scans retain disk records for validation on the next run. Root scoping prevents cross-root reuse.

## Visibility and limits

Heartbeat/dashboard show warmup status, covered files, scanned files, reused baselines, and traversal errors. Unavailable/unsafe files remain visible through existing sampling health. Recovery can seed a missing baseline without fabricating a notification. The scan completion signal means enumeration ended; health can still be partial.

The first sample of a new/uncovered file cannot measure an earlier change. Startup is not an atomic filesystem snapshot. Files changed during downtime are freshly seeded, not retrospectively detected. Sampling still covers only the first 64 KiB; notification loss, offline detection, periodic long-lock recovery, and real-world malware efficacy remain outside this patch.

## Verification

Use disposable local files and real SQLite/collector/server scoring. Assert bulk overwrites alert both on first startup and after restart; unchanged persisted records are reused; replaced or offline-modified files do not inherit a delta; same-size/restored-mtime changes are refreshed; online replacements are rejected; cache eviction does not lose disk-backed coverage; missing files are pruned; startup emits no synthetic events; events during warmup and shutdown retain correct ordering; unsafe/unstable reads cannot become trusted baselines. Run the entire project suite, syntax checks, and a live local restart smoke check.
