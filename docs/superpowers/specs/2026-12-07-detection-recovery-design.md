# Detection and sampling recovery fixes

The user authorized fixes for the reproduced overwrite and window-boundary detection gaps, sampling retries and health recovery, with regression tests. Keep Python 3.12+, the existing dependencies, authenticated local monitoring, durable delivery, and historical data.

## Approach

- Add an explainable bulk-modification signal, requiring at least 20 distinct modified files and entropy rises of at least 1.0 on at least five distinct modified files (using the configured entropy/sample thresholds). Keep the 40-point alert threshold and entropy-only behavior. Simply lowering the global threshold would increase unrelated alerts.
- Retain 10-second closure buckets, but evaluate trailing 10-second intervals ending at each receipt timestamp in the current bucket. Keep the highest-scoring interval as the window evidence. Consume evidence through the alert's receipt-time endpoint so adjacent closures and restarts do not alert again on the same events; insertion order can differ from receipt order. Legacy fixed buckets consume their half-open interval only. Do not widen the detection interval to 20 seconds. Preserve replay/delay exclusions, endpoint isolation and atomic closure/alert insertion.
- Retry unavailable file samples after 0.1, 0.25 and 0.5 seconds using the existing collector worker and a bounded pending heap (1,000 items). Other events must continue processing. Emit each notification once, preserving its observation timestamp. Do not retry unsafe paths. Exhausted retries still emit unavailable metadata; stopping persists pending metadata immediately.
- Persist unresolved sampling paths separately from cumulative collection errors. Successful sampling or removal resolves the path; successful recovery increments a cumulative recovered-samples count. Health uses unresolved problems, dropped events and connection state, while retaining historical counts. Re-check persisted unresolved paths after agent restart. Bound recovery work and preserve path safety.

## Scope and acceptance

Tests must detect 60 in-place modifications with measured entropy rises, and 30 renames split 15/15 across a boundary. Benign edits, entropy alone, duplicate notifications on one file, events more than ten seconds apart, different endpoints and excluded history must not gain spurious alerts. An already-alerted burst must not be reused after restart. Tests cover real transient file unavailability, exhausted/unsafe samples, progress on other files, shutdown and health persistence/recovery.

No ML, process attribution, containment, account administration or general redesign. This remains an experimental detector, without a claim of real-world ransomware efficacy.
