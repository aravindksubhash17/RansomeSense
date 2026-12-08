# Baseline persistence and startup coverage — 7 December 2026

The requested baseline fixes are implemented in this extracted project. The original ZIP remains unchanged. The local server and updated agent are running at http://127.0.0.1:8766.

## Behavior

- The watcher starts before a cooperative startup scan. Existing files receive a baseline without synthetic file events. Windows access-only notifications are excluded so reading aged files cannot generate modification telemetry.
- Baselines persist in the agent's SQLite database, scoped to the watched root. Startup validates file identity, size, nanosecond version metadata and a SHA-256 digest of the sampled prefix. Unchanged records are reused; replaced or offline-modified files are freshly seeded without retrospective alerts.
- Live samples compare only against a validated baseline for the same file identity. Replacements cannot inherit the old occupant's entropy. Pre/post handle checks reject unstable reads.
- The memory cache remains bounded at 4,096 entries; SQLite lookup preserves coverage beyond it. Enumeration is lazy, with at most 64 KiB read per file and no arbitrary total file-count cutoff.
- Session-local observation sequence numbers keep late retries from overwriting newer baselines, including notifications with equal UTC timestamps. Due retries receive a bounded share of processing during sustained activity.
- Removing or moving a directory clears descendant baselines, sampling issues and pending retries using path-component boundaries. Platform path normalization preserves distinct Windows filenames that Unicode casefold would merge. Legacy sampling-issue keys migrate automatically.
- Heartbeats and the dashboard expose warmup/ready/partial/interrupted status, covered files, scanned files, reused records and scan errors. Interrupted scans retain records for validation on the next startup.

## Automated evidence

Final complete suite: **101 passed, 1 skipped in 86.35 seconds**. The existing Windows junction test remains skipped because the sandbox denies junction creation; it still needs guest-VM verification. This patch adds **29 regression cases**: 27 in `tests/test_baseline_persistence.py` and two stable-read cases in `tests/test_sampling.py`.

The initial persistence/startup tests failed before implementation. An independent review identified five material edge cases; six reproductions failed before the fixes, and an additional legacy-key migration regression also failed before its fix. All seven passed afterward, followed by the complete suite. The review reported no separate minor findings.

Coverage includes cold startup and restart detection through real Collector/Spool/server scoring; real watcher delivery after restart; same-size/restored-mtime and replacement-file refresh; digest mismatch despite matching saved version fields; cache eviction; root isolation; deletion and subtree cleanup; interrupted/unreadable scans; startup retry recovery; aged-file scan silence; Unicode path distinctions; equal-timestamp retry ordering; and retries under continuous queue load.

Python compilation, JavaScript syntax and dependency checks passed:

```powershell
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m compileall -q monitor tests
node --check monitor/server/static/app.js
.\.venv\Scripts\python.exe -m pip check
```

## Live restart check

Only a newly generated disposable folder under the configured demo root was modified. The agent was stopped, 63 fixtures were created, and the updated server/agent were started. After the first scan the agent was stopped again; one file was changed in place and another replaced, both with their original modification timestamps restored. The agent was then restarted and the live overwrite checks were run.

| Check | Result |
| --- | --- |
| First startup | 186 files covered; zero synthetic events |
| Restart | 184 persisted baselines reused; two changed/replaced files freshly seeded |
| Event count before/after both startup scans | 305 / 305 |
| First overwrite of 60 previously covered files after restart | All 60 produced entropy rises of 8 |
| Live overwrite alert | Score 60, observed after 9.532 seconds |
| Next overwrite of the offline-changed/replaced files | Delta -8 for both, proving the refreshed baseline was used |
| Final endpoint | Online, connected, ready, not degraded |
| Queue / dropped events / unresolved samples / scan errors | 0 / 0 / 0 / 0 |
| Browser | Ready coverage displayed: 186 files, 184 reused; no captured console errors or warnings |

Detailed local evidence is in `runtime/baseline-verification.json`. Runtime credentials remain private; exclude `runtime/` when sharing source.

## Remaining limits and review decisions

Coverage is progressive, not an atomic filesystem snapshot. A file changed before its first successful baseline has no prior entropy comparison. An unreadable file or directory leaves partial coverage visible. The Windows observer adapter uses the pinned watchdog 6.0.0 decoding/lifecycle APIs and must be rechecked when that dependency is upgraded.

The review's out-of-scope items remain separate work: sampling beyond the first 64 KiB and retrospective downtime detection; crash durability for raw notifications before spool insertion; periodic retries after long-lived locks exhaust recovery; and production-scale throughput and real-world detection accuracy. Consequently, changes outside sampled content or while stopped are not retrospectively detected, abrupt failure before spooling can lose notifications, and exhausted locks need later activity or a restart. Functional tests are not an efficacy benchmark. Concurrent collectors sharing one spool remain unsupported and are prevented by the normal CLI instance lock; bypassing that lock can invalidate coverage accounting.
