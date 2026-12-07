# Sentinel — file behavior monitoring

A working research prototype for **Ransomware Early Detection Using File Behavior Monitoring**. A Windows agent monitors a selected folder, sends metadata to a central server, and displays explained rule alerts in a browser dashboard.

This is the approved first academic milestone: file telemetry, features, rules, authenticated central monitoring, persistent delivery and controlled demos. It does **not** contain XGBoost, CoLPR, PID attribution, malware prevention, automatic containment, or a production-readiness certification.

## Run locally first

Use Windows 10/11 and Python **3.12+**. Install Python from [python.org](https://www.python.org/downloads/windows/) if needed. Open PowerShell in this project folder. Installation downloads pinned dependencies from PyPI; no administrator privileges are needed for normal folder monitoring.

```powershell
.\scripts\setup.ps1
# If Python is not on PATH:
# .\scripts\setup.ps1 -Python 'C:/path/to/python.exe'

.\.venv\Scripts\python.exe -m monitor.server.cli init
Copy-Item config/server.example.toml config/server.toml
.\.venv\Scripts\python.exe -m monitor.server.cli provision --endpoint-id vm-01 --out runtime/vm-01.agent.secret
.\scripts\start-server.ps1
```

The init command asks for your own operator password (12+ characters). No default password is shipped. Visit **http://127.0.0.1:8765** and sign in. Keep that PowerShell window running. If script execution policy blocks a `.ps1` file, run its Python commands manually; changing execution policy is not required.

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

The burst renames 60 disposable files from `.txt` to `.demo`. It does not encrypt anything. Within a connected 10-second window, 30 distinct paths + 20 renames + 10 extension changes score 75. An alert appears after the window closes. Delivery near a boundary can split counts; the recorded windows explain what happened. Generate a new fixture folder for another burst; the runner refuses reused destinations. Never point the demo at personal files.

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
- **Rule score:** matched behavioral signals, not a probability of ransomware. Rules are configurable in server TOML; each window preserves its rule configuration version.
- **Delayed / excluded:** observation more than 30 seconds behind receipt, more than 30 seconds ahead, replay, or late arrival after window closure. These events remain history but do not cause live alerts. Detection is unavailable during network disconnection.
- **Queue:** pending durable events. Capacity is 10,000; overflow is counted explicitly. Collector worker capacity is 1,000. Drops/errors are cumulative across restarts and require investigation.
- **Entropy:** approximate Shannon entropy of the first 64 KiB. A first observation has no delta; locked or missing files have no sample. Compressed/encrypted legitimate files can have high entropy.
- **Events versus files:** filesystem notifications may repeat. Modification/rename rates count notifications; distinct file counts normalize Windows path case. This is not a complete audit of all system I/O.
- **Pagination:** loading older rows pauses live history replacement. Press Refresh to resume live updates; endpoint health continues refreshing.

## Data and access

The agent sends relative filenames, event times, operation types, optional size and sampled entropy numbers, never file contents. It cannot determine the process responsible for a file change. Server history defaults to seven days. Only the operator session can read telemetry; each endpoint secret can submit only for its provisioned ID.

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
| `tests/` | Functional, boundary, recovery, path safety and real loopback integration checks |
| `config/` | Commented configuration templates |
| `docs/validation.md` | Actual test evidence and remaining guest checks |

## Troubleshooting

**Agent offline:** check server URL and VM routing, per-endpoint credentials, TLS trust and startup errors. A host `127.0.0.1` URL points back to the VM when used inside the VM.

**Queue grows:** events are preserved while the server is unavailable. A `rejected_401` status means credentials need correction; `rejected_413/422` means payload/schema rejection. Fix configuration before restarting; do not delete the spool to hide an error.

**Sample errors:** the file may have disappeared or be locked before sampling. Events remain visible with missing entropy; check scope and permissions. Sampling reads only verified in-root regular files and rejects reparse points.

**No burst alert:** inspect the endpoint filter, observation lag and closed windows. Scoring uses receipt-time buckets; slow delivery can divide a burst. Replay is always excluded from live scoring.

**Login blocked:** five failures per source address trigger a five-minute cooldown. Sessions expire after eight hours. Stop and reconfigure deliberately if your operator password is lost; no password bypass is provided.

## References used during implementation

- [FastAPI lifespan testing](https://fastapi.tiangolo.com/advanced/testing-events/)
- [Watchdog documentation](https://python-watchdog.readthedocs.io/en/latest/)

Research-paper claims in the earlier conversation have not been used as evidence of this implementation's performance. CoLPR research verification belongs to the later ML milestone.
