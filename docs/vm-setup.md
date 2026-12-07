# Windows 10 VM setup and validation

The development host is Windows 11. Actual guest execution must be verified separately; a host test with two logical agents does not establish Windows 10 VM operation.

1. Identify the VM edition, update/support status, hypervisor and current networking mode. Keep the guest patched; support status depends on edition and enrollment. Do not deploy an unsupported guest as a production endpoint.
2. Use a host-only/internal lab network with host-to-guest reachability. Keep the server private. Allocate resources within the laptop's 16 GB RAM; start with approximately 4 GB for the guest and leave memory for the host/server.
3. Copy project source (excluding `.git`, credentials and local runtime histories) into the VM. Install Python 3.12+ from python.org and run `scripts/setup.ps1` inside the guest.
4. On the host, initialize the server and provision `vm-01` with `--url` pointing to the host's **lab adapter address**, not localhost. Store the newly generated credential file privately and transfer only this VM's credential to the guest.
5. On the host, bind the server to that adapter address. Prefer TLS with a certificate trusted by the guest. For an explicitly isolated local demo only, set `allow_isolated_http=true` in server TOML and agent TOML. Do not disable certificate verification. Any required Windows firewall rule should permit only the lab guest and server port, never unrestricted inbound access; this project does not change firewall rules automatically.
6. Create the disposable fixtures inside the guest. Set its agent TOML root to that generated folder, credential_file to its credential, and state to a separate private directory. Start the agent.
7. Open the host dashboard. Verify the guest's hostname and `vm-01` identity, fresh heartbeat, correct event timestamps and queue depth.

## Acceptance checklist to execute in the guest

- [ ] Create, edit, rename and delete disposable files; verify each operation centrally.
- [ ] Run benign scenario; wait for closure; record no alert for that scenario.
- [ ] Run burst scenario; capture rule evidence, exact windows and measured latency.
- [ ] Disconnect the lab link, generate a few events, reconnect; confirm queue recovery and delayed labeling after 30 seconds.
- [ ] Stop and restart agent/server; verify stored history and pending queue survive.
- [ ] Use a second logical agent with a distinct secret/state; confirm separation.
- [ ] Run the test suite and specifically `tests/test_sampling.py::test_junction_escape`. If Windows denies junction creation, report it as unverified rather than a pass.
- [ ] Test a locked file; telemetry survives with unavailable sampling, no fabricated entropy.
- [ ] Review CPU, RAM and queue depth while doing ordinary file copying/compression. Record results; do not call the detector calibrated from one demo.

Capture VM screenshots and append the date, OS build, Python version, dependency versions, test output and observations to the validation report. Never use live malware to meet this checklist.
