# Container IDS dashboard

## Live monitoring on the lab VM

Use a trusted local account and a loopback-only Streamlit server. Anyone who
can access this dashboard can operate the scanner and see process arguments.
Keep the checkout and virtual environment private. The operator needs access
to Docker, the chosen bridge, and readable logs. Start and stop affect only
the shadow runner. There are no response actions.

**One-time setup for `khaled` on this VM** (skip for root or inherited ambient
`CAP_NET_RAW`). Review `live_scan_helper.sh` first, then run this single line:

```bash
sudo install -o root -g root -m 0755 /home/khaled/container-sec/dashboard/live_scan_helper.sh /usr/local/sbin/container-ids-live && echo 'khaled ALL=(root) NOPASSWD: /usr/local/sbin/container-ids-live' | sudo tee /etc/sudoers.d/container-ids-live >/dev/null && sudo chmod 0440 /etc/sudoers.d/container-ids-live && sudo visudo -cf /etc/sudoers.d/container-ids-live
```

The UI also prints the command for the current account. The installed helper
expects `~/container-sec`. It drops sudo privileges before loading project
code and grants the operator's scanner process tree only `CAP_NET_RAW` on
start. This trusts the operator and their writable checkout with raw socket
access. Never grant passwordless root to a writable script or Python binary.
Stop verifies the runner arguments and PID start time, then uses a Linux
pidfd to send SIGINT as the operator. Reinstall the helper after shell changes.

### 30-second demo

```bash
cd ~/container-sec
.venv/bin/streamlit run dashboard/app.py --server.address 127.0.0.1 --server.headless true -- --wazuh integrations/wazuh/runtime/alerts/alerts.json
```

1. Open http://127.0.0.1:8501 and check **Live monitoring**. Confirm
   `vulnlab_labnet`, `172.18.0.0/16` and the preflight indicators. Missing
   Falco or Wazuh logs do not prevent ML capture. To authorize a saved Falco
   log outside `/var/log/falco/`, append `--falco-log /absolute/path.jsonl`.
2. **Sync live alerts to Wazuh feed** defaults on. Start the isolated manager
   with `docker compose -f integrations/wazuh/docker-compose.yml up -d wazuh-manager`
   before capture. Sync pauses until both analysisd and logcollector are running.
   Avoid simultaneous direct Falco ingestion or manual replay of the same records.
3. Click **Start Live Scan**. Wait for **LIVE CAPTURE** (the bridge is listening).
   Leave **Since scan started** enabled. Observe
   normal authorized lab traffic for 30 seconds. The active view refreshes
   every two seconds. Check the combined stream, Falco details and runner log.
   Quiet traffic can produce no detections.
4. Click **Stop Live Scan** once and wait for Idle. A draining runner can
   take longer than the four-second UI wait. Check Capture details for the
   manifest and use Capture to switch between finished and historical runs.

Keep the browser open while forwarding. Each refresh processes up to about
1 MiB per source, saves byte cursors in `.runtime/forwarder_offsets.json`,
and leaves unfinished lines for the next tick. Forwarding covers the current
run from its beginning when enabled. The audit toggle affects display only.
The dashboard does not start Falco or Wazuh. If the manager is offline at Stop,
unsent detections stay on disk; the next scan will not replay the previous one.
The manager panel covers all
runs by default; use the time controls to restrict both runtime sources.
ML rows belong to the selected capture only. The newest-first feed reserves
space for each matching source and for incidents. Choose **ML incidents only**
to isolate those records. Both `--run-dir …/live_<UTC>` and its `capture/`
subdirectory select the same run.

Runtime files are ignored under `dashboard/.runtime/`: `state.json`, locks,
and `runs/live_<UTC>/{runner.pid,runner.log,capture/}`. Closing a browser
does **not** stop the scanner. Reopen the dashboard to stop it. An exclusive
lock spans the runner lifetime across dashboard sessions. An existing
visible CLI runner blocks Start; do not launch the frozen CLI separately
while using the dashboard, since it does not acquire this lock itself.

## Historical captures

Run from the repository root with the existing Streamlit 1.67 environment:

```sh
.venv/bin/streamlit run dashboard/app.py --server.address 127.0.0.1 --server.headless true
```

Open http://127.0.0.1:8501 on the VM or forward port 8501 over SSH.
The newest timestamped directory under `results/real_traffic` appears first.
To pin a live or historical directory, append `-- --run-dir /path/to/run`.
An optional `--wazuh /path/to/alerts.json` after the same `--` displays the
latest 100 matching manager records across runs. Filter by source and minimum
level. See `integrations/wazuh/README.md` for setup. Trivy baselines default to
`data/reports/`; override with `--reports-dir PATH`. Manual refresh reloads
the baseline; automatic refresh updates the live panels only.
Use a trusted, readable local file; the dashboard needs no root or Docker access.

Refresh defaults to manual. Select 5, 15 or 60 seconds for fragment refresh.
Each refresh reads the files sequentially, so live counts may briefly disagree.
For long captures use manual refresh or a longer interval. Counts cover the
whole run; charts and the alert table retain the latest 1,000 valid alerts.
The CSV counter expects v1 newline-terminated rows. Missing inputs and invalid
JSON produce warnings; a later refresh retries incomplete writes.

Alert rate is alerts divided by flows. Ground truth is unavailable in these
files. Each incident uses its last valid lifecycle record, including closed
incidents. Priority uses the latest port count, so a single-port burst moves
from Low to Review when a second port appears. Priorities affect display only.

```sh
.venv/bin/python -B -m unittest discover -s dashboard -p 'test_*.py'
```
