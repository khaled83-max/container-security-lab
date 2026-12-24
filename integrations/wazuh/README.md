# Local Wazuh manager · shadow mode

Run these blocks in order in one Bash shell on the VM. The manager has no
external network, published ports, agent enrollment, active response, Indexer or
Dashboard. Filebeat stays down. Only JSON decoding, Wazuh base categories
and the two local rule families load. The **512 MiB limit is a ceiling**;
check available memory before starting and again before launching Streamlit.
No automatic restart is configured. Stop if memory is tight.

## 1. Prepare and start

```bash
cd ~/container-sec
W=integrations/wazuh
RUN=results/real_traffic/real_mixed_20261224T134727Z
ALERTS="$W/runtime/alerts/alerts.json"
dc() { docker compose -f "$W/docker-compose.yml" "$@"; }
free -h
dc config -q
mkdir -p "$W/runtime/alerts" "$W/feed"
chmod 700 "$W/runtime" "$W/feed"
.venv/bin/python -B "$W/replay_to_feed.py"
dc up -d wazuh-manager
dc logs --tail=40 wazuh-manager
docker stats --no-stream "$(dc ps -q wazuh-manager)"
free -h
```

The first `up` can pull `wazuh/wazuh-manager:4.14.11`. The entrypoint
restores missing log directories skipped by the image's init when the
alerts subdirectory is mounted. It gives the container's `wazuh` account
ownership of **only** the dedicated alerts directory. Feed and config mounts
are read-only inside the container. Use normal rootful Docker on this VM.
The required `remoted` listener uses only the isolated container's loopback.

Wait for startup. Confirm analysisd and logcollector are running and all
three feed paths are monitored **before appending records**:

```bash
dc exec -T wazuh-manager /var/ossec/bin/wazuh-control status
dc exec -T wazuh-manager /var/ossec/bin/wazuh-analysisd -t
dc exec -T wazuh-manager /var/ossec/bin/wazuh-logcollector -t
dc exec -T wazuh-manager grep -E 'ids-feeds|ERROR|CRITICAL' /var/ossec/logs/ossec.log
```

Disabled daemons can report stopped. If startup fails, check `dc logs` and
`docker inspect -f '{{.State.OOMKilled}}' "$(dc ps -aq wazuh-manager)"`.
Keep the cap in place; stop with `dc stop wazuh-manager`.

## 2. Exercise the engine

```bash
dc exec -T wazuh-manager /var/ossec/bin/wazuh-logtest < "$RUN/incidents.jsonl"
head -n 1 "$RUN/alerts.jsonl" | dc exec -T wazuh-manager /var/ossec/bin/wazuh-logtest
dc exec -T wazuh-manager /var/ossec/bin/wazuh-logtest < "$W/samples/falco.jsonl"
```

Check Phase 3: the mixed run opens `100110` (10, T1046) and `100121` (4),
then closes with `100111` (6) and `100122` (3). Multi-port burst openings
use `100120` (7); updates stay at parent level 0. Raw `100130` (3)
escalates to `100131` (5) at a decoded score of 100 or more. This is a
local SIEM policy; the LOF threshold is unchanged.

The synthetic Falco sample contains one Warning (`100212`, 8) and both
audit names (`100201`, 0, no alert). Named audit telemetry is suppressed
regardless of priority. Other priorities: Emergency/Alert/Critical → 12,
Error → 10, Notice → 6, Informational/INFO/Debug → 3. Logtest exercises
rules independently of file collection.

## 3. Replay and verify host output

Use the sample first. The helper appends one snapshot, skips malformed
records and never clears files. Each replay intentionally duplicates prior
events. The manager follows new lines only. Feed data, descriptions and
logs may include sensitive process arguments; keep these directories private.

```bash
sudo setfacl -m "u:$(id -u):rx,d:u:$(id -u):rx" "$W/runtime/alerts"
.venv/bin/python -B "$W/replay_to_feed.py" --run-dir "$RUN" --falco-log "$W/samples/falco.jsonl"
```

After collection, grant the current operator read access if the file already
existed before setting the default ACL. Repeat after rotation if needed.

```bash
sudo setfacl -m "u:$(id -u):r" "$ALERTS"
tail -n 2 "$ALERTS"
.venv/bin/python -B - "$ALERTS" <<'PY'
import collections, json, sys
counts = collections.Counter()
with open(sys.argv[1]) as f:
    for line in f:
        if line.endswith("\n"):
            counts[json.loads(line)["rule"]["id"]] += 1
print(counts)
PY
docker stats --no-stream "$(dc ps -q wazuh-manager)"
free -h
```

On a clean replay expect four incident alerts, 132 raw alerts split
between the two score levels, one Falco warning, and zero `100201` alerts.
For a one-time import from the existing readable Falco log:

```bash
.venv/bin/python -B "$W/replay_to_feed.py" --falco-log /var/log/falco/events.jsonl --filter-audit
```

For **direct live Falco** instead, verify `systemctl is-active falco-modern-bpf`
and `test -f /var/log/falco/events.jsonl`. Uncomment the `/var/log/falco`
directory mount in `docker-compose.yml` and the optional localfile block in
`config/ossec.conf` (remove both XML comment delimiters and the explanatory
line). Run `dc up -d --force-recreate wazuh-manager` and repeat the checks.
Avoid replaying the same live events. The ML feeds accept new complete JSON
lines from an authorized writer; the replay helper is a snapshot importer.

## 4. Unified dashboard

```bash
.venv/bin/streamlit run dashboard/app.py --server.address 127.0.0.1 --server.headless true -- \
  --run-dir "$RUN" --wazuh "$ALERTS" --reports-dir data/reports
```

Open http://127.0.0.1:8501 locally or forward 8501 via SSH. Wazuh filters
apply across the current manager log; IDS metrics use the selected run.
The Trivy table counts saved vulnerability occurrences, independent of
runtime incidents. Stop Streamlit with Ctrl+C and the manager with `dc stop`.

For a future full stack, first provision at least 6–8 GiB RAM plus swap
and reassess headroom for the lab and JVM. Use a separate supported
single-node deployment with TLS, credentials and restricted access.

## Offline checks

The network contract tests read the local mixed run above, which is ignored
by Git. Keep it available. The Falco fixture follows the observed host schema
and custom output templates. Tests require neither host Falco access nor Docker.

```bash
.venv/bin/python -B -m unittest discover -s integrations/wazuh -p 'test_*.py'
.venv/bin/python -B -m unittest discover -s dashboard -p 'test_*.py'
```
