<div align="center">

<img src="docs/assets/logo.jpeg" alt="Container Security SOC logo" width="110">

# Container Security SOC

Real-time Docker network anomaly detection with ML, eBPF syscall monitoring, lightweight SIEM correlation, and static CVE auditing.

![Python](https://img.shields.io/badge/Python-3.14-38BDF8?style=flat-square&labelColor=1E293B&logo=python&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-Compose-38BDF8?style=flat-square&labelColor=1E293B&logo=docker&logoColor=white)
![Streamlit](https://img.shields.io/badge/Streamlit-1.67.0-38BDF8?style=flat-square&labelColor=1E293B&logo=streamlit&logoColor=white)
![Falco](https://img.shields.io/badge/Falco-eBPF-38BDF8?style=flat-square&labelColor=1E293B)
![Wazuh](https://img.shields.io/badge/Wazuh-4.14.11-38BDF8?style=flat-square&labelColor=1E293B)
![Trivy](https://img.shields.io/badge/Trivy-CVE-38BDF8?style=flat-square&labelColor=1E293B&logo=trivy&logoColor=white)
![Tests](https://img.shields.io/badge/Tests-98%2F98%20passing-10B981?style=flat-square&labelColor=1E293B)
![Mode](https://img.shields.io/badge/Mode-Shadow%20IDS-38BDF8?style=flat-square&labelColor=1E293B)

[Overview](#overview) · [Architecture](#architecture) · [Capabilities](#capabilities) · [Threat Coverage](#threat-coverage) · [Quickstart](#quickstart) · [Live Demo](#live-demo) · [Verification](#verification) · [Project Structure](#project-structure)

</div>

## Overview

Container Security SOC brings four kinds of evidence into one local dashboard: vulnerabilities in an image, processes running inside a container, unusual network flows, and alerts raised by the SIEM. An operator can follow a suspect source IP to its container, inspect the runtime events around that time, and check the image baseline without running a search cluster.

The platform runs in **shadow mode**. It records detections and leaves response decisions to the operator.

**Validation snapshot.** In a benign field test, the collector reconciled all 15,741 packets with **zero kernel or queue drops**. Median alert latency was **2.82 s**. The frozen model also flagged 63 of 946 benign flows (6.66%), an important limitation when traffic differs from training. See the [evaluation and workload breakdown](RESULTS_SUMMARY.md).

## Architecture

<p align="center"><img src="docs/assets/architecture.jpeg" alt="Container Security SOC Architecture" width="100%"/></p>

| Component | Technology | Output / rules | Footprint |
| --- | --- | --- | --- |
| Network IDS | Linux `AF_PACKET` → Local Outlier Factor → incident correlator | `flows.csv`, capture manifest, `alerts.jsonl`, `incidents.jsonl` | One capture pipeline per host |
| Runtime detection | Falco modern eBPF driver | Syscall events in `/var/log/falco/events.jsonl` | Host service; audit noise filtered before forwarding |
| SIEM and console | Wazuh Manager 4.14.11 + Streamlit | Custom JSON rules → `alerts.json` → unified feed | Manager capped at 512 MiB; approximately 200–220 MiB observed in the lab |
| Image baseline | Trivy vulnerability reports | Per-image severity counts and package-level CVEs | Saved reports; no scanner daemon required |

## Capabilities

- **◈ Network ML IDS** — Flow Collector V3 exports schema 3.3. The frozen [Docker LOF model](ml/docker_ids/models/docker_lof.joblib) scores flows at its validation `q99` threshold (`0.4249302748916354`). The correlator groups anomalies into `port_sweep` and `burst` incidents and resolves source IPs using read-only Docker metadata.
- **◎ Runtime detection** — [Custom Falco rules](rules/custom_rules.yaml) observe container shells, Docker socket access and writes to binary directories. The dashboard can display audit telemetry without forwarding it to the SIEM.
- **◇ Lightweight SIEM** — [Wazuh rules](integrations/wazuh/config/local_rules.xml) classify network events in `100100`–`100131` and Falco events in `100200`–`100214`. Rule `100201` suppresses the two named audit rules at level 0. The manager runs without an Indexer, OpenSearch, Wazuh Dashboard or active response.
- **▤ Static CVE audit** — The [saved Trivy reports](data/reports/) contain 113 high or critical findings for `nginx:1.14` and 110 for `mysql:5.7`. These are affected-package occurrences from the saved scans, not unique CVEs or current exposure estimates.
- **▣ Operator controls** — Start and stop one live scan through a scoped `CAP_NET_RAW` helper. Streamlit refreshes every two seconds during capture and tracks byte offsets to forward complete JSONL records incrementally.

| Dashboard tab | What to inspect |
| --- | --- |
| **SOC Overview & Live Feed** | Source health, capture KPIs, threat coverage and the newest matching detections |
| **Network ML IDS & Incidents** | Container attribution, destination ports, anomaly scores and detection latency |
| **Falco & Wazuh SIEM** | Syscall details, rule frequencies, severity levels and log freshness |
| **Trivy Vulnerability Baseline** | Image, CVE, affected package, installed version and available fix |
| **Pipeline Diagnostics & Logs** | Packet reconciliation, export delays, drops, model checksum and runner output |

## Threat Coverage

| Scenario | Evidence and detection engine | Wazuh mapping | Dashboard view |
| --- | --- | --- | --- |
| **Misconfigured Containers** | Trivy identifies vulnerable packages. Review the [lab Compose configuration](lab/docker-compose.yml) separately for privileged mode, root users and socket mounts. | Static reports go directly to the UI | Trivy Vulnerability Baseline |
| **Unauthorized Access** | Falco reports sensitive-file reads and Docker socket access | `100200` parent; `100210` for critical socket access, `100212` for warnings | Falco & Wazuh SIEM |
| **Suspicious Execution & Tampering** | Falco reports unexpected shells and writes to binary directories | `100211` error, `100212` warning, `100213` notice, `100214` informational/debug | Falco & Wazuh SIEM |
| **Network Service Scanning** | LOF flags anomalous flows; the correlator identifies multi-port sweeps | `100100` parent; `100110` opened ([MITRE T1046](https://attack.mitre.org/techniques/T1046/)), `100111` closed; `100130`/`100131` raw flows | Network ML IDS & Incidents |

Falco mappings follow event priority. Network bursts use `100120` for multi-port openings, `100121` for lower-confidence single-port openings and `100122` for closure. A Wazuh record can represent the same detection as a direct ML or Falco row. Count unique incidents by `incident_id`.

## Quickstart

> [!WARNING]
> Use a disposable, isolated Ubuntu Linux VM. The lab intentionally includes a privileged container, a mounted Docker socket and a weak database credential. Keep the dashboard on loopback. Anyone with dashboard access can operate the scanner and see process arguments.

### Prerequisites

Use a trusted account with rootful Docker Engine, Docker Compose v2 or later, `sudo`, `setpriv`, `setfacl` and Python 3.14 with `venv`. Install Falco with the `falco-modern-bpf` service, load the [custom rules](rules/custom_rules.yaml), and enable the [JSON output configuration](config/falco-dataset.yaml). The operator needs read access to the Falco log. Trivy is optional when using the supplied reports.

Run the commands below from `~/container-sec` in the same Bash session. The installed capture helper expects this checkout location. If the verified `.venv` already exists, skip environment creation.

```bash
cd ~/container-sec
python3.14 -m venv .venv
.venv/bin/python -m pip install streamlit==1.67.0 altair==6.3.0 pandas==3.1.2 \
  numpy==2.5.5 scipy==1.18.1 scikit-learn==1.9.1 joblib==1.6.0 scapy==2.8.0
```

### 1. Start the Docker lab

```bash
docker compose -f lab/docker-compose.yml up -d
docker compose -f lab/docker-compose.yml ps
docker network inspect vulnlab_labnet --format '{{range .IPAM.Config}}{{.Subnet}}{{end}}'
systemctl is-active falco-modern-bpf
test -r /var/log/falco/events.jsonl && echo "Falco log readable"
```

Use the reported IPv4 subnet in the dashboard. The lab VM uses `172.18.0.0/16`; Docker can assign a different subnet on another host.

### 2. Start the Wazuh manager

Create the three input files **before** starting collection. The manager follows new lines, so wait for both `wazuh-analysisd` and `wazuh-logcollector` before sending events.

```bash
W=integrations/wazuh
mkdir -p "$W/feed" "$W/runtime/alerts"
chmod 700 "$W/feed" "$W/runtime"
.venv/bin/python -B "$W/replay_to_feed.py"
docker compose -f "$W/docker-compose.yml" up -d wazuh-manager
docker compose -f "$W/docker-compose.yml" top wazuh-manager
docker stats --no-stream "$(docker compose -f "$W/docker-compose.yml" ps -q wazuh-manager)"
```

Once the manager is running, grant the operator read access to its output and future rotated files:

```bash
sudo setfacl -m "u:$(id -u):rx,d:u:$(id -u):rx" "$W/runtime/alerts"
if test -f "$W/runtime/alerts/alerts.json"; then
  sudo setfacl -m "u:$(id -u):r" "$W/runtime/alerts/alerts.json"
fi
```

### 3. Install the live scanner helper once

Review the [helper](dashboard/live_scan_helper.sh) first. The root-owned copy drops back to the invoking account before loading project code. It grants the scanner process tree `CAP_NET_RAW` for capture. Keep the checkout and virtual environment writable only by trusted operators.

```bash
sudo install -o root -g root -m 0755 dashboard/live_scan_helper.sh /usr/local/sbin/container-ids-live
printf '%s ALL=(root) NOPASSWD: /usr/local/sbin/container-ids-live\n' "$(id -un)" \
  | sudo tee /etc/sudoers.d/container-ids-live >/dev/null
sudo chmod 0440 /etc/sudoers.d/container-ids-live
sudo visudo -cf /etc/sudoers.d/container-ids-live
```

### 4. Launch the dashboard

```bash
.venv/bin/streamlit run dashboard/app.py \
  --server.address 127.0.0.1 --server.headless true -- \
  --wazuh integrations/wazuh/runtime/alerts/alerts.json \
  --falco-log /var/log/falco/events.jsonl \
  --reports-dir data/reports
```

Open **[localhost:8501](http://127.0.0.1:8501)** on the VM or forward port 8501 over SSH. For historical analysis, select a saved capture in the sidebar. See the [dashboard guide](dashboard/README.md) and [Wazuh runbook](integrations/wazuh/README.md) for replay, permissions and troubleshooting.

## Live Demo

### 30-second detection walkthrough

1. Confirm the network and CIDR. Leave **Sync live alerts to Wazuh feed** and **Since scan started** enabled.
2. Click **Start Live Scan**. Wait for **LIVE CAPTURE** before generating traffic. A running process can still be initializing the bridge.
3. From a second terminal on the VM, generate three local HTTP requests and a harmless shell event:

   ```bash
   cd ~/container-sec
   docker exec -t attacker sh -c 'for i in 1 2 3; do wget -qO- http://web-root/ >/dev/null; done'
   docker exec -t web-root sh -c 'id'
   ```

4. Keep the browser open. In **SOC Overview & Live Feed**, inspect **ML IDS**, **FALCO** and **WAZUH**. The validation run produced three flows, one ML anomaly, two Falco events and three Wazuh alerts. Benign traffic can also produce no anomalies.
5. Click **Stop Live Scan** once. Wait for shutdown to finish, then check the capture end time, packet reconciliation and drops under **Pipeline Diagnostics & Logs**.

**Review recorded detections.** Select a saved sweep capture and enable **ML incidents only** to inspect `port_sweep`, source attribution and port counts. For a recorded `/etc/shadow` read, search Falco for `Read sensitive file untrusted`. These examples depend on local logs. The [incident backtest](results/phase5/incident_backtest.md) and [sample Falco events](integrations/wazuh/samples/falco.jsonl) are available in Git.

ML rows belong to the selected capture. Falco and Wazuh show all log times by default during replay. Use **Limit logs to capture window** to compare the same time interval; Wazuh timestamps reflect ingestion time.

## Verification

The verified environment passes **98 offline tests**: 68 frozen IDS tests, 24 dashboard tests and 6 Wazuh integration tests. The badge reports this checkpoint.

> [!IMPORTANT]
> A fresh clone needs additional validation data. Restore the mixed capture `results/real_traffic/real_mixed_20261224T134727Z/` for the Wazuh tests. The [protected checksum manifest](results/phase3/protected.sha256) also references eight UNSW-NB15 CSV files under `dataset/realtime/archive/` and one session record under `results/benign_sessions/`. These files are outside Git. Restore the original files at the paths listed in the manifest before checking integrity.

```bash
cd ~/container-sec
sha256sum --quiet -c results/phase3/protected.sha256
sha256sum ml/docker_ids/models/docker_lof.joblib

OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 MKL_NUM_THREADS=1 \
  .venv/bin/python -B -m unittest discover -s tests -p 'test_phase*.py'
.venv/bin/python -B -m unittest discover -s dashboard -p 'test_*.py'
.venv/bin/python -B -m unittest discover -s integrations/wazuh -p 'test_*.py'
git diff --check
```

Expected SHA-256 for `docker_lof.joblib`:

```text
7e941ce1ae201f0e6304e4deb04ddfec701f2470ef5587468979a4d5a9c9533f
```

## Project Structure

```text
container-sec/
├── dashboard/           Streamlit views, capture controls and feed forwarding
├── integrations/wazuh/  Manager Compose service, JSON rules and replay helper
├── ml/                  Frozen model, flow scoring and incident correlation
├── realtime/            Packet capture and flow export
├── scripts/             Shadow IDS orchestration
├── rules/               Custom Falco detections
├── lab/                 Isolated Docker Compose environment
├── data/reports/        Saved Trivy image reports
├── tests/               Frozen IDS regression tests
└── docs/assets/         Logo and architecture diagram
```

### Safety & Scope

Monitoring is passive. The platform does not block traffic, change firewall rules or terminate containers. Run one scanner at a time and stop it explicitly before closing the dashboard. Keep captures, feed files and SIEM output private; they can contain IP addresses, container metadata and command lines.
