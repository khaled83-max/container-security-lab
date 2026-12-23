# Technical audit — UNSW-NB15 container security lab

**Status: Read-only audit completed.** No files were modified, no models were retrained, and no network traffic was generated. All experiments used existing datasets, saved models, and temporary in-memory Python calculations.

## Executive summary

Your false-positive problem comes from **three interacting causes**:

1. **(A) Collector bugs:** Several features have incorrect formulas, units, missing-value semantics, or approximations that differ from UNSW-NB15.
2. **(B) Model and pipeline issues:** The Isolation Forest uses an uncalibrated decision threshold, and your prediction script reverses the anomaly-score convention used during evaluation.
3. **(C) Distribution shift:** Even with corrected features, legitimate Docker HTTP traffic differs substantially from the normal traffic used to train the model.

The most important discovery is that **the historical connection features are influential, but their implementation also differs structurally from the published dataset.**

I also discovered a more serious detection problem: your saved Isolation Forest detects only **28.35% of attacks** in its UNSW evaluation partition.

Simply raising the anomaly threshold to eliminate false positives would make this worse.

### Main findings

| Finding | Category | Severity | Evidence |
|---|---|---|---|
| Historical connection features dominate Docker alerts | A/C | Critical | In-memory sensitivity experiment |
| Historical window differs from UNSW data | A | Critical | Raw dataset comparison |
| Isolation Forest recall is only 28.35% | B | Critical | Re-evaluated saved model |
| Inter-packet times use seconds instead of milliseconds | A | High | Code and feature specification |
| Jitter units and calculation differ | A | High | Code and feature specification |
| Incorrect `sload` and `dload` formulas | A | High | Verified against 172,684 records |
| Incorrect packet-rate formula | A | High | Verified against 172,684 records |
| All UDP traffic classified as `INT` | A | High | 10,990 normal UDP training records contradict this |
| TCP windows exceed entire training range | C | High | All 20 Docker HTTP flows |
| Missing destination features imputed with unrealistic medians | A/B | High | Saved preprocessing pipeline |
| Training and prediction score conventions differ | B | High | Source inspection |
| Hardcoded interface and filenames | A/B | High | Repository inspection |
| Docker HTTP duration is substantially shorter | C | High | Normal HTTP quantile comparison |
| Exact feature-vector overlap between dataset partitions | B | Medium | 8,541 evaluation rows |
| Unbounded flow state and expensive packet processing | A | Medium–High | Source inspection |

---

# 1. Audit scope and evidence

I inspected these components:

| Component | File |
|---|---|
| Current collector | `realtime/unsw/flow_collector_v3.py` |
| Previous feature extraction | `realtime/unsw/feature_extractor.py` |
| Newer feature extraction | `realtime/unsw/feature_extractor_v2.py` |
| Isolation Forest training | `ml/unsw_nb15/scripts/train_isolation_forest.py` |
| Logistic Regression training | `ml/unsw_nb15/scripts/train_baseline.py` |
| Live prediction | `ml/unsw_nb15/predict.py` |
| Saved Isolation Forest | `ml/unsw_nb15/models/isolation_forest.joblib` |
| Saved Logistic Regression | `ml/unsw_nb15/models/logistic_regression.joblib` |
| Docker configuration | `lab/docker-compose.yml` |
| Captured baseline | `results/unsw/baseline_test.csv` |
| Existing predictions | `results/unsw/baseline_predictions.csv` |
| UNSW feature specification | `dataset/realtime/archive/NUSW-NB15_features.csv` |
| UNSW training partition | `dataset/realtime/archive/UNSW_NB15_testing-set.csv` |
| UNSW evaluation partition | `dataset/realtime/archive/UNSW_NB15_training-set.csv` |
| Original UNSW flow records | `dataset/realtime/archive/UNSW-NB15_1.csv` |

The original feature dictionary is especially important because it specifies the intended units and semantics. I supplemented it with empirical checks against the actual CSV values.

**Limitation:** The feature dictionary does not specify every internal Argus/Bro extraction algorithm. No corresponding baseline packet capture was available for packet-by-packet replay. Therefore, some features can be verified exactly, while others can only be identified as approximations or empirically inferred.

---

# 2. Actual dataset and baseline verification

## 2.1 Training dataset

I verified both available partitions.

| Partition filename | Total | Normal | Attack |
|---|---:|---:|---:|
| `UNSW_NB15_testing-set.csv` | 175,341 | 56,000 | 119,341 |
| `UNSW_NB15_training-set.csv` | 82,332 | 37,000 | 45,332 |

Your training script deliberately uses the larger partition for training.

This is consistent with the observed partition sizes.

The saved Isolation Forest reports:

```text
Training samples: 56000
Input features: 42
Transformed features: 65
```

I also compared its saved numerical imputation medians with the normal training subset.

**They match.**

### Verdict

The Isolation Forest was fitted on the normal subset, consistent with your training code. I found no evidence that mixed attack observations contaminated the fitting process.

---

## 2.2 Docker baseline

I verified that `baseline_predictions.csv` contains exactly the same original rows as `baseline_test.csv`.

I then independently reproduced the predictions using your saved model.

```text
Prediction agreement: 100%
Maximum score difference: 0.0
```

Your original results are reproducible.

### Traffic composition

| Traffic | Flows | Normal | Anomalous |
|---|---:|---:|---:|
| HTTP batch 1 | 10 | 10 | 0 |
| HTTP batch 2 | 10 | 5 | 5 |
| IPv6 multicast | 1 | 1 | 0 |
| Total | 21 | 16 | 5 |

All 20 HTTP flows have:

```text
Source:           172.18.0.3
Destination:      172.18.0.2
Destination port: 80
Protocol:         tcp
Service:          http
State:            FIN
HTTP requests:    1
Response body:    612 bytes
```

I verified the Docker network assignments:

```text
attacker  → 172.18.0.3
web-root  → 172.18.0.2
```

Every HTTP flow also has a distinct ephemeral source port.

### Correct interpretation

Assuming these HTTP requests are all benign:

- HTTP false-positive rate: **25%**
- HTTP specificity: **75%**
- Overall alert percentage: **23.81%**

You cannot establish attack recall or meaningful operational precision from this benign-only experiment.

The approximate 95% Wilson confidence interval for 5 false positives out of 20 is **11.2%–46.9%**, even before accounting for the strong dependence between consecutive connections.

The baseline demonstrates a problem, but its size is insufficient to estimate production performance reliably.

---

# 3. Collector audit

File: [flow_collector_v3.py](realtime/unsw/flow_collector_v3.py)

## 3.1 Complete feature parity assessment

Legend:

- ✅ Correct or strongly supported.
- ⚠️ Approximation or incomplete parity.
- ❌ Confirmed mismatch.
- 🔵 Legitimate distribution difference.

### Basic flow and traffic features

| Feature | UNSW definition | Current implementation | Verdict |
|---|---|---|---|
| `dur` | Flow duration, seconds | Last timestamp − first timestamp | ✅ |
| `proto` | Transaction protocol | TCP or UDP only | ⚠️ A |
| `service` | Application service | Static port mapping | ⚠️ A |
| `state` | Protocol-dependent transaction state | TCP flag heuristic, UDP always INT | ❌ A |
| `spkts` | Source packet count | Forward packet counter | ✅ Conditional |
| `dpkts` | Destination packet count | Reverse packet counter | ✅ Conditional |
| `sbytes` | Source transaction bytes | Sum of captured packet lengths | ⚠️ A |
| `dbytes` | Destination transaction bytes | Sum of captured packet lengths | ⚠️ A |
| `rate` | Flow packet rate | Total packets / duration | ❌ A |
| `sttl` | Source TTL | Arithmetic mean TTL | ⚠️ A/C |
| `dttl` | Destination TTL | Arithmetic mean, zero when absent | ⚠️ A/C |
| `sload` | Source bits per second | All source bytes × 8 / duration | ❌ A |
| `dload` | Destination bits per second | All destination bytes × 8 / duration | ❌ A |
| `sloss` | Source packets retransmitted or dropped | TCP sequence overlap | ⚠️ A |
| `dloss` | Destination packets retransmitted or dropped | TCP sequence overlap | ⚠️ A |

### Timing and TCP features

| Feature | UNSW definition | Current implementation | Verdict |
|---|---|---|---|
| `sinpkt` | Source inter-packet time, ms | Mean interval in seconds | ❌ A |
| `dinpkt` | Destination inter-packet time, ms | Mean interval in seconds | ❌ A |
| `sjit` | Source jitter, ms | Mean absolute interval difference, seconds | ❌ A |
| `djit` | Destination jitter, ms | Mean absolute interval difference, seconds | ❌ A |
| `swin` | Source advertised TCP window | First observed raw window | ⚠️ C |
| `dwin` | Destination advertised TCP window | First observed raw window | ⚠️ C |
| `stcpb` | Source base TCP sequence | First observed sequence number | ⚠️ A |
| `dtcpb` | Destination base TCP sequence | First observed sequence number | ⚠️ A |
| `tcprtt` | SYN-ACK time + final ACK time | Sum of both handshake intervals | ✅ Conditional |
| `synack` | SYN to SYN-ACK interval, seconds | Validated timestamp difference | ✅ Conditional |
| `ackdat` | SYN-ACK to ACK interval, seconds | Validated timestamp difference | ✅ Conditional |
| `smean` | Integer source mean packet size | Floating-point division | ❌ A |
| `dmean` | Integer destination mean packet size | Floating-point division | ❌ A |

### Application and historical features

| Feature | Current implementation | Verdict |
|---|---|---|
| `trans_depth` | Number of parsed HTTP requests | ⚠️ A |
| `response_body_len` | Sum of parsed HTTP body lengths | ⚠️ A |
| `ct_srv_src` | Service + source address count | ⚠️ A |
| `ct_srv_dst` | Service + destination address count | ⚠️ A |
| `ct_src_ltm` | Source address count | ⚠️ A |
| `ct_dst_ltm` | Destination address count | ⚠️ A |
| `ct_src_dport_ltm` | Source address + destination port count | ⚠️ A |
| `ct_dst_sport_ltm` | Destination address + source port count | ⚠️ A |
| `ct_dst_src_ltm` | Source + destination address count | ⚠️ A |
| `ct_state_ttl` | Hardcoded state and TTL rules | ⚠️ A |
| `is_ftp_login` | USER/PASS followed by success | ⚠️ A |
| `ct_ftp_cmd` | Number of recognized FTP commands | ⚠️ A |
| `ct_flw_http_mthd` | Per-flow GET/POST count | ⚠️ A |
| `is_sm_ips_ports` | Same IP and same port | ✅ |

The collector emits 53 CSV columns: 42 model inputs and 11 metadata/diagnostic fields. The extra timestamp, endpoint and TCP flag fields are excluded correctly by `predict.py`.

---

## 3.2 Incorrect packet-rate formula — Category A

Location: `flow_collector_v3.py:1152–1155`

Current implementation:

```python
rate = total_packets / duration
```

The actual UNSW dataset strongly supports:

```text
rate = (spkts + dpkts - 1) / dur
```

I evaluated both formulas against all 172,684 positive-duration records in the larger training partition.

| Formula | Agreement with dataset |
|---|---:|
| `total_packets / dur` | 0% |
| `(total_packets - 1) / dur` | 99.9583% |

The subtraction accounts for the number of intervals between packets.

### Example from your Docker capture

The first HTTP flow contains:

```text
spkts = 7
dpkts = 5
dur   = 0.004649639 seconds
```

Current collector:

```text
12 / 0.004649639 = 2,580.85 packets/s
```

Dataset-compatible calculation:

```text
11 / 0.004649639 = 2,365.78 packets/s
```

Your current implementation overestimates this flow's rate by approximately 9.1%.

**Priority: High.**

---

## 3.3 Incorrect source and destination load — Category A

Location: `flow_collector_v3.py:1167–1175`

Your collector uses:

```python
sload = sbytes * 8 / duration
dload = dbytes * 8 / duration
```

The unit is correct: **bits per second**.

However, the numerator differs from the actual UNSW data.

I tested multiple candidate formulas.

| Formula applied independently per direction | Source agreement | Destination agreement |
|---|---:|---:|
| All bytes × 8 / duration | 0.00% | 47.27% |
| Subtract floating mean packet size | 61.47% | 62.16% |
| Subtract rounded mean packet size | 80.60% | 79.20% |
| Subtract floor mean packet size | **99.9994%** | **99.9994%** |

The high destination agreement of the original formula is partly explained by flows with no destination bytes.

### Empirically supported formula

For a direction with at least one packet and positive duration:

```text
load = 8 × (bytes − floor(bytes / packets)) / duration
```

Equivalent proposed calculation:

```python
sload = 8 * (sbytes - sbytes // spkts) / dur
dload = 8 * (dbytes - dbytes // dpkts) / dur
```

Appropriate guards are required for zero packets and zero duration.

This is one of the strongest confirmed mathematical mismatches.

### Effect on your baseline

| Feature | Current median | Corrected median |
|---|---:|---:|
| `sload` | 3,747,900 | 3,179,310 |
| `dload` | 8,628,200 | 7,037,283 |

Correcting only these two features in memory reduced the number of HTTP alerts from **5 to 4**.

**Priority: Critical collector correction.**

---

## 3.4 Incorrect inter-packet time units — Category A

Location: `flow_collector_v3.py:910–933`

Your collector calculates:

```python
intervals = [
    timestamps[i] - timestamps[i - 1]
    for i in range(1, len(timestamps))
]

mean_interval = statistics.mean(intervals)
```

Packet timestamps are represented in seconds.

The original UNSW feature dictionary explicitly states:

```text
Sintpkt: Source interpacket arrival time (mSec)
Dintpkt: Destination interpacket arrival time (mSec)
```

Your values are therefore **1,000 times smaller than intended**.

### Actual Docker values

| Feature | Current median | Corrected median |
|---|---:|---:|
| `sinpkt` | 0.000208831 | 0.208831 ms |
| `dinpkt` | 0.000230014 | 0.230014 ms |

For directions containing at least two packets, the intended calculation is:

```text
mean(diff(directional_packet_timestamps)) × 1000
```

An important distinction:

Do not multiply these features by 1,000:

- `dur`
- `tcprtt`
- `synack`
- `ackdat`

Their current seconds-based representation is appropriate.

### Remaining distribution shift

After unit correction, the normal UNSW HTTP median `sinpkt` is still approximately 85.26 ms, compared with 0.209 ms in your Docker lab.

Therefore, correcting the collector will improve parity but will leave a substantial genuine environment difference.

---

## 3.5 Jitter implementation — Category A

Location: `flow_collector_v3.py:924–931`

Your implementation calculates:

```text
mean(abs(interval[i] − interval[i−1]))
```

Two problems exist:

1. The output is in seconds, while UNSW specifies milliseconds.
2. The feature dictionary does not confirm that UNSW uses this exact jitter algorithm.

### Evidence

| Feature | Docker current median | After ×1000 | UNSW normal HTTP median |
|---|---:|---:|---:|
| `sjit` | 0.000202 | 0.202 | 8,769.79 |
| `djit` | 0.000198 | 0.198 | 7,674.46 |

This discrepancy is too large to attribute confidently to units alone.

There are additional unusual characteristics in the reference dataset: some training records with a single source packet have nonzero jitter.

Your implementation cannot reproduce that behavior using only timestamps within the current flow.

### Recommendation

Correct the units, then compare against a reference Argus extraction using controlled packet captures.

Until verified:

- Document jitter as an approximation.
- Evaluate model performance with and without jitter.
- Avoid inventing a multiplier to force the distribution to resemble UNSW.

**Priority: High.**

---

## 3.6 Mean packet sizes — Category A

Location: `flow_collector_v3.py:1157–1165`

Your current implementation produces floating-point values:

```python
smean = sbytes / spkts
dmean = dbytes / dpkts
```

The UNSW specification defines these features as integers.

I tested rounding strategies on the positive-duration training records.

| Method | Source agreement | Destination agreement |
|---|---:|---:|
| Floor | 80.26% | 78.33% |
| Standard nearest-even rounding | 99.05% | 99.08% |
| Round half upward | **100%** | **100%** |

Recommended calculation:

```text
floor(bytes / packets + 0.5)
```

Example:

```text
556 / 7 = 79.4286 → 79
1183 / 5 = 236.6 → 237
```

This correction did not change your current model's predictions in isolation. It remains a confirmed parity issue.

---

## 3.7 Packet and byte accounting — Categories A/C

Location: `flow_collector_v3.py:111–215, 796–818`

The collector uses:

```python
"size": len(packet)
```

For Ethernet captures, this generally includes the link-layer header.

This may be reasonable, but the exact byte-accounting behavior depends on the reference extraction configuration.

Potential discrepancies include:

- Ethernet headers and padding.
- VLAN tags.
- Packet truncation.
- Docker virtual Ethernet interfaces.
- GRO/GSO/TSO packet aggregation.
- Duplicate observations at multiple capture points.

Your TCP payload calculation correctly attempts to exclude Ethernet padding using declared IP and TCP lengths. The flow byte counter continues using the captured packet length.

### Interesting dataset evidence

All 5,348 normal UNSW HTTP flows have even source and destination packet counts.

Your Docker HTTP observations contain:

| Source packets | Destination packets | Occurrences |
|---:|---:|---:|
| 6 | 6 | 10 |
| 7 | 5 | 7 |
| 7 | 6 | 3 |

This is a substantial extraction or traffic-generation difference.

It does not establish that your collector is missing packets, or that UNSW packets should be divided by two.

**Do not double packet counts or halve byte counts to imitate UNSW.** Establish the reference behavior through PCAP replay.

---

# 4. Flow direction and zero-destination audit

## 4.1 Direction selection — Category A

Location:

- `normalize_flow()`: lines 218–232
- `create_flow()`: lines 235 onward
- `process_packet()`: lines 764–818

The current algorithm is:

```text
If forward key exists:
    update forward direction

Else if reverse key exists:
    update reverse direction

Else:
    create new flow using first observed packet as source
```

There is no explicit determination of the connection initiator.

The first observed packet establishes direction permanently.

### For your current HTTP baseline

Direction is correct across all 20 HTTP observations.

Evidence:

- All source addresses are the attacker container.
- All destination addresses are Nginx.
- All source ports are distinct ephemeral ports.
- All destination ports are 80.
- Both packet directions are populated.
- Every flow has two SYN-bearing packets and two FIN-bearing packets.
- All 20 satisfy `tcprtt = synack + ackdat`.

I found no evidence of systematic source/destination swapping in this experiment.

### For incomplete or mid-flow captures

I performed an in-memory synthetic test using the collector's existing flow-processing functions, with CSV output redirected to memory.

When the first observed packet was a server SYN-ACK, the collector exported:

```text
src_ip = server
state = FIN
tcprtt = missing
```

This confirms that mid-flow capture can invert direction.

Consequences include:

- Swapped packet and byte counts.
- Swapped TTLs and window values.
- Incorrect source and destination history.
- Incorrect HTTP request/response parsing.
- Missing handshake features.

### Recommended direction hierarchy

1. TCP SYN without ACK identifies the initiator.
2. TCP SYN-ACK identifies the responding endpoint.
3. Application evidence may resolve ambiguous direction.
4. Known server ports can provide a fallback heuristic.
5. Otherwise preserve an explicit `direction_uncertain` diagnostic.

Do not unconditionally treat the larger port as the client port. That assumption fails for some legitimate connections.

---

## 4.2 Zero-destination semantics — Category A/B

Your previous zero-destination fix improved several fields:

```python
if dttl is None and flow["dpkts"] == 0:
    dttl = 0
```

And:

```python
dmean = 0
```

However, several other fields remain inconsistent.

I checked all **84,282 training partition records with `dpkts == 0`**.

The following features were universally zero:

```text
dbytes
dttl
dload
dloss
dinpkt
djit
dwin
dtcpb
dmean
tcprtt
synack
ackdat
```

### Current collector behavior

For a synthetic unanswered TCP SYN:

| Feature | Collector | UNSW convention |
|---|---|---|
| `dpkts` | 0 | 0 |
| `dbytes` | 0 | 0 |
| `dttl` | 0 | 0 |
| `dmean` | 0 | 0 |
| `dloss` | 0 | 0 |
| `dwin` | Missing | 0 |
| `dtcpb` | Missing | 0 |
| `dinpkt` | Missing | 0 |
| `djit` | Missing | 0 |
| `dload` | Missing when duration is zero | 0 |
| `tcprtt` | Missing | 0 |
| `synack` | Missing | 0 |
| `ackdat` | Missing | 0 |

This matters because the model uses median imputation.

### Actual imputation values from your model

| Missing feature | Value inserted by model |
|---|---:|
| `dwin` | 255 |
| `dtcpb` | 1,152,046,036.5 |
| `dinpkt` | 0.910582 |
| `djit` | 19.226221 |
| `dload` | 336,120.64 |
| `tcprtt` | 0.000645 |
| `synack` | 0.000515 |
| `ackdat` | 0.000125 |

An unanswered connection can therefore be presented to the model with a plausible destination TCP window, sequence number, destination load, and completed handshake timing.

**This is a significant semantic error.**

It could produce both false positives and false negatives.

### Recommended correction

Distinguish:

- Structurally absent feature → dataset-compatible zero.
- Information unavailable because capture was incomplete → explicit quality flag, with a documented model policy.
- Genuine observed zero → preserve zero.

Avoid globally replacing every missing value with zero.

---

## 4.3 TCP flow expiration and tuple reuse — Category A

Location: `flow_collector_v3.py:1301–1317`

The current lifecycle is based exclusively on inactivity:

```python
FLOW_TIMEOUT = 30
CLEANUP_INTERVAL = 5
```

A TCP connection remains in memory after FIN or RST until inactivity expiration.

Problems:

- Reuse of the same five-tuple can merge different connections.
- Packet counts and byte counts may accumulate across sessions.
- A previously closed connection can retain its `FIN` state.
- Old sequence ranges can create incorrect retransmission counts.
- Long-lived active connections have no maximum lifetime.

My synthetic tuple-reuse test confirmed that a new SYN following a closed session remains in the existing flow.

### Recommendation

Implement a TCP lifecycle with:

- Distinct connection generations.
- FIN/RST handling.
- A short configurable closing grace period.
- Recognition of genuine new SYNs versus retransmitted SYNs.
- Independent UDP inactivity policies.
- Maximum active-flow lifetime.

---

# 5. TCP state, service and protocol audit

## 5.1 UDP state is incorrect — Category A

Location: `flow_collector_v3.py:945–963`

Current behavior:

```python
if flow["proto"] == "udp":
    return "INT"
```

I examined the 13,922 normal UDP training observations.

| State | No destination packets | Destination packets present |
|---|---:|---:|
| `CON` | 0 | 10,990 |
| `INT` | 2,923 | 0 |
| `REQ` | 9 | 0 |

Your implementation assigns the wrong state to every bidirectional UDP observation represented by those 10,990 training examples.

A reasonable initial approximation would distinguish:

```text
Bidirectional UDP → CON
One-way UDP       → INT
```

Additional exceptional states require reference verification.

This should substantially improve compatibility for DNS and other request-response UDP traffic.

---

## 5.2 TCP state approximation — Category A

Current logic:

```python
if rst_packets:
    return "RST"

if fin_packets:
    return "FIN"

if syn_packets >= 2 and ack_packets:
    return "CON"

if syn_packets:
    return "REQ"

return "INT"
```

Problems:

- SYN-ACK increments both SYN and ACK counters.
- A SYN followed only by SYN-ACK already satisfies the `CON` condition.
- Retransmitted SYNs can confuse state determination.
- An ACK-only midstream TCP flow becomes `INT`.
- One FIN immediately produces `FIN` even if the opposite direction remains open.

My synthetic SYN/SYN-ACK test confirmed that an incomplete handshake was classified as `CON`.

Your existing handshake validation is stronger than your state calculation. A future state machine should reuse that validated information.

---

## 5.3 Service recognition — Category A

Location: `flow_collector_v3.py:79–108`

The current code checks both source and destination ports against a static mapping.

This works for your existing HTTP traffic.

However, port-based classification differs from application-aware service identification.

I inspected the first 50,000 records of the original raw UNSW dataset.

Among TCP flows to port 80:

| UNSW service | Flows |
|---|---:|
| `http` | 5,327 |
| `-` | 123 |

There were also HTTP flows on alternative ports, including 8080.

Therefore:

```text
TCP port 80 ≠ guaranteed HTTP
HTTP ≠ guaranteed TCP port 80
```

Checking both ports without respecting flow direction can also misclassify traffic when an endpoint uses a port that matches another service.

### HTTPS mapping

Your mapping of HTTPS to `-` is understandable because the saved normal encoder has no HTTPS category.

However, it means HTTPS, unknown protocols and unrelated unrecognized services may share the same history bucket.

Recommendation:

- Prefer protocol evidence when available.
- Use destination port as a fallback.
- Track service confidence and original detected service separately.
- Preserve the model-compatible categorical mapping as a distinct preprocessing step.

---

## 5.4 Protocol coverage — Category A/B

Your capture filter is:

```python
filter="tcp or udp"
```

The normal training subset contains:

| Protocol | Normal training flows |
|---|---:|
| TCP | 39,121 |
| UDP | 13,922 |
| ARP | 2,859 |
| OSPF | 64 |
| IGMP | 18 |
| ICMP | 15 |
| RTP | 1 |

Your collector cannot reproduce 2,957 of those normal training observations under its current protocol coverage.

More importantly, the evaluation partition contains **8,764 attack observations outside TCP/UDP coverage**.

If the system is intentionally a TCP/UDP detector, evaluate and clearly describe it as such. If it is intended to be a general network intrusion detector, extend coverage through separately validated protocol handling.

---

# 6. Sliding-window historical connection audit

This is the most important finding for your current Docker false positives.

## 6.1 Actual implementation

Locations:

- `connection_history`: line 68
- `create_flow()`: lines 243–252
- `calculate_connection_features()`: lines 1019–1058

The collector implements **seven** historical connection features. Six increase in your particular experiment.

| Feature | Exact key |
|---|---|
| `ct_srv_src` | `(service, src_ip)` |
| `ct_srv_dst` | `(service, dst_ip)` |
| `ct_dst_ltm` | `(dst_ip,)` |
| `ct_src_ltm` | `(src_ip,)` |
| `ct_src_dport_ltm` | `(src_ip, dst_port)` |
| `ct_dst_sport_ltm` | `(dst_ip, src_port)` |
| `ct_dst_src_ltm` | `(src_ip, dst_ip)` |

These key definitions are consistent with the feature dictionary's textual descriptions.

### Current counting behavior

```python
connection_history = deque(maxlen=99)
```

Then:

```python
window = (list(connection_history) + [current])[-100:]
```

Then:

```python
connection_history.append(current)
```

I tested this in memory with 102 consecutive connections.

The relevant counts progressed as:

```text
1 → ... → 99 → 100 → 100 → 100
```

There is no internal off-by-one defect for the chosen interpretation of 99 preceding flows plus the current flow.

All seven historical features have a minimum of one in the training dataset, supporting self-inclusive or equivalent minimum-one semantics.

However, the exact original reference window cannot be established from this alone.

---

## 6.2 Incorrect ordering — Category A

Your collector comment says:

```python
# Previous 99 finalized flows
```

The actual code calculates and appends historical information when the first packet creates a flow.

Therefore, it uses:

```text
Flow creation order
```

The UNSW dictionary describes connections according to their last time.

The original raw file supports this: the first 50,000 records inspected had no decreasing end timestamps.

Consider:

```text
Flow A begins: 10:00:00
Flow B begins: 10:00:01

Flow B ends:   10:00:02
Flow A ends:   10:01:00
```

Current history order:

```text
A → B
```

End-time order:

```text
B → A
```

This difference becomes important when long-lived connections overlap short connections.

It is unlikely to explain your current 20 sequential HTTP flows, but it will affect a realistic mixed workload.

---

## 6.3 The deeper problem: one window cannot reproduce UNSW — Category A

Under your existing algorithm, these relationships must always hold:

```text
ct_srv_src      ≤ ct_src_ltm
ct_srv_dst      ≤ ct_dst_ltm
ct_dst_src_ltm  ≤ ct_dst_ltm
```

A subset of a group cannot have a larger count than the group if both use exactly the same observations.

However, the actual UNSW normal training data violates these relationships frequently.

| Relationship violated | Normal training rows | Normal HTTP rows |
|---|---:|---:|
| `ct_srv_src > ct_src_ltm` | 31,485 | 1,403 |
| `ct_srv_dst > ct_dst_ltm` | 33,868 | 1,731 |
| `ct_dst_src_ltm > ct_dst_ltm` | 19,809 | 1,689 |

For example, the second normal training observation contains values equivalent to:

```text
ct_srv_src = 43
ct_src_ltm = 1
```

Your implementation could never produce that combination.

I also verified that these contradictions occur in the original raw flow records, so they are not introduced solely by your training script.

### Raw historical-feature replay

I reconstructed your current 100-record counting approach over the first 50,000 original UNSW records, using the published addresses, ports and services in file order.

After excluding the initial warm-up records:

| Feature | Agreement with supplied UNSW values |
|---|---:|
| `ct_srv_src` | 35.02% |
| `ct_srv_dst` | 36.42% |
| `ct_dst_ltm` | 4.95% |
| `ct_src_ltm` | 4.81% |
| `ct_src_dport_ltm` | 59.04% |
| `ct_dst_sport_ltm` | 97.53% |
| `ct_dst_src_ltm` | 42.15% |

This is strong evidence that your single-window implementation does not reproduce the dataset's extraction procedure.

The original extractor may use different grouping, ordering, intermediate records, or counting procedures. The available feature dictionary is insufficient to determine the exact original implementation.

### Recommendation

Treat these features as an explicit compatibility risk.

Two defensible options are:

1. Establish a validated reference implementation using original extraction tools and PCAPs.
2. Define your own reproducible Docker historical features and train a model using exactly those definitions.

Simply moving the current counting code from creation to export is worth investigating, but it will not fully resolve the observed disagreement.

---

## 6.4 Why exactly six features increase in your Docker traffic

All requests share:

```text
src_ip   = 172.18.0.3
dst_ip   = 172.18.0.2
dst_port = 80
service  = http
```

The source port changes each time.

Consequently:

| Feature | First request | Tenth | Twentieth |
|---|---:|---:|---:|
| `ct_srv_src` | 1 | 10 | 20 |
| `ct_srv_dst` | 1 | 10 | 20 |
| `ct_dst_ltm` | 1 | 10 | 20 |
| `ct_src_ltm` | 1 | 10 | 20 |
| `ct_src_dport_ltm` | 1 | 10 | 20 |
| `ct_dst_src_ltm` | 1 | 10 | 20 |
| `ct_dst_sport_ltm` | 1 | 1 | 1 |

These six features are perfectly correlated in your experiment.

In the normal UNSW HTTP subset, their maxima include:

```text
ct_srv_src       = 13
ct_srv_dst       = 14
ct_src_dport_ltm = 8
```

By the twentieth HTTP request, your traffic exceeds all three maxima.

I also checked for normal reference observations where all six increasing counts were simultaneously at least 14:

```text
All normal training flows: 372 / 56,000
Normal HTTP training flows: 0 / 5,348
```

Your workload is therefore unusual even relative to the entire normal HTTP subset.

This is both a **collector compatibility issue (A)** and a **legitimate workload shift (C)**.

---

## 6.5 Failed connections and unknown services

Your history includes a flow immediately upon creation, regardless of whether it:

- Completes a handshake.
- Receives a response.
- Is reset.
- Is a single UDP packet.
- Belongs to an unsupported service.
- Is unrelated multicast traffic.

Additionally, `service="-"` groups many unrelated transactions into a single service category.

This can increase some counts and displace useful observations from the window.

However, automatically excluding failed connections would remove important behavioral information.

Recommended approach:

- Scope the monitored traffic before inserting it into history.
- Preserve meaningful failed connections.
- Track established and failed counts separately in a future locally trained model.
- Document how unknown-service groups are constructed.

---

# 7. Capture noise and Docker bridge handling

## 7.1 Why IPv6 multicast appeared — Category A

The unrelated baseline row was:

```text
Source:      fe80::5045:a4ff:fe4b:ef60
Destination: ff02::fb
Source port: 5353
Dest port:   5353
Protocol:    UDP
Packets:     1
```

This is consistent with IPv6 multicast DNS traffic.

Your collector allows it because:

```python
filter="tcp or udp"
```

And:

```python
elif IPv6 in packet:
```

There is no filter for:

- Monitored Docker network.
- Expected IP address family.
- Multicast.
- Broadcast.
- Link-local addresses.
- Specific experiment endpoints.

### Did it cause the five HTTP alerts?

There is no evidence that it did.

The multicast row is an inlier, appeared near the end of the second batch, and has different addresses and service.

It occupies a history slot, but the 100-flow window had not yet filled.

It therefore did not displace earlier HTTP observations in this experiment.

It does, however, affect your aggregate reported percentage and demonstrates that the experiment is insufficiently scoped.

---

## 7.2 Interface mismatch — Category A

Your collector currently specifies:

```python
INTERFACES = ["ens33"]
```

The Docker Compose network is:

```text
vulnlab_labnet
```

Its current bridge is:

```text
br-cde846bb1ba8
```

I verified that this bridge exists and is active.

Traffic between containers on the same Docker bridge ordinarily does not need to traverse `ens33`.

The existing CSV clearly contains container-to-container traffic, but the current source configuration does not establish which interface was used when those records were generated.

### Recommended configuration

A future collector should support explicit CLI options such as:

```text
--interface
--docker-network
--output
--ip-family
--include-cidr
--exclude-multicast
--flow-timeout
--active-timeout
--run-id
```

Recommended safe defaults for this experiment:

- Resolve the bridge from the Docker network.
- Monitor one capture point.
- Scope traffic to the lab network.
- Use IPv4-only for this particular baseline if IPv6 is outside the experiment's scope.
- Exclude multicast and broadcast from the controlled HTTP evaluation.
- Maintain separate diagnostic counters for excluded traffic.

For a general security monitor, preserve separate visibility into IPv6, multicast and other network behavior. Filtering those universally would create coverage gaps.

---

## 7.3 Duplicate packets and hairpin traffic

The current collector provides no explicit duplicate-packet detection.

There is also no capture-interface identifier in the flow key.

If multiple interfaces observe the same transaction, packets may be aggregated twice.

Potential consequences:

- Inflated packet and byte counts.
- Incorrect rate and load.
- Artificial sequence overlaps.
- False retransmission counts.
- Distorted packet timing.

I found no clear evidence of wholesale duplicate capture in your 20 HTTP observations. A CSV alone cannot exclude it.

Recommended validation:

- Capture from one bridge interface at a time.
- Compare independently observed transaction counts.
- Record interface identity and capture statistics.
- Test same-bridge, host-to-container, and published-port paths independently.
- Distinguish capture duplication from genuine TCP retransmission.

Avoid indiscriminately dropping packets with identical TCP sequence numbers.

---

# 8. TCP retransmission and application feature audit

## 8.1 `sloss` and `dloss` — Category A/C

Location: `record_tcp_sequence()`, lines 332–391.

Strengths:

- Direction-specific sequence history.
- SYN and FIN sequence consumption.
- Bounded sequence-range history.
- Modular handling of 32-bit sequence wraparound.
- Detection of overlapping sequence ranges.

Limitations:

- Sequence overlap is only a retransmission approximation.
- It does not directly measure every dropped packet.
- Packet duplication can appear as retransmission.
- Partial overlaps increment the count once regardless of missing bytes.
- Long flows can exceed retained history.

### Dataset discrepancy

| Feature | Docker HTTP median | UNSW normal HTTP median | UNSW normal HTTP minimum |
|---|---:|---:|---:|
| `sloss` | 0 | 3 | 0 |
| `dloss` | 0 | 5 | 1 |

Every Docker HTTP observation is below the normal UNSW HTTP minimum for `dloss`.

That is an important discrepancy caused by a combination of reference extraction behavior and potentially genuine differences between network environments.

Do not fabricate packet losses to achieve parity.

---

## 8.2 HTTP parsing — Category A

Relevant sections:

- Reassembly: lines 397–471.
- Requests: lines 484–545.
- Chunked responses: lines 547–589.
- Responses: lines 591–690.

The collector handles several useful cases:

- Partial TCP segments.
- Simple retransmissions.
- Pending out-of-order segments.
- HTTP Content-Length.
- Chunked HTTP responses.
- Multiple complete application messages.

Remaining limitations:

| Feature or condition | Problem |
|---|---|
| `trans_depth` | Counts requests rather than actual pipelined transaction depth |
| `response_body_len` | Counts transferred body bytes without content decompression |
| `ct_flw_http_mthd` | Counts GET/POST messages in the current flow |
| HTTP HEAD | Response handling lacks request-method association |
| Chunked requests | No complete request-body framing support |
| Connection-close framing | Body length becomes unavailable |
| HTTP/2 | Unsupported |
| Encrypted HTTP | Application content unavailable |
| TCP sequence wrap | Reassembly uses ordinary integer comparisons |
| Large responses | Buffer limits can truncate parsing |
| Initial out-of-order packet | First observed payload establishes stream position |

The UNSW specification describes `response_body_len` as the actual **uncompressed** content size.

Your collector does not decompress HTTP content encoding.

For your present Nginx example, all 20 responses report 612 bytes, which appears internally consistent.

That does not establish general HTTP extraction parity.

---

## 8.3 FTP features — Category A

The original dictionary describes `is_ftp_login` as binary and `ct_ftp_cmd` as a flow-related count.

Your current implementation tracks:

- Successful USER/PASS authentication.
- Number of recognized FTP commands.

There is an unusual dataset characteristic:

```text
is_ftp_login == ct_ftp_cmd
```

This holds for every record in the larger supplied partition, with some values exceeding one.

That contradicts a strictly binary interpretation of the published feature.

Recommendation: document the discrepancy, verify FTP behavior separately, and consider excluding these features from a locally trained model if FTP is outside your lab requirements.

---

# 9. Collector performance and reliability

## 9.1 Memory usage — Category A

The current design maintains several potentially large collections per active flow:

```python
src_timestamps = []
dst_timestamps = []
src_ttls = []
dst_ttls = []
```

These grow until flow expiration.

TCP application buffers permit up to 1 MiB per direction.

Additionally, the collector performs application payload reassembly for every TCP flow, even when the recognized service is neither HTTP nor FTP.

This can retain unnecessary application data and consume substantial memory.

Other concerns:

- No global maximum number of active flows.
- No maximum active lifetime.
- No global payload-memory budget.
- Response-length lists can grow indefinitely.
- Pending segment queues retain packet payloads.

### Recommendation

Use:

- Online directional timing statistics.
- Bounded per-flow state.
- Protocol-specific payload inspection.
- Global memory limits.
- Explicit overflow and truncation diagnostics.
- Separate controls for active and idle expiration.

Avoid retaining application payloads unless required for an approved feature.

---

## 9.2 Processing overhead

`record_tcp_sequence()` can inspect up to 4,096 stored sequence ranges per relevant packet.

Packet processing also runs under a shared lock.

Other costs include:

- Sorting pending segments.
- Repeated byte conversions.
- Sorting timestamp lists during export.
- Reading the CSV header for every exported flow.
- Opening and closing the CSV for every flow.
- Printing every completed flow.

These are manageable for small lab experiments but could become expensive under increased traffic.

No load test was performed because the audit was read-only.

---

## 9.3 Detection latency

The collector exports only expired or shutdown-flushed flows.

With:

```text
FLOW_TIMEOUT = 30 seconds
CLEANUP_INTERVAL = 5 seconds
```

Most naturally expired connections wait approximately 30–35 seconds after their last packet before export.

I compared the CSV export timestamps to the recorded HTTP flow-end timestamps:

| Measurement | Observed |
|---|---:|
| Minimum export delay | 7.56 s |
| Median export delay | 23.44 s |
| Mean export delay | 22.02 s |
| Maximum export delay | 34.29 s |

Shorter delays are consistent with manual shutdown flushing.

Your current prediction script is also a separate batch operation.

Consequently, the current architecture performs offline or delayed flow classification. End-to-end real-time detection latency has not yet been established.

---

# 10. ML pipeline audit

## 10.1 Exact feature list and order

The saved model expects these 42 features, in this exact order:

```text
 1. dur
 2. proto
 3. service
 4. state
 5. spkts
 6. dpkts
 7. sbytes
 8. dbytes
 9. rate
10. sttl
11. dttl
12. sload
13. dload
14. sloss
15. dloss
16. sinpkt
17. dinpkt
18. sjit
19. djit
20. swin
21. stcpb
22. dtcpb
23. dwin
24. tcprtt
25. synack
26. ackdat
27. smean
28. dmean
29. trans_depth
30. response_body_len
31. ct_srv_src
32. ct_state_ttl
33. ct_dst_ltm
34. ct_src_dport_ltm
35. ct_dst_sport_ltm
36. ct_dst_src_ltm
37. is_ftp_login
38. ct_ftp_cmd
39. ct_flw_http_mthd
40. ct_src_ltm
41. ct_srv_dst
42. is_sm_ips_ports
```

Your prediction script correctly selects these using:

```python
features = list(model.feature_names_in_)
X = df[features]
```

I confirmed:

- Both UNSW partitions have the same feature order after dropping metadata.
- All required features exist in `baseline_test.csv`.
- The saved model expects precisely these 42 inputs.
- Timestamp and endpoint metadata do not enter the model.
- Labels and attack categories do not enter the model.

**No feature-order bug was found.**

---

## 10.2 Data types

Normal training data contains:

| Type | Features |
|---|---:|
| Integer | 28 |
| Floating point | 11 |
| String/categorical | 3 |

The only inferred dtype differences between the training inputs and your baseline CSV are:

| Feature | Training | Docker |
|---|---|---|
| `smean` | int64 | float64 |
| `dmean` | int64 | float64 |

The pipeline accepts these values, so there is no immediate runtime error. Their semantic difference was discussed earlier.

All numerical values in the 20 HTTP observations are finite and present.

The IPv6 multicast observation contains seven missing numerical features:

```text
rate
sload
dload
sinpkt
dinpkt
sjit
djit
```

Both supplied training and evaluation partitions have complete numerical inputs.

Therefore, missing-value imputation is being exercised during live inference in a way that is largely absent from training.

---

## 10.3 Preprocessing consistency — Category B

Training pipeline:

```text
39 numerical features
    → Median imputation

3 categorical features
    → Most-frequent imputation
    → One-hot encoding
```

The saved pipeline contains both preprocessing and classification.

This is good engineering: `predict.py` loads and uses the same fitted preprocessing object.

However, `predict.py` does not execute the additional cleaning logic in `feature_extractor_v2.py`.

That extractor contains:

```python
pd.to_numeric(..., errors="coerce")
```

And:

```python
.replace([np.inf, -np.inf], np.nan)
```

It also normalizes categorical whitespace and case.

None of those checks appear in the active prediction script.

The older extractor additionally fills many unavailable numerical features with missing values and implements the older load calculation.

### Risks

- Invalid numerical strings can cause inference errors.
- Infinite values are not handled explicitly.
- Whitespace or inconsistent case can produce unknown categories.
- Missing fields can be silently imputed with unsuitable values.
- Multiple extractors implement different feature semantics.
- Empty CSV input is not handled robustly.

Recommended solution: one versioned preprocessing and validation contract shared between collector verification, training and inference.

---

## 10.4 Categorical encoding

The saved normal-only Isolation Forest encoder contains:

### Protocol: 7 categories

```text
arp, icmp, igmp, ospf, rtp, tcp, udp
```

### Service: 10 categories

```text
-, dns, ftp, ftp-data, http,
pop3, radius, smtp, snmp, ssh
```

### State: 9 categories

```text
CON, ECO, FIN, INT, PAR,
REQ, RST, URN, no
```

This results in:

```text
39 numeric + 7 protocol + 10 service + 9 state
= 65 transformed features
```

Your Docker HTTP values:

```text
tcp / http / FIN
```

are all known categories.

**Unseen categories did not cause your five HTTP alerts.**

### Unseen-category behavior

The configured encoder uses:

```python
OneHotEncoder(handle_unknown="ignore")
```

An unseen value becomes an all-zero vector for the corresponding categorical group.

I measured unseen categories in the evaluation partition:

| Category | Unseen observations |
|---|---:|
| Protocol | 8,126 |
| Service | 61 |
| State | 5 |

All 8,126 unknown-protocol observations were labeled attacks.

Ignoring unknown categories avoids inference errors, but it does not guarantee that unfamiliar protocols will receive sufficiently anomalous scores.

For a future model, consider explicit unknown-category indicators and evaluate their effect independently.

---

## 10.5 Isolation Forest configuration

I extracted these parameters directly from the saved model.

| Parameter | Actual value |
|---|---|
| `n_estimators` | 300 |
| `max_samples` | 1024 |
| `max_features` | 1.0 |
| `contamination` | `"auto"` |
| `random_state` | 42 |
| `n_jobs` | -1 |
| `bootstrap` | False |
| `warm_start` | False |
| Fitted observations | 56,000 |
| Transformed columns | 65 |
| `offset_` | -0.5 |
| Scikit-learn | 1.9.1 |

### Assessment

- 300 trees are a reasonable starting point.
- A sample size of 1,024 is defensible but has not been tuned.
- Using all available features exposes the model to correlated historical features.
- The random seed supports reproducibility.
- The default threshold has not been calibrated for Docker traffic.

`contamination="auto"` does not mean that the model learned your actual expected false-positive percentage.

It selects the estimator's default offset.

---

## 10.6 Score-sign and label mismatch — Category B

Training script, lines 109–117:

```python
raw_predictions = model.predict(X_test)

predictions = (raw_predictions == -1).astype(int)

anomaly_scores = -model.decision_function(X_test)
```

Prediction script, lines 24–26:

```python
predictions = model.predict(X)
scores = model.decision_function(X)
```

These use opposite conventions.

| Meaning | Training evaluation | Current Docker prediction |
|---|---:|---:|
| Normal label | 0 | 1 |
| Anomaly label | 1 | -1 |
| More anomalous | Higher score | Lower score |
| Default anomaly condition | Score > 0 | Score < 0 |

Scikit-learn computes:

```text
decision_function(X) = score_samples(X) − offset_
```

Your saved offset is `-0.5`.

A consistent anomaly score would be:

```text
anomaly_score = -decision_function(X)
```

Then:

```text
anomaly_score > threshold → anomaly
```

With the existing default threshold of zero.

### Current interpretation

Your printed:

```text
Mean anomaly score: 0.037818
```

is actually the mean decision score.

Under the training convention, it would be:

```text
Mean anomaly score: -0.037818
```

This inconsistency does not create the five current classifications because the code uses `model.predict()` directly.

It can cause incorrect evaluation, thresholding, ranking and dashboard interpretation later.

---

## 10.7 Scaling

Your Isolation Forest does not use `StandardScaler`.

That is appropriate as a baseline.

Isolation Forest uses random feature splits and generally does not require ordinary linear scaling in the way Logistic Regression or distance-based algorithms do.

I do not recommend adding `StandardScaler` simply to resolve these false positives.

Potential future experiments:

- `log1p` transformations for heavy-tailed nonnegative features.
- Removal of poorly reproducible features.
- Removal of redundant historical counts.
- Separate models for significantly different service groups.

Nonlinear transformations change the forest's behavior and require retraining and evaluation.

Your Logistic Regression already includes standard scaling, which is appropriate.

---

# 11. Full feature distribution analysis

I ran the requested in-memory comparison using:

```text
UNSW normal training flows: 56,000
UNSW normal HTTP flows:      5,348
Docker benign HTTP flows:       20
```

The first comparison uses raw captured feature values exactly as they currently enter the model.

## 11.1 All 39 numerical features

Values below are rounded for readability. `Outside 90%` counts Docker observations below the normal training 5th percentile or above its 95th percentile.

| Feature | UNSW min–max | UNSW P5–P95 | UNSW IQR (Q1–Q3) | UNSW median | Docker median | Outside 90% |
|---|---|---|---|---:|---:|---:|
| `dur` | 0–60 | 0.000002–2.388 | 0.00172–0.640 | 0.0386 | 0.00114 | 0 |
| `spkts` | 1–656 | 2–108 | 4–40 | 12 | 6.5 | 0 |
| `dpkts` | 0–1716 | 0–114 | 2–40 | 10 | 6 | 0 |
| `sbytes` | 28–338,720 | 78–18,994 | 424–3,402 | 1,470 | 523 | 0 |
| `dbytes` | 0–2.25M | 0–63,516 | 178–10,168 | 1,112 | 1,249 | 0 |
| `rate` | 0–1M | 0.075–100k | 30.7–3,178 | 1,382 | 10,675 | 0 |
| `sttl` | 0–255 | 0–254 | 31–31 | 31 | 64 | 0 |
| `dttl` | 0–254 | 0–252 | 29–29 | 29 | 64 | 0 |
| `sload` | 0–5.34B | 6.13–45M | 12,353–827k | 431k | 3.75M | 0 |
| `dload` | 0–22.42M | 0–12.73M | 4,791–1.31M | 336k | 8.63M | **7** |
| `sloss` | 0–144 | 0–19 | 0–7 | 3 | 0 | 0 |
| `dloss` | 0–856 | 0–32 | 0–8 | 2 | 0 | 0 |
| `sinpkt` | 0–60,010 | 0.005–7,092 | 0.320–57.48 | 1.431 | 0.000209 | **20** |
| `dinpkt` | 0–56,717 | 0–131.16 | 0.008–33.49 | 0.911 | 0.000230 | 0 |
| `sjit` | 0–1.46M | 0–9,530 | 0.0157–2,293 | 54.42 | 0.000202 | 0 |
| `djit` | 0–289k | 0–7,676 | 0–123.05 | 19.23 | 0.000198 | 0 |
| `swin` | 0–255 | 0–255 | 0–255 | 255 | 64,240 | **20** |
| `stcpb` | 0–4.29B | 0–3.98B | 0–2.74B | 1.18B | 1.80B | 2 |
| `dtcpb` | 0–4.29B | 0–3.97B | 0–2.72B | 1.15B | 1.92B | 3 |
| `dwin` | 0–255 | 0–255 | 0–255 | 255 | 65,160 | **20** |
| `tcprtt` | 0–2.519 | 0–0.189 | 0–0.000761 | 0.000645 | 0.0000887 | 0 |
| `synack` | 0–2.100 | 0–0.1014 | 0–0.000608 | 0.000515 | 0.0000645 | 0 |
| `ackdat` | 0–1.521 | 0–0.0875 | 0–0.000149 | 0.000125 | 0.0000169 | 0 |
| `smean` | 28–1,499 | 46–638 | 59–130 | 73 | 80.55 | 0 |
| `dmean` | 0–1,458 | 0–858 | 53–482 | 89 | 208.17 | 0 |
| `trans_depth` | 0–2 | 0–1 | 0–0 | 0 | 1 | 0 |
| `response_body_len` | 0–1.09M | 0–3,924 | 0–0 | 0 | 612 | 0 |
| `ct_srv_src` | 1–63 | 1–14 | 2–7 | 4 | 10.5 | **6** |
| `ct_state_ttl` | 0–6 | 0–2 | 0–1 | 0 | 0 | 0 |
| `ct_dst_ltm` | 1–46 | 1–9 | 2–4 | 3 | 10.5 | **11** |
| `ct_src_dport_ltm` | 1–46 | 1–6 | 1–2 | 1 | 10.5 | **14** |
| `ct_dst_sport_ltm` | 1–46 | 1–2 | 1–1 | 1 | 1 | 0 |
| `ct_dst_src_ltm` | 1–63 | 1–10 | 1–4 | 2 | 10.5 | **10** |
| `is_ftp_login` | 0–2 | 0–0 | 0–0 | 0 | 0 | 0 |
| `ct_ftp_cmd` | 0–2 | 0–0 | 0–0 | 0 | 0 | 0 |
| `ct_flw_http_mthd` | 0–12 | 0–1 | 0–0 | 0 | 1 | 0 |
| `ct_src_ltm` | 1–47 | 1–10 | 2–5 | 3 | 10.5 | **10** |
| `ct_srv_dst` | 1–62 | 1–14 | 2–7 | 4 | 10.5 | **6** |
| `is_sm_ips_ports` | 0–1 | 0–0 | 0–0 | 0 | 0 | 0 |

### Features outside the absolute global normal training range

Exactly three numerical features exceed the global normal training minimum or maximum:

| Feature | Training maximum | Docker observed range | Outside |
|---|---:|---:|---:|
| `swin` | 255 | 64,240 | 20/20 |
| `dwin` | 255 | 65,160 | 20/20 |
| `dload` | 22,422,730 | 1.60M–28.18M | 1/20 |

No other numerical feature exceeded its complete global normal min/max range.

This illustrates why checking only absolute ranges is insufficient. Historical features remain within their global limits but strongly affect the model's decisions.

### Additional discrete-value differences

Some Docker values are within the numerical range but never occur exactly in the normal training subset, including:

- `spkts = 7`
- `dpkts = 5`
- `dttl = 64`
- `ct_src_dport_ltm = 19`
- Both observed destination byte totals.
- Fractional mean packet sizes.

Exact absence of individual byte values is not inherently suspicious. The TTL, packet count and mean-size patterns deserve closer examination.

---

## 11.2 Comparison against normal HTTP only

This is the more relevant distribution comparison for your experiment.

All 5,348 normal HTTP training observations use:

```text
proto = tcp
service = http
state = FIN
```

They therefore match the categorical combination of your 20 Docker HTTP observations.

| Feature | UNSW HTTP median | Docker median | Outside HTTP P5–P95 | Outside HTTP min–max |
|---|---:|---:|---:|---:|
| `dur` | 1.014 | 0.00114 | 17 | 12 |
| `spkts` | 12 | 6.5 | 20 | 0 |
| `dpkts` | 18 | 6 | 20 | 7 |
| `sbytes` | 1,580 | 523 | 20 | 10 |
| `dbytes` | 10,168 | 1,249 | 0 | 0 |
| `rate` | 28.83 | 10,675 | 15 | 14 |
| `sttl` | 31 | 64 | 20 | 0 |
| `dttl` | 29 | 64 | 0 | 0 |
| `sload` | 11,511 | 3,747,900 | 14 | 14 |
| `dload` | 71,804 | 8,628,200 | 20 | 11 |
| `sloss` | 3 | 0 | 20 | 0 |
| `dloss` | 5 | 0 | 20 | 20 |
| `sinpkt` | 85.26 | 0.000209 | 20 | 20 |
| `dinpkt` | 61.39 | 0.000230 | 20 | 20 |
| `sjit` | 8,769.79 | 0.000202 | 20 | 20 |
| `djit` | 7,674.46 | 0.000198 | 20 | 0 |
| `swin` | 255 | 64,240 | 20 | 20 |
| `dwin` | 255 | 65,160 | 20 | 20 |
| `tcprtt` | 0.000679 | 0.0000887 | 19 | 0 |
| `synack` | 0.000540 | 0.0000645 | 19 | 0 |
| `ackdat` | 0.000138 | 0.0000169 | 19 | 0 |
| `ct_srv_src` | 2 | 10.5 | 15 | 7 |
| `ct_srv_dst` | 2 | 10.5 | 15 | 6 |
| `ct_dst_ltm` | 2 | 10.5 | 13 | 0 |
| `ct_src_dport_ltm` | 1 | 10.5 | 17 | 12 |
| `ct_dst_src_ltm` | 2 | 10.5 | 14 | 0 |
| `ct_src_ltm` | 3 | 10.5 | 7 | 0 |

The complete list of features outside the normal HTTP absolute min/max range is:

```text
dur
dpkts
sbytes
rate
sload
dload
dloss
sinpkt
dinpkt
sjit
swin
dwin
ct_srv_src
ct_src_dport_ltm
ct_srv_dst
```

That is **15 of 39 numerical features**.

### Most important legitimate distribution differences — Category C

#### Duration

```text
Normal UNSW HTTP median: 1.013847 seconds
Docker HTTP median:      0.001138 seconds
```

Docker HTTP transactions are approximately **891 times shorter** by median duration.

#### Advertised TCP windows

```text
UNSW HTTP: 255 / 255
Docker:    64240 / 65160
```

Every normal UNSW HTTP flow has window values of 255.

Your collector reads actual TCP window fields. These are plausible values in a modern Linux networking environment.

There is no justification for clipping them to 255.

#### TTL

```text
UNSW HTTP source TTLs:      31, 62, 254
UNSW HTTP destination TTLs: 29, 252
Docker TTLs:                64, 64
```

The Docker values are consistent with local Linux communication.

TTL and window values may allow the model to identify the original dataset environment instead of learning transferable security behavior.

#### Loss and latency

Docker containers communicating on one host naturally exhibit short RTTs and may show no observed retransmissions.

Those differences will remain after correcting your collector.

---

# 12. Isolation Forest sensitivity experiments

I used your existing saved model without fitting it again.

Each experiment copied the 20 original HTTP observations in memory, substituted a selected feature group, and rescored them.

These are diagnostic counterfactuals. They are not proposed production feature substitutions.

## 12.1 Feature-group sensitivity

| In-memory experiment | Alerts | HTTP FPR |
|---|---:|---:|
| Original observations | 5 | 25% |
| Correct inter-packet units | 5 | 25% |
| Correct jitter units only | 5 | 25% |
| Correct packet-rate formula | 5 | 25% |
| Correct mean packet sizes | 5 | 25% |
| Correct directional load formulas | 4 | 20% |
| All above mathematical corrections | 4 | 20% |
| Substitute UNSW HTTP median windows | 5 | 25% |
| Substitute UNSW HTTP median TTLs | 3 | 15% |
| Substitute UNSW HTTP median losses | 3 | 15% |
| Reuse first-batch six historical counts for second batch | **0** | **0%** |

Important observations:

- The mathematical corrections remove one alert.
- TTL and loss features influence borderline decisions.
- TCP windows are extremely out of distribution but substituting 255 produces no score change for these observations.
- The six historical features have the strongest combined effect.

The window result is consistent with how tree splits behave: values above the largest learned split can follow the same path as a large in-range value.

---

## 12.2 Individual historical-feature sensitivity

I repeated the historical substitution independently for each feature.

| Feature substituted | Remaining alerts | Mean decision score increase |
|---|---:|---:|
| `ct_srv_src` | 4 | 0.001395 |
| `ct_dst_ltm` | 3 | 0.007540 |
| `ct_src_dport_ltm` | 3 | 0.007742 |
| `ct_dst_src_ltm` | 3 | 0.003286 |
| `ct_src_ltm` | 3 | 0.001609 |
| `ct_srv_dst` | 3 | 0.004092 |
| All six together | **0** | **0.029303** |

Within this experiment, the strongest individual average influences are:

1. `ct_src_dport_ltm`
2. `ct_dst_ltm`
3. `ct_srv_dst`
4. `ct_dst_src_ltm`

These results are local to this capture and model. Interactions between features prevent interpreting them as independent causal percentages.

---

## 12.3 Per-flow results

The following table uses the current script's decision-function convention, where a negative score generates an alert.

| HTTP flow | Original | Math corrections | Historical substitution |
|---:|---:|---:|---:|
| 1 | 0.103263 | 0.104331 | 0.103263 |
| 2 | 0.072324 | 0.078989 | 0.072324 |
| 3 | 0.052952 | 0.059268 | 0.052952 |
| 4 | 0.073396 | 0.078066 | 0.073396 |
| 5 | 0.079295 | 0.079552 | 0.079295 |
| 6 | 0.058668 | 0.063584 | 0.058668 |
| 7 | 0.043577 | 0.044541 | 0.043577 |
| 8 | 0.061980 | 0.064874 | 0.061980 |
| 9 | 0.056943 | 0.057272 | 0.056943 |
| 10 | 0.057576 | 0.057847 | 0.057576 |
| 11 | 0.045262 | 0.046211 | 0.095366 |
| 12 | 0.039399 | 0.040697 | 0.091557 |
| 13 | 0.022012 | 0.025365 | 0.074483 |
| **14** | **−0.001958** | 0.000582 | 0.054458 |
| 15 | 0.021853 | 0.022925 | 0.082777 |
| 16 | 0.003409 | 0.004562 | 0.066464 |
| **17** | **−0.018254** | **−0.018254** | 0.040547 |
| **18** | **−0.021851** | **−0.019511** | 0.036467 |
| **19** | **−0.001693** | **−0.001462** | 0.064362 |
| **20** | **−0.029959** | **−0.027583** | 0.037806 |

Flows 14 and 19 are especially close to the decision boundary.

Flow 17 is also the observation whose destination load exceeds the entire normal training range.

### Conclusion

The strongest supported explanation for the five current HTTP alerts is:

> Repeated connections produce a correlated set of historical counts that is unusual for UNSW normal HTTP traffic. Other feature mismatches and environmental differences influence how close each observation is to the decision boundary.

Correcting the collector is necessary, but it will probably leave a significant remaining Docker false-positive problem.

---

# 13. Independent evaluation of both saved models

This is the most important model-level finding.

I evaluated both existing `.joblib` models against the 82,332-row UNSW evaluation partition, without retraining.

## 13.1 Isolation Forest

### Confusion matrix

| Actual / Predicted | Normal | Attack |
|---|---:|---:|
| Normal | 35,620 | 1,380 |
| Attack | 32,481 | 12,851 |

### Metrics

| Metric | Result |
|---|---:|
| Precision | 90.30% |
| Recall | **28.35%** |
| F1-score | 43.15% |
| False-positive rate | 3.73% |
| False-negative rate | **71.65%** |
| ROC-AUC | 0.8044 |
| Average precision | 0.8382 |
| Normal HTTP FPR | 7.87% |

This model already misses more than seven out of ten evaluation attacks.

### Recall by attack category

| Attack category | Evaluation observations | Detected |
|---|---:|---:|
| Analysis | 677 | 1.48% |
| Backdoor | 583 | 3.09% |
| DoS | 4,089 | 4.60% |
| Exploits | 11,132 | 5.83% |
| Fuzzers | 6,062 | 4.98% |
| Generic | 18,871 | 61.78% |
| Reconnaissance | 3,496 | **0.60%** |
| Shellcode | 378 | **0.00%** |
| Worms | 44 | 11.36% |

The aggregate result is supported heavily by the Generic category.

For a container security monitoring project, the low detection rates in several other categories are a substantial limitation.

This is a model suitability and validation issue, even though the implementation itself fits the configured estimator correctly.

---

## 13.2 Logistic Regression

Your existing supervised model uses:

```text
StandardScaler
OneHotEncoder
LogisticRegression
class_weight="balanced"
solver="liblinear"
max_iter=1000
```

It trains on both normal and attack observations.

### Confusion matrix

| Actual / Predicted | Normal | Attack |
|---|---:|---:|
| Normal | 26,600 | 10,400 |
| Attack | 3,145 | 42,187 |

### Metrics

| Metric | Isolation Forest | Logistic Regression |
|---|---:|---:|
| Precision | **90.30%** | 80.22% |
| Recall | 28.35% | **93.06%** |
| F1-score | 43.15% | **86.17%** |
| FPR | **3.73%** | 28.11% |
| ROC-AUC | 0.8044 | **0.9560** |
| Average precision | 0.8382 | **0.9666** |
| UNSW normal HTTP FPR | **7.87%** | 49.59% |
| Docker HTTP FPR, 20 flows | 25% | **0%** |

The Logistic Regression classified all 20 current Docker HTTP observations as normal.

However, its high UNSW false-positive rate makes it unsuitable as an immediate replacement without additional calibration.

Its substantially higher ROC-AUC and average precision justify further investigation because these indicate stronger ranking performance on this evaluation partition.

---

## 13.3 Threshold trade-off experiment

I tested a stricter Isolation Forest anomaly threshold entirely in memory.

Using the consistent convention:

```text
anomaly_score = -decision_function
```

| Threshold | UNSW FPR | UNSW recall | UNSW HTTP false positives |
|---:|---:|---:|---:|
| 0.00 | 3.73% | 28.35% | 316 |
| 0.03 | 1.74% | 24.25% | 199 |

A threshold of 0.03 also eliminates the alerts in your particular 20-flow HTTP baseline, whose maximum anomaly score is approximately 0.029959.

But it reduces an already weak attack recall.

**I do not recommend adopting 0.03 based on this experiment.**

This demonstrates why optimizing only against benign observations can make the security detector less effective.

---

## 13.4 Evaluation partition overlap — Category B

I compared exact 42-feature vectors across the supplied training and evaluation partitions.

| Check | Result |
|---|---:|
| Duplicate feature vectors within larger partition, beyond first occurrence | 74,301 |
| Duplicate feature vectors within evaluation partition | 28,386 |
| Evaluation rows matching a training feature vector exactly | 8,541 |
| Normal evaluation rows matching normal training vectors | 1,193 |
| Duplicate normal training observations, beyond first occurrence | 4,110 |

Approximately 10.37% of evaluation observations have an exact feature-vector match in the larger training partition.

Some identical vectors can represent legitimately repeated events, especially in this dataset. Their presence does not prove that every match is the same underlying connection.

Nevertheless, repeated observations reduce evaluation independence and can make metrics overoptimistic, especially for supervised classifiers.

Recommendation:

- Report overlap explicitly.
- Evaluate both original and overlap-controlled partitions.
- Prefer independent time-based Docker experiments.
- Group related sessions and repeated scenarios before splitting.

---

# 14. Configuration and reproducibility audit

## 14.1 Dataset path mismatch — Category B

Both training scripts specify:

```python
DATA_DIR = ROOT / "dataset" / "realtime"
```

The existing datasets are actually located under:

```text
dataset/realtime/archive/
```

The current scripts would fail to find the CSV files if executed against the inspected directory structure.

The saved models remain usable, but training reproducibility is currently broken.

---

## 14.2 Collector and prediction filename mismatch

| Component | Current path |
|---|---|
| V3 collector | `results/unsw/live_flows_v3_zero_dst_fixed.csv` |
| Prediction input | `results/unsw/baseline_test.csv` |
| Prediction output | `results/unsw/baseline_predictions.csv` |
| V2 extractor input | `results/unsw/live_flows_v2.csv` |
| V2 extractor output | `results/unsw/live_model_features_v2.csv` |

There is no enforced connection between the active collector output and the current inference input.

This creates risks of:

- Evaluating a previous experiment accidentally.
- Mixing collector versions.
- Appending new flows to older CSVs.
- Reporting stale predictions.
- Comparing different feature definitions without knowing it.

The collector currently appends whenever the existing header matches.

A matching header does not guarantee matching units or feature semantics.

---

## 14.3 Missing experiment metadata

I recommend recording the following in a future experiment manifest:

```text
run_id
capture_start
capture_end
collector_version
feature_schema_version
interface
docker_network
monitored_subnets
capture_filter
flow_timeout
model_version
dataset_partition
model_threshold
score_convention
software_versions
ground_truth
```

Also correct the V3 collector's current startup banner, which still reports V2.

---

# 15. Root-cause classification

## A. Collector bugs and extraction mismatches

Confirmed or strongly supported:

1. Incorrect packet-rate numerator.
2. Incorrect directional load formulas.
3. Incorrect inter-packet units.
4. Incorrect jitter units.
5. Unverified jitter algorithm.
6. Floating-point mean packet sizes.
7. Incomplete zero-destination handling.
8. Incorrect bidirectional UDP state.
9. TCP connection state based on insufficient flag conditions.
10. First-packet direction assumption.
11. Connection history computed at creation.
12. Historical features incompatible with the UNSW reference relationships.
13. Hardcoded and incomplete service recognition.
14. Missing traffic-scope filtering.
15. No dedicated tuple-reuse handling.
16. Incomplete application-layer parity.
17. Potential duplicated-packet and offload effects.
18. Unbounded active-flow resources.

## B. Model and pipeline issues

1. Different score conventions during training and inference.
2. Different label conventions.
3. Uncalibrated Isolation Forest threshold.
4. Very low attack recall.
5. Silent categorical unknown handling.
6. Median imputation of structurally absent network features.
7. Inconsistent validation across preprocessing scripts.
8. Incompatible dataset paths.
9. Missing run and model provenance.
10. Duplicate and overlapping reference observations.
11. Evaluation includes protocols outside deployment coverage.
12. No independent labeled Docker evaluation set.

## C. Genuine distribution shift

1. Docker HTTP connections are much shorter.
2. TCP windows differ substantially.
3. TTLs reflect a local Linux environment.
4. Network RTTs are much smaller.
5. Packet loss and retransmission patterns differ.
6. HTTP response sizes and packet counts differ.
7. Repeated legitimate connections share the same endpoints.
8. Several historical features become highly correlated.
9. Local application and service distributions differ from the UNSW environment.

**A perfect implementation of the published features would not automatically eliminate category C.**

---

# 16. Prioritized enhancement plan

## Phase 1 — Establish mathematical correctness

**Priority: P0 — Complete before retraining**

| Rank | Enhancement | Expected benefit |
|---:|---|---|
| 1 | Correct `sload` and `dload` formulas | Removes confirmed distortion |
| 2 | Correct `rate` | Restores dataset-compatible packet rate |
| 3 | Convert directional inter-packet times to ms | Fixes 1,000× unit error |
| 4 | Convert jitter to ms and document algorithm | Improves timing consistency |
| 5 | Correct integer mean sizes | Exact dataset parity |
| 6 | Complete zero-destination semantics | Prevents fabricated reverse-direction behavior |
| 7 | Correct UDP state handling | Fixes widespread protocol mismatch |
| 8 | Standardize prediction labels and anomaly scores | Reliable evaluation |
| 9 | Add strict input validation | Prevents silent preprocessing errors |
| 10 | Correct dataset and experiment paths | Restores reproducibility |

### Acceptance criteria

- Mathematical tests against known UNSW records pass.
- Corrected rate matches at least the observed reference agreement.
- Directional loads reproduce the observed reference formulas.
- All zero-destination invariants pass.
- Training and inference use one documented score convention.
- No missing required fields or unexplained nonfinite values.

---

## Phase 2 — Improve collector reliability

**Priority: P0/P1**

### 2.1 Flow lifecycle

- Infer TCP direction from handshake evidence.
- Mark uncertain mid-flow direction.
- Handle connection termination and tuple reuse.
- Add active-flow timeouts.
- Distinguish TCP and UDP expiration.
- Preserve diagnostics for incomplete captures.

### 2.2 Capture configuration

- Resolve Docker network interfaces dynamically.
- Require explicit experiment output paths.
- Use unique run identifiers.
- Add subnet and address-family controls.
- Prevent accidental append across schema versions.
- Record capture drops and excluded traffic.

### 2.3 Historical features

- Move historical computation to a documented ordering policy.
- Validate last-time ordering.
- Compare historical output against original raw reference records.
- Track failed and completed connections separately where appropriate.
- Retain a reproducible local definition when original behavior cannot be established.

### 2.4 Performance

- Replace unbounded timing and TTL lists with online calculations where possible.
- Avoid application buffering for irrelevant protocols.
- Limit active flows and memory.
- Introduce buffered CSV writing.
- Measure packet-processing throughput and capture loss.

---

## Phase 3 — Automated collector validation

**Priority: P1**

Create deterministic offline tests using known packet traces and synthetic flows.

| Test scenario | Required verification |
|---|---|
| One-way UDP packet | Zero destination semantics |
| Bidirectional UDP | Direction and `CON` state |
| Successful HTTP transaction | Counts, duration, body length and state |
| Unanswered TCP SYN | No fabricated reverse features |
| Complete TCP handshake | Exact `synack`, `ackdat`, `tcprtt` |
| Incomplete handshake | Appropriate state and quality flag |
| Midstream capture | Direction uncertainty |
| TCP retransmission | Correct sequence-overlap accounting |
| Out-of-order TCP segments | Correct reassembly |
| TCP sequence wraparound | Bounded, valid processing |
| Reused five-tuple | Separate sessions |
| HTTP keep-alive | Correct transaction semantics |
| Chunked HTTP response | Correct body boundaries |
| Compressed response | Documented body-size semantics |
| Concurrent long and short flows | Historical ordering |
| 101 consecutive connections | Sliding-window boundary |
| IPv6 multicast | Scope policy and counters |
| Duplicate packet observation | Correct capture diagnostics |
| Zero-duration flow | Finite, documented features |

The original PCAPs or a verified reference extractor are important for establishing exact jitter, service, state, loss and historical-feature parity.

---

# 17. Model enhancement strategy

## 17.1 Preserve the current model as a baseline

Do not overwrite:

```text
isolation_forest.joblib
logistic_regression.joblib
```

Keep both as immutable experimental references.

Evaluate each change independently so improvements can be attributed correctly.

---

## 17.2 Feature ablation before feature pruning

**Priority: P1**

I recommend comparing the following model variants after collector correction.

| Experiment | Feature configuration | Purpose |
|---|---|---|
| M0 | Current 42 features | Existing reference |
| M1 | Corrected collector, current saved model | Isolate collector improvements |
| M2 | Retrained model excluding `stcpb`, `dtcpb` | Test random sequence-number contribution |
| M3 | Exclude TCP windows and TTL-derived features | Test environment dependence |
| M4 | Exclude unverified jitter and loss features | Test extraction compatibility |
| M5 | Reduced historical feature set | Test correlated count sensitivity |
| M6 | No historical features | Measure dependence and recall trade-off |
| M7 | Locally reproducible features with Docker benign fitting | Test environment adaptation |
| M8 | Calibrated supervised classifier | Compare ranking and classification performance |

### Features I would investigate first

| Feature group | Reason |
|---|---|
| `stcpb`, `dtcpb` | Random initial sequence values may have limited transferable security meaning |
| `swin`, `dwin` | Strong environment-specific distribution |
| `sttl`, `dttl`, `ct_state_ttl` | Potential topology and dataset identification |
| `sjit`, `djit` | Significant extraction uncertainty |
| `sloss`, `dloss` | Reference mismatch |
| Six correlated history features | Strong repeated-request influence |
| `is_ftp_login`, `ct_ftp_cmd` | Exact duplication in supplied training partition |

This is a proposed experimental sequence. No feature should be permanently removed solely because removing it improves benign classification.

Historical features may also carry useful information about genuinely abnormal connection behavior.

---

## 17.3 Threshold calibration

**Priority: P1**

Use an independently collected benign Docker validation set.

With the recommended convention:

```text
anomaly_score = -decision_function(X)
```

A starting threshold can be estimated from the benign validation distribution:

```text
Target 1% validation FPR:
threshold = 99th percentile of benign anomaly scores
```

Then evaluate the chosen threshold against separate benign and attack test data.

A stronger selection criterion is:

```text
Maximize recall
subject to:
    validation FPR ≤ target FPR
```

Possible experimental operating points:

| Operating point | Target FPR |
|---|---:|
| High sensitivity | 5% |
| Balanced monitoring | 1% |
| Low alert volume | 0.5% |
| Strict alert budget | 0.1% |

These are candidate targets for evaluation, not guaranteed outcomes.

If none achieves adequate recall at an acceptable FPR, reject that model configuration.

Do not tune against the final test set.

---

## 17.4 Docker-specific training

**Priority: P1/P2**

For Isolation Forest, the most promising long-term approach is to fit on a representative collection of known benign Docker flows extracted with your validated collector.

Compare:

### Model A — UNSW normal only

```text
Training: 56,000 UNSW normal flows
```

Provides a reproducible external reference.

### Model B — Docker normal only

```text
Training: locally collected, verified benign Docker traffic
```

Advantages:

- Consistent extraction.
- Realistic local RTTs and TTLs.
- Realistic application services.
- Realistic repeated requests.
- Matching operating system and protocol behavior.

Risk: limited workload diversity can produce an overly narrow definition of normal.

### Model C — Combined benign training

```text
UNSW normal observations
+
Representative Docker normal observations
```

Control sampling ratios to prevent either environment from overwhelming the other.

Train separate variants and measure generalization.

Isolation Forest has no conventional supervised fine-tuning procedure. A newly fitted model on an updated reference dataset is preferable to treating `warm_start` as a domain-adaptation mechanism.

Keep labeled attacks out of normal-only Isolation Forest fitting. Use them for development validation and independent evaluation.

---

## 17.5 Complementary detector

Your Logistic Regression already demonstrates substantially better ranking performance on UNSW.

I recommend investigating a complementary architecture:

```text
                    Validated flow collector
                              │
                    Shared feature contract
                              │
               ┌──────────────┴──────────────┐
               │                             │
      Docker Isolation Forest       Supervised classifier
      Local behavioral anomaly       Labeled attack patterns
               │                             │
               └──────────────┬──────────────┘
                              │
                  Validated decision policy
                              │
                       Security alerts
```

Candidate supervised models:

- Existing Logistic Regression.
- Random Forest.
- Gradient-boosted decision trees.

Evaluate independently before combining them.

| Combination | Expected trade-off |
|---|---|
| OR | Higher recall, potentially more false positives |
| AND | Lower alert volume, potentially more missed attacks |
| Calibrated score fusion | More flexibility, requires reliable labeled validation |
| Separate alert channels | Better interpretability and easier attribution |

My initial preference is separate alert channels during evaluation. This makes it possible to understand the strengths and weaknesses of each detector before defining a combined decision policy.

---

# 18. Recommended evaluation protocol

## 18.1 Benign traffic collection

Your current 20 HTTP connections cover one very narrow behavior.

A better benign dataset should include:

| Scenario | Purpose |
|---|---|
| Repeated HTTP requests | Endpoint repetition |
| Variable HTTP request intervals | Timing diversity |
| HTTP keep-alive | Multiple transactions per connection |
| Different response sizes | Packet-size and load diversity |
| Concurrent legitimate clients | Connection-history variation |
| DNS queries and responses | UDP behavior |
| Database application activity | Non-HTTP service behavior |
| Normal health checks | Periodic behavior |
| File transfers | Larger flows |
| Long-running connections | Timeout behavior |
| Application startup and shutdown | Transient connections |
| Legitimate failed connections | Failure-state diversity |
| Normal background activity | Operational realism |
| Multiple Docker networks and service instances | Topology variation |

For each experiment, record ground truth and session identity separately from the model features.

---

## 18.2 Attack evaluation traffic

Use approved, isolated, labeled security evaluation datasets or authorized lab replay fixtures representing relevant categories.

Recommended evaluation categories:

| Category | Detection capability being evaluated |
|---|---|
| Reconnaissance | Abnormal connection patterns |
| Availability disruption | Abnormal traffic volume and service pressure |
| Application-layer attacks | Suspicious application behavior |
| Authentication abuse | Abnormal authentication events |
| Unexpected inter-container communication | Network policy violations |
| Suspicious outbound behavior | Unusual destinations and transfer patterns |
| Malformed protocol traffic | Protocol and state anomalies |

Use independent ground-truth logs, approved replay annotations, or lab orchestration records to establish labels. Keep attack evaluation isolated from external systems.

Also distinguish what the network collector can observe from what requires additional host or container telemetry.

Some container security events cannot be reliably identified from these 42 network features alone.

---

## 18.3 Suggested dataset sizes

There is no universal minimum dataset size. These are practical starting targets for your project.

| Dataset | Minimum pilot | Recommended |
|---|---:|---:|
| Docker benign training | 5,000 | 30,000–100,000 |
| Benign threshold calibration | 2,000 | 10,000–30,000 |
| Independent benign testing | 5,000 | 20,000–100,000 |
| Attack testing per category | 200 | 500–2,000 |
| Independent scenarios per category | 10 | 30+ |
| Independent benign capture sessions | 10 | 30+ |

The number of independent scenarios matters as much as the number of rows.

Collecting 100,000 nearly identical requests is insufficient to represent 100,000 independent examples of benign behavior.

### Statistical justification

At a true FPR near 1%, approximate 95% confidence margins under independent sampling are:

| Benign test flows | Approximate margin |
|---:|---:|
| 1,000 | ±0.62 percentage points |
| 5,000 | ±0.28 percentage points |
| 10,000 | ±0.20 percentage points |
| 30,000 | ±0.11 percentage points |

Because historical features create dependence between flows, use session-level confidence intervals or grouped bootstrap estimates where possible.

---

## 18.4 Splitting protocol

Use independent sessions and time periods.

Example:

```text
Benign captures
├── Training sessions:    60%
├── Calibration sessions: 20%
└── Final test sessions:  20%
```

For labeled attack observations, maintain independent development and final evaluation scenarios.

Avoid random row splitting across a single continuous capture. Neighboring observations share historical information and can create leakage.

Historical-window behavior should also be evaluated explicitly:

- Cold-start conditions.
- Fully populated history.
- Continuous mixed workloads.
- Collector restart behavior.
- Background workload changes.

Do not reset history every few requests merely to improve reported false-positive rates.

---

# 19. Metrics to track

## 19.1 Detection quality

| Metric | Purpose |
|---|---|
| Precision | How many generated alerts are correct |
| Recall | How many attacks are detected |
| F1-score | Balance between precision and recall |
| FPR | Fraction of benign flows incorrectly alerted |
| FNR | Fraction of attacks missed |
| Specificity | Fraction of benign flows accepted |
| ROC-AUC | Overall ranking quality |
| PR-AUC / average precision | Ranking quality under class imbalance |
| Recall per attack family | Visibility into blind spots |
| FPR per service | Identifies problematic workloads |
| Alerts per hour | Operational alert burden |
| Scenario-level detection rate | Whether meaningful incidents are detected |
| Time to first alert | Detection responsiveness |

Report average precision separately from trapezoidal PR-AUC if both are calculated, because the numerical conventions differ.

### Precision depends on attack prevalence

Your UNSW evaluation partition contains approximately 55% attacks.

Real deployment prevalence may be much lower.

For example, using the observed Isolation Forest recall of 28.35% and FPR of 3.73%, if only 1% of deployed flows were attacks and those rates transferred unchanged:

```text
Expected precision ≈ 7.1%
```

This illustrates why the reported UNSW precision of 90.30% cannot be assumed to represent Docker deployment precision.

---

## 19.2 Collector and system overhead

Track these independently of classification quality:

| Metric | Measurement |
|---|---|
| Packet ingestion throughput | Packets per second |
| Flow processing throughput | Completed flows per second |
| Packet capture loss | Dropped or missed packet percentage |
| Flow export delay | p50, p95, p99 |
| Inference latency | p50, p95, p99 |
| End-to-end detection latency | First packet or flow end to alert |
| CPU usage | Average and peak |
| Memory usage | RSS and peak RSS |
| Active flows | Average and maximum |
| Buffered application bytes | Current and peak |
| CSV or event queue backlog | Queue depth |
| Invalid feature rate | Rejected observations |
| Missing feature rate | Per-feature percentage |
| Unknown category rate | Per-category percentage |

Measure system overhead with and without application-layer inspection.

---

# 20. Recommended implementation order

| Order | Task | Priority | Requires retraining? |
|---:|---|---|---|
| 1 | Preserve existing baseline and model artifacts | P0 | No |
| 2 | Correct rate, load, mean and timing units | P0 | No |
| 3 | Correct structural zero semantics | P0 | No |
| 4 | Correct UDP and TCP state handling | P0 | No |
| 5 | Standardize prediction labels and scores | P0 | No |
| 6 | Add CLI configuration and experiment isolation | P0 | No |
| 7 | Add deterministic mathematical and flow tests | P0 | No |
| 8 | Improve direction, flow lifecycle and resource limits | P1 | No |
| 9 | Establish validated historical-feature policy | P1 | Possibly |
| 10 | Collect diverse independent Docker baselines | P1 | No |
| 11 | Evaluate existing models on corrected data | P1 | No |
| 12 | Collect independent labeled security evaluation data | P1 | No |
| 13 | Calibrate thresholds and compare operating points | P1 | No |
| 14 | Perform feature-ablation experiments | P2 | Yes |
| 15 | Train Docker-specific and combined benign models | P2 | Yes |
| 16 | Evaluate complementary supervised detection | P2 | Yes, for new variants |
| 17 | Benchmark overhead and detection latency | P2 | No |

---

# Final assessment

Your current project has a useful foundation: a working bidirectional flow collector, application parsing, trained preprocessing pipelines, and two existing classification approaches.

The audit establishes three important conclusions.

### 1. The collector is not yet UNSW-NB15 compatible

There are confirmed mathematical and semantic discrepancies affecting packet rates, loads, inter-packet timing, zero-destination fields, protocol state and historical connections.

### 2. The current Docker false positives are primarily associated with historical connection features

The strongest evidence is the in-memory experiment reducing alerts from **5/20 to 0/20** when changing only six historical counters.

Correcting the verified mathematical discrepancies alone reduced alerts from **5/20 to 4/20**.

### 3. The model needs improvement in both precision and recall

The existing Isolation Forest misses **71.65% of attacks** in its UNSW evaluation partition. Threshold suppression alone is therefore an inadequate solution.

**My recommendation is to start with Phase 1: collector mathematical correctness, zero semantics, inference consistency and reproducible configuration.** Preserve the existing trained models, repeat the controlled experiment, and measure the improvement before making any model changes.

No code has been edited. No datasets or prediction files have been overwritten. No model has been retrained. I will wait for your confirmation before implementing any changes.