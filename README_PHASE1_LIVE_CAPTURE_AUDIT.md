# Phase 1 live capture diagnostic audit

**Status: Completed — read-only analysis.** I inspected both captures, their manifests, their prediction files, the collector source, the UNSW reference dataset, and both saved models using in-memory Python calculations.

No code, models, manifests, or CSV files were modified. No training or live traffic generation was performed.

---

# 1. Executive summary

Your Phase 1 collector is producing mathematically consistent flow statistics. However, the new experiments reveal several important problems with feature semantics, capture completeness, and model generalization.

The most significant finding is that **the Isolation Forest's apparent scan detection performance is heavily dependent on accumulated connection history.**

The Logistic Regression has an even more serious generalization problem: it classified every observation in both captures as normal.

## 1.1 Overall results

| Metric | Phase 1 Baseline | Phase 1 Nmap |
|---|---:|---:|
| Captured packets | 241 | 1,424 |
| Accepted packets | 241 | 1,424 |
| Excluded packets | 0 | 0 |
| Exported flows | 20 | 717 |
| Isolation Forest normal | 18 | 23 |
| Isolation Forest anomalous | 2 | 694 |
| Isolation Forest alert rate | **10.00%** | **96.79%** |
| Logistic Regression normal | 20 | 717 |
| Logistic Regression anomalous | 0 | 0 |
| Logistic Regression alert rate | **0.00%** | **0.00%** |
| Missing feature cells | 0 | 2,091 |
| Zero-duration flows | 0 | 20 |

The Nmap alert rate is a capture-level recall estimate, assuming all 717 observations belong to the labeled scan experiment. Five reverse-only observations require separate consideration when assigning ground truth.

## 1.2 Main findings

| Finding | Severity | Category |
|---|---|---|
| Isolation Forest strongly depends on accumulated history | Critical | Model/generalization |
| Logistic Regression detects none of the Nmap capture | Critical | Model/generalization |
| 697 incomplete handshake records undergo median imputation | High | Collector semantics |
| Five reverse-only RST observations | High | Capture/direction |
| 15 unanswered forward SYN observations | High | Capture completeness |
| Ten HTTP-classified flows lack application activity | High | Service semantics |
| Apparent capture coverage varies between repeated groups | High | Capture reliability |
| TCP windows substantially exceed training values | High | Distribution shift |
| Five fractional source TTL values | Medium | Feature representation |
| Zero-duration and mathematical guards work correctly | Passed | Collector correctness |

---

# 2. Capture and manifest verification

## 2.1 Files inspected

### Baseline

- [Captured flows](results/unsw/phase1_baseline_20261223T163907Z_3692.csv)
- [Manifest](results/unsw/phase1_baseline_20261223T163907Z_3692.csv.manifest.json)
- [Predictions](results/unsw/phase1_baseline_20261223T163907Z_3692_predictions.csv)

### Nmap

- [Captured flows](results/unsw/phase1_nmap_20261223T164754Z_3692.csv)
- [Manifest](results/unsw/phase1_nmap_20261223T164754Z_3692.csv.manifest.json)
- [Predictions](results/unsw/phase1_nmap_20261223T164754Z_3692_predictions.csv)

I verified that both prediction CSVs preserve all original input columns and rows exactly.

I also independently recomputed the Isolation Forest predictions and scores.

| Verification | Baseline | Nmap |
|---|---:|---:|
| Original CSV matches prediction inputs | 100% | 100% |
| Prediction agreement | 100% | 100% |
| Maximum anomaly-score difference | 0.0 | 0.0 |

Your Phase 1 prediction pipeline is behaving consistently.

## 2.2 Manifest comparison

| Configuration | Baseline | Nmap |
|---|---|---|
| Collector version | V3 | V3 |
| Schema version | 3.1 | 3.1 |
| Interface | `br-cde846bb1ba8` | Same |
| Docker network | `vulnlab_labnet` | Same |
| IP family | IPv4 | IPv4 |
| Included CIDR | `172.18.0.0/16` | Same |
| Multicast exclusion | Enabled | Enabled |
| Flow timeout | 30 s | 30 s |
| Cleanup interval | 5 s | 5 s |
| Capture filter | `tcp or udp` | Same |
| Capture duration | 76.99 s | 48.32 s |

Both experiments used matching collector configuration and feature schemas.

The previous IPv6 multicast contamination is absent from these captures.

---

# 3. Why did the collector produce 717 flows?

## 3.1 Complete flow composition

All 717 observations are TCP flows.

There are 117 unique combinations of:

```text
(proto, state, dst_port, spkts, dpkts, service)
```

They reduce to four primary packet patterns.

| Pattern | State | `spkts` | `dpkts` | Flows | Percentage |
|---|---|---:|---:|---:|---:|
| Forward SYN and reverse RST/ACK pattern | RST | 1 | 1 | 687 | 95.82% |
| SYN, SYN-ACK and reset pattern | RST | 2 | 1 | 10 | 1.39% |
| Forward SYN without observed response | REQ | 1 | 0 | 15 | 2.09% |
| Reverse-only RST/ACK | RST | 1 | 0 | 5 | 0.70% |
| **Total** | | | | **717** | **100%** |

These packet sequences are inferred from the aggregated packet counts, flags, timing and endpoints. There is no accompanying PCAP to verify every packet's exact order.

## 3.2 Packet accounting

The flow counters reconcile perfectly with the manifest.

| Flow type | Calculation | Packets |
|---|---|---:|
| Two-packet RST flows | 687 × 2 | 1,374 |
| Three-packet RST flows | 10 × 3 | 30 |
| Single-packet REQ flows | 15 × 1 | 15 |
| Single-packet reverse RST flows | 5 × 1 | 5 |
| **Total** | | **1,424** |

Manifest:

```json
{
  "packets": 1424,
  "accepted": 1424,
  "excluded": 0,
  "flows": 717
}
```

Additional CSV totals:

```text
spkts:       727
dpkts:       697
SYN flags:   722
RST flags:   702
ACK flags:   702
FIN flags:     0
```

Therefore:

```text
727 + 697 = 1424 packets
```

**Every packet accepted by the collector is accounted for in the exported CSV.**

This verifies internal accounting. It does not establish that Scapy received every packet generated by the workload.

---

## 3.3 Repeated connection groups

I found ten distinct forward source-port groups originating from `172.18.0.3`.

| Group | Forward flows | Distinct destination ports | IF alerts |
|---:|---:|---:|---:|
| 1 | 68 | 68 | 50 |
| 2 | 72 | 72 | 72 |
| 3 | 72 | 72 | 72 |
| 4 | 71 | 71 | 71 |
| 5 | 71 | 71 | 71 |
| 6 | 75 | 75 | 75 |
| 7 | 71 | 71 | 71 |
| 8 | 70 | 70 | 70 |
| 9 | 70 | 70 | 70 |
| 10 | 72 | 72 | 72 |
| **Total** | **712** | | **694** |

Adding the five reverse-only observations:

```text
712 forward flows + 5 reverse-only flows = 717
```

Across all ten groups, every destination port between 1 and 100 appears at least once.

However, individual groups contain only 68–75 distinct destination ports.

If your intended workload was ten complete repetitions covering all 100 ports, there are fewer observed forward connections than expected. The supplied files alone cannot establish whether that discrepancy originated in traffic generation, capture loss, or another observation issue.

### Important Phase 2 requirement

The manifest should distinguish:

- Packets delivered to the Python callback.
- Packets rejected by software filters.
- Kernel or capture socket drops.
- Packet decoding failures.
- Exported flow records.
- Independently expected workload transactions.

Currently, `excluded = 0` means no callback-delivered observations were excluded. It does not prove zero capture loss.

---

## 3.4 Detailed service breakdown

| Protocol | State | Destination port | `spkts` | `dpkts` | Service | Flows |
|---|---|---|---:|---:|---|---:|
| TCP | RST | Various | 1 | 1 | `-` | 639 |
| TCP | RST | 20 | 1 | 1 | ftp-data | 8 |
| TCP | RST | 21 | 1 | 1 | ftp | 10 |
| TCP | RST | 22 | 1 | 1 | ssh | 10 |
| TCP | RST | 25 | 1 | 1 | smtp | 10 |
| TCP | RST | 53 | 1 | 1 | dns | 10 |
| TCP | RST | 80 | 2 | 1 | http | 10 |
| TCP | REQ | Various | 1 | 0 | `-` | 15 |
| TCP | RST | Reverse endpoints | 1 | 0 | `-` | 5 |
| **Total** | | | | | | **717** |

### Full destination-port count breakdown

The following compact table accounts for all remaining 117 grouped combinations, including the service-specific rows above.

For the 639 records with:

```text
tcp / RST / spkts=1 / dpkts=1 / service="-"
```

| Flows per port | Destination ports |
|---:|---|
| 3 | 50 |
| 4 | 28, 35, 38, 42, 55 |
| 5 | 5, 7, 8, 26, 30, 34, 40, 45, 47, 54, 71, 82, 85, 99 |
| 6 | 2, 9, 27, 36, 43, 44, 48, 56, 58, 63, 68, 69, 70, 81, 95 |
| 7 | 3, 6, 10, 13, 14, 15, 17, 18, 24, 32, 33, 49, 52, 57, 59, 62, 64, 72, 73, 74, 75, 76, 77, 79, 83, 84, 86, 87, 90, 96, 97, 100 |
| 8 | 1, 11, 12, 19, 37, 41, 46, 51, 60, 78, 88, 89, 93, 94, 98 |
| 9 | 4, 16, 31, 39, 65, 66, 67, 92 |
| 10 | 23, 29, 61, 91 |

For the 15 records with:

```text
tcp / REQ / spkts=1 / dpkts=0 / service="-"
```

| Flows per port | Destination ports |
|---:|---|
| 1 | 8, 13, 30, 34, 36, 45, 46, 78, 88, 90, 97 |
| 2 | 2, 99 |

The remaining five single-packet RST observations have reversed endpoints and are investigated below.

---

# 4. Missing TCP handshake timings

## 4.1 Exact missing-value counts

| Feature | Missing rows | Percentage |
|---|---:|---:|
| `tcprtt` | 697 | 97.21% |
| `synack` | 687 | 95.82% |
| `ackdat` | 697 | 97.21% |
| `response_body_len` | 10 | 1.39% |
| **Total missing cells** | **2,091** | |

No other features contain missing values.

The baseline contains no missing values.

## 4.2 Why exactly 697 and 687?

The missing-value pattern matches the packet structure perfectly.

| Flow category | Count | `tcprtt` | `synack` | `ackdat` |
|---|---:|---|---|---|
| Two-packet RST | 687 | NaN | NaN | NaN |
| Three-packet RST | 10 | NaN | Observed | NaN |
| One-way REQ | 15 | 0 | 0 | 0 |
| Reverse-only RST | 5 | 0 | 0 | 0 |

I verified the following relationships across all 717 rows:

```text
tcprtt is NaN ⇔ dpkts == 1
ackdat is NaN ⇔ dpkts == 1
synack is NaN ⇔ spkts == 1 and dpkts == 1
```

All three checks returned true for this capture.

### The 687 two-packet RST flows

Their common characteristics are:

```text
spkts       = 1
dpkts       = 1
sbytes      = 58
dbytes      = 54
syn_packets = 1
ack_packets = 1
rst_packets = 1
fin_packets = 0
state       = RST
```

These are consistent with a connection attempt receiving a reset response.

A reset carrying the ACK flag does not represent a successful TCP handshake.

Your validated handshake logic correctly avoids treating it as one.

The issue is how unavailable handshake features are exported afterward.

---

## 4.3 Collector source responsible

File: [flow_collector_v3.py](realtime/unsw/flow_collector_v3.py#L1106)

At approximately lines 1106–1127:

```python
synack = None
ackdat = None
tcprtt = None
```

The collector calculates `synack` only when:

```python
flow["first_syn"] is not None
and flow["synack_time"] is not None
```

It calculates `ackdat` only when:

```python
flow["synack_time"] is not None
and flow["final_ack_time"] is not None
```

Finally:

```python
if synack is not None and ackdat is not None:
    tcprtt = synack + ackdat
```

The Phase 1 structural-zero correction at approximately line 1251 applies only when:

```python
if not flow["dpkts"]:
```

The 697 incomplete bidirectional TCP flows have destination packets, so they bypass that correction.

Consequently:

```text
No completed handshake
       ↓
Timing variables remain None
       ↓
Empty CSV cells
       ↓
Pandas NaN
       ↓
Model median imputation
```

This is a reproducible collector semantics gap.

---

# 5. What does UNSW actually store?

This investigation produced an important correction to a potential assumption about the reference dataset.

I inspected the complete:

```text
dataset/realtime/archive/UNSW_NB15_testing-set.csv
```

containing 175,341 observations.

## 5.1 TCP state distribution

| TCP state | Records |
|---|---:|
| FIN | 77,825 |
| CON | 1,182 |
| REQ | 856 |
| RST | 83 |
| INT | 0 |

## 5.2 TCP handshake values by state

| State | All three zero | All three positive | Partial positive | Total |
|---|---:|---:|---:|---:|
| FIN | 48 | 77,777 | 0 | 77,825 |
| CON | 1 | 1,181 | 0 | 1,182 |
| REQ | **856** | 0 | 0 | 856 |
| RST | **0** | **82** | 1 | 83 |
| INT | — | — | — | 0 |

### REQ

All 856 TCP `REQ` observations contain:

```text
dpkts  = 0
tcprtt = 0.0
synack = 0.0
ackdat = 0.0
```

Your Phase 1 treatment of unanswered SYN flows is fully supported by this dataset.

### RST

The result is different from what we might initially expect.

For all 83 TCP RST observations:

- `tcprtt` is positive.
- `synack` is positive.
- 82 records have positive `ackdat`.
- One record has zero `ackdat`.

The exceptional record is:

```text
id      = 37738
state   = RST
spkts   = 8
dpkts   = 6
tcprtt  = 0.054621
synack  = 0.054621
ackdat  = 0.0
```

These UNSW RST flows generally represent more developed TCP transactions terminating with a reset.

### INT

There are no TCP `INT` records in this particular partition, so it cannot establish that state's TCP handshake convention.

### Most important reference limitation

I explicitly searched for:

```text
proto == "tcp" and dpkts == 1
```

Result:

```text
0 records
```

Your Nmap capture contains **697 such observations**.

The training partition therefore provides no directly matching TCP examples for approximately 97% of your Nmap capture.

This is a major distribution-shift finding.

## 5.3 Recommended Phase 2 handshake semantics

Use observed handshake evidence, independently of the final TCP state.

| Observed condition | `synack` | `ackdat` | `tcprtt` |
|---|---:|---:|---:|
| Unanswered SYN | 0 | 0 | 0 |
| Confirmed SYN followed by reset | 0 | 0 | 0 |
| SYN-ACK observed, reset before completion | Measured | 0 | 0* |
| Complete handshake followed by reset | Measured | Measured | Sum |
| Complete handshake followed by FIN | Measured | Measured | Sum |
| Ambiguous midstream capture | Missing | Missing | Missing |

\* Using zero for an incomplete setup RTT would be a proposed local convention. The supplied UNSW partition does not establish exact parity for this case. Preserve the measured partial timing and a diagnostic handshake status.

Suggested diagnostic field outside the model's 42 inputs:

```text
handshake_status
```

Possible values:

```text
complete
unanswered
reset_before_synack
reset_after_synack
midstream
unknown
```

Do not globally zero handshake timings based solely on `state == "RST"`.

---

# 6. The exact ten missing HTTP response lengths

The ten missing `response_body_len` records are precisely the same ten observations with measured `synack` and missing `ackdat` and `tcprtt`.

All row numbers below are one-based CSV data positions, excluding the header.

| Row | Destination port | State | `spkts` | `dpkts` | `synack` µs | `trans_depth` | IF score |
|---:|---:|---|---:|---:|---:|---:|---:|
| 2 | 80 | RST | 2 | 1 | 19.073 | 0 | −0.053542 |
| 70 | 80 | RST | 2 | 1 | 64.850 | 0 | 0.028011 |
| 148 | 80 | RST | 2 | 1 | 16.212 | 0 | 0.049341 |
| 220 | 80 | RST | 2 | 1 | 15.497 | 0 | 0.046150 |
| 293 | 80 | RST | 2 | 1 | 15.259 | 0 | 0.045182 |
| 361 | 80 | RST | 2 | 1 | 15.736 | 0 | 0.047811 |
| 439 | 80 | RST | 2 | 1 | 58.174 | 0 | 0.047698 |
| 505 | 80 | RST | 2 | 1 | 70.572 | 0 | 0.031661 |
| 577 | 80 | RST | 2 | 1 | 17.166 | 0 | 0.038199 |
| 650 | 80 | RST | 2 | 1 | 15.259 | 0 | 0.049339 |

Every one of these observations has:

```text
service              = http
sbytes               = 112
dbytes               = 58
syn_packets          = 2
ack_packets          = 1
rst_packets          = 1
trans_depth          = 0
ct_flw_http_mthd     = 0
response_body_len    = NaN
```

There is no recorded HTTP transaction.

## 6.1 Why did the collector emit `None`?

### Step 1 — Port-based classification

[Collector line 103](realtime/unsw/flow_collector_v3.py#L103):

```python
80: "http"
```

Any corresponding TCP transaction using this port is assigned `http` before application-layer evidence is available.

### Step 2 — No application response is parsed

The HTTP response list starts empty:

```python
"http_response_body_lengths": []
```

Application parsing requires reassembled TCP data.

These observations have no evidence of an actual HTTP request or response.

### Step 3 — Export falls back to `None`

[Collector lines 1209–1219](realtime/unsw/flow_collector_v3.py#L1209):

```python
"response_body_len": (
    sum(flow["http_response_body_lengths"])
    if (
        service == "http"
        and flow["http_response_body_lengths"]
        and all(
            value is not None
            for value in flow["http_response_body_lengths"]
        )
    )
    else (None if service == "http" and flow["dpkts"] else 0)
)
```

The relevant expression becomes:

```text
service == "http" → True
dpkts == 1        → True
body lengths      → Empty

Result            → None
```

That explains all ten missing response lengths.

## 6.2 UNSW reference evidence

There are only three TCP HTTP RST observations in the larger UNSW partition.

| `spkts` | `dpkts` | `trans_depth` | `response_body_len` |
|---:|---:|---:|---:|
| 6 | 2 | 1 | 0 |
| 16 | 6 | 1 | 0 |
| 6 | 2 | 1 | 162 |

All three have recorded application transactions.

The dataset provides no directly comparable example of an HTTP-labeled pre-application reset with one destination packet.

## 6.3 Phase 2 recommendation

Distinguish these cases:

| Condition | Proposed response body value |
|---|---:|
| No HTTP transaction occurred | 0 |
| HTTP response explicitly has no body | 0 |
| Complete parsed body | Actual length |
| HTTP transaction observed but body incomplete | Missing |
| Unsupported HTTP framing or parser failure | Missing |

Add diagnostic evidence such as:

```text
application_payload_seen
http_request_seen
http_response_seen
http_parse_status
```

This allows the collector to distinguish structural absence from incomplete observation.

---

# 7. Other collector anomalies

## 7.1 Zero-duration flows

There are exactly 20 zero-duration records in the Nmap capture.

| Type | Count |
|---|---:|
| One-way REQ | 15 |
| Reverse-only RST | 5 |
| **Total** | **20** |

Every one contains exactly one packet.

For these records:

```text
dur   = 0
rate  = 0
sload = 0
dload = 0
```

This is correct under the implemented Phase 1 guard policy.

No division-by-zero or infinite-value problem remains here.

---

## 7.2 Reverse-only RST observations

Five observations have:

```text
src_ip = 172.18.0.2
dst_ip = 172.18.0.3
```

The opposite orientation from the forward workload.

| Row | Source port | Destination port | State | `spkts` | `dpkts` |
|---:|---:|---:|---|---:|---:|
| 69 | 33 | 63362 | RST | 1 | 0 |
| 141 | 67 | 46537 | RST | 1 | 0 |
| 142 | 16 | 46537 | RST | 1 | 0 |
| 287 | 38 | 53165 | RST | 1 | 0 |
| 575 | 19 | 54976 | RST | 1 | 0 |

All five have:

```text
syn_packets = 0
ack_packets = 1
rst_packets = 1
sttl        = 64
```

I searched the complete capture for matching opposite-direction endpoint tuples.

**None of the five has a matching forward observation.**

The most plausible explanation is that the collector observed a response packet without observing its corresponding initiating packet.

Other possibilities include capture boundaries and packet delivery or decoding issues.

Because the collector determines direction from the first observed packet, it creates a new reverse-oriented flow.

### Phase 2 impact

Direction inference should become evidence-based, and these records should receive a quality flag indicating that they appear to be orphan responses.

Avoid treating them as confidently established independent connections.

---

## 7.3 Negative, infinite and duplicated values

| Check | Baseline | Nmap |
|---|---:|---:|
| Negative numerical input features | 0 | 0 |
| Infinite numerical values | 0 | 0 |
| Duplicate exported five-tuples | 0 | 0 |
| Unexpected TCP `INT` states | 0 | 0 |
| Unexplained missing features | 0 | 0 |
| Fractional source TTLs | 0 | 5 |

Negative anomaly scores are expected for normal classifications and were excluded from the negative-input-feature check.

### Fractional TTL values

Several three-packet connections contain values such as:

```text
59.5
61.5
53.5
55.5
51.5
```

The current collector calculates the arithmetic mean of all directional TTL observations.

UNSW specifies integer TTL fields.

A fractional mean can occur when observed packets within a direction have different TTL values.

Phase 2 should preserve TTL variation as diagnostic information and investigate an appropriate integer representative value against a reference extractor.

Simply rounding the observed mean would hide potentially meaningful variation.

---

## 7.4 Rate and load analysis

| Feature | Baseline median | Baseline maximum | Nmap median | Nmap maximum |
|---|---:|---:|---:|---:|
| `dur` (s) | 0.001942 | 0.045862 | 0.00000548 | 0.001850 |
| `rate` (packets/s) | 5,678 | 22,440 | 182,361 | 209,715 |
| `sload` (bits/s) | 1,689,066 | 7,784,759 | 0 | 20,878,313 |
| `dload` (bits/s) | 4,299,065 | 15,684,851 | 0 | 0 |

I independently recalculated all three features from the original CSV columns.

| Formula | Baseline agreement | Nmap agreement |
|---|---:|---:|
| `rate` | 20/20 | 717/717 |
| `sload` | 20/20 | 717/717 |
| `dload` | 20/20 | 717/717 |

**The Phase 1 formulas are working correctly on both new captures.**

### Why does Nmap have high rates?

The two-packet transactions have extremely short observed durations.

A two-packet flow lasting approximately five microseconds produces:

```text
rate = (2 - 1) / 0.000005
     = 200,000 packets/second
```

This is an instantaneous flow-derived rate. It does not mean the experiment continuously generated 200,000 packets per second.

The rate feature becomes sensitive to timestamp resolution for very short transactions.

### Why is `dload` always zero?

Every Nmap flow has either zero or one destination packet.

For one destination packet:

```text
dload = 8 × (dbytes - dbytes // 1) / dur
      = 0
```

The zero-destination case also explicitly returns zero.

Therefore, all 717 zero `dload` values are consistent with the verified UNSW-compatible formula.

### Comparison with normal UNSW TCP traffic

| Feature | Normal TCP P95 | Normal TCP P99 | Normal TCP maximum |
|---|---:|---:|---:|
| `rate` | 7,504 | 111,111 | 1,000,000 |
| `sload` | 5,519,514 | 40,000,000 | 360,000,000 |
| `dload` | 14,191,065 | 16,424,433 | 22,422,730 |

626 Nmap observations exceed the normal TCP 99th percentile for packet rate.

The observed values are unusual but remain within the complete training ranges.

---

# 8. Isolation Forest detection behavior

## 8.1 The 23 normal Nmap observations

I verified that CSV row order matches chronological flow-start order for these captures.

The following are all 23 observations classified as normal.

| Row | `dst_port` | State | `ct_dst_ltm` | `ct_src_ltm` | `ct_dst_src_ltm` | Anomaly score |
|---:|---:|---|---:|---:|---:|---:|
| 1 | 25 | RST | 1 | 1 | 1 | −0.045729 |
| 2 | 80 | RST | 2 | 2 | 2 | −0.053542 |
| 3 | 22 | RST | 3 | 3 | 3 | −0.040210 |
| 4 | 23 | RST | 4 | 4 | 4 | −0.055028 |
| 5 | 53 | RST | 5 | 5 | 5 | −0.035691 |
| 6 | 21 | RST | 6 | 6 | 6 | −0.009927 |
| 7 | 58 | RST | 7 | 7 | 7 | −0.050311 |
| 8 | 12 | RST | 8 | 8 | 8 | −0.046719 |
| 9 | 49 | RST | 9 | 9 | 9 | −0.043632 |
| 10 | 65 | RST | 10 | 10 | 10 | −0.040333 |
| 11 | 98 | RST | 11 | 11 | 11 | −0.037509 |
| 12 | 66 | RST | 12 | 12 | 12 | −0.031845 |
| 13 | 34 | RST | 13 | 13 | 13 | −0.025929 |
| 14 | 59 | RST | 14 | 14 | 14 | −0.021297 |
| 15 | 43 | RST | 15 | 15 | 15 | −0.014178 |
| 16 | 92 | RST | 16 | 16 | 16 | −0.007976 |
| 17 | 4 | RST | 17 | 17 | 17 | −0.006007 |
| 18 | 2 | RST | 18 | 18 | 18 | −0.001969 |
| 69 | 63362 | RST | 1 | 1 | 1 | −0.071600 |
| 141 | 46537 | RST | 2 | 2 | 2 | −0.075780 |
| 142 | 46537 | RST | 3 | 3 | 3 | −0.074704 |
| 287 | 53165 | RST | 1 | 1 | 1 | −0.071600 |
| 575 | 54976 | RST | 1 | 1 | 1 | −0.071600 |

### Interpretation

The model missed the initial 18 forward observations.

The remaining five normal classifications are exactly the five reverse-only RST observations investigated earlier.

Consequently:

| Population | Detected | Total | Detection rate |
|---|---:|---:|---:|
| All observations | 694 | 717 | 96.79% |
| Forward observations | 694 | 712 | 97.47% |
| Reverse-only observations | 0 | 5 | 0.00% |

The high aggregate detection rate hides weak cold-start detection.

---

## 8.2 Historical feature dependence

The historical counters are highly correlated in this capture.

I verified:

```text
ct_dst_ltm == ct_src_ltm == ct_dst_src_ltm
```

for every one of the 717 observations.

Their most common combinations are:

| `ct_dst_ltm` | `ct_src_ltm` | `ct_dst_src_ltm` | Observations |
|---:|---:|---:|---:|
| 100 | 100 | 100 | 276 |
| 99 | 99 | 99 | 240 |
| 98 | 98 | 98 | 73 |
| 97 | 97 | 97 | 27 |

These four combinations alone account for 616 observations, approximately 85.91% of the capture.

The model repeatedly encounters three redundant indicators of connection concentration.

## 8.3 Comparison with the benign baseline

The baseline contains 20 successful HTTP connections.

Two are classified as anomalous:

| Baseline row | State | `ct_dst_ltm` | `ct_src_ltm` | `ct_dst_src_ltm` | Score |
|---:|---|---:|---:|---:|---:|
| 19 | FIN | 19 | 19 | 19 | 0.012010 |
| 20 | FIN | 20 | 20 | 20 | 0.016300 |

This confirms that accumulated connection history also influences legitimate repeated HTTP traffic.

The same broad behavioral signal contributes both to successful detection and to false positives.

## 8.4 What this means for your security project

The model has learned a strong association between connection concentration and abnormality.

That is a potentially useful security signal. Its current representation makes it difficult to distinguish:

- Repeated legitimate requests to one application.
- Automated health checks.
- Frequent database transactions.
- Broad connection attempts across services.
- Other unusual connection behavior.

The Phase 2 objective should be to improve that distinction using validated, independently measured behavioral features.

Do not introduce a fixed historical-counter cutoff based on these two experiments.

---

# 9. Anomaly-score separation

Your current convention is:

```text
anomaly_score = -model.decision_function(X)
```

Positive values generate alerts at the unchanged threshold of `0.0`.

## 9.1 Original captured features

| Distribution | Baseline HTTP | Nmap |
|---|---:|---:|
| Minimum | −0.109923 | −0.075780 |
| P10 | −0.084418 | 0.058275 |
| Median | −0.038581 | 0.104554 |
| P90 | −0.003102 | 0.110253 |
| Maximum | 0.016300 | 0.111983 |

The difference in median anomaly scores is approximately:

```text
0.104554 - (-0.038581) = 0.143135
```

### Observed discrimination

Using capture membership as the binary label:

```text
ROC-AUC = 0.984519
```

This is strong separation on these two specific captures.

However, it cannot establish reliable generalization because the benign sample contains only 20 nearly identical HTTP flows, and most Nmap observations share a highly saturated historical context.

---

# 10. Missing-value zero-fill experiment

I created temporary in-memory copies of both feature matrices.

I replaced missing values only in:

```text
tcprtt
synack
ackdat
response_body_len
```

Existing measured timings were preserved.

No CSV was saved and no model was modified.

## 10.1 Actual Isolation Forest imputation medians

| Feature | Saved pipeline median |
|---|---:|
| `tcprtt` | 0.000645 |
| `synack` | 0.000515 |
| `ackdat` | 0.000125 |
| `response_body_len` | 0 |

The original pipeline therefore presents many incomplete connections to the detector using typical successful TCP handshake timings.

## 10.2 Results

| Experiment | Baseline alerts | Nmap alerts | Baseline FPR | Nmap detection |
|---|---:|---:|---:|---:|
| Original median imputation | 2/20 | 694/717 | 10.00% | 96.79% |
| Handshake missing values → zero | 2/20 | 694/717 | 10.00% | 96.79% |
| Response length missing values → zero | 2/20 | 694/717 | 10.00% | 96.79% |
| All four fields → zero | 2/20 | 694/717 | 10.00% | 96.79% |

### Nmap score comparison

| Quantile | Original | Zero-filled |
|---|---:|---:|
| Minimum | −0.075780 | −0.075780 |
| P10 | 0.058275 | 0.058534 |
| Median | 0.104554 | 0.104553 |
| P90 | 0.110253 | 0.110145 |
| Maximum | 0.111983 | 0.111874 |

Additional results:

```text
Rows with numerical score changes: 490
Normal → anomaly changes:           0
Anomaly → normal changes:           0
Median score change:               -0.000106864
```

### Conclusion

The missing handshake timings are a real semantic problem, but they are not responsible for the observed classification errors in this capture.

Correcting these fields remains worthwhile for:

- Feature consistency.
- Explainability.
- Future model training.
- Avoiding fabricated handshake statistics.
- Ensuring future models receive meaningful values.

The ten missing HTTP response lengths have no effect on the current Isolation Forest because their saved imputation median is already zero.

---

# 11. Logistic Regression side-by-side evaluation

I loaded:

```text
ml/unsw_nb15/models/logistic_regression.joblib
```

The saved classifier classes are:

```text
[0, 1]
```

I used the fitted preprocessing pipeline and:

```python
model.predict(X)
model.predict_proba(X)[:, 1]
```

No fitting or threshold adjustment was performed.

## 11.1 Classification results

| Capture | Normal | Attack | Alert rate |
|---|---:|---:|---:|
| Baseline original | 20 | 0 | 0.00% |
| Baseline zero-filled | 20 | 0 | 0.00% |
| Nmap original | 717 | 0 | 0.00% |
| Nmap zero-filled | 717 | 0 | 0.00% |

Therefore:

```text
Benign FPR:  0.00%
Nmap recall: 0.00%
```

Its apparent perfect benign performance is misleading because it produces no positive classifications at all.

## 11.2 Attack probability distributions

| Quantile | Baseline original | Baseline zero-filled | Nmap original | Nmap zero-filled |
|---|---:|---:|---:|---:|
| Minimum | 0 | 0 | 0 | 0 |
| P10 | 0 | 0 | 1.0463e−18 | 1.0463e−18 |
| Median | 0 | 0 | 1.7813e−18 | 1.7813e−18 |
| P90 | 0 | 0 | 4.5331e−14 | 4.5331e−14 |
| Maximum | 0 | 0 | 0.126464 | 0.126464 |

The probabilities are numerically saturated toward zero.

The baseline zeros result from extremely negative decision values and floating-point probability saturation.

## 11.3 Why zero-filling changes nothing

The Logistic Regression pipeline was trained on the mixed normal and attack training partition.

Its saved imputation medians are:

| Feature | Logistic Regression median |
|---|---:|
| `tcprtt` | 0 |
| `synack` | 0 |
| `ackdat` | 0 |
| `response_body_len` | 0 |

Consequently, explicit zero replacement creates exactly the same model inputs.

## 11.4 Why is Logistic Regression failing so badly?

I inspected the saved scaler, transformed features and regression coefficients.

The most important problem is severe extrapolation beyond the training feature distributions.

### TCP windows

| Feature | UNSW training maximum | Docker baseline | Docker Nmap observed range |
|---|---:|---:|---:|
| `swin` | 255 | 64,240 | 0–1,024 |
| `dwin` | 255 | 65,160 | 0–64,240 |

The saved Logistic Regression uses standardization.

For the baseline, the TCP windows transform to values hundreds of training standard deviations from their fitted means.

### Actual baseline contribution to the regression decision

Logistic Regression uses:

```text
decision = intercept + sum(coefficient × transformed_feature)
```

The average contributions include:

| Feature | Mean contribution |
|---|---:|
| `swin` | −1,970.34 |
| `dwin` | −1,882.70 |
| `dload` | −32.73 |
| `proto_tcp` | −6.78 |
| `ct_state_ttl` | −2.29 |

The model intercept is approximately:

```text
+0.9505
```

The TCP window contributions overwhelm the remaining features.

### Actual decision-function distributions

| Capture | Minimum | Median | Maximum |
|---|---:|---:|---:|
| Baseline | −3,961.66 | −3,886.08 | −3,858.68 |
| Nmap | −1,886.65 | −40.87 | −1.93 |

Every decision is negative.

This is strong evidence of severe model-domain incompatibility.

### Recommendation

Do not deploy the current Logistic Regression as a complementary detector yet.

Also avoid:

- Clipping TCP windows to 255.
- Artificially replacing actual windows with training medians.
- Arbitrarily changing the classification threshold.
- Assuming that standardization solves out-of-distribution inference.

The supervised model needs feature compatibility evaluation and independent Docker validation before integration.

---

# 12. Top ten separating features

I compared all 42 model inputs between the 20 baseline observations and 717 Nmap observations.

For numerical features, I used direction-independent univariate ROC-AUC:

```text
separation = max(AUC, 1 - AUC)
```

Interpretation:

- `0.5`: no rank separation.
- `1.0`: perfect rank separation on these captures.

I used the Isolation Forest's fitted imputation medians for missing numerical inputs.

Several features tie at perfect separation. The following ten are ranked within that tie by interpretability and relevance.

| Rank | Feature | Baseline median | Nmap median | Separation |
|---:|---|---:|---:|---:|
| 1 | `spkts` | 6 | 1 | 1.0000 |
| 2 | `dpkts` | 6 | 1 | 1.0000 |
| 3 | `sbytes` | 490 | 58 | 1.0000 |
| 4 | `dbytes` | 1,249 | 54 | 1.0000 |
| 5 | `smean` | 82 | 58 | 1.0000 |
| 6 | `dmean` | 208 | 54 | 1.0000 |
| 7 | `dload` | 4,299,065 | 0 | 1.0000 |
| 8 | `dinpkt` | 0.382209 | 0 | 1.0000 |
| 9 | `sjit` | 0.408292 | 0 | 1.0000 |
| 10 | `djit` | 0.394285 | 0 | 1.0000 |

Additional numerical features achieving perfect separation:

| Feature | Baseline median | Nmap median |
|---|---:|---:|
| `swin` | 64,240 | 1,024 |
| `dwin` | 65,160 | 0 |
| `trans_depth` | 1 | 0 |
| `response_body_len` | 612 | 0 |
| `ct_flw_http_mthd` | 1 | 0 |

Categorical state also separates the two populations completely:

```text
Baseline: FIN × 20

Nmap:
    RST × 702
    REQ × 15
```

Other highly separating features include:

| Feature | Separation |
|---|---:|
| `sinpkt` | 0.999930 |
| `dur` | 0.998884 |
| `sttl` | 0.996513 |
| `dtcpb` | 0.994491 |
| `ct_dst_sport_ltm` | 0.989540 |
| `sload` | 0.986402 |
| `ct_dst_ltm` | 0.979463 |
| `ct_src_ltm` | 0.979463 |
| `ct_dst_src_ltm` | 0.979463 |
| `rate` | 0.963459 |

## 12.1 What this reveals

Your collector already captures substantial information about connection behavior beyond historical counters:

- Successful versus unsuccessful TCP transactions.
- Packet and byte asymmetry.
- Presence or absence of application data.
- Duration.
- Directional packet timing.
- Connection completion state.

However, perfect separation on these two captures does not establish that these features distinguish attacks from all legitimate traffic.

For example, legitimate failed connections, health checks, unavailable services, and application recovery activity may resemble some of these observations.

Also, several features are mathematically dependent:

```text
dpkts ≤ 1
    ├── dload = 0
    ├── dinpkt = 0
    └── djit = 0
```

These are correlated representations of the same underlying behavior.

Feature separation is also different from model feature importance. A feature can perfectly separate these two captures while contributing little to the current trained model's decisions.

---

# 13. Combined evaluation metrics

Assuming:

- All 20 HTTP observations are benign.
- All 717 observations in the Nmap capture are assigned the attack label.

The following confusion matrices result.

## Isolation Forest

| Actual / Predicted | Normal | Attack |
|---|---:|---:|
| Benign | 18 | 2 |
| Nmap | 23 | 694 |

| Metric | Result |
|---|---:|
| Precision | 99.71% |
| Recall | 96.79% |
| F1-score | 98.23% |
| Specificity | 90.00% |
| FPR | 10.00% |
| FNR | 3.21% |
| ROC-AUC | 0.9845 |

## Logistic Regression

| Actual / Predicted | Normal | Attack |
|---|---:|---:|
| Benign | 20 | 0 |
| Nmap | 717 | 0 |

| Metric | Result |
|---|---:|
| Precision | Undefined — no positive predictions |
| Recall | 0.00% |
| F1-score | 0.00% |
| Specificity | 100.00% |
| FPR | 0.00% |
| FNR | 100.00% |

### Important evaluation limitation

The combined dataset contains approximately **97.29% Nmap observations**.

That class imbalance substantially inflates the apparent Isolation Forest precision.

The reported 99.71% precision should not be presented as an expected production precision.

The benign sample is also too small and repetitive to characterize general normal behavior.

These are useful preliminary experimental results.

---

# 14. Phase 1 versus previous baseline

| Metric | Previous baseline | Phase 1 baseline |
|---|---:|---:|
| Benign HTTP flows | 20 | 20 |
| Background flows | 1 | 0 |
| HTTP false positives | 5 | 2 |
| HTTP FPR | 25% | 10% |
| Missing HTTP feature cells | 0 | 0 |
| Rate formula | Incorrect | Corrected |
| Load formula | Incorrect | Corrected |
| Timing units | Seconds | Milliseconds |
| Integer packet means | No | Yes |
| Score convention | Inconsistent | Consistent |
| Experiment manifest | No | Yes |

Observed relative reduction in HTTP false positives:

```text
(5 - 2) / 5 = 60%
```

This is encouraging, but the two captures contain different packet timings, loads and TCP sequence values.

It would be inaccurate to attribute the full 60% improvement causally to the collector corrections without replaying identical packet traces through both versions.

---

# 15. Updated Phase 2 implementation plan

I recommend expanding Phase 2 into three subphases.

## Phase 2A — Collector semantic correctness and capture integrity

**Highest priority. Complete before retraining.**

| Priority | Enhancement | Evidence |
|---|---|---|
| P0 | Explicit incomplete-handshake status | 697 incomplete records |
| P0 | Structural-zero handshake semantics | 2,081 missing handshake cells |
| P0 | Correct no-HTTP-transaction body semantics | 10 missing response lengths |
| P0 | Orphan response detection | Five reverse-only RST rows |
| P0 | Capture-loss observability | Incomplete repeated connection groups |
| P0 | Capture and export reconciliation | Need independent coverage verification |
| P1 | TTL representation validation | Five fractional TTLs |
| P1 | Timestamp-resolution diagnostics | Very short microsecond flows |
| P1 | Service identification confidence | Port 80 classified as HTTP without transactions |

### 15.1 Handshake status

Add metadata outside the 42 model inputs:

```text
handshake_status
handshake_complete
capture_incomplete
```

Use these to distinguish:

- Successful connection setup.
- Explicit connection rejection.
- Interrupted setup.
- Incomplete capture.
- Midstream observation.

Preserve measured timing evidence where it exists.

### 15.2 HTTP application evidence

Add separate tracking for:

```text
tcp_payload_bytes_src
tcp_payload_bytes_dst
http_request_seen
http_response_seen
http_parse_status
```

Only retain the minimum information required for feature extraction.

Avoid storing raw payloads in CSV files.

### 15.3 Capture integrity

Extend the manifest with:

```text
packets_received
packets_accepted
packets_filtered
packet_decode_errors
kernel_capture_drops
capture_statistics_available
orphan_response_flows
incomplete_tcp_flows
flows_expired
flows_shutdown_flushed
flows_exported
```

Where a capture backend cannot provide drop statistics, record that they are unavailable. Do not represent unavailable statistics as zero drops.

### Acceptance criteria

- Confirmed resets before handshake completion do not receive invented median handshake timings.
- Measured partial handshake timings remain preserved.
- No-transaction HTTP flows have zero response length.
- Incomplete application parsing remains distinguishable from zero-length responses.
- Orphan responses are explicitly identifiable.
- Accepted packet totals reconcile with exported and pending flow counters.
- Capture completeness can be evaluated independently.

---

## Phase 2B — Existing flow lifecycle and reliability improvements

Retain the previously planned changes:

### 1. Direction inference

Determine initiator direction using:

- Initial SYN evidence.
- SYN-ACK evidence.
- Application-layer evidence where available.
- Conservative endpoint heuristics.

Add:

```text
direction_source
direction_confidence
orphan_response
```

### 2. Five-tuple reuse

Handle:

- Separate TCP connection generations.
- New connections following terminated sessions.
- Retransmitted connection setup packets.
- FIN and RST closure.
- Configurable closing grace periods.

### 3. End-time historical ordering

The existing history is based on flow creation order.

Implement a documented completed-flow ordering policy and validate it against reference data.

Retain the seven historical features during this compatibility experiment.

Recall that the previous audit established that a single shared window cannot reproduce every original UNSW historical-count relationship. End-time ordering alone will not solve that deeper mismatch.

### 4. Memory hardening

- Bounded active-flow state.
- Maximum flow lifetime.
- Online timing statistics.
- Bounded stream reassembly.
- Application-specific payload processing.
- Global memory budget.
- Explicit truncation diagnostics.
- Buffered export and processing performance measurements.

### 5. Detection latency measurement

Your collector still uses a 30-second inactivity timeout.

In this capture, the first positively classified observation was exported approximately 32.31 seconds after the experiment's first observed flow began.

This is export timing; actual prediction was performed separately.

Phase 2 should measure:

```text
capture timestamp
flow completion timestamp
export timestamp
inference timestamp
alert timestamp
```

This will distinguish detector discrimination from end-to-end alert latency.

---

## Phase 2C — Model robustness and evaluation

These are proposed experiments following collector validation.

### 1. Historical-feature dependency assessment

Compare independently trained variants:

| Model | Purpose |
|---|---|
| Existing 42-feature model | Preserve reference |
| Corrected collector with existing model | Isolate collector changes |
| Reduced correlated-history model | Measure redundancy |
| Locally defined behavioral features | Improve Docker relevance |
| Docker normal-only Isolation Forest | Evaluate local adaptation |
| Docker-validated supervised model | Reassess labeled classification |

Preserve all current features and trained model artifacts until those comparisons are explicitly authorized.

### 2. Logistic Regression compatibility

Prioritize:

- Monitoring standardized feature distributions.
- Detecting substantial extrapolation.
- Evaluating feature groups with poor cross-environment transfer.
- Independent training and testing on representative Docker workloads.
- Probability calibration only after useful discrimination is demonstrated.

Do not integrate the existing Logistic Regression into a combined decision policy yet.

### 3. Extend benign validation coverage

Your current benign baseline consists exclusively of successful HTTP transactions.

Include legitimate examples of:

- Unavailable services.
- Application connection failures.
- Service startup and shutdown.
- Health checks.
- Database requests.
- DNS queries.
- HTTP keep-alive.
- Multiple concurrent clients.
- Repeated successful and unsuccessful connections.
- Different response sizes and workloads.

These are essential for evaluating whether the detector distinguishes genuine security incidents from ordinary operational failures.

### 4. Evaluate independent labeled security scenarios

Use controlled, authorized evaluation fixtures and independent ground-truth records.

Report separately:

- Flow-level recall.
- Scenario-level detection.
- Cold-start behavior.
- Detection under established background workloads.
- Time to first alert.
- False positives per hour.
- Capture completeness.
- Memory and CPU overhead.

Avoid random train/test splitting across consecutive rows sharing the same historical window.

---

# 16. Additional Phase 2 unit tests

I recommend adding the following deterministic offline tests to the existing 13-test suite.

| Test | Expected result |
|---|---|
| SYN followed by reset | Structural-zero setup timings |
| Incomplete handshake with measured SYN-ACK | Preserve measured partial timing |
| Complete handshake followed by reset | Preserve full handshake timings |
| Reset-only first observation | Mark orphan response |
| Midstream ACK-only capture | Preserve uncertainty |
| Port 80 without HTTP transaction | Zero response body length |
| HTTP response with incomplete body | Preserve missing value and diagnostic |
| Explicit HTTP zero-length response | Zero response body |
| Varying TTLs within one flow | Deterministic representation and variation metadata |
| Repeated five-tuple after closure | Separate flow records |
| Concurrent connections finishing out of order | Correct documented history ordering |
| Capture drop statistics unavailable | Explicit unavailable status |
| Manifest reconciliation | Accepted packet totals verified |
| Duplicate observation handling | Diagnostic separation from retransmissions |
| Long-running active flow | Memory and lifetime bounds |
| Extra diagnostic columns | Exactly 42 model features selected |

---

# 17. Final assessment

Your Phase 1 implementation has successfully corrected the fundamental mathematical issues. Both new captures independently confirm correct rate and load calculations, clean experiment isolation, and consistent inference.

Three findings should guide your next development stage:

### 1. Fix the collector's remaining semantic gaps

The 697 incomplete handshake records, ten absent HTTP transactions, and five orphan responses require explicit handling.

The in-memory zero-fill experiment confirms that correcting those missing values does not change the current classifications. Their importance is primarily data quality and future model reliability.

### 2. Investigate capture completeness before trusting recall

The 717 exported flows are internally consistent with all 1,424 accepted packets. Whether all intended workload transactions reached the collector remains unresolved.

### 3. Treat current model performance as preliminary

The Isolation Forest achieves strong separation between these two captures, but its dependence on accumulated history and the remaining 10% benign FPR require improvement.

The existing Logistic Regression is unsuitable for this Docker environment in its current form.

**My recommendation is to implement Phase 2A first, preserve both original models and all historical features, and repeat the controlled captures before undertaking the larger lifecycle refactor or model retraining.** This will keep the effects of each enhancement independently measurable.

No files have been modified. I will wait for your confirmation before implementing Phase 2.