"""Streamlit entry point. Paths are chosen by the server operator."""

import argparse
import math
from pathlib import Path

import pandas as pd
import streamlit as st

from reader import priority, snapshot, trivy_reports, wazuh_tail


def triage(events):
    for rule, title in (("port_sweep", "Port sweeps"), ("burst", "Bursts")):
        group = [e for e in events if e.get("trigger_rule") == rule]
        st.subheader(f"{title} · {len(group)}")
        if not group:
            continue
        rows = []
        for e in group:
            source = e.get("src_container") or {}
            rows.append({
                "Priority": priority(e), "Status": e["status"],
                "Container": source.get("container_name"), "Source": e.get("src_ip"),
                "Alerts": e.get("alert_count"), "Ports": e.get("unique_dst_ports"),
                "Peak score": e.get("max_anomaly_score"), "Last flow": e.get("last_flow_end"),
                "Destinations": e.get("dst_ips"), "Sample ports": e.get("sample_dst_ports"),
                "Incident": e["incident_id"],
            })
        st.dataframe(rows, hide_index=True, width="stretch")

    if events:
        st.subheader("Container attribution")
        st.dataframe([{"Source": e.get("src_ip"), **(e.get("src_container") or {}),
                       "Incident": e["incident_id"]} for e in events], hide_index=True)
        with st.expander("Latest incident records"):
            st.json(events, expanded=False)


def charts(recent):
    st.subheader("Flow alerts")
    if not recent:
        st.caption("Waiting for alerts.")
        return
    st.caption(f"Latest {len(recent):,} alerts · UTC · logarithmic score scale for extreme outliers")
    frame = pd.DataFrame(recent)
    points = frame.copy()
    points["UTC"] = pd.to_datetime(points.flow_end, utc=True, errors="coerce", format="mixed")
    points["log10(1 + score)"] = points.anomaly_score.map(
        lambda x: math.log10(1 + x) if pd.notna(x) and x >= 0 else None
    )
    for column, field, label in zip(st.columns(2), ["log10(1 + score)", "detection_latency_sec"],
                                    ["Anomaly score", "Detection latency (s)"]):
        column.markdown(f"**{label}**")
        valid = points.dropna(subset=["UTC", field])
        if not valid.empty:
            column.scatter_chart(valid, x="UTC", y=field, color="src_ip", height=260)
    st.dataframe(frame.iloc[::-1], hide_index=True, width="stretch")


def siem(path):
    st.subheader("Wazuh SIEM")
    st.caption("Falco Runtime: unauthorized access and suspicious execution · "
               "Container ML IDS: service scanning and network anomalies")
    left, right = st.columns(2)
    source = left.selectbox("Source", ["All", "Container ML IDS", "Falco Runtime", "Wazuh Other"])
    minimum = right.slider("Minimum Wazuh level", 0, 16, 0)
    issues = []
    rows = wazuh_tail(path, issues, None if source == "All" else source, minimum)
    for issue in issues:
        st.warning(issue)
    if rows:
        st.caption("Latest 100 matching manager alerts across all runs · timestamps as recorded")
        st.dataframe(rows, hide_index=True, width="stretch")
    else:
        st.info("No matching Wazuh alerts.")


def baseline(folder):
    st.subheader("Trivy · image vulnerability baseline")
    st.caption("Saved scan findings by image. Counts include each affected package occurrence.")
    issues = []
    reports = trivy_reports(folder, issues)
    for issue in issues:
        st.warning(issue)
    if reports:
        st.dataframe(pd.DataFrame(reports), hide_index=True, width="stretch")
    else:
        st.caption("No baseline reports available.")


def main():
    repo = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser()
    parser.add_argument("--run-dir", type=Path)
    parser.add_argument("--wazuh", type=Path)
    parser.add_argument("--reports-dir", type=Path, default=repo / "data" / "reports")
    args = parser.parse_args()
    st.set_page_config(page_title="Container IDS", layout="wide")
    st.title("Container IDS")
    st.sidebar.header("Shadow mode · read only")
    root = repo / "results" / "real_traffic"
    if args.run_dir:
        run = args.run_dir
    else:
        runs = sorted((p for p in root.glob("*") if p.is_dir()),
                      key=lambda p: p.name.split("_")[-1], reverse=True)
        run = st.sidebar.selectbox("Capture", runs, format_func=lambda p: p.name) if runs else None
    interval = st.sidebar.selectbox("Refresh", [None, 5, 15, 60],
                                    format_func=lambda s: f"{s} seconds" if s else "Manual")
    st.sidebar.button("Refresh now")
    if run:
        st.caption(f"{run.name} · latest state per incident · IDS times UTC")

    @st.fragment(run_every=interval)
    def render():
        if not run:
            st.info("No recorded runs. Supply --run-dir to watch a capture directory.")
            if args.wazuh:
                siem(args.wazuh)
            return
        flows, manifest, events, count, recent, warnings = snapshot(run)
        drops = manifest.get("kernel_capture_drops")
        if manifest.get("capture_statistics_available") is False:
            drops = None
        metrics = [
            ("Flows", flows), ("Alerts", count),
            ("Alert rate", f"{count / flows:.2%}" if flows else None),
            ("Incidents", len(events)), ("Open", sum(e["status"] != "closed" for e in events)),
            ("Kernel drops", drops),
        ]
        for col, (label, value) in zip(st.columns(len(metrics)), metrics):
            col.metric(label, value if value is not None else "—")
        for message in warnings:
            st.warning(message)
        if manifest:
            with st.expander("Capture details"):
                st.json(manifest)
        st.caption("High: port sweep · Low: single-port burst · Review: multi-port burst. "
                   "High-rate HTTP clients can trigger bursts.")
        triage(events)
        if args.wazuh:
            siem(args.wazuh)
        charts(recent)

    render()
    baseline(args.reports_dir)


if __name__ == "__main__":
    main()
