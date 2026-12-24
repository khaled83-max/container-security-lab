"""Streamlit entry point. Paths are chosen by the server operator."""

import argparse
import math
import subprocess
from pathlib import Path

import pandas as pd
import streamlit as st

import live_controller as live
from reader import combined, falco_tail, priority, snapshot, trivy_reports, wazuh_tail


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


def siem(path, all_rows):
    st.subheader("Wazuh SIEM")
    st.caption("Falco Runtime: unauthorized access and suspicious execution · "
               "Container ML IDS: service scanning and network anomalies")
    left, right = st.columns(2)
    source = left.selectbox("Source", ["All", "Container ML IDS", "Falco Runtime", "Wazuh Other"])
    minimum = right.slider("Minimum Wazuh level", 0, 16, 0)
    issues = []
    rows = (all_rows if source == "All" and not minimum else
            wazuh_tail(path, issues, None if source == "All" else source, minimum))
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


CONTROL_ERRORS = (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired)


def controls(state, args):
    running = state["running"]
    with st.sidebar:
        st.header("Live monitoring · shadow mode")
        network = st.text_input("Docker network", state.get("network", live.NETWORK), disabled=running)
        cidr = st.text_input("IPv4 CIDR", state.get("cidr", live.CIDR), disabled=running)
        raw = st.text_input("Falco JSONL path", str(args.falco_log))
        falco = Path(raw)
        # Only the operator can authorize additional paths through CLI arguments.
        if falco != args.falco_log and (falco.parent != live.FALCO.parent or
                                       falco.suffix != ".jsonl" or falco.is_symlink()):
            st.warning("Use /var/log/falco/*.jsonl or authorize another file with --falco-log.")
            falco = args.falco_log
        audit = st.checkbox("Include Falco audit telemetry")
        fresh = st.checkbox("Since scan started", value=True, disabled=not running)
        sync = st.checkbox("Sync live ML + Falco alerts to Wazuh feed")
        wazuh = args.wazuh or live.WAZUH
        show_wazuh = st.checkbox("Show Wazuh alerts", bool(args.wazuh or live.WAZUH.is_file()))
        try:
            checks = live.preflight(network, cidr, falco, wazuh)
        except CONTROL_ERRORS as exc:
            st.error(str(exc))
            checks = {}
        if checks:
            for name, label in (("ready", "ML scanner"), ("network", "Docker network"),
                                ("privilege", "Capture privilege"), ("falco", "Falco log"),
                                ("wazuh", "Wazuh log")):
                st.caption(f"{label}: {'ready' if checks[name] else 'unavailable'}")
        if state.get("busy"):
            st.warning("Shadow runner already active or starting. Refresh to check status.")
        left, right = st.columns(2)
        start = left.button("Start Live Scan", disabled=bool(running or state.get("busy")))
        stop = right.button("Stop Live Scan", disabled=not running)
        try:
            if start:
                state = live.start(network, cidr)
                st.session_state["last_live"] = state["run_id"]
                st.rerun()
            if stop:
                result = live.stop(expected_id=state["run_id"])
                if sync:
                    live.forward(state, falco)
                if result["running"]:
                    st.session_state["draining"] = state["run_id"]
                st.rerun()
        except CONTROL_ERRORS as exc:
            st.error(str(exc))
        if not checks.get("privilege") or start:
            with st.expander("Enable scoped capture privileges", expanded=start):
                st.caption("Run once on the VM as the trusted dashboard operator.")
                st.code(live.sudo_setup(), language="bash")
    return falco, audit, fresh, sync, wazuh if show_wazuh else None


def stream(events, recent, falco, audit, since, wazuh):
    issues = []
    runtime = falco_tail(falco, issues, audit, since)
    manager = wazuh_tail(wazuh, issues) if wazuh else []
    if wazuh:
        siem(wazuh, manager)
    st.subheader("Combined alerts")
    st.caption("Newest 150 · latest state per incident · Wazuh entries can mirror direct detections")
    for issue in issues:
        st.caption(issue)
    rows = combined(events, recent, runtime, manager, since)
    if rows:
        st.dataframe(rows, hide_index=True, width="stretch")
    else:
        st.info("Waiting for timestamped detections.")
    with st.expander(f"Falco runtime details · {len(runtime)}"):
        if runtime:
            st.dataframe(runtime, hide_index=True, width="stretch")
        else:
            st.caption("No matching Falco events.")


def main():
    repo = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser()
    parser.add_argument("--run-dir", type=Path)
    parser.add_argument("--wazuh", type=Path)
    parser.add_argument("--falco-log", type=Path, default=live.FALCO)
    parser.add_argument("--reports-dir", type=Path, default=repo / "data" / "reports")
    args = parser.parse_args()
    st.set_page_config(page_title="Container IDS", layout="wide")
    st.title("Container IDS")
    st.sidebar.button("Refresh now")
    try:
        state = live.status()
    except CONTROL_ERRORS as exc:
        st.error(f"Live state unavailable: {exc}")
        state = {"running": False, "busy": True}
    falco, audit, fresh, sync, wazuh = controls(state, args)
    active = state["running"]
    root = repo / "results" / "real_traffic"
    if active:
        run = state["run_dir"]
        st.session_state["last_live"] = state["run_id"]
        interval = 2
    else:
        runs = sorted((p for p in root.glob("*") if p.is_dir()), reverse=True)
        runs += sorted(live.RUNTIME.glob("runs/live_*/capture"), reverse=True)
        if args.run_dir:
            runs = [args.run_dir] + [p for p in runs if p != args.run_dir]
        last = st.session_state.pop("last_live", None)
        if last and last == state.get("run_id"):
            runs = [state["run_dir"]] + [p for p in runs if p != state["run_dir"]]
            st.session_state["capture"] = state["run_dir"]
        run = st.sidebar.selectbox("Capture", runs, key="capture", format_func=lambda p:
                                   p.parent.name if p.name == "capture" else p.name) if runs else None
        interval = st.sidebar.selectbox("Refresh", [None, 5, 15, 60],
                                        format_func=lambda s: f"{s} seconds" if s else "Manual")

    @st.fragment(run_every=interval)
    def render():
        try:
            now = live.status() if active else state
        except CONTROL_ERRORS as exc:
            st.warning(f"Unable to refresh scanner status: {exc}")
            return
        if active and sync:
            try:
                sent = live.forward(state, falco)
                st.caption(f"Wazuh feed · {sent} new records this refresh")
            except CONTROL_ERRORS as exc:
                st.warning(f"Feed sync: {exc}")
        if active and (not now["running"] or now["run_id"] != state["run_id"]):
            st.rerun()
        if active:
            phase = "Draining" if st.session_state.get("draining") == now["run_id"] else "Running"
            st.write(f"{phase} · PID {now['pid']} · {now['elapsed']} s · refresh 2 s")
        else:
            st.write("Idle" if not now.get("busy") else "Scanner busy")
        if now.get("run_dir"):
            with st.expander("Scanner log · last 20 lines"):
                st.text(str(now["run_dir"]))
                st.code(now["log"] or "Waiting for runner output.")
        since = now["started"] if active and fresh else None
        if not run:
            st.info("No recorded runs. Supply --run-dir to watch a capture directory.")
            stream([], [], falco, audit, since, wazuh)
            return
        st.caption(f"{run} · latest state per incident · IDS times UTC")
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
        stream(events, recent, falco, audit, since, wazuh)
        charts(recent)

    render()
    baseline(args.reports_dir)


if __name__ == "__main__":
    main()
