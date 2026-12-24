"""Container Security SOC. The operator authorizes data roots on the CLI."""

import argparse
import subprocess
from collections import Counter
from datetime import timedelta
from pathlib import Path

import streamlit as st

import live_controller as live
import styles as ui
import workspace as views
from reader import capture_dir, epoch, falco_tail, snapshot, trivy_reports, wazuh_tail


CONTROL_ERRORS = (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired)
REPORTS = live.REPO / "data/reports"


def run_name(path):
    if not path:
        return "No capture"
    return path.parent.name if path.name == "capture" else path.name


def pick_run(state, pinned):
    if state["running"]:
        st.session_state["last_live"] = state["run_id"]
        st.text_input("Active capture", run_name(state["run_dir"]), disabled=True)
        return state["run_dir"]
    runs = sorted(live.RUNTIME.glob("runs/live_*/capture"), reverse=True)
    runs += sorted((p for p in (live.REPO / "results/real_traffic").glob("*") if p.is_dir()),
                   key=lambda p: p.name.split("_")[-1], reverse=True)
    if pinned:
        pinned = capture_dir(pinned)
        runs = [pinned] + [p for p in runs if p != pinned]
    last = st.session_state.pop("last_live", None)
    if last and last == state.get("run_id"):
        if state["run_dir"] not in runs:
            runs.insert(0, state["run_dir"])
        st.session_state["capture"] = state["run_dir"]
    return st.selectbox("Capture", runs, key="capture", format_func=run_name) if runs else None


def data_path(label, authorized, default, suffixes=()):
    path = Path(st.text_input(label, str(authorized)))
    if path == authorized:
        return path
    try:
        if suffixes:
            valid = path.resolve().parent == default.parent and path.suffix in suffixes
        else:
            valid = path.resolve().is_relative_to(default)
        if valid and not path.is_symlink():
            return path.resolve()
    except (OSError, RuntimeError):
        pass
    st.warning(f"Using {authorized}. Authorize paths outside the default source directory at launch.")
    return authorized


def controls(state, args):
    active = state["running"]
    with st.sidebar:
        ui.section("Live Scan Controls", "Shadow mode")
        network = st.text_input("Docker network", state.get("network", live.NETWORK), disabled=active)
        cidr = st.text_input("IPv4 CIDR", state.get("cidr", live.CIDR), disabled=active)
        a, b = st.columns(2)
        start = a.button("Start Live Scan", key="start_scan", type="primary", width="stretch",
                         disabled=bool(active or state.get("busy")))
        draining = active and st.session_state.get("draining") == state.get("run_id")
        stop = b.button("Stop Live Scan", key="stop_scan", disabled=not active or draining, width="stretch")
        sync = st.toggle("Sync live alerts to Wazuh feed", value=True,
                         help="Append new ML and non-audit Falco events while the manager and dashboard are running.")
        a, b = st.columns([1.2, 1], vertical_alignment="bottom")
        interval = a.selectbox("Refresh", [2] if active else [None, 5, 15, 60], disabled=active,
                               format_func=lambda s: "Auto 2s" if s == 2 else f"{s}s" if s else "Manual")
        b.button("Refresh now", width="stretch")
        st.divider()
        ui.section("Data Sources")
        run = pick_run(state, args.run_dir)
        falco = data_path("Falco JSONL path", args.falco_log, live.FALCO, (".jsonl",))
        hide = st.toggle("Hide audit telemetry", value=True)
        if active:
            fresh = st.toggle("Since scan started", value=True)
        else:
            fresh = st.toggle("Limit logs to capture window", value=False,
                              help="Restrict Falco and Wazuh by timestamp. Wazuh uses manager ingestion time.")
        show = st.toggle("Show Wazuh alerts", value=True)
        wazuh = data_path("Wazuh alerts.json", args.wazuh or live.WAZUH, live.WAZUH, (".json", ".jsonl"))
        folder = data_path("Trivy reports directory", args.reports_dir, REPORTS)
        issues, findings = [], []
        reports = trivy_reports(folder, issues, findings)
        try:
            checks = live.preflight(network, cidr, falco, wazuh)
        except CONTROL_ERRORS as exc:
            st.error(str(exc))
            checks = {}
        failed = not (checks.get("ready") and checks.get("falco") and
                      (not show or checks.get("wazuh")) and reports)
        if state.get("busy"):
            st.warning("Scanner busy. Refresh before starting a scan.")
        try:
            if start:
                started = live.start(network, cidr)
                st.session_state["last_live"] = started["run_id"]
                st.rerun()
            if stop:
                result = live.stop(expected_id=state["run_id"])
                if sync:
                    online, _ = live.sync_tick(state, falco, True)
                    if not online:
                        st.session_state["sync_warning"] = "Manager offline at Stop. Final records remain in the capture."
                if result["running"]:
                    st.session_state["draining"] = state["run_id"]
                st.rerun()
        except CONTROL_ERRORS as exc:
            st.error(str(exc))
            failed = True
        with st.expander("Preflight & Setup Help", expanded=failed):
            for key, name in (("network", "Docker network"), ("privilege", "Capture privilege"),
                              ("files", "Runner and model"), ("falco", "Falco"), ("wazuh", "Wazuh")):
                st.caption(f"{name} · {'ready' if checks.get(key) else 'unavailable'}")
            st.caption(f"Trivy · {len(reports)} reports  /  Log checks verify read access only.")
            st.caption("If capture privilege is unavailable, run once as the trusted VM operator:")
            st.code(live.sudo_setup(), language="bash", wrap_lines=True)
    return (run, interval, falco, not hide, fresh, sync, wazuh if show else None,
            checks, reports, findings, issues)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--run-dir", type=Path)
    parser.add_argument("--wazuh", type=Path)
    parser.add_argument("--falco-log", type=Path, default=live.FALCO)
    parser.add_argument("--reports-dir", type=Path, default=REPORTS)
    args = parser.parse_args()
    st.set_page_config(page_title="Container Security SOC", page_icon=":material/shield:", layout="wide")
    ui.setup()
    try:
        state = live.status()
    except CONTROL_ERRORS as exc:
        st.error(f"Live state unavailable: {exc}")
        state = {"running": False, "busy": True}
    active = state["running"]
    (run, interval, falco, audit, fresh, sync, wazuh, checks,
     reports, findings, report_issues) = controls(state, args)
    if message := st.session_state.pop("sync_warning", None):
        st.warning(message)
    if st.session_state.get("feed_run") != run:
        st.session_state["feed_run"] = run
        for key in ("feed_source", "feed_severity", "incidents_only"):
            st.session_state.pop(key, None)

    @st.fragment(run_every=interval)
    def render():
        try:
            now = live.status() if interval else state
        except CONTROL_ERRORS as exc:
            st.warning(f"Unable to refresh scanner status: {exc}")
            return
        sync_note = "Last 20 lines"
        if now["running"] and (not active or now["run_id"] != state["run_id"]):
            st.rerun()
        try:
            online, sent = live.sync_tick(state, falco, active and sync)
            if sent is not None:
                sync_note = f"Feed sync · {sent} appended this refresh"
        except CONTROL_ERRORS as exc:
            online = None
            st.warning(f"Feed sync: {exc}")
        if active and (not now["running"] or now["run_id"] != state["run_id"]):
            st.rerun()

        capture = snapshot(run, include_raw=True) if run else (None, {}, [], 0, [], ["No capture selected"])
        manifest = capture[1]
        listening = live.capturing(now, manifest)
        issues = [*report_issues, *capture[-1]]
        since = until = None
        scope = "all log times"
        if active and fresh:
            since, scope = now["started"], "since scan start"
        elif fresh:
            since, until = epoch(manifest.get("capture_start")), epoch(manifest.get("capture_end"))
            if not since or not until:
                st.warning("Capture window unavailable. Showing all log times.")
                since = until = None
            else:
                scope = "capture window"

        fs, ws = Counter(), Counter()
        fs["available"] = live._readable(falco)
        ws["available"] = bool(wazuh and live._readable(wazuh))
        runtime = (falco_tail(falco, issues, audit, since, 500, until=until, stats=fs)
                   if fs["available"] else [])
        manager = (wazuh_tail(wazuh, issues, since=since, until=until, stats=ws, limit=500)
                   if ws["available"] else [])
        logs = runtime, manager, fs, ws
        mode = f"REPLAY MODE • {run_name(run)}"
        if active:
            phase = "LIVE CAPTURE" if listening else "STARTING"
            if st.session_state.get("draining") == now["run_id"]:
                phase = "DRAINING"
            mode = f"{phase} • {timedelta(seconds=now['elapsed'])} • PID {now['pid']}"
        ready = active or checks.get("ready")
        def log_status(name, stats):
            if name == "Wazuh" and not online:
                return name, "manager offline or unverified", "amber"
            if not stats["available"]:
                return name, "unavailable", "amber"
            return name, views.last_seen(stats), "amber" if active and stats["last"] < now["started"] else "green"
        ui.header(mode, active, [
            ("ML Scanner", "capturing" if listening else "starting" if active else "ready" if ready else "check setup",
             "green" if ready else "amber"),
            log_status("Falco", fs),
            log_status("Wazuh", ws) if wazuh else ("Wazuh", "off", "gray"),
            ("Trivy", f"{len(reports)} reports", "green" if reports else "amber"),
        ])
        if active:
            if phase == "STARTING":
                st.warning("Waiting for capture on the Docker bridge. Activity before LIVE CAPTURE is not recorded.")
            if not sync:
                st.warning("Wazuh feed sync is off. Only independently collected SIEM alerts will appear.")
            elif online:
                st.caption(f"{run_name(run)} · {sync_note}")
        if online is False and ((active and sync) or wazuh):
            st.warning("Local Wazuh manager unavailable or starting. Sync paused. "
                       "Start it with `docker compose -f integrations/wazuh/docker-compose.yml up -d wazuh-manager`.")
        elif wazuh and not ws["available"]:
            st.warning("Wazuh alerts.json missing or unreadable. Check the configured path and operator read ACL.")
        if not active and manifest.get("capture_end") and capture[0] == 0:
            st.info(f"No flows in {run_name(run)} ({manifest.get('capture_start')} to {manifest['capture_end']}). "
                    "Select a different capture to see its ML detections. Runtime logs have a separate time scope.")
        overview, network, siem, baseline, diagnostics = st.tabs(views.TABS, key="soc_workspace")
        with overview:
            views.overview(capture, logs, reports, scope, since if active else None)
        with network:
            views.network(capture[2], capture[4])
        with siem:
            views.siem(logs, wazuh, since, until, scope)
        with baseline:
            views.baseline(reports, findings)
        with diagnostics:
            views.diagnostics(run, manifest, now, issues, sync_note)

    render()


if __name__ == "__main__":
    main()
