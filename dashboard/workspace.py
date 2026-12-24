"""Presentation and filtering for the five SOC views."""

import hashlib
from datetime import datetime, timezone

import altair as alt
import pandas as pd
import streamlit as st

import live_controller as live
import styles as ui
from reader import attribution, combined, level_name, nested, priority, wazuh_tail


TABS = ["SOC Overview & Live Feed", "Network ML IDS & Incidents", "Falco & Wazuh SIEM",
        "Trivy Vulnerability Baseline", "Pipeline Diagnostics & Logs"]
Q99 = 0.4249302748916354
EXPECTED = "7e941ce1ae201f0e6304e4deb04ddfec701f2470ef5587468979a4d5a9c9533f"


def compact(value):
    return "—" if value is None else f"{value:,}"


def last_seen(stats):
    return (datetime.fromtimestamp(stats["last"], timezone.utc).strftime("%d %b %H:%M UTC")
            if stats["last"] else "No timestamp")


def only_public(rows):
    return [{k: v for k, v in row.items() if k != "_raw"} for row in rows]


def search(rows, query):
    query = query.strip().casefold()
    return [r for r in rows if not query or query in " ".join(map(str, r.values())).casefold()]


def table(rows, empty="No matching records.", **kwargs):
    if rows:
        st.dataframe(pd.DataFrame(rows), hide_index=True, width="stretch", row_height=34, **kwargs)
    else:
        st.info(empty)


def kernel_drops(manifest):
    if manifest.get("capture_statistics_available") is not False:
        return manifest.get("kernel_capture_drops")


def overview(snapshot, logs, reports, scope, since):
    flows, manifest, events, count, recent, _ = snapshot
    falco, manager, fs, ws = logs
    drops = kernel_drops(manifest)
    opened = sum(e["status"] != "closed" for e in events)
    images = [r for r in reports if "Findings" in r]
    crit, high = (sum(r[k] for r in images) for k in ("Critical", "High"))
    rate = f"{count / flows:.2%} alert rate" if flows else "Rate unavailable"
    ui.metrics([
        ("Flows", compact(flows), "Captured flows", "cyan"),
        ("ML alerts", compact(count), rate, "blue"),
        ("Incidents", compact(len(events)), f"{opened} open", "red" if opened else "cyan"),
        ("Falco runtime", compact(fs["total"]) if fs["available"] else "—", "Direct alerts", "amber"),
        ("Wazuh SIEM", compact(ws["total"]) if ws["available"] else "—", "Manager alerts", "blue"),
        ("Trivy · C / H", f"{crit} / {high}" if images else "—", "Critical / High", "red"),
        ("Kernel drops", compact(drops), "Capture loss" if drops else "No loss" if drops == 0 else "Pending stats",
         "red" if drops else "green" if drops == 0 else "gray"),
    ])
    ui.section("Threat Coverage", f"ML: selected capture  /  Runtime: {scope}")
    sweeps = sum(e.get("trigger_rule") == "port_sweep" for e in events)
    def runtime_card(name, key):
        direct = compact(fs[key]) if fs["available"] else "—"
        mirror = compact(ws[key]) if ws["available"] else "—"
        return (name, ["Falco", "Wazuh"], direct, f"{direct} direct matches · {mirror} SIEM matches")
    ui.cards([
        ("Conteneur mal configuré", ["Trivy"], compact(crit + high) if images else "—",
         f"{crit} critical · {high} high vulnerabilities"),
        runtime_card("Accès non autorisé", "access"),
        runtime_card("Exécution suspecte", "execution"),
        ("Scan de services", ["ML IDS", "Wazuh"], compact(sweeps),
         f"{count} anomalies · {compact(ws['Container ML IDS']) if ws['available'] else '—'} SIEM · T1046"),
    ])
    st.caption("Coverage indicators: image vulnerabilities, Falco rule and output keywords, and unique port sweeps. "
               "SIEM records can mirror direct detections.")
    ui.section("Real-time unified alerts", "Newest first · UTC")
    a, b, c = st.columns([1, 1, 2])
    source = a.selectbox("Feed source", ["All", "ML IDS", "Falco", "Wazuh"], key="feed_source")
    severity = b.selectbox("Feed severity", ["All", *ui.LEVELS], key="feed_severity")
    only = c.toggle("ML incidents only", key="incidents_only", disabled=source not in ("All", "ML IDS"))
    rows = combined(events, recent, falco, manager, since, source=source, severity=severity,
                    incidents_only=only and source in ("All", "ML IDS"))
    c.caption(f"{len(rows)} shown · up to 150, reserving space for incidents and each matching source.")
    if events:
        st.caption(f"Selected capture · {len(events)} ML incidents · See Network ML IDS for all incidents.")
    if rows:
        ui.feed(rows)
        with st.expander("Inspect a source record"):
            index = st.selectbox("Alert", range(len(rows)), format_func=lambda i:
                                 f"{i + 1} · {rows[i]['Time']} · {rows[i]['Source']} · {rows[i]['Rule']}")
            st.json(rows[index]["raw"], expanded=False)
    else:
        st.info("No timestamped alerts match these filters.")


def chart(graph, height=235):
    st.altair_chart(graph.properties(height=height).configure_view(stroke=None)
                    .configure_axis(gridColor="#223046", labelColor="#aabbd1", titleColor="#cbd5e1"),
                    width="stretch")


def timelines(recent):
    if not recent:
        st.info("Waiting for scored flows.")
        return
    frame = pd.DataFrame(only_public(recent))
    frame["UTC"] = pd.to_datetime(frame.flow_end, utc=True, errors="coerce", format="mixed")
    left, right = st.columns(2)
    with left:
        ui.section("Anomaly score timeline", "Log scale")
        good = frame.dropna(subset=["UTC", "anomaly_score"])
        good = good[good.anomaly_score > 0]
        if good.empty:
            st.caption("No positive scores with valid timestamps.")
        else:
            y = alt.Y("anomaly_score:Q", scale=alt.Scale(type="log"), title="LOF score",
                      axis=alt.Axis(format="~s"))
            points = alt.Chart(good).mark_circle(size=52, color="#38BDF8", opacity=.8).encode(
                x=alt.X("UTC:T", scale=alt.Scale(type="utc"), title="Flow end · UTC"),
                y=y, tooltip=["UTC:T", "src_ip:N", "dst_ip:N", "dsport:Q", "anomaly_score:Q"])
            refs = pd.DataFrame({"anomaly_score": [Q99, 100], "Policy": ["Frozen q99", "Wazuh 100131"]})
            rules = alt.Chart(refs).mark_rule(strokeDash=[5, 4]).encode(
                y=y, color=alt.Color("Policy:N", scale=alt.Scale(range=["#10B981", "#F59E0B"]),
                                     legend=None), tooltip=["Policy:N", "anomaly_score:Q"])
            chart(points + rules)
            st.caption(":green[━ q99 · 0.42493] 　 :orange[━ Wazuh escalation · 100]")
    with right:
        ui.section("Detection latency", "Distribution")
        latency = frame.detection_latency_sec.dropna().astype(float)
        if latency.empty:
            st.caption("No latency samples.")
        else:
            chart(alt.Chart(pd.DataFrame({"seconds": latency})).mark_bar(
                color="#38BDF8", cornerRadiusTopLeft=3, cornerRadiusTopRight=3).encode(
                    x=alt.X("seconds:Q", bin=alt.Bin(maxbins=22), title="Seconds"),
                    y=alt.Y("count():Q", title="Alerts"), tooltip=["count():Q"]))
            st.caption(f"p50  **{latency.median():.3f} s**　 p95  **{latency.quantile(.95):.3f} s**"
                       f"　 max  **{latency.max():.3f} s**")


def network(events, recent):
    ui.section("Incident triage", "Latest lifecycle state · highest priority first")
    names = attribution(events)
    for grade, label in (("High", "Port sweep · MITRE T1046"), ("Review", "Multi-port burst"),
                         ("Low", "Single-port burst")):
        group = [e for e in events if priority(e) == grade]
        st.html(f'<div class="soc-title">{ui.pill(grade.upper(), ui.LEVELS[grade])}'
                f'<b>{label}</b><span class="soc-note"> {len(group)} incidents</span></div>')
        if group:
            rows = []
            for e in sorted(group, key=lambda x: x["status"] == "closed"):
                src = e.get("src_container") or {}
                rows.append({"Status": e["status"], "Container": src.get("container_name"),
                             "Source IP": e.get("src_ip"), "Ports": e.get("unique_dst_ports"),
                             "Alerts": e.get("alert_count"), "Peak score": e.get("max_anomaly_score"),
                             "Image": src.get("image"), "Compose service": src.get("compose_service"),
                             "Attribution": src.get("attribution_status"), "Network": src.get("network"),
                             "Container ID": src.get("container_id"), "Destinations": e.get("dst_ips"),
                             "Sample ports": e.get("sample_dst_ports"), "Last flow": e.get("last_flow_end"),
                             "Incident ID": e["incident_id"]})
            table(rows)
    if events:
        with st.expander("Incident records & attribution details"):
            st.json(events, expanded=False)
    st.divider()
    timelines(recent)
    ui.section("Raw flow alerts", f"Charts and table · latest {len(recent):,} alerts")
    a, b = st.columns([2, 1])
    query = a.text_input("Search flows", placeholder="IP, port, protocol, service or state")
    container = b.selectbox("Source container", ["All", *sorted(set(names.values())), "Unattributed"])
    rows = [{"Container": names.get(r["src_ip"], "Unattributed"), **r}
            for r in reversed(only_public(recent))]
    table(search([r for r in rows if container in ("All", r["Container"])], query))
    st.caption("Container inferred only for unambiguous source IPs in this capture's incident records.")


def siem(logs, path, since, until, scope):
    falco, manager, fs, ws = logs
    ui.section("Runtime & SIEM", scope)
    a, b, c = st.columns(3)
    a.metric("Wazuh · ML IDS", compact(ws["Container ML IDS"]) if ws["available"] else "—")
    b.metric("Wazuh · Falco", compact(ws["Falco Runtime"]) if ws["available"] else "—")
    c.metric("Falco · direct", compact(fs["total"]) if fs["available"] else "—")
    st.caption(f"Latest timestamps in source files · Wazuh: {last_seen(ws)} · Falco: {last_seen(fs)}")
    if path:
        breakdown = [{"Rule": code, "Level": f"L{level}", "Severity": level_name(level), "Alerts": value}
                     for key, value in ws.items() if isinstance(key, tuple) for code, level in [key]]
        if breakdown:
            colors = [ui.COLORS[color] for color in ui.LEVELS.values()]
            chart(alt.Chart(pd.DataFrame(breakdown)).mark_bar(cornerRadiusTopLeft=4,
                  cornerRadiusTopRight=4).encode(x=alt.X("Rule:N", title="Wazuh rule ID", axis=alt.Axis(labelAngle=0)),
                  y="Alerts:Q", color=alt.Color("Severity:N", scale=alt.Scale(domain=list(ui.LEVELS), range=colors)),
                  tooltip=["Rule", "Level", "Alerts"]), 190)
        a, b, c = st.columns([1, 1, 1.5])
        source = a.selectbox("Source", ["All", "Container ML IDS", "Falco Runtime", "Wazuh Other"])
        minimum = b.slider("Minimum Wazuh level", 0, 16, 0)
        query = c.text_input("Search SIEM", placeholder="Rule ID, container or description")
        if source != "All" or minimum or query:
            manager = wazuh_tail(path, [], None if source == "All" else source, minimum,
                                 since=since, until=until, search=query)
        table(only_public(manager[:100]), "No matching Wazuh alerts.")
    else:
        st.caption("Enable Wazuh alerts in Data Sources to inspect the manager log.")
    ui.section("Falco runtime", "Latest matching events")
    query = st.text_input("Search Falco", placeholder="Rule, process, command, container or destination")
    table(search(only_public(falco), query)[:100], "No matching Falco events.")


def baseline(reports, findings):
    ui.section("Image vulnerability baseline", "Saved Trivy scans · one finding per package occurrence")
    images = [r for r in reports if "Findings" in r]
    if images:
        ui.cards([(r["Image"] or r["Report"], ["Trivy"], compact(r["Findings"]),
                   f"{r['Critical']} critical · {r['High']} high · {r['Medium']} medium · {r['Low']} low")
                  for r in images])
    if findings:
        levels = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]
        frame = pd.DataFrame(findings)
        counts = frame.groupby(["Image", "Severity"], as_index=False).size()
        counts["Order"] = counts.Severity.map({v: i for i, v in enumerate(levels)})
        chart(alt.Chart(counts).mark_bar(size=30).encode(
            y=alt.Y("Image:N", title=None), x=alt.X("size:Q", stack="zero", title="Findings"),
            order="Order:Q", color=alt.Color("Severity:N", scale=alt.Scale(
                domain=levels, range=["#EF4444", "#F59E0B", "#38BDF8", "#3B82F6", "#94A3B8"])),
            tooltip=["Image", "Severity", alt.Tooltip("size:Q", title="Findings")]),
            max(145, min(380, 58 * len(images))))
        a, b, c = st.columns([1, 1, 2])
        image = a.selectbox("Image", ["All", *sorted(frame.Image.unique())])
        level = b.selectbox("CVE severity", ["All", *levels])
        query = c.text_input("Search vulnerabilities", placeholder="CVE, package, version or title")
        rows = search([f for f in findings if image in ("All", f["Image"])
                       and level in ("All", f["Severity"])], query)
        ui.section("Vulnerability inventory", f"{len(rows)} results")
        table(rows)
    with st.expander("Report inventory", expanded=not findings):
        table(reports, "No baseline reports available.")


def diagnostics(run, manifest, state, issues, sync_note):
    ui.section("Capture health", "AF_PACKET → LOF → Incident correlator")
    st.text(str(run or "No capture selected"))
    reconciled = manifest.get("packet_accounting_reconciled")
    fields = [("Engine", manifest.get("capture_engine", "—")),
              ("Packet accounting", {True: "Reconciled", False: "Mismatch"}.get(reconciled, "Pending")),
              ("Shutdown flushes", manifest.get("flows_shutdown_flushed")),
              ("Kernel drops", kernel_drops(manifest)), ("Queue drops", manifest.get("queue_drops"))]
    for col, (label, value) in zip(st.columns(5), fields):
        col.metric(label, value if value is not None else "—")
    if not manifest.get("capture_end"):
        st.info("Final manifest pending. Export totals and drop counters can change until graceful shutdown.")
    st.caption(f"Start: {manifest.get('capture_start') or '—'} · End: {manifest.get('capture_end') or 'pending'}")
    st.caption(" · ".join(f"{label}: {compact(manifest.get(key))}" for label, key in
                [("Received", "packets_received"), ("Accepted", "packets_accepted"),
                 ("Filtered", "packets_filtered"), ("Exported packets", "packets_exported"),
                 ("Exported flows", "flows_exported")]))
    for col, pct in zip(st.columns(3), (50, 95, 99)):
        value = manifest.get(f"export_delay_p{pct}")
        col.metric(f"Export delay · p{pct}", f"{value:.3f} s" if isinstance(value, (float, int)) else "—")
    with st.expander("Capture manifest"):
        st.json(manifest, expanded=False)
    ui.section("Frozen model integrity", "docker_lof.joblib · SHA-256")
    try:
        with live.MODEL.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        ok = digest == EXPECTED
        st.html(ui.pill("Verified" if ok else "Hash mismatch", "green" if ok else "red")
                + f' <span class="soc-mono">{digest}</span>')
    except OSError as exc:
        st.warning(str(exc))
    if issues:
        for issue in issues:
            st.caption(issue)
    ui.section("Runner log", sync_note)
    log = state.get("log") if run and run == state.get("run_dir") else None
    if run and run.name == "capture":
        log = log or live.tail(run.parent / "runner.log")
    st.code(log or "No runner log for this capture.", language="text", height=310, wrap_lines=True)
