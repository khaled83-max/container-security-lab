"""Small, escaped HTML components for the SOC workspace."""

from html import escape

import streamlit as st


COLORS = {"cyan": "#38BDF8", "green": "#10B981", "red": "#EF4444",
          "amber": "#F59E0B", "blue": "#3B82F6", "gray": "#94A3B8"}
LEVELS = {"Critical": "red", "High": "red", "Review": "amber", "Low": "blue", "Info": "blue"}
SOURCES = {"ML IDS": "cyan", "Falco": "amber", "Wazuh": "blue", "Trivy": "green"}


def text(value):
    return escape(str(value if value not in (None, "") else "—"))


def setup():
    st.html("""<style>
    :root {--soc-panel:#111827;--soc-line:#1F2937;--soc-muted:#9CADC4;
           --soc-mono:ui-monospace,'SFMono-Regular',Consolas,'Liberation Mono',monospace}
    .stMainBlockContainer {padding:3.6rem 2.2rem 2rem;max-width:1800px}
    [data-testid="stSidebarUserContent"] {padding:1rem 1.1rem 2rem}
    [data-testid="stSidebar"] [data-testid="stVerticalBlock"] {gap:.6rem}
    [data-testid="stSidebar"] input {font:12px var(--soc-mono)}
    [data-testid="stSidebar"] button {font-size:.85rem}
    .st-key-start_scan button:not(:disabled) {background:#10B981;border-color:#10B981;color:#041c16}
    .st-key-stop_scan button:not(:disabled) {background:#b91c1c;border-color:#EF4444;color:white}
    .st-key-stop_scan button:not(:disabled):hover {background:#dc2626}
    .st-key-start_scan button:not(:disabled):hover {background:#34d399}
    [data-testid="stMetric"] {background:var(--soc-panel);border:1px solid var(--soc-line);
      border-radius:10px;padding:11px 15px;border-left:3px solid #38BDF8}
    [data-testid="stMetricValue"] {font-size:1.45rem;font-weight:600;font-variant-numeric:tabular-nums}
    [data-testid="stMetricLabel"] p {color:var(--soc-muted);font-size:.8rem}
    [data-testid="stTabs"] [role="tablist"] {gap:1.5rem;overflow-x:auto}
    [data-testid="stTabs"] [role="tab"] {height:43px;flex-shrink:0}
    [data-testid="stTabs"] [role="tab"] p {font-weight:600;font-size:.85rem}
    [data-testid="stTabs"] [role="tabpanel"] {padding-top:1rem}
    [data-testid="stCodeBlock"] pre {background:#070e19;color:#b1dbed;font:12px var(--soc-mono)}
    h2,h3 {letter-spacing:-.02em}
    [data-testid="stHeading"] h3 {font-size:1.08rem;padding:.2rem 0}
    .soc-title,.soc-head,.soc-badges,.soc-engines,.soc-line {display:flex;align-items:center;gap:9px;flex-wrap:wrap}
    .soc-head,.soc-line {justify-content:space-between}
    .soc-head {gap:14px}
    .soc-title {gap:13px}
    .soc-head .soc-title {flex-wrap:nowrap;min-width:0}
    .soc-mark {flex:none;width:40px;height:40px;border-radius:11px;
      box-shadow:0 0 16px #38bdf81a}
    .soc-mark svg {display:block;width:100%;height:100%}
    .soc-head h1 {padding:0;font-size:clamp(21px,2vw,29px);line-height:1.2;letter-spacing:-.035em}
    .soc-sub {font-size:13px;color:var(--soc-muted);margin-top:5px;line-height:1.4}
    .soc-badges {margin-left:auto;justify-content:flex-end}
    .soc-pill,.soc-engine {display:inline-flex;align-items:center;gap:7px;
      border:1px solid color-mix(in srgb,var(--t) 32%,transparent);
      color:color-mix(in srgb,var(--t) 75%,white);
      background:color-mix(in srgb,var(--t) 10%,transparent);
      font:600 11px/1.3 var(--soc-mono);padding:4px 8px;border-radius:6px;letter-spacing:.02em}
    .soc-dot {height:7px;width:7px;border-radius:50%;background:var(--t);flex-shrink:0}
    .soc-engines {margin-top:16px;gap:8px}
    .soc-engine {font:500 12px/1.4 inherit;font-family:inherit;font-size:12px;letter-spacing:0;
      color:#cbd5e1;border-color:#253248;background:#111b2c;border-radius:20px;padding:5px 12px}
    .soc-engine small {font-size:11px;color:var(--soc-muted);font-weight:400}
    .soc-grid {display:grid;grid-template-columns:repeat(var(--n),minmax(0,1fr));gap:10px}
    .soc-card {background:var(--soc-panel);border:1px solid var(--soc-line);
      border-radius:11px;padding:14px 15px;min-width:0;position:relative;overflow:hidden}
    .soc-kpi:before {content:'';position:absolute;left:0;top:15px;bottom:15px;width:3px;
      background:var(--t);border-radius:0 4px 4px 0}
    .soc-label {font-size:12px;font-weight:550;color:#bac8dc;line-height:1.35}
    .soc-number {font-size:clamp(22px,2vw,30px);line-height:1.2;font-weight:650;
      letter-spacing:-.035em;font-variant-numeric:tabular-nums;margin:7px 0 4px}
    .soc-note {font-size:12px;line-height:1.45;color:var(--soc-muted);overflow-wrap:anywhere}
    .soc-section {display:flex;gap:12px;align-items:center;justify-content:space-between;
      flex-wrap:wrap;font-weight:650;font-size:17px;letter-spacing:-.02em;margin-top:3px}
    .soc-section small {font-size:12px;color:var(--soc-muted);font-weight:400;letter-spacing:0}
    .soc-card strong {display:block;font-size:14px;line-height:1.4;margin:10px 0 5px}
    .soc-card .soc-count {font:600 17px var(--soc-mono);color:#e2e8f0}
    .soc-mono {font-family:var(--soc-mono);overflow-wrap:anywhere}
    .soc-scroll {overflow:auto;max-height:460px;border:1px solid #243147;border-radius:10px}
    .soc-scroll table {border-collapse:separate;border-spacing:0;width:100%;font-size:13px;
      background:#10192a;table-layout:fixed;min-width:915px}
    .soc-scroll th,.soc-scroll td {padding:10px 12px;text-align:left;border:none;
      border-bottom:1px solid #1e2b3e;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
    .soc-scroll th {position:sticky;top:0;z-index:1;color:#aecee3;background:#162237;
      font-size:11px;font-weight:600;letter-spacing:.07em;text-transform:uppercase}
    .soc-scroll td {color:#cbd5e1}
    .soc-scroll td.soc-mono {font-size:12px}
    .soc-scroll tr:hover td {background:#16263b;color:white}
    .soc-scroll .soc-pill {padding:3px 7px;font-size:10.5px}
    .soc-title .soc-mono {font-size:11px;color:#38BDF8;letter-spacing:.1em}
    @media(max-width:1280px){.soc-kpis{grid-template-columns:repeat(4,minmax(0,1fr))}
      .soc-grid:not(.soc-kpis){grid-template-columns:repeat(2,minmax(0,1fr))}
      .stMainBlockContainer{padding-left:1.3rem;padding-right:1.3rem}}
    @media(max-width:760px){.soc-grid,.soc-grid:not(.soc-kpis){grid-template-columns:repeat(2,minmax(0,1fr))}
      .soc-mark{width:36px;height:36px}.soc-badges{justify-content:flex-start;margin-left:0}
      .soc-card{padding:12px}.soc-head h1{font-size:21px}.soc-title{gap:10px}}
    </style>""")


def pill(label, tone="cyan", dot=False):
    marker = '<i class="soc-dot"></i>' if dot else ""
    return f'<span class="soc-pill" style="--t:{COLORS[tone]}">{marker}{text(label)}</span>'


def header(mode, active, engines):
    strip = "".join(
        f'<span class="soc-engine" style="--t:{COLORS[tone]}"><i class="soc-dot"></i>'
        f'{text(name)} <small>{text(detail)}</small></span>' for name, detail, tone in engines)
    st.html(f"""<div class="soc-head">
      <div class="soc-title"><div class="soc-mark" aria-hidden="true">
        <svg xmlns="http://www.w3.org/2000/svg" width="40" height="40" viewBox="0 0 40 40"
             fill="none" stroke="#38BDF8" stroke-linecap="round" stroke-linejoin="round">
          <rect x=".5" y=".5" width="39" height="39" rx="10" fill="#0F172A" stroke-opacity=".4"/>
          <path d="M20 5.5 32 10v9c0 7-5.4 12.4-12 15.5C13.4 31.4 8 26 8 19v-9Z"
                fill="#1E293B" stroke-width="1.8"/>
          <path d="M20 12.5 26.5 16v7L20 26.5 13.5 23v-7Z" fill="#0C4A6E" stroke-width="1.5"/>
          <path d="M13.5 16 20 19.5 26.5 16M20 19.5v7" stroke="#BAE6FD" stroke-width="1.5"/>
          <circle cx="20" cy="19.5" r="1.7" fill="#F3F4F6" stroke="none"/>
        </svg></div>
        <div><h1>Container Security SOC</h1>
        <div class="soc-sub">Docker Network ML IDS &nbsp;•&nbsp; Falco Runtime &nbsp;•&nbsp; Wazuh SIEM &nbsp;•&nbsp; Trivy Baseline</div></div>
      </div><div class="soc-badges">{pill(mode, "green" if active else "cyan", True)}
      {pill("docker_lof v1 • q99", "gray")}</div></div><div class="soc-engines">{strip}</div>""")


def section(title, detail=""):
    st.html(f'<div class="soc-section">{text(title)}<small>{escape(detail)}</small></div>')


def metrics(items):
    cells = "".join(
        f'<div class="soc-card soc-kpi" style="--t:{COLORS[tone]}"><div class="soc-label">{text(name)}</div>'
        f'<div class="soc-number">{text(value)}</div><div class="soc-note">{text(detail)}</div></div>'
        for name, value, detail, tone in items)
    st.html(f'<div class="soc-grid soc-kpis" style="--n:{len(items)}">{cells}</div>')


def cards(items):
    cells = ""
    for title, sources, count, detail in items:
        badges = "".join(pill(s.upper(), SOURCES[s]) for s in sources)
        cells += (f'<div class="soc-card"><div class="soc-line"><div class="soc-badges" style="margin:0">'
                  f'{badges}</div><span class="soc-count">{text(count)}</span></div>'
                  f'<strong>{text(title)}</strong><div class="soc-note">{text(detail)}</div></div>')
    st.html(f'<div class="soc-grid" style="--n:{min(4,len(items))}">{cells}</div>')


def feed(rows):
    body = []
    for r in rows:
        body.append(f"""<tr><td class="soc-mono" title="{text(r['Time'])} UTC">{text(r['Time'][5:19])}</td>
            <td>{pill(r['Source'].upper(), SOURCES[r['Source']])}</td>
            <td>{pill(r['Severity'].upper(), LEVELS[r['Severity']])}</td>
            <td class="soc-mono" title="{text(r['Container'])}">{text(r['Container'])}</td>
            <td class="soc-mono" title="{text(r['Rule'])}">{text(r['Rule'])}</td>
            <td title="{text(r['Summary'])}">{text(r['Summary'])}</td></tr>""")
    st.html(f"""<div class="soc-scroll"><table aria-label="Unified alerts"><thead><tr>
        <th style="width:139px">Time · UTC</th><th style="width:96px">Source</th>
        <th style="width:99px">Severity</th><th style="width:16%">Container</th>
        <th style="width:21%">Rule / Trigger</th><th>Summary</th>
        </tr></thead><tbody>{''.join(body)}</tbody></table></div>""")
