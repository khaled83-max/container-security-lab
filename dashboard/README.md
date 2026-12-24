# Container IDS dashboard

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
