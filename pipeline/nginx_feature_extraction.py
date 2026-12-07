
import re
import pandas as pd
from pathlib import Path

INPUT_DIR = Path("dataset/raw/normal/nginx")
OUTPUT_FILE = Path("dataset/processed/nginx_features.csv")

LOG_FILES = [
    INPUT_DIR / "sessions" / "session-02.log",
    INPUT_DIR / "sessions" / "normal-20261207-150917.log",
]

LOG_PATTERN = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ '
    r'\[(?P<timestamp>[^\]]+)\] '
    r'"(?P<method>\S+) (?P<path>\S+) (?P<protocol>[^"]+)" '
    r'(?P<status>\d{3}) (?P<bytes>\S+) '
    r'"(?P<referer>[^"]*)" "(?P<agent>[^"]*)"'
)

records = []

for log_file in LOG_FILES:
    with log_file.open("r", encoding="utf-8") as file:
        for line in file:
            match = LOG_PATTERN.match(line.strip())

            if not match:
                continue

            data = match.groupdict()

            records.append({
                "timestamp": pd.to_datetime(
                    data["timestamp"],
                    format="%d/%b/%Y:%H:%M:%S %z",
                    utc=True
                ),
                "client_ip": data["ip"],
                "method": data["method"],
                "status": int(data["status"]),
                "response_bytes": (
                    int(data["bytes"])
                    if data["bytes"].isdigit()
                    else 0
                ),
                "session": log_file.stem
            })

if not records:
    raise SystemExit("No valid Nginx access-log entries found.")

df = pd.DataFrame(records)

df["window"] = df["timestamp"].dt.floor("60s")

features = df.groupby(
    ["session", "window"]
).agg(
    http_requests=("status", "count"),
    http_2xx=("status", lambda x: x.between(200, 299).sum()),
    http_4xx=("status", lambda x: x.between(400, 499).sum()),
    http_5xx=("status", lambda x: x.between(500, 599).sum()),
    get_count=("method", lambda x: (x == "GET").sum()),
    post_count=("method", lambda x: (x == "POST").sum()),
    unique_client_ips=("client_ip", "nunique"),
    avg_response_bytes=("response_bytes", "mean")
).reset_index()

features.rename(columns={"window": "timestamp"}, inplace=True)

features["container"] = "normal-nginx"

OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)
features.to_csv(OUTPUT_FILE, index=False)

print(f"Log files inspected: {len(LOG_FILES)}")
print(f"Parsed HTTP requests: {len(df)}")
print(f"Generated feature windows: {len(features)}")
print(f"Sessions found: {df['session'].nunique()}")
print(f"Saved to: {OUTPUT_FILE}")
print()
print(features.to_string(index=False))
