
from pathlib import Path

import pandas as pd
import matplotlib.pyplot as plt


INPUT = Path("ml/results/audit_isolation_forest_scores.csv")
OUTPUT = Path("ml/results/audit_isolation_forest.png")


df = pd.read_csv(INPUT)
df = df.sort_values("timestamp").reset_index(drop=True)

# Mark normal and anomaly-candidate observations
colors = df["prediction"].map({
    1: "steelblue",
    -1: "red",
})

plt.figure(figsize=(12, 6))

plt.scatter(
    range(len(df)),
    df["anomaly_score"],
    c=colors,
    s=100,
)

for i, row in df.iterrows():
    plt.annotate(
        str(row["process_executions"]),
        (i, row["anomaly_score"]),
        xytext=(0, 10),
        textcoords="offset points",
        ha="center",
    )

plt.axhline(
    0,
    linestyle="--",
    color="black",
    alpha=0.6,
    label="Decision boundary",
)

plt.xticks(
    range(len(df)),
    df["timestamp"].str.slice(11, 16),
)

plt.xlabel("Time (UTC)")
plt.ylabel("Isolation Forest anomaly score")
plt.title("Linux Audit - Isolation Forest Anomaly Detection")

plt.legend()
plt.grid(alpha=0.25)
plt.tight_layout()

OUTPUT.parent.mkdir(parents=True, exist_ok=True)
plt.savefig(OUTPUT, dpi=150)

print("Visualization saved:", OUTPUT)
