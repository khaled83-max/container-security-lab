import pandas as pd
import matplotlib.pyplot as plt

df = pd.read_csv("ml/results/isolation_forest_scores.csv")

df = df.sort_values("timestamp").reset_index(drop=True)

colors = df["prediction"].map({
    1: "steelblue",
    -1: "red"
})

plt.figure(figsize=(12, 6))

plt.scatter(
    range(len(df)),
    df["anomaly_score"],
    c=colors,
    s=70
)

plt.axhline(
    0,
    linestyle="--",
    color="black",
    alpha=0.6,
    label="Anomaly decision boundary"
)

plt.xticks(
    range(len(df)),
    df["timestamp"].str.slice(11, 16),
    rotation=45
)

plt.xlabel("Observation")
plt.ylabel("Isolation Forest anomaly score")
plt.title("Isolation Forest - Normal HTTP Traffic")
plt.legend()
plt.grid(alpha=0.25)
plt.tight_layout()

plt.savefig(
    "ml/results/isolation_forest_scores.png",
    dpi=150
)

plt.show()