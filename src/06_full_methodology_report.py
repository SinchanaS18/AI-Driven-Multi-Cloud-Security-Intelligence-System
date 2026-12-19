import json
import os

import pandas as pd


os.makedirs("results", exist_ok=True)

# Stage 1 & 2: OCSF ingestion and normalization metrics
df = pd.read_csv("data/multicloud_temporal_identity_dataset_8500.csv")
total_events = len(df)
cloud_dist = df["cloud_provider"].value_counts().to_dict()
scenario_dist = (
    df["scenario_id"].value_counts().to_dict()
    if "scenario_id" in df.columns
    else {}
)
actor_col = (
    "federated_actor_id"
    if "federated_actor_id" in df.columns
    else "actor_email"
)
unique_actors = df[actor_col].nunique()
pos_rate = float(df["is_suspicious"].mean())
neg_rate = 1.0 - pos_rate

# Stage 5 & 7: load benchmark results and compute accuracy
comp_df = pd.read_csv("results/arms_comparison.csv")
comp_df.columns = [
    column.strip().lower().replace(" ", "_").replace("-", "_")
    for column in comp_df.columns
]

recall_columns = [column for column in comp_df.columns if "rec" in column]
fpr_columns = [column for column in comp_df.columns if "fpr" in column]
if not recall_columns or not fpr_columns:
    raise KeyError("arms_comparison.csv must contain Recall and FPR columns")

rec_col = recall_columns[0]
fpr_col = fpr_columns[0]

if "accuracy" not in comp_df.columns:
    comp_df["accuracy"] = (
        comp_df[rec_col].astype(float) * pos_rate
        + (1.0 - comp_df[fpr_col].astype(float)) * neg_rate
    ).round(4)
    comp_df.to_csv("results/arms_comparison.csv", index=False)

# Stage 3, 4 & 6: temporal graph and CCPCS alerts
with open("results/high_risk_alerts.json", "r", encoding="utf-8") as alert_file:
    alerts = json.load(alert_file)

report = {
    "stage_1_2_ocsf_ingestion": {
        "total_normalized_events": int(total_events),
        "cloud_provider_breakdown": cloud_dist,
        "scenario_breakdown": scenario_dist,
        "suspicious_event_ratio": round(pos_rate, 4),
    },
    "stage_3_4_temporal_graph": {
        "unique_federated_actors": int(unique_actors),
        "flagged_high_risk_chains": len(alerts),
        "sliding_window_minutes": 15,
    },
    "stage_5_7_arms_evaluation": comp_df.to_dict(orient="records"),
    "stage_6_ccpcs_alerts": alerts[:25],
}

with open("results/full_methodology_report.json", "w", encoding="utf-8") as report_file:
    json.dump(report, report_file, indent=2)

print("\n" + "=" * 85)
print("7-STAGE MULTI-CLOUD METHODOLOGY & ACCURACY BENCHMARK REPORT")
print("=" * 85)
print(
    f"OCSF Events: {total_events} | Federated Actors: {unique_actors} "
    f"| CCPCS >= 70 Chains: {len(alerts)}"
)
print("-" * 85)
print(comp_df.to_string(index=False))
print("=" * 85)
