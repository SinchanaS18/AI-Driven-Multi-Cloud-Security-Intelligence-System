import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import networkx as nx
import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
RESULTS_DIR = ROOT / "results"
DATA_DIR = ROOT / "data"
FIGURES_DIR = ROOT / "figures"

FIGURES_DIR.mkdir(exist_ok=True)
plt.rcParams.update({"font.size": 10, "axes.titlesize": 12, "axes.titleweight": "bold"})


def load_benchmark() -> pd.DataFrame:
    path = RESULTS_DIR / "arms_comparison.csv"
    if not path.exists():
        raise FileNotFoundError(f"Missing benchmark file: {path}")
    df = pd.read_csv(path)
    df.columns = [c.strip().lower().replace(" ", "_").replace("-", "_") for c in df.columns]
    return df


def load_alerts() -> list[dict]:
    path = RESULTS_DIR / "high_risk_alerts.json"
    if not path.exists():
        return []
    with path.open("r", encoding="utf-8") as f:
        alerts = json.load(f)
    if alerts is None:
        return []
    return alerts if isinstance(alerts, list) else [alerts]


# Figure 1: F1-Score & PR-AUC comparison across arms A - D
comp_df = load_benchmark()
arm_col = [c for c in comp_df.columns if "arm" in c][0]
det_col = [c for c in comp_df.columns if "det" in c or "model" in c][0]
f1_col = [c for c in comp_df.columns if "f1" in c][0]
prauc_col = [c for c in comp_df.columns if "pr" in c and "auc" in c][0]

# Figure 2
fpr_col = [c for c in comp_df.columns if "fpr" in c][0]
lat_col = [c for c in comp_df.columns if "lat" in c][0]

comp_df["arm_short"] = comp_df[arm_col].apply(lambda x: str(x).split("(")[0].strip())
arms_order = ["Arm A", "Arm B", "Arm C", "Arm D"]
detectors = comp_df[det_col].unique()

fig, axes = plt.subplots(1, 2, figsize=(13, 5), dpi=300)
x = np.arange(len(arms_order))
width = 0.8 / max(len(detectors), 1)
colors = ["#64748b", "#3b82f6", "#10b981", "#f59e0b"]

for idx, det in enumerate(detectors):
    sub = comp_df[comp_df[det_col] == det].set_index("arm_short").reindex(arms_order)
    offset = (idx - len(detectors) / 2 + 0.5) * width
    bars1 = axes[0].bar(x + offset, sub[f1_col], width, label=det, color=colors[idx % len(colors)])
    bars2 = axes[1].bar(x + offset, sub[prauc_col], width, label=det, color=colors[idx % len(colors)])
    for b in bars1:
        axes[0].annotate(f"{b.get_height():.2f}", (b.get_x() + b.get_width() / 2, b.get_height()), ha="center", va="bottom", fontsize=7, rotation=45)
    for b in bars2:
        axes[1].annotate(f"{b.get_height():.2f}", (b.get_x() + b.get_width() / 2, b.get_height()), ha="center", va="bottom", fontsize=7, rotation=45)

axes[0].set_title("(a) F1-Score Across Experimental Arms")
axes[0].set_xticks(x)
axes[0].set_xticklabels(arms_order)
axes[0].set_ylim(0, 1.15)
axes[0].set_ylabel("F1-Score")
axes[0].grid(axis="y", linestyle="--", alpha=0.4)

axes[1].set_title("(b) PR-AUC Across Experimental Arms")
axes[1].set_xticks(x)
axes[1].set_xticklabels(arms_order)
axes[1].set_ylim(0, 1.15)
axes[1].set_ylabel("PR-AUC")
axes[1].grid(axis="y", linestyle="--", alpha=0.4)
axes[1].legend(loc="lower right", fontsize=8)

plt.tight_layout()
plt.savefig(FIGURES_DIR / "fig1_arms_f1_prauc_comparison.png", dpi=300)
plt.close()

# Figure 2: False Positive Rate (FPR) & Detection Latency
fig, axes = plt.subplots(1, 2, figsize=(13, 5), dpi=300)
for idx, det in enumerate(detectors):
    sub = comp_df[comp_df[det_col] == det].set_index("arm_short").reindex(arms_order)
    axes[0].plot(arms_order, sub[fpr_col], marker="o", linewidth=2, label=det, color=colors[idx % len(colors)])
    axes[1].plot(arms_order, sub[lat_col], marker="s", linewidth=2, label=det, color=colors[idx % len(colors)])

axes[0].set_title("(a) False Positive Rate (FPR) Reduction")
axes[0].set_ylabel("False Positive Rate")
axes[0].grid(True, linestyle="--", alpha=0.4)
axes[0].legend(fontsize=8)

axes[1].set_title("(b) Inference Latency per Event (ms)")
axes[1].set_ylabel("Latency (ms / event)")
axes[1].grid(True, linestyle="--", alpha=0.4)

plt.tight_layout()
plt.savefig(FIGURES_DIR / "fig2_fpr_and_latency_tradeoff.png", dpi=300)
plt.close()

# Figure 3: CCPCS Risk Score Distribution & Threshold
alerts = load_alerts()
scores = [a.get("ccpcs", a.get("ccpcs_score", a.get("score", 75))) for a in alerts]
fig, ax = plt.subplots(figsize=(8, 4.5), dpi=300)
if scores:
    ax.hist(scores, bins=20, color="#2563eb", edgecolor="white", alpha=0.85)
    ax.axvline(70, color="#dc2626", linestyle="--", linewidth=2, label="High-Risk Alert Threshold (CCPCS = 70)")
else:
    ax.text(0.5, 0.5, "No alert scores available", ha="center", va="center", transform=ax.transAxes)
ax.set_title("Distribution of High-Risk CCPCS Scores Across Flagged Chains")
ax.set_xlabel("Cross-Cloud Privilege Correlation Score (CCPCS)")
ax.set_ylabel("Number of Flagged Event Chains")
ax.legend()
ax.grid(axis="y", linestyle="--", alpha=0.4)
plt.tight_layout()
plt.savefig(FIGURES_DIR / "fig3_ccpcs_score_distribution.png", dpi=300)
plt.close()

# Figure 4: Sample Cross-Cloud Temporal Identity Graph
G = nx.DiGraph()
sample = alerts[0] if alerts else {}
actor = sample.get("actor_email", "user029@enterprise-corp.com")
timeline = sample.get("timeline", sample.get("events", []))

G.add_node(actor, color="#1e293b")
if timeline:
    for i, ev in enumerate(timeline[:4]):
        cloud = ev.get("cloud_provider", f"Cloud_{i + 1}")
        act = ev.get("ocsf_activity_name", "RoleChange")
        role = str(ev.get("target_resource_or_role", "AdminRole")).split("/")[-1]
        node_label = f"[{cloud}]\n{role}"
        G.add_node(node_label, color="#0284c7" if cloud == "AWS" else ("#7c3aed" if cloud == "Azure" else "#059669"))
        G.add_edge(actor, node_label, label=f"Step {i + 1}: {act}")
else:
    nodes = [
        ("[AWS]\nAssumeRole: CrossAccountAdmin", "#0284c7"),
        ("[Azure]\nRoleAssign: Owner", "#7c3aed"),
        ("[GCP]\nSetIamPolicy: roles/owner", "#059669"),
    ]
    for idx, (n, col) in enumerate(nodes):
        G.add_node(n, color=col)
        G.add_edge(actor, n, label=f"t=+{idx * 45}s")

pos = nx.spring_layout(G, seed=42, k=1.2)
node_colors = [G.nodes[n].get("color", "#3b82f6") for n in G.nodes]

fig, ax = plt.subplots(figsize=(9, 5.5), dpi=300)
nx.draw(G, pos, with_labels=True, node_color=node_colors, font_color="white", node_size=3200, font_size=8, font_weight="bold", arrowsize=18, edge_color="#64748b", ax=ax)
edge_labels = nx.get_edge_attributes(G, "label")
nx.draw_networkx_edge_labels(G, pos, edge_labels=edge_labels, font_size=8, font_color="#dc2626", ax=ax)
ax.set_title("Temporal Identity Graph: Cross-Cloud Privilege Escalation Path")

plt.tight_layout()
plt.savefig(FIGURES_DIR / "fig4_temporal_identity_graph_sample.png", dpi=300)
plt.close()

print("Saved 4 research figures inside 'figures/' directory.")
