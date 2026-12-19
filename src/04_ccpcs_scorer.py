"""Calculate explainable Cross-Cloud Privilege Correlation Scores."""

from __future__ import annotations

import argparse
import json
import math
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUTPUT = ROOT / "results" / "high_risk_alerts.json"
TIMELINE_FIELDS = [
    "timestamp",
    "cloud_provider",
    "provider_identity",
    "ocsf_activity_name",
    "target_resource_or_role",
    "source_ip",
]


def _json_value(value: Any) -> Any:
    if value is None or pd.isna(value):
        return None
    if isinstance(value, pd.Timestamp):
        return value.isoformat()
    if isinstance(value, np.generic):
        return value.item()
    return value


def score_alerts(
    all_events: pd.DataFrame,
    scored_events: pd.DataFrame,
    graph_features: pd.DataFrame,
    anomaly_probabilities: pd.Series | np.ndarray,
    threshold: float = 70.0,
    window_minutes: int = 15,
) -> list[dict[str, Any]]:
    """Score test events and attach their ordered, actor-specific evidence chain."""
    if len(scored_events) != len(graph_features) or len(scored_events) != len(
        anomaly_probabilities
    ):
        raise ValueError("Scored events, graph features, and RF probabilities must align")
    if not 0 <= threshold <= 100:
        raise ValueError("threshold must be between 0 and 100")

    events = all_events.copy()
    events["timestamp"] = pd.to_datetime(events["timestamp"], utc=True, errors="raise")
    scores = (
        anomaly_probabilities.to_numpy(dtype=float)
        if isinstance(anomaly_probabilities, pd.Series)
        else np.asarray(anomaly_probabilities, dtype=float)
    )
    scored = scored_events.reset_index(drop=True)
    graph = graph_features.reset_index(drop=True)
    history_window = pd.Timedelta(minutes=window_minutes)
    alerts: list[dict[str, Any]] = []

    for position, row in enumerate(scored.itertuples(index=False)):
        values = row._asdict()
        privilege = pd.to_numeric(values.get("privilege_level"), errors="coerce")
        privilege_severity = (
            float(np.clip((float(privilege) - 1.0) / 4.0, 0.0, 1.0))
            if pd.notna(privilege)
            else 0.0
        )
        graph_clouds = float(graph.iloc[position]["clouds_touched_in_window"])
        graph_path = float(np.clip(graph_clouds / 3.0, 0.0, 1.0))
        elapsed = pd.to_numeric(
            values.get("time_since_prev_event_sec"), errors="coerce"
        )
        temporal = math.exp(-max(float(elapsed), 0.0) / 300.0) if pd.notna(elapsed) else 0.0
        anomaly = float(np.clip(scores[position], 0.0, 1.0))
        ccpcs = 100.0 * (
            0.40 * anomaly
            + 0.20 * privilege_severity
            + 0.20 * graph_path
            + 0.20 * temporal
        )
        if ccpcs < threshold:
            continue

        event_time = pd.Timestamp(values["timestamp"])
        actor = values.get("federated_actor_id")
        timeline_mask = (
            (events["timestamp"] >= event_time - history_window)
            & (events["timestamp"] <= event_time)
        )
        if pd.notna(actor):
            timeline_mask &= events["federated_actor_id"].astype(str) == str(actor)
        else:
            timeline_mask &= False
        timeline_events = events.loc[timeline_mask].sort_values(
            "timestamp", kind="mergesort"
        )
        timeline = [
            {field: _json_value(event.get(field)) for field in TIMELINE_FIELDS}
            for event in timeline_events.to_dict(orient="records")
        ]
        alerts.append(
            {
                "event_id": _json_value(values.get("event_id")),
                "timestamp": _json_value(event_time),
                "scenario_id": _json_value(values.get("scenario_id")),
                "cloud_provider": _json_value(values.get("cloud_provider")),
                "federated_actor_id": _json_value(actor),
                "actor_email": _json_value(values.get("actor_email")),
                "target_resource_or_role": _json_value(
                    values.get("target_resource_or_role")
                ),
                "is_suspicious": int(values.get("is_suspicious", 0)),
                "ccpcs": round(ccpcs, 4),
                "components": {
                    "anomaly": round(anomaly, 4),
                    "privilege": round(privilege_severity, 4),
                    "graph_path": round(graph_path, 4),
                    "temporal": round(temporal, 4),
                },
                "timeline": timeline,
            }
        )
    return sorted(alerts, key=lambda alert: alert["ccpcs"], reverse=True)


def save_alerts(alerts: list[dict[str, Any]], output_path: str | Path) -> None:
    destination = Path(output_path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(alerts, indent=2, allow_nan=False), encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--alerts", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    if not args.alerts.is_file():
        raise FileNotFoundError(
            f"Alert file not found: {args.alerts}. Run run_pipeline.py first."
        )
    alerts = json.loads(args.alerts.read_text(encoding="utf-8"))
    print(json.dumps(alerts, indent=2))


if __name__ == "__main__":
    main()
