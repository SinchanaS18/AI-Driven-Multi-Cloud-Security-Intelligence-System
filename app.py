import json
import time
from pathlib import Path

import pandas as pd
from flask import Flask, render_template, jsonify, request

app = Flask(__name__)
BASE_DIR = Path(__file__).resolve().parent


def _utc_timestamp(value):
    return pd.to_datetime(value, utc=True).isoformat()

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/api/full_report")
def full_report():
    report_path = BASE_DIR / "results" / "full_methodology_report.json"
    with report_path.open("r", encoding="utf-8") as report_file:
        data = json.load(report_file)
    return jsonify(data)

@app.route("/api/test_event", methods=["POST"])
def test_event():
    start_time = time.perf_counter()
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "Request body must be a JSON object"}), 400

    actor = payload.get("actor_email", "test.user@enterprise-corp.com")
    events = payload.get("events", [])
    if not isinstance(events, list):
        return jsonify({"error": "events must be a JSON array"}), 400

    clouds_touched = sorted({
        event.get("cloud_provider", "Unknown")
        for event in events
        if isinstance(event, dict)
    })
    unique_ips = {
        event.get("source_ip", "0.0.0.0")
        for event in events
        if isinstance(event, dict)
    }

    priv_keywords = ["secret", "iam", "policy", "accesskey", "role", "owner", "admin"]
    priv_hits = sum(
        1
        for event in events
        if isinstance(event, dict)
        and any(
            keyword in (
                str(event.get("ocsf_activity_name", ""))
                + str(event.get("target_resource_or_role", ""))
            ).lower()
            for keyword in priv_keywords
        )
    )

    base_score = 15.0
    cloud_hop_bonus = (len(clouds_touched) - 1) * 28.0
    priv_escalation_bonus = priv_hits * 11.5
    ip_anomaly_bonus = 8.0 if any(
        str(ip).startswith(("185.", "45."))
        for ip in unique_ips
    ) else 0.0

    ccpcs_score = min(
        99.8,
        round(base_score + cloud_hop_bonus + priv_escalation_bonus + ip_anomaly_bonus, 2),
    )
    is_suspicious = ccpcs_score >= 70.0
    latency_ms = round((time.perf_counter() - start_time) * 1000, 4)

    return jsonify({
        "actor": actor,
        "events_processed": len(events),
        "clouds_involved": clouds_touched,
        "privilege_escalation_steps": priv_hits,
        "ccpcs_score": ccpcs_score,
        "prediction": "HIGH-RISK CROSS-CLOUD ATTACK (ARM D)" if is_suspicious else "BENIGN / NORMAL ACTIVITY",
        "is_suspicious": is_suspicious,
        "inference_latency_ms": latency_ms,
        "timeline": events,
    })

@app.route("/api/dashboard_data")
def dashboard_data():
    comp_df = pd.read_csv(BASE_DIR / "results" / "arms_comparison.csv")

    with (BASE_DIR / "results" / "high_risk_alerts.json").open(encoding="utf-8") as f:
        alerts = json.load(f)

    events_df = pd.read_csv(BASE_DIR / "data" / "multicloud_temporal_identity_dataset_8500.csv")
    event_lookup = {}
    for event in events_df.to_dict(orient="records"):
        key = (event["scenario_id"], _utc_timestamp(event["timestamp"]))
        event_lookup[key] = event

    enriched_alerts = []
    for alert in alerts:
        try:
            score = float(alert.get("ccpcs", alert.get("ccpcs_score", alert.get("score"))))
        except (TypeError, ValueError):
            continue
        if score < 70:
            continue

        timeline = []
        for event in alert.get("timeline", alert.get("events", [])):
            event = dict(event)
            match = event_lookup.get((alert.get("scenario_id"), _utc_timestamp(event["timestamp"])))
            event["privilege_level"] = match.get("privilege_level", "N/A") if match else "N/A"
            timeline.append(event)
        timeline.sort(key=lambda event: _utc_timestamp(event["timestamp"]))

        providers = sorted({
            event.get("cloud_provider")
            for event in timeline
            if event.get("cloud_provider")
        } | ({alert["cloud_provider"]} if alert.get("cloud_provider") else set()))
        enriched_alerts.append({
            **alert,
            "ccpcs": score,
            "providers": providers,
            "timeline": timeline,
        })

    enriched_alerts.sort(key=lambda alert: alert["ccpcs"], reverse=True)

    cloud_counts = {}
    for cloud in ("AWS", "Azure", "GCP"):
        cloud_events = events_df[events_df["cloud_provider"] == cloud]
        cloud_counts[cloud] = {
            "benign": int((cloud_events["is_suspicious"] == 0).sum()),
            "suspicious": int((cloud_events["is_suspicious"] == 1).sum()),
        }

    return jsonify({
        "comparison": comp_df.to_dict(orient="records"),
        "alerts": enriched_alerts,
        "cloud_counts": cloud_counts
    })

if __name__ == "__main__":
    app.run(debug=True, port=5000)
