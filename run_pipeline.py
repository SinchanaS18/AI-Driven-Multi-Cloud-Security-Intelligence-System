"""Run the complete group-split, graph-feature, benchmark, and alert pipeline."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parent
SRC = ROOT / "src"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

def _load_numbered_module(name: str, path: Path):
    import importlib.util

    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Could not load pipeline module: {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run_pipeline(
    data_path: Path, results_dir: Path, apply_noise: bool = True
) -> tuple[pd.DataFrame, list[dict]]:
    splitter = _load_numbered_module("data_split", SRC / "01_data_split.py")
    graph_module = _load_numbered_module("temporal_graph", SRC / "02_temporal_graph.py")
    model_module = _load_numbered_module("arms_and_models", SRC / "03_arms_and_models.py")
    scorer = _load_numbered_module("ccpcs_scorer", SRC / "04_ccpcs_scorer.py")
    events = splitter.load_dataset(data_path)
    if apply_noise:
        noise_module = _load_numbered_module(
            "enterprise_noise", SRC / "06_enterprise_noise.py"
        )
        events = noise_module.apply_enterprise_noise(events)
        benign_events = events["scenario_type"].eq("S3_Benign_LookAlike")
        noisy_benign = (
            events.loc[benign_events, "is_new_ip"].eq(1)
            | events.loc[benign_events, "mfa_verified"].eq(0)
        ).sum()
        attack_events = events.loc[
            events["scenario_type"].eq("S1_CrossCloud_Attack")
        ]
        corporate_attack_scenarios = attack_events.groupby("scenario_id").apply(
            lambda group: group["source_ip"].astype(str).str.startswith("10.").all()
            and group["is_new_ip"].eq(0).all()
        )
        print(
            "Applied deterministic enterprise-noise profile: "
            f"{noisy_benign:,}/{int(benign_events.sum()):,} benign look-alike events "
            f"({noisy_benign / max(int(benign_events.sum()), 1):.1%}) have a new IP "
            "or no MFA; "
            f"{int(corporate_attack_scenarios.sum()):,}/"
            f"{len(corporate_attack_scenarios):,} cross-cloud attack scenarios "
            "use known corporate IPs and rapid ordered cloud hops."
        )
    train, test = splitter.split_data(events, test_size=0.25, random_state=42)
    # Feature histories are partition-local to keep held-out scenarios out of training features.
    train = model_module.add_actor_window_features(train, window_minutes=15)
    test = model_module.add_actor_window_features(test, window_minutes=15)
    train_graph = graph_module.compute_graph_features(train, window_minutes=15)
    test_graph = graph_module.compute_graph_features(test, window_minutes=15)
    train = pd.concat([train, train_graph], axis=1)
    test = pd.concat([test, test_graph], axis=1)

    results_dir.mkdir(parents=True, exist_ok=True)
    benchmark_path = results_dir / "arms_comparison.csv"
    alert_path = results_dir / "high_risk_alerts.json"
    benchmark, anomaly_probabilities = model_module.run_benchmark(
        train, test, output_path=benchmark_path
    )
    alerts = scorer.score_alerts(
        all_events=events,
        scored_events=test,
        graph_features=test_graph,
        anomaly_probabilities=anomaly_probabilities,
        threshold=70,
        window_minutes=15,
    )
    scorer.save_alerts(alerts, alert_path)
    print(f"Loaded {len(events):,} events; train={len(train):,}, test={len(test):,}.")
    print(f"Scenario groups: train={train['scenario_id'].nunique():,}, test={test['scenario_id'].nunique():,}.")
    print(f"High-risk alerts (CCPCS >= 70): {len(alerts):,}.")
    print(f"Benchmark: {benchmark_path}")
    print(f"Alerts: {alert_path}")
    print("Launch the dashboard with: python app.py")
    return benchmark, alerts


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--data",
        type=Path,
        default=ROOT / "data" / "multicloud_temporal_identity_dataset_8500.csv",
        help="Input CSV path (defaults to the requested dataset location).",
    )
    parser.add_argument("--results-dir", type=Path, default=ROOT / "results")
    parser.add_argument(
        "--no-enterprise-noise",
        action="store_true",
        help="Run on the unmodified synthetic dataset without the stress profile.",
    )
    args = parser.parse_args()
    run_pipeline(
        args.data,
        args.results_dir,
        apply_noise=not args.no_enterprise_noise,
    )


if __name__ == "__main__":
    main()
