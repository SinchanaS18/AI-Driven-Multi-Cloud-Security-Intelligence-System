"""Benchmark four feature architectures with four anomaly detectors."""

from __future__ import annotations

import argparse
import time
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, f1_score, precision_score, recall_score
from sklearn.preprocessing import StandardScaler

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUTPUT = ROOT / "results" / "arms_comparison.csv"
LOCAL_FEATURES = ["privilege_level", "is_new_ip", "mfa_verified", "ocsf_activity_name"]
POOLED_FEATURES = LOCAL_FEATURES + ["cloud_provider"]
CORRELATION_FEATURES = POOLED_FEATURES + [
    "time_since_prev_event_sec",
    "cross_cloud_hop",
    "rolling_event_count_15m",
]
GRAPH_FEATURES = CORRELATION_FEATURES + [
    "clouds_touched_in_window",
    "graph_chain_depth",
    "privilege_delta_in_window",
    "distinct_ips_in_window",
]
ARM_FEATURES = {
    "Arm A (Independent)": LOCAL_FEATURES,
    "Arm B (Pooled)": POOLED_FEATURES,
    "Arm C (Simple Correlation)": CORRELATION_FEATURES,
    "Arm D (Temporal Identity Graph)": GRAPH_FEATURES,
}
DETECTORS = (
    "Rule-Based Baseline",
    "LogisticRegression",
    "RandomForestClassifier",
    "IsolationForest",
)


def add_actor_window_features(events: pd.DataFrame, window_minutes: int = 15) -> pd.DataFrame:
    """Add a per-actor rolling event count without crossing data partitions."""
    if window_minutes <= 0:
        raise ValueError("window_minutes must be positive")
    result = events.copy()
    event_counts = [0] * len(result)
    window = pd.Timedelta(minutes=window_minutes)
    frame = result.assign(_position=np.arange(len(result))).sort_values(
        "timestamp", kind="mergesort"
    )

    from collections import deque

    histories: dict[str, deque[tuple[pd.Timestamp, int]]] = {}
    for _, row in frame.iterrows():
        actor = row.get("federated_actor_id")
        position = int(row["_position"])
        actor_key = str(actor) if pd.notna(actor) and str(actor).strip() else f"__missing_{position}"
        timestamp = pd.Timestamp(row["timestamp"])
        history = histories.setdefault(actor_key, deque())
        cutoff = timestamp - window
        while history and history[0][0] < cutoff:
            history.popleft()
        history.append((timestamp, position))
        event_counts[position] = len(history)
    result["rolling_event_count_15m"] = event_counts
    return result


def _encode_features(
    train: pd.DataFrame, test: pd.DataFrame, feature_columns: list[str]
) -> tuple[pd.DataFrame, pd.DataFrame]:
    """One-hot encode categoricals and align test columns to training columns."""
    missing = set(feature_columns).difference(train.columns).union(
        set(feature_columns).difference(test.columns)
    )
    if missing:
        raise ValueError(f"Missing model feature columns: {sorted(missing)}")

    train_features = train[feature_columns].copy()
    test_features = test[feature_columns].copy()
    categorical = [
        column
        for column in feature_columns
        if not pd.api.types.is_numeric_dtype(train_features[column].dtype)
    ]
    train_features = pd.get_dummies(
        train_features, columns=categorical, dummy_na=True, dtype=float
    )
    test_features = pd.get_dummies(
        test_features, columns=categorical, dummy_na=True, dtype=float
    )
    test_features = test_features.reindex(columns=train_features.columns, fill_value=0)
    train_features = train_features.replace([np.inf, -np.inf], np.nan).fillna(0)
    test_features = test_features.replace([np.inf, -np.inf], np.nan).fillna(0)
    return train_features.astype(float), test_features.astype(float)


def _score_metrics(
    truth: np.ndarray,
    predictions: np.ndarray,
    scores: np.ndarray,
    latency_ms_per_event: float,
) -> dict[str, float]:
    truth = truth.astype(int)
    predictions = predictions.astype(int)
    negatives = truth == 0
    false_positive_rate = (
        float(np.sum((predictions == 1) & negatives) / np.sum(negatives))
        if np.any(negatives)
        else 0.0
    )
    pr_auc = (
        float(average_precision_score(truth, scores))
        if np.any(truth == 1)
        else 0.0
    )
    return {
        "Precision": float(precision_score(truth, predictions, zero_division=0)),
        "Recall": float(recall_score(truth, predictions, zero_division=0)),
        "F1-Score": float(f1_score(truth, predictions, zero_division=0)),
        "PR-AUC": pr_auc,
        "FPR": false_positive_rate,
        "Inference Latency (ms/event)": float(latency_ms_per_event),
    }


def _class_probability(model: Any, features: pd.DataFrame) -> np.ndarray:
    probabilities = model.predict_proba(features)
    classes = list(model.classes_)
    return (
        probabilities[:, classes.index(1)]
        if 1 in classes
        else np.zeros(len(features), dtype=float)
    )


def _train_supervised(
    detector: str, train_x: pd.DataFrame, train_y: np.ndarray
) -> Any | None:
    if len(np.unique(train_y)) < 2:
        return None
    if detector == "LogisticRegression":
        scaler = StandardScaler()
        scaled = scaler.fit_transform(train_x)
        model = LogisticRegression(class_weight="balanced", max_iter=1000)
        model.fit(scaled, train_y)
        return (model, scaler)
    model = RandomForestClassifier(n_estimators=100, random_state=42)
    model.fit(train_x, train_y)
    return model


def _supervised_predictions(
    detector: str, trained: Any | None, train_y: np.ndarray, test_x: pd.DataFrame
) -> tuple[np.ndarray, np.ndarray, float]:
    started = time.perf_counter()
    if trained is None:
        constant = int(train_y[0])
        predictions = np.full(len(test_x), constant, dtype=int)
        scores = np.full(len(test_x), float(constant), dtype=float)
    else:
        model, scaler = trained if detector == "LogisticRegression" else (trained, None)
        inference_x = scaler.transform(test_x) if scaler is not None else test_x
        predictions = model.predict(inference_x).astype(int)
        scores = _class_probability(model, inference_x)
    elapsed = (time.perf_counter() - started) * 1000
    return predictions, scores, elapsed / max(len(test_x), 1)


def _evaluate_pooled_detector(
    detector: str,
    train: pd.DataFrame,
    test: pd.DataFrame,
    features: list[str],
) -> tuple[dict[str, float], np.ndarray | None]:
    train_x, test_x = _encode_features(train, test, features)
    train_y = train["is_suspicious"].to_numpy(dtype=int)
    truth = test["is_suspicious"].to_numpy(dtype=int)
    if detector == "Rule-Based Baseline":
        started = time.perf_counter()
        predictions = (
            (test["is_new_ip"].fillna(0).astype(int) == 1)
            & (test["mfa_verified"].fillna(0).astype(int) == 0)
            & (pd.to_numeric(test["privilege_level"], errors="coerce").fillna(0) >= 4)
        ).to_numpy(dtype=int)
        elapsed = (time.perf_counter() - started) * 1000
        scores = predictions.astype(float)
        d_scores = None
    elif detector == "IsolationForest":
        benign = train_y == 0
        if not benign.any():
            raise ValueError("IsolationForest requires benign rows in the training split")
        model = IsolationForest(contamination=0.25, random_state=42)
        model.fit(train_x.loc[benign])
        started = time.perf_counter()
        predictions = (model.predict(test_x) == -1).astype(int)
        scores = -model.decision_function(test_x)
        elapsed = (time.perf_counter() - started) * 1000
        d_scores = None
    else:
        trained = _train_supervised(detector, train_x, train_y)
        predictions, scores, latency = _supervised_predictions(
            detector, trained, train_y, test_x
        )
        elapsed = latency * len(test_x)
        d_scores = (
            scores.copy()
            if detector == "RandomForestClassifier"
            else None
        )
        metrics = _score_metrics(truth, predictions, scores, latency)
        return metrics, d_scores

    latency = elapsed / max(len(test_x), 1)
    return _score_metrics(truth, predictions, scores, latency), d_scores


def _evaluate_arm_a(
    detector: str, train: pd.DataFrame, test: pd.DataFrame
) -> dict[str, float]:
    truth = test["is_suspicious"].to_numpy(dtype=int)
    predictions = np.zeros(len(test), dtype=int)
    scores = np.zeros(len(test), dtype=float)
    elapsed = 0.0
    for cloud in ("AWS", "Azure", "GCP"):
        train_positions = np.flatnonzero(train["cloud_provider"].to_numpy() == cloud)
        test_positions = np.flatnonzero(test["cloud_provider"].to_numpy() == cloud)
        if not len(test_positions):
            continue
        if not len(train_positions):
            raise ValueError(f"Arm A has no training events for {cloud}")
        cloud_train = train.iloc[train_positions]
        cloud_test = test.iloc[test_positions]
        train_x, test_x = _encode_features(cloud_train, cloud_test, LOCAL_FEATURES)
        train_y = cloud_train["is_suspicious"].to_numpy(dtype=int)
        if detector == "Rule-Based Baseline":
            started = time.perf_counter()
            pred = (
                (cloud_test["is_new_ip"].fillna(0).astype(int) == 1)
                & (cloud_test["mfa_verified"].fillna(0).astype(int) == 0)
                & (pd.to_numeric(cloud_test["privilege_level"], errors="coerce").fillna(0) >= 4)
            ).to_numpy(dtype=int)
            score = pred.astype(float)
            elapsed += (time.perf_counter() - started) * 1000
        elif detector == "IsolationForest":
            benign = train_y == 0
            if not benign.any():
                raise ValueError(
                    f"IsolationForest has no benign training events for {cloud}"
                )
            model = IsolationForest(contamination=0.25, random_state=42)
            model.fit(train_x.loc[benign])
            started = time.perf_counter()
            pred = (model.predict(test_x) == -1).astype(int)
            score = -model.decision_function(test_x)
            elapsed += (time.perf_counter() - started) * 1000
        else:
            trained = _train_supervised(detector, train_x, train_y)
            pred, score, latency = _supervised_predictions(
                detector, trained, train_y, test_x
            )
            elapsed += latency * len(test_x)
        predictions[test_positions] = pred
        scores[test_positions] = score

    return _score_metrics(
        truth, predictions, scores, elapsed / max(len(test), 1)
    )


def run_benchmark(
    train: pd.DataFrame,
    test: pd.DataFrame,
    output_path: str | Path = DEFAULT_OUTPUT,
) -> tuple[pd.DataFrame, pd.Series]:
    """Evaluate every detector on every arm and return Arm D RF probabilities."""
    if train.empty or test.empty:
        raise ValueError("Training and test partitions must both contain events")
    if not train["is_suspicious"].isin([0, 1]).all() or not test[
        "is_suspicious"
    ].isin([0, 1]).all():
        raise ValueError("is_suspicious must contain only 0 and 1")

    records: list[dict[str, Any]] = []
    proposed_rf_scores: pd.Series | None = None
    for arm, features in ARM_FEATURES.items():
        for detector in DETECTORS:
            if arm == "Arm A (Independent)":
                metrics = _evaluate_arm_a(detector, train, test)
                d_scores = None
            else:
                metrics, d_scores = _evaluate_pooled_detector(
                    detector, train, test, features
                )
            records.append({"Arm": arm, "Detector": detector, **metrics})
            if arm == "Arm D (Temporal Identity Graph)" and detector == "RandomForestClassifier":
                if d_scores is None:
                    raise RuntimeError("Arm D random-forest scores were not produced")
                proposed_rf_scores = pd.Series(d_scores, index=test.index, name="rf_anomaly_probability")

    benchmark = pd.DataFrame(records)
    destination = Path(output_path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    benchmark.to_csv(destination, index=False)
    if proposed_rf_scores is None:
        raise RuntimeError("Could not produce Arm D random-forest scores")
    return benchmark, proposed_rf_scores


def main() -> None:
    import importlib.util

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    split_path = Path(__file__).with_name("01_data_split.py")
    spec = importlib.util.spec_from_file_location("data_split", split_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Could not load data splitter: {split_path}")
    data_split = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(data_split)
    events = data_split.load_dataset(args.data or data_split.DEFAULT_DATA_PATH)
    train, test = data_split.split_data(events)

    graph_path = Path(__file__).with_name("02_temporal_graph.py")
    graph_spec = importlib.util.spec_from_file_location("temporal_graph", graph_path)
    if graph_spec is None or graph_spec.loader is None:
        raise RuntimeError(f"Could not load temporal graph module: {graph_path}")
    graph_module = importlib.util.module_from_spec(graph_spec)
    graph_spec.loader.exec_module(graph_module)

    train = add_actor_window_features(train)
    test = add_actor_window_features(test)
    train = pd.concat([train, graph_module.compute_graph_features(train)], axis=1)
    test = pd.concat([test, graph_module.compute_graph_features(test)], axis=1)
    benchmark, _ = run_benchmark(train, test, args.output)
    print(benchmark.to_string(index=False))


if __name__ == "__main__":
    main()
