"""Load, validate, and split the temporal identity event dataset."""

from __future__ import annotations

import argparse
from pathlib import Path

import pandas as pd
from sklearn.model_selection import GroupShuffleSplit

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DATA_PATH = ROOT / "data" / "multicloud_temporal_identity_dataset_8500.csv"
DEFAULT_OUTPUT_DIR = ROOT / "results"

REQUIRED_COLUMNS = {
    "event_id",
    "timestamp",
    "scenario_id",
    "scenario_type",
    "is_suspicious",
    "cloud_provider",
    "ocsf_class_name",
    "ocsf_activity_name",
    "federated_actor_id",
    "actor_email",
    "provider_identity",
    "target_resource_or_role",
    "privilege_level",
    "source_ip",
    "is_new_ip",
    "mfa_verified",
    "session_id",
    "time_since_prev_event_sec",
    "cross_cloud_hop",
}


def load_dataset(path: str | Path = DEFAULT_DATA_PATH) -> pd.DataFrame:
    """Load the CSV, enforce its required schema, and sort in UTC order."""
    data_path = Path(path)
    if not data_path.is_file():
        raise FileNotFoundError(f"Dataset not found: {data_path}")

    events = pd.read_csv(data_path)
    missing_columns = sorted(REQUIRED_COLUMNS.difference(events.columns))
    if missing_columns:
        raise ValueError(f"Dataset is missing required columns: {missing_columns}")
    if events.empty:
        raise ValueError(f"Dataset contains no events: {data_path}")
    if events["scenario_id"].isna().any():
        raise ValueError("scenario_id cannot be empty for a grouped train-test split")

    events["timestamp"] = pd.to_datetime(events["timestamp"], utc=True, errors="coerce")
    invalid_timestamps = int(events["timestamp"].isna().sum())
    if invalid_timestamps:
        raise ValueError(f"Dataset contains {invalid_timestamps} invalid timestamps")

    events["is_suspicious"] = pd.to_numeric(events["is_suspicious"], errors="raise").astype(int)
    if not events["is_suspicious"].isin([0, 1]).all():
        raise ValueError("is_suspicious must contain only 0 and 1")
    return events.sort_values("timestamp", kind="mergesort").reset_index(drop=True)


def split_data(
    events: pd.DataFrame, test_size: float = 0.25, random_state: int = 42
) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Split by scenario so no scenario_id can occur in both partitions."""
    if not 0 < test_size < 1:
        raise ValueError("test_size must be greater than 0 and less than 1")
    splitter = GroupShuffleSplit(
        n_splits=1, test_size=test_size, random_state=random_state
    )
    train_positions, test_positions = next(
        splitter.split(events, groups=events["scenario_id"])
    )
    train = events.iloc[train_positions].sort_values("timestamp", kind="mergesort")
    test = events.iloc[test_positions].sort_values("timestamp", kind="mergesort")
    train_groups = set(train["scenario_id"])
    test_groups = set(test["scenario_id"])
    overlap = train_groups.intersection(test_groups)
    if overlap:
        raise RuntimeError(f"Scenario leakage detected for groups: {sorted(overlap)[:5]}")
    return train.reset_index(drop=True), test.reset_index(drop=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, default=DEFAULT_DATA_PATH)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    args = parser.parse_args()

    events = load_dataset(args.data)
    train, test = split_data(events)
    args.output_dir.mkdir(parents=True, exist_ok=True)
    train.to_csv(args.output_dir / "train_split.csv", index=False)
    test.to_csv(args.output_dir / "test_split.csv", index=False)
    print(
        f"Split {len(events):,} events into {len(train):,} train and "
        f"{len(test):,} test events across disjoint scenarios."
    )


if __name__ == "__main__":
    main()
