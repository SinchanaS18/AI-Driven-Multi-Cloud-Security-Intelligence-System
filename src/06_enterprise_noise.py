"""Apply a deterministic enterprise-noise stress profile to the synthetic dataset."""

from __future__ import annotations

import numpy as np
import pandas as pd


def apply_enterprise_noise(
    events: pd.DataFrame, random_state: int = 42
) -> pd.DataFrame:
    """Perturb selected benign look-alikes and cross-cloud attack scenarios.

    The label-aware changes create a reproducible synthetic stress-test dataset;
    they are not intended as transformations for unlabeled production events.
    """
    required = {
        "scenario_id",
        "scenario_type",
        "timestamp",
        "cloud_provider",
        "source_ip",
        "is_new_ip",
        "mfa_verified",
        "time_since_prev_event_sec",
        "cross_cloud_hop",
    }
    missing = required.difference(events.columns)
    if missing:
        raise ValueError(f"Dataset is missing noise-profile columns: {sorted(missing)}")

    result = events.copy()
    result["timestamp"] = pd.to_datetime(result["timestamp"], utc=True, errors="raise")
    rng = np.random.default_rng(random_state)

    benign_mask = result["scenario_type"].eq("S3_Benign_LookAlike")
    benign_positions = np.flatnonzero(benign_mask.to_numpy())
    benign_count = round(0.18 * len(benign_positions))
    if benign_count:
        selected = rng.choice(benign_positions, size=benign_count, replace=False)
        remote_count = (benign_count + 1) // 2
        remote_positions = selected[:remote_count]
        mfa_positions = selected[remote_count:]

        result.loc[remote_positions, "is_new_ip"] = 1
        result.loc[remote_positions, "source_ip"] = [
            f"198.51.100.{index + 1}" for index in range(len(remote_positions))
        ]
        result.loc[mfa_positions, "mfa_verified"] = 0

    attack_mask = result["scenario_type"].eq("S1_CrossCloud_Attack")
    attack_ids = np.array(sorted(result.loc[attack_mask, "scenario_id"].unique()))
    selected_count = round(0.22 * len(attack_ids))
    if selected_count:
        selected_attack_ids = rng.choice(attack_ids, size=selected_count, replace=False)
        corporate_ips = sorted(
            result.loc[
                ~attack_mask & result["source_ip"].astype(str).str.startswith("10."),
                "source_ip",
            ]
            .dropna()
            .astype(str)
            .unique()
        )
        if not corporate_ips:
            raise ValueError("No known corporate IPs were found for the attack stress profile")

        cloud_order = {"AWS": 0, "Azure": 1, "GCP": 2}
        for scenario_index, scenario_id in enumerate(sorted(selected_attack_ids)):
            positions = result.index[result["scenario_id"].eq(scenario_id)].tolist()
            ordered_positions = sorted(
                positions,
                key=lambda position: (
                    cloud_order.get(result.at[position, "cloud_provider"], 3),
                    pd.Timestamp(result.at[position, "timestamp"]),
                ),
            )
            corporate_ip = corporate_ips[scenario_index % len(corporate_ips)]
            base_time = min(pd.Timestamp(result.at[position, "timestamp"]) for position in positions)
            previous_cloud = None
            for event_index, position in enumerate(ordered_positions):
                cloud = result.at[position, "cloud_provider"]
                result.at[position, "timestamp"] = base_time + pd.Timedelta(
                    seconds=60 * event_index
                )
                result.at[position, "source_ip"] = corporate_ip
                result.at[position, "is_new_ip"] = 0
                result.at[position, "mfa_verified"] = 1
                result.at[position, "time_since_prev_event_sec"] = (
                    0 if event_index == 0 else 60
                )
                result.at[position, "cross_cloud_hop"] = int(
                    previous_cloud is not None and cloud != previous_cloud
                )
                previous_cloud = cloud

    return result.sort_values("timestamp", kind="mergesort").reset_index(drop=True)
