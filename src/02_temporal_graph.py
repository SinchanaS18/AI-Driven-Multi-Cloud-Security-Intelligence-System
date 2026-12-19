"""Build a temporal identity graph and derive actor-window graph features."""

from __future__ import annotations

from collections import defaultdict, deque
from pathlib import Path
from typing import Any

import networkx as nx
import pandas as pd


def _present(value: Any) -> bool:
    return value is not None and not pd.isna(value) and str(value).strip() != ""


def _typed_node(kind: str, value: Any) -> tuple[str, str] | None:
    if not _present(value):
        return None
    return kind, str(value)


def build_temporal_identity_graph(events: pd.DataFrame) -> nx.MultiDiGraph:
    """Create actor → provider identity → role/resource → session event paths."""
    graph = nx.MultiDiGraph()
    required = {
        "timestamp",
        "cloud_provider",
        "privilege_level",
        "source_ip",
        "ocsf_activity_name",
        "federated_actor_id",
        "provider_identity",
        "target_resource_or_role",
        "session_id",
    }
    missing = required.difference(events.columns)
    if missing:
        raise ValueError(f"Graph input is missing columns: {sorted(missing)}")

    for position, row in enumerate(events.itertuples(index=False)):
        values = row._asdict()
        actor = _typed_node("actor", values["federated_actor_id"])
        identity = _typed_node("identity", values["provider_identity"])
        resource = _typed_node("resource", values["target_resource_or_role"])
        session = _typed_node("session", values["session_id"])
        path_nodes = [actor, identity, resource, session]
        attributes = {
            "timestamp": pd.Timestamp(values["timestamp"]),
            "cloud_provider": values["cloud_provider"],
            "privilege_level": values["privilege_level"],
            "source_ip": values["source_ip"],
            "ocsf_activity_name": values["ocsf_activity_name"],
            "event_position": position,
        }
        for source, target, relation in zip(
            path_nodes, path_nodes[1:], ("actor_identity", "identity_resource", "resource_session")
        ):
            if source is not None and target is not None:
                graph.add_edge(
                    source,
                    target,
                    key=(position, relation),
                    relationship=relation,
                    **attributes,
                )
    return graph


def compute_graph_features(
    events: pd.DataFrame, window_minutes: int = 15
) -> pd.DataFrame:
    """Compute graph features using only events in this input partition."""
    if window_minutes <= 0:
        raise ValueError("window_minutes must be positive")
    if events.empty:
        return pd.DataFrame(
            columns=[
                "clouds_touched_in_window",
                "graph_chain_depth",
                "privilege_delta_in_window",
                "distinct_ips_in_window",
            ],
            index=events.index,
        )

    graph = build_temporal_identity_graph(events)
    edge_references_by_position: dict[int, list[tuple[Any, Any, Any]]] = defaultdict(list)
    for source, target, key, attributes in graph.edges(keys=True, data=True):
        edge_references_by_position[attributes["event_position"]].append(
            (source, target, key)
        )
    frame = events.copy()
    frame["_original_position"] = range(len(frame))
    frame = frame.sort_values("timestamp", kind="mergesort")
    window = pd.Timedelta(minutes=window_minutes)
    actor_windows: dict[str, deque[dict[str, Any]]] = defaultdict(deque)
    output: list[dict[str, int | float]] = [{} for _ in range(len(events))]
    node_columns = (
        ("identity", "provider_identity"),
        ("resource", "target_resource_or_role"),
        ("session", "session_id"),
    )

    for _, record in frame.iterrows():
        position = int(record["_original_position"])
        actor_value = record["federated_actor_id"]
        actor_key = str(actor_value) if _present(actor_value) else f"__missing_actor_{position}"
        timestamp = pd.Timestamp(record["timestamp"])
        linked_nodes = {
            node
            for kind, column in node_columns
            if (node := _typed_node(kind, record[column])) is not None
        }
        current = {
            "position": position,
            "timestamp": timestamp,
            "cloud": record["cloud_provider"],
            "ip": record["source_ip"],
            "privilege": record["privilege_level"],
            "nodes": linked_nodes,
        }
        history = actor_windows[actor_key]
        cutoff = timestamp - window
        while history and history[0]["timestamp"] < cutoff:
            history.popleft()
        history.append(current)

        edge_references = [
            edge
            for item in history
            for edge in edge_references_by_position[item["position"]]
        ]
        window_graph = graph.edge_subgraph(edge_references)
        graph_event_positions = {
            attributes["event_position"]
            for _, _, _, attributes in window_graph.edges(keys=True, data=True)
        }
        window_events = [
            item for item in history if item["position"] in graph_event_positions
        ]
        if not window_events:
            window_events = [current]

        # A chain advances when consecutive events reuse an identity, role, or session node.
        chain_depths: list[int] = []
        prior_nodes: list[set[tuple[str, str]]] = []
        for item in window_events:
            depth = 1
            for prior_index, nodes in enumerate(prior_nodes):
                if nodes.intersection(item["nodes"]):
                    depth = max(depth, chain_depths[prior_index] + 1)
            chain_depths.append(depth)
            prior_nodes.append(item["nodes"])

        privileges = [
            float(item["privilege"])
            for item in window_events
            if _present(item["privilege"])
        ]
        clouds = {
            str(item["cloud"])
            for item in window_events
            if _present(item["cloud"])
        }
        ips = {str(item["ip"]) for item in window_events if _present(item["ip"])}
        output[position] = {
            "clouds_touched_in_window": len(clouds),
            "graph_chain_depth": (
                chain_depths[-1] if window_events and window_events[-1] is current else 1
            ),
            "privilege_delta_in_window": (
                max(privileges) - min(privileges) if privileges else 0.0
            ),
            "distinct_ips_in_window": len(ips),
        }
    return pd.DataFrame(output, index=events.index).astype(
        {
            "clouds_touched_in_window": int,
            "graph_chain_depth": int,
            "privilege_delta_in_window": float,
            "distinct_ips_in_window": int,
        }
    )


if __name__ == "__main__":
    import argparse
    import importlib.util

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--data",
        type=Path,
        default=Path(__file__).resolve().parents[1]
        / "data"
        / "multicloud_temporal_identity_dataset_8500.csv",
    )
    args = parser.parse_args()
    splitter_path = Path(__file__).with_name("01_data_split.py")
    spec = importlib.util.spec_from_file_location("data_split", splitter_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Could not load data splitter: {splitter_path}")
    splitter = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(splitter)
    events = splitter.load_dataset(args.data)
    features = compute_graph_features(events)
    print(f"Built graph with {len(events):,} events; feature sample:")
    print(features.head().to_string(index=False))
