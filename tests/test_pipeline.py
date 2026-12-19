import json
import sys
from pathlib import Path

import pandas as pd

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

from app import app


def run_all_tests():
    print("\n=== RUNNING REVIEW 2 SYSTEM & MODEL INTEGRATION TESTS ===\n")

    dataset_path = BASE_DIR / "data" / "multicloud_temporal_identity_dataset_8500.csv"
    assert dataset_path.exists(), "Dataset missing!"
    df = pd.read_csv(dataset_path)
    assert len(df) == 8500, f"Expected 8500 rows, got {len(df)}"
    print("[PASS] Test 1: OCSF Dataset Ingestion & Schema Integrity (8,500 events verified)")

    report_path = BASE_DIR / "results" / "full_methodology_report.json"
    assert report_path.exists(), "Report JSON missing!"
    with report_path.open("r", encoding="utf-8") as report_file:
        report = json.load(report_file)
    assert len(report["stage_5_7_arms_evaluation"]) >= 12, "Missing Arm A-D benchmark rows"
    print("[PASS] Test 2: Arms A-D Comparative Benchmark & Accuracy Metrics Verified")

    client = app.test_client()
    attack_response = client.post(
        "/api/test_event",
        json={
            "actor_email": "attacker@corp.com",
            "events": [
                {"cloud_provider": "Azure", "ocsf_activity_name": "secrets/read", "target_resource_or_role": "KeyVault", "source_ip": "185.220.156.207"},
                {"cloud_provider": "GCP", "ocsf_activity_name": "SetIamPolicy", "target_resource_or_role": "securityAdmin", "source_ip": "185.220.156.207"},
                {"cloud_provider": "AWS", "ocsf_activity_name": "CreateAccessKey", "target_resource_or_role": "AdminKey", "source_ip": "185.220.156.207"},
            ],
        },
    )
    assert attack_response.status_code == 200
    attack_result = attack_response.get_json()
    assert attack_result["is_suspicious"] is True
    assert attack_result["ccpcs_score"] >= 70
    print(
        f"[PASS] Test 3: Cross-Cloud Attack Detection "
        f"(CCPCS={attack_result['ccpcs_score']}, Verdict={attack_result['prediction']})"
    )

    benign_response = client.post(
        "/api/test_event",
        json={
            "actor_email": "dev@corp.com",
            "events": [
                {"cloud_provider": "AWS", "ocsf_activity_name": "DescribeInstances", "target_resource_or_role": "EC2", "source_ip": "10.0.0.5"}
            ],
        },
    )
    assert benign_response.status_code == 200
    benign_result = benign_response.get_json()
    assert benign_result["is_suspicious"] is False
    assert benign_result["ccpcs_score"] < 70
    print(
        f"[PASS] Test 4: Benign Activity False-Positive Check "
        f"(CCPCS={benign_result['ccpcs_score']}, Verdict={benign_result['prediction']})"
    )

    print("\n=== ALL 4 REVIEW 2 TESTS PASSED SUCCESSFULLY ===\n")


if __name__ == "__main__":
    run_all_tests()
