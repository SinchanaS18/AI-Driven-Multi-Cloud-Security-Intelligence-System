# AI-Driven Multi-Cloud Security Intelligence System

A research prototype for analyzing cloud identity events across AWS, Microsoft
Azure, and Google Cloud Platform. It combines time-windowed activity features,
temporal graph features, and model benchmarks to identify potentially
suspicious cross-cloud privilege activity.

## What it does

- Loads the included multi-cloud event dataset and splits it by scenario to
  keep related events together.
- Builds actor activity and temporal graph features over 15-minute windows.
- Benchmarks detection models and calculates Cross-Cloud Privilege Correlation
  Score (CCPCS) alerts. The pipeline uses a score threshold of 70 for its
  high-risk alert output.
- Serves a local dashboard and JSON endpoints for the prepared reports,
  comparisons, alerts, and test events.

This is a research/demo project, not a cloud access-control tool. Validate
results before using them to make security decisions.

## Requirements

- Python 3
- Packages listed in [`requirements.txt`](requirements.txt)

## Setup

From the project directory, create and activate a virtual environment, then
install dependencies:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

On macOS or Linux, activate the environment with:

```bash
source .venv/bin/activate
```

## Run the analysis pipeline

```bash
python run_pipeline.py
```

By default, the pipeline reads
`data/multicloud_temporal_identity_dataset_8500.csv`, applies its deterministic
enterprise-noise profile, and writes benchmark and alert outputs to `results/`.
To use the data without that profile:

```bash
python run_pipeline.py --no-enterprise-noise
```

To select another input CSV or output directory:

```bash
python run_pipeline.py --data path/to/events.csv --results-dir path/to/results
```

## Run the dashboard

Start the Flask development server:

```bash
python app.py
```

Open <http://127.0.0.1:5000/> in a browser. The development server is for local
testing only; do not expose it to an untrusted network.

### API endpoints

| Method | Endpoint | Purpose |
| --- | --- | --- |
| `GET` | `/` | Dashboard page |
| `GET` | `/api/full_report` | Full methodology report |
| `GET` | `/api/dashboard_data` | Benchmark, high-risk alerts, and cloud counts |
| `POST` | `/api/test_event` | Score a supplied event sequence |

`POST /api/test_event` expects a JSON object with an optional `actor_email` and
an `events` array. Each event can include `cloud_provider`,
`ocsf_activity_name`, `target_resource_or_role`, and `source_ip`.

## Run the tests

Install the requirements, then run the included integration checks:

```bash
python tests/test_pipeline.py
```

## Project layout

```text
app.py                  Flask dashboard and API
run_pipeline.py         End-to-end data and model pipeline
src/                    Data splitting, graph features, models, and scoring
data/                   Input event dataset
results/                Prepared benchmark and alert reports
figures/                Generated analysis figures
templates/              Dashboard HTML
tests/                  Integration checks
```

## Data and security

The dashboard and pipeline use local project files; do not add cloud
credentials, access tokens, or sensitive real-world audit logs to this public
repository. Review data and generated reports before sharing them elsewhere.
