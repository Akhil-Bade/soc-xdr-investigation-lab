# Installation

## Requirements

- Python 3.12
- pip

## Steps

```bash
git clone https://github.com/Akhil-DSec/soc-xdr-investigation-lab.git
cd soc-xdr-investigation-lab
python -m venv .venv
.venv/bin/pip install -r requirements.txt
python scripts/generate_sample_data.py
```

## Run the CLI

```bash
.venv/bin/python cli.py data/attack.json
.venv/bin/python cli.py data/normal.json
.venv/bin/python cli.py data/mixed.json --json reports/mixed.json --md reports/mixed.md
```

Exit codes: `0` = no alerts, `1` = alerts found, `2` = error
(missing file, unreadable input, unknown rule).

Useful flags: `--rule beaconing` (run one rule), `--severity Critical`
(show one severity), `--db data/soc.db` (store events/alerts in SQLite).

## Run the dashboard

```bash
.venv/bin/streamlit run app.py
```

Open the URL Streamlit prints (usually http://localhost:8501). Pick a
dataset in the sidebar; the queue, alert detail, cases, playbooks and
handoff tabs all read from the same detection run.

## Run the tests

```bash
.venv/bin/python -m pytest -v
```

## Regenerate the diagrams

```bash
.venv/bin/python scripts/make_diagrams.py
```

This re-runs detection on the real datasets and rewrites
`docs/architecture.png` and the two charts in `docs/screenshots/`.
