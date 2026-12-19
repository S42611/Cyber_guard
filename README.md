# CyberGuard – Cybercrime Log Anomaly Detector (FOR04)

A local, defensive cybersecurity analytics demo. It analyses **synthetic or user-supplied CSV login logs** and explains rule-based anomaly flags. It does not connect to accounts, query IP reputation, scan networks, or establish that an event is malicious.

## Folder structure

```text
CyberGuard/
├── app.py
├── requirements.txt
├── README.md
├── cyberguard.db          # created automatically on first run
├── sample_data/
│   └── demo_login_logs.csv
├── templates/
│   └── index.html
└── static/
    ├── app.js
    └── style.css
```

## Requirements
- Python 3.9+
- Internet connection for Chart.js and Google Fonts CDN (the Flask app itself runs locally). If offline, charts may not render until Chart.js is downloaded and served locally.

## Install and run

### Windows
```bash
cd CyberGuard
py -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python app.py
```

### macOS / Linux
```bash
cd CyberGuard
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

Open http://127.0.0.1:5000 in your browser. Stop the server with Ctrl+C.

## Android / Termux
```bash
pkg update
pkg install python
cd /path/to/CyberGuard
python -m pip install -r requirements.txt
python app.py
```
Open `http://127.0.0.1:5000` on the same phone. Use a Python-capable editor/file manager to extract the ZIP first. If Pandas installation fails on a particular Android device, run the project on a laptop/desktop or a supported Python environment.

## CSV format

The file must contain these columns (case-insensitive headers):
```csv
timestamp,username,ip_address,location,status
2026-12-18T08:05:00Z,arun,192.0.2.10,Chennai,success
```
- `timestamp`: parseable date/time; interpreted and displayed in UTC.
- `username`, `ip_address`: non-empty strings.
- `location`: text label; may be `Unknown`.
- `status`: `success` or `failed`.
- Invalid timestamps and rows with missing required values / unsupported statuses are skipped. Missing required columns reject the file. Maximum upload size is 5 MB.

## Detection logic

The current engine is intentionally explainable and rule-based:
- Failed attempt: +20.
- Username has 3 or more failed attempts in the uploaded dataset: +30 for each failed row for that username.
- IP differs from the first observed IP for that username: +20.
- Location differs from the first observed location for that username: +20.
- UTC hour from 23:00 through 04:59: +15.
- Total is capped at 100.

Classification:
- 0–34: Normal
- 35–69: Suspicious
- 70–100: High risk

The rules use the first observed IP/location in the dataset as a simple baseline. For a production system, establish a trusted historical baseline, account for VPN/travel/shared networks, tune thresholds, protect logs, add authentication and access control, and validate false-positive rates. Isolation Forest is not enabled in this version; the optional model-based extension was left out to keep the demo deterministic and dependency-light.

## Features
- Dashboard metrics calculated from the latest analysed dataset.
- CSV upload and built-in sample data.
- Explainable event-level risk scores and recent alerts.
- Four Chart.js analytics charts.
- CSV export.
- SQLite analysis history storage (`cyberguard.db`).

## Safety / interpretation
All included demo records and IP addresses are fictional documentation ranges. An anomaly is a review signal, **not confirmation of cybercrime**. Do not upload sensitive real-user logs to this demo. It has no login/authentication and is intended for localhost hackathon demonstration only.
