from flask import Flask, render_template, request, jsonify, send_file
import pandas as pd
from io import BytesIO
from datetime import datetime
import sqlite3, os, json
from collections import Counter

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024
DB_PATH = os.path.join(os.path.dirname(__file__), "cyberguard.db")
REQUIRED = ["timestamp", "username", "ip_address", "location", "status"]

def init_db():
    with sqlite3.connect(DB_PATH) as con:
        con.execute("""CREATE TABLE IF NOT EXISTS analyses (
            id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL,
            total INTEGER NOT NULL, suspicious INTEGER NOT NULL, high_risk INTEGER NOT NULL,
            source TEXT NOT NULL, results_json TEXT NOT NULL)""")

def parse_logs(df):
    df = df.copy()
    df.columns = [str(c).strip().lower() for c in df.columns]
    missing = [c for c in REQUIRED if c not in df.columns]
    if missing:
        raise ValueError("Missing required columns: " + ", ".join(missing))
    df = df[REQUIRED].copy()
    df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce", utc=True)
    df["username"] = df["username"].fillna("").astype(str).str.strip()
    df["ip_address"] = df["ip_address"].fillna("").astype(str).str.strip()
    df["location"] = df["location"].fillna("Unknown").astype(str).str.strip()
    df["status"] = df["status"].fillna("").astype(str).str.strip().str.lower()
    df = df.dropna(subset=["timestamp"])
    df = df[(df.username != "") & (df.ip_address != "") & (df.status.isin(["success", "failed"]))]
    if df.empty:
        raise ValueError("No valid rows found. Use success/failed status and valid timestamps.")
    df = df.sort_values("timestamp").reset_index(drop=True)
    return df

def analyse(df):
    # Only flags patterns in the uploaded synthetic dataset; no external reputation lookups.
    fail_counts = df[df.status == "failed"].groupby("username").size().to_dict()
    ip_counts = df.groupby("username")["ip_address"].agg(lambda x: set(x)).to_dict()
    loc_counts = df.groupby("username")["location"].agg(lambda x: set(x)).to_dict()
    # Preserve chronological first-seen baselines (do not derive a baseline from unordered sets).
    first_rows = df.drop_duplicates("username", keep="first").set_index("username")
    first_ip = first_rows["ip_address"].to_dict()
    first_loc = first_rows["location"].to_dict()
    results = []
    for _, row in df.iterrows():
        reasons, score = [], 0
        u, ip, loc = row.username, row.ip_address, row.location
        hour = row.timestamp.hour
        if row.status == "failed":
            score += 20
            reasons.append("Failed login attempt")
        if fail_counts.get(u, 0) >= 3 and row.status == "failed":
            score += 30
            reasons.append(f"Repeated failures for this username ({fail_counts[u]} in this dataset)")
        if ip != first_ip.get(u, ip) and len(ip_counts.get(u, set())) > 1:
            score += 20
            reasons.append("IP address differs from this username's first observed IP")
        if loc != first_loc.get(u, loc) and len(loc_counts.get(u, set())) > 1:
            score += 20
            reasons.append("Location differs from this username's first observed location")
        if hour < 5 or hour >= 23:
            score += 15
            reasons.append("Login occurred during an unusual hour (23:00–04:59 UTC)")
        score = min(score, 100)
        level = "High risk" if score >= 70 else ("Suspicious" if score >= 35 else "Normal")
        results.append({
            "timestamp": row.timestamp.strftime("%Y-%m-%d %H:%M:%S UTC"),
            "username": u, "ip_address": ip, "location": loc,
            "status": row.status, "risk_score": int(score),
            "risk_level": level, "reasons": reasons or ["No configured anomaly rule triggered"]
        })
    return results

def dashboard_data(results):
    total = len(results)
    successful = sum(x["status"] == "success" for x in results)
    failed = total - successful
    suspicious = sum(x["risk_level"] != "Normal" for x in results)
    high = sum(x["risk_level"] == "High risk" for x in results)
    dist = Counter(x["risk_level"] for x in results)
    hourly = [0] * 24
    for x in results:
        hour = int(x["timestamp"][11:13])
        hourly[hour] += 1
    return {
        "total": total, "successful": successful, "failed": failed,
        "suspicious": suspicious, "high_risk": high,
        "risk_distribution": {"Normal": dist["Normal"], "Suspicious": dist["Suspicious"], "High risk": dist["High risk"]},
        "hourly": hourly,
        "recent_alerts": [x for x in results if x["risk_level"] != "Normal"][-8:][::-1],
        "results": results
    }

def persist(source, data):
    with sqlite3.connect(DB_PATH) as con:
        con.execute("INSERT INTO analyses(created_at,total,suspicious,high_risk,source,results_json) VALUES(?,?,?,?,?,?)",
                    (datetime.utcnow().isoformat()+"Z", data["total"], data["suspicious"], data["high_risk"], source, json.dumps(data["results"])))

@app.route("/")
def home():
    return render_template("index.html")

@app.route("/api/sample")
def sample():
    base = os.path.dirname(__file__)

    paths = [
        os.path.join(base, "sample_data", "demo_login_logs.csv"),
        os.path.join(base, "demo_login_logs.csv")
    ]

    path = next((p for p in paths if os.path.isfile(p)), None)

    if not path:
        return jsonify({
            "error": "Demo CSV file not found."
        }), 404

    try:
        df = parse_logs(pd.read_csv(path))
        data = dashboard_data(analyse(df))
        persist("demo dataset", data)
        return jsonify(data)
    except Exception as exc:
        return jsonify({"error": str(exc)}), 500

@app.route("/api/analyse", methods=["POST"])
def upload():
    if "file" not in request.files:
        return jsonify({"error": "Choose a CSV file first."}), 400
    file = request.files["file"]
    if not file.filename.lower().endswith(".csv"):
        return jsonify({"error": "Only .csv files are accepted."}), 400
    try:
        df = parse_logs(pd.read_csv(file, on_bad_lines="skip"))
        data = dashboard_data(analyse(df))
        persist(file.filename[:120], data)
        return jsonify(data)
    except Exception as exc:
        return jsonify({"error": str(exc)}), 400

@app.route("/api/report", methods=["POST"])
def report():
    payload = request.get_json(silent=True) or {}
    rows = payload.get("results", [])
    if not isinstance(rows, list) or not rows:
        return jsonify({"error": "Run an analysis before exporting a report."}), 400
    output = BytesIO()
    pd.DataFrame(rows).to_csv(output, index=False)
    output.seek(0)
    return send_file(output, mimetype="text/csv", as_attachment=True, download_name="cyberguard_security_report.csv")

@app.route("/api/history")
def history():
    with sqlite3.connect(DB_PATH) as con:
        rows = con.execute("SELECT id,created_at,total,suspicious,high_risk,source FROM analyses ORDER BY id DESC LIMIT 10").fetchall()
    return jsonify([dict(id=r[0], created_at=r[1], total=r[2], suspicious=r[3], high_risk=r[4], source=r[5]) for r in rows])

@app.errorhandler(413)
def too_large(_):
    return jsonify({"error": "File too large. Maximum upload size is 5 MB."}), 413

init_db()
if __name__ == "__main__":
    app.run(debug=True, host="127.0.0.1", port=5000)
