import io
import os
import urllib.request
import json
from flask import Flask, request, jsonify, render_template
from parser import parse_log_line
from detector import ThreatDetector

app = Flask(__name__)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
SIGNATURES_FILE = os.path.join(BASE_DIR, "signatures.json")
SAMPLE_LOG_FILE = os.path.join(BASE_DIR, "sample_access.log")
ALLOWED_EXTENSIONS = {".log", ".txt"}

# Simple in-memory cache so we don't look up the same IP twice
GEOIP_CACHE = {}


def is_allowed_file(filename: str) -> bool:
    return any(filename.lower().endswith(ext) for ext in ALLOWED_EXTENSIONS)


def lookup_ip_country(ip: str) -> str:
    """Resolves a public IP address to its country name using ip-api.com (with fallback)."""
    if ip in GEOIP_CACHE:
        return GEOIP_CACHE[ip]

    if ip.startswith(("127.", "192.168.", "10.")):
        GEOIP_CACHE[ip] = "Local / Private Network"
        return GEOIP_CACHE[ip]

    try:
        url = f"http://ip-api.com/json/{ip}?fields=status,country"
        req = urllib.request.urlopen(url, timeout=2)
        data = json.loads(req.read().decode("utf-8"))
        country = data.get("country", "Unknown") if data.get("status") == "success" else "Unknown"
    except Exception:
        country = "Unknown"

    GEOIP_CACHE[ip] = country
    return country


def process_log_stream(text_stream, filename: str):
    detector = ThreatDetector(signatures_path=SIGNATURES_FILE, brute_force_threshold=3)

    total_lines = 0
    parsed_count = 0
    skipped_count = 0
    detected_alerts = []

    for line_number, raw_line in enumerate(text_stream, start=1):
        total_lines += 1
        parsed_entry = parse_log_line(raw_line, line_number=line_number)
        if parsed_entry:
            parsed_count += 1
            alerts = detector.analyze_entry(parsed_entry)
            detected_alerts.extend(alerts)
        else:
            skipped_count += 1

    summary = detector.get_summary_report()

    # Enrich top attackers with GeoIP Country and aggregate counts by country
    country_counts = {}
    for attacker in summary["top_attackers"]:
        country = lookup_ip_country(attacker["ip"])
        attacker["country"] = country
        country_counts[country] = country_counts.get(country, 0) + attacker["attack_count"]

    for alert in detected_alerts:
        alert["country"] = lookup_ip_country(alert["ip"])

    summary["attacks_by_country"] = country_counts

    return {
        "filename": filename,
        "summary": {
            "total_lines_read": total_lines,
            "parsed_entries": parsed_count,
            "skipped_lines": skipped_count,
            **summary,
        },
        "entries": detected_alerts,
    }


@app.route("/", methods=["GET"])
def home():
    return render_template("index.html")


@app.route("/upload", methods=["POST"])
def upload_log_file():
    try:
        if "file" not in request.files:
            return jsonify({"error": "No file part in request."}), 400

        uploaded_file = request.files["file"]
        if not uploaded_file.filename or not is_allowed_file(uploaded_file.filename):
            return jsonify({"error": "Please upload a valid .log or .txt file."}), 400

        text_stream = io.TextIOWrapper(uploaded_file.stream, encoding="utf-8", errors="replace")
        result = process_log_stream(text_stream, uploaded_file.filename)
        return jsonify(result), 200

    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/demo", methods=["POST"])
def load_demo_log():
    """Processes the bundled sample_access.log when the user clicks 'Load Demo Log'."""
    try:
        if not os.path.exists(SAMPLE_LOG_FILE):
            return jsonify({"error": "sample_access.log not found on server."}), 404

        with open(SAMPLE_LOG_FILE, "r", encoding="utf-8", errors="replace") as f:
            result = process_log_stream(f, "sample_access.log (Demo)")
        return jsonify(result), 200

    except Exception as e:
        return jsonify({"error": str(e)}), 500


if __name__ == "__main__":
    app.run(debug=True, port=5000)