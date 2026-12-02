import os
import uuid
import threading
import tempfile
import urllib.request
import json
from werkzeug.utils import secure_filename
from flask import Flask, request, jsonify, render_template
from parser import parse_log_line
from detector import ThreatDetector

app = Flask(__name__)

# Allow uploads up to 1 GB (1024 MB)
MAX_UPLOAD_BYTES = 1024 * 1024 * 1024
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_BYTES

# Cap detailed alert rows kept in JSON/UI so massive attack logs never exhaust RAM or freeze the browser
MAX_STORED_ALERTS = 2000
CHUNK_SIZE = 65536  # 64 KB disk write chunks

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
SIGNATURES_FILE = os.path.join(BASE_DIR, "signatures.json")
SAMPLE_LOG_FILE = os.path.join(BASE_DIR, "sample_access.log")
JOB_STORE_DIR = os.path.join(tempfile.gettempdir(), "loglens_jobs")
os.makedirs(JOB_STORE_DIR, exist_ok=True)

ALLOWED_EXTENSIONS = {".log", ".txt"}
GEOIP_CACHE = {}


@app.errorhandler(404)
def handle_404(err):
    if request.path.startswith(("/upload", "/demo", "/status")):
        return jsonify({"error": f"Endpoint not found: {request.path}"}), 404
    return err


@app.errorhandler(413)
def handle_413(err):
    return jsonify({"error": "File exceeds the maximum 1 GB upload limit."}), 413


@app.errorhandler(Exception)
def handle_unexpected_error(err):
    return jsonify({"error": f"Server exception: {str(err)}"}), 500


def save_job(job_id: str, payload: dict):
    os.makedirs(JOB_STORE_DIR, exist_ok=True)
    job_file = os.path.join(JOB_STORE_DIR, f"{job_id}.json")
    tmp_file = f"{job_file}.{uuid.uuid4().hex[:6]}.tmp"
    with open(tmp_file, "w", encoding="utf-8") as f:
        json.dump(payload, f)
    os.replace(tmp_file, job_file)


def load_job(job_id: str):
    if not job_id.isalnum():
        return None
    job_file = os.path.join(JOB_STORE_DIR, f"{job_id}.json")
    if not os.path.exists(job_file):
        return None
    with open(job_file, "r", encoding="utf-8") as f:
        return json.load(f)


def is_allowed_file(filename: str) -> bool:
    return any(filename.lower().endswith(ext) for ext in ALLOWED_EXTENSIONS)


def lookup_ip_country(ip: str) -> str:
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


def run_analysis_job(job_id: str, file_path: str, filename: str, delete_after: bool = False):
    try:
        save_job(job_id, {"job_id": job_id, "status": "processing", "lines_processed": 0})
        detector = ThreatDetector(signatures_path=SIGNATURES_FILE, brute_force_threshold=3)

        total_lines = 0
        parsed_count = 0
        skipped_count = 0
        detected_alerts = []
        alerts_truncated = False

        # O(1) memory line-by-line stream processing
        with open(file_path, "r", encoding="utf-8", errors="replace") as text_stream:
            for line_number, raw_line in enumerate(text_stream, start=1):
                total_lines += 1
                parsed_entry = parse_log_line(raw_line, line_number=line_number)
                if parsed_entry:
                    parsed_count += 1
                    alerts = detector.analyze_entry(parsed_entry)
                    for alert in alerts:
                        if len(detected_alerts) < MAX_STORED_ALERTS:
                            detected_alerts.append(alert)
                        else:
                            alerts_truncated = True
                else:
                    skipped_count += 1

                if total_lines % 25000 == 0:
                    save_job(job_id, {"job_id": job_id, "status": "processing", "lines_processed": total_lines})

        summary = detector.get_summary_report()

        country_counts = {}
        for attacker in summary["top_attackers"]:
            country = lookup_ip_country(attacker["ip"])
            attacker["country"] = country
            country_counts[country] = country_counts.get(country, 0) + attacker["attack_count"]

        for alert in detected_alerts:
            alert["country"] = lookup_ip_country(alert["ip"])

        summary["attacks_by_country"] = country_counts
        summary["alerts_truncated"] = alerts_truncated
        summary["max_stored_alerts"] = MAX_STORED_ALERTS

        save_job(job_id, {
            "job_id": job_id,
            "status": "completed",
            "lines_processed": total_lines,
            "result": {
                "job_id": job_id,
                "filename": filename,
                "summary": {
                    "total_lines_read": total_lines,
                    "parsed_entries": parsed_count,
                    "skipped_lines": skipped_count,
                    **summary,
                },
                "entries": detected_alerts,
            },
        })

    except Exception as e:
        save_job(job_id, {"job_id": job_id, "status": "failed", "error": str(e)})

    finally:
        if delete_after and os.path.exists(file_path):
            os.remove(file_path)


@app.route("/", methods=["GET"])
def home():
    return render_template("index.html")


@app.route("/upload", methods=["POST"])
def upload_log_file():
    if "file" not in request.files:
        return jsonify({"error": "No file chunk in request."}), 400

    uploaded_chunk = request.files["file"]
    raw_name = request.form.get("filename", uploaded_chunk.filename or "uploaded.log")
    upload_id = request.form.get("upload_id", "")
    chunk_index = int(request.form.get("chunk_index", "0"))
    total_chunks = int(request.form.get("total_chunks", "1"))

    filename = secure_filename(raw_name) or "uploaded.log"
    if not is_allowed_file(filename):
        return jsonify({"error": "Please upload a valid .log or .txt file."}), 400

    # Single-request fallback if upload_id is not sent
    if not upload_id:
        temp_fd, temp_path = tempfile.mkstemp(suffix=".log")
        os.close(temp_fd)
        uploaded_chunk.save(temp_path)
    else:
        if not upload_id.isalnum():
            return jsonify({"error": "Invalid upload ID."}), 400

        temp_path = os.path.join(tempfile.gettempdir(), f"upload_{upload_id}.log")
        mode = "wb" if chunk_index == 0 else "ab"

        try:
            with open(temp_path, mode) as out_file:
                while True:
                    piece = uploaded_chunk.stream.read(CHUNK_SIZE)
                    if not piece:
                        break
                    out_file.write(piece)

            if os.path.getsize(temp_path) > MAX_UPLOAD_BYTES:
                os.remove(temp_path)
                return jsonify({"error": "File exceeds the 1 GB limit."}), 413
        except Exception as e:
            if os.path.exists(temp_path):
                os.remove(temp_path)
            return jsonify({"error": str(e)}), 500

        if chunk_index + 1 < total_chunks:
            return jsonify({"status": "chunk_received", "chunk": chunk_index + 1}), 200

    job_id = uuid.uuid4().hex[:8]
    save_job(job_id, {"job_id": job_id, "status": "queued", "lines_processed": 0})

    worker = threading.Thread(
        target=run_analysis_job,
        args=(job_id, temp_path, filename, True),
        daemon=True,
    )
    worker.start()

    return jsonify({"job_id": job_id, "status": "queued"}), 202


@app.route("/demo", methods=["POST"])
def load_demo_log():
    if not os.path.exists(SAMPLE_LOG_FILE):
        return jsonify({"error": "sample_access.log not found on server."}), 404

    job_id = uuid.uuid4().hex[:8]
    save_job(job_id, {"job_id": job_id, "status": "queued", "lines_processed": 0})

    worker = threading.Thread(
        target=run_analysis_job,
        args=(job_id, SAMPLE_LOG_FILE, "sample_access.log (Demo)", False),
        daemon=True,
    )
    worker.start()

    return jsonify({"job_id": job_id, "status": "queued"}), 202


@app.route("/status/<job_id>", methods=["GET"])
def check_job_status(job_id: str):
    job = load_job(job_id)
    if not job:
        return jsonify({"error": "Job ID not found."}), 404
    return jsonify(job), 200


if __name__ == "__main__":
    app.run(debug=True, port=5000)