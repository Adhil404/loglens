# LogLens — Automated Security Log Analysis & SIEM-Lite Dashboard

**Live Demo:** [https://loglens-1-5kkc.onrender.com](https://loglens-1-5kkc.onrender.com)  
**Source Code:** [https://github.com/Adhil404/loglens](https://github.com/Adhil404/loglens)

LogLens is a lightweight Security Information and Event Management (SIEM-lite) web application built with Python and Flask. It parses Apache and Nginx Common Log Format (CLF) access logs using compiled regular expressions, detects web attack patterns and brute-force attempts, maps attacker IP geolocation, and renders an interactive SOC triage dashboard.

---

## Key Features
* **Apache / Nginx CLF Parser (`parser.py`):** Extracts IP address, timestamp, HTTP method, request path, status code, and user agent from unstructured log lines while safely skipping malformed entries.
* **Signature & Stateful Threat Detection (`detector.py` & `signatures.json`):**
  * **Stateless Regex Signatures:** Detects SQL Injection (`' OR 1=1`, `UNION SELECT`), Cross-Site Scripting (`<script>`, `javascript:`), Directory Traversal (`../../etc/passwd`), and automated vulnerability scanners (`sqlmap`, `Nikto`, `dirbuster`)—including URL-encoded payloads via `urllib.parse.unquote()`.
  * **Stateful Brute-Force Tracking:** Tracks per-IP `401 Unauthorized` response frequency and triggers a high-severity alert when an IP exceeds the configured threshold (`brute_force_threshold=3`).
* **Asynchronous Job Queue (`POST /upload` → `GET /status/<job_id>`):** Queues log scans in background worker threads with atomic disk persistence (`tempfile`), allowing the UI to poll real-time line progress without browser timeouts.
* **Interactive SOC Dashboard (`templates/index.html`):** Visualizes incident velocity (attacks per hour), attack vector distribution, GeoIP country breakdown, top malicious IPs, filterable alert evidence drawer, and 1-click **JSON / CSV report export**.
* **One-Click Evaluator Demo:** Includes a **Load Demo Log** button wired to `sample_access.log` for instant verification.

---

## Performance Note: Handling Large Log Files (Up to 1 GB)
Loading a 500 MB–1 GB production log file directly into memory using `file.read()` or `file.readlines()` causes RAM spikes and crashes web workers. LogLens avoids memory bottlenecks using a four-stage streaming architecture:

1. **Chunked Disk Streaming on Upload:** Incoming file uploads are streamed via `request.stream.read(65536)` in **64 KB chunks** directly to temporary disk storage (`tempfile.mkstemp`), keeping upload RAM usage flat regardless of file size (up to 1 GB).
2. **$O(1)$ Line-by-Line Processing:** The background worker iterates over the temporary file one line at a time (`for line_number, raw_line in enumerate(text_stream):`), parsing and evaluating each entry before discarding the line from memory.
3. **Bounded Alert Storage (`MAX_STORED_ALERTS = 2000`):** While summary metrics, hourly timelines, and top attacker counts aggregate **100% of detected threats**, detailed alert rows returned to the browser are capped at the first 2,000 entries to prevent JSON payload bloat or UI lag on heavily attacked logs.
4. **Automatic Ephemeral Cleanup:** A `finally` block deletes temporary uploaded files from disk immediately after analysis completes.

---

## Local Setup & Execution
```bash
git clone [https://github.com/Adhil404/loglens.git](https://github.com/Adhil404/loglens.git)
cd loglens
pip install -r requirements.txt
python app.py