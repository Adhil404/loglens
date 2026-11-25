# LogLens — Simplified Security Log Analysis (SIEM-Lite)

LogLens is an automated web server log analysis tool that parses Apache and Nginx Common/Combined Log Format files to detect cyberattacks—including **SQL Injection**, **Cross-Site Scripting (XSS)**, **Directory Traversal**, **Automated Scanners**, and **Brute Force** login attempts.

## Features
- **Streaming Log Parser:** Extracts IP address, timestamp, HTTP method, request path, status code, and user agent using compiled Regular Expressions.
- **Signature & Behavioral Threat Detection:** Matches payloads against `signatures.json` (with URL-decoding) and tracks repeated `401 Unauthorized` bursts per IP.
- **Interactive SIEM-Lite Dashboard:** Visualizes attacks per hour, GeoIP attacker countries, top malicious IPs, and detailed alert evidence, plus a one-click **Load Demo Log** button and **Export Report (JSON)** download.
- **Asynchronous Background Processing:** Decouples file uploads from log analysis via a `Job ID` polling workflow (`POST /upload` → `GET /status/<job_id>`).

## Performance Note: Streaming vs. Loading into RAM
Standard file-reading methods (`file.read()` or `file.readlines()`) load an entire log file into memory at once. For production web server logs ranging from 500 MB to 1 GB+, loading the full file into RAM causes memory spikes, worker crashes, and browser timeouts.

LogLens avoids this bottleneck in three ways:
1. **Chunked Disk Streaming:** Uploaded files are streamed directly to a temporary disk buffer rather than held in memory.
2. **Line-by-Line Iteration (`O(1)` Memory):** The analysis worker iterates over the file descriptor one line at a time (`for line in text_stream:`), discarding each parsed line immediately after regex evaluation so RAM usage remains flat regardless of file size.
3. **Asynchronous Job Queue:** Long-running scans execute in a background worker thread while the frontend polls `/status/<job_id>`, preventing HTTP gateway timeouts.

## Local Setup
