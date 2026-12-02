import os
import random
import time

OUTPUT_FILE = "stress_test_500mb.log"
TARGET_SIZE_MB = 500  # Change to 1024 for a full 1 GB test file

NORMAL_LINES = [
    '192.168.1.45 - - [02/Dec/2026:10:15:12 +0000] "GET /index.html HTTP/1.1" 200 4520 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"\n',
    '10.0.0.14 - - [02/Dec/2026:11:22:05 +0000] "GET /products?category=electronics&page=2 HTTP/1.1" 200 12840 "-" "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X)"\n',
    '172.16.4.88 - - [02/Dec/2026:12:40:19 +0000] "POST /api/cart/add HTTP/1.1" 200 512 "-" "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)"\n',
    '192.168.1.92 - - [02/Dec/2026:13:05:44 +0000] "GET /static/css/main.css HTTP/1.1" 304 0 "-" "Mozilla/5.0 (X11; Linux x86_64)"\n',
]

ATTACK_LINES = [
    '185.220.101.4 - - [02/Dec/2026:10:18:30 +0000] "GET /products?id=1\' OR 1=1-- HTTP/1.1" 200 5410 "-" "sqlmap/1.7.2"\n',
    '45.155.205.91 - - [02/Dec/2026:11:45:10 +0000] "GET /search?q=<script>alert(document.cookie)</script> HTTP/1.1" 200 3210 "-" "Mozilla/5.0"\n',
    '91.240.118.172 - - [02/Dec/2026:12:50:01 +0000] "GET /download?file=../../../../etc/passwd HTTP/1.1" 403 280 "-" "Nikto/2.1.6"\n',
    '103.145.13.22 - - [02/Dec/2026:13:12:00 +0000] "POST /login HTTP/1.1" 401 312 "-" "python-requests/2.31.0"\n',
]


def generate_log(filename: str, target_mb: int):
    target_bytes = target_mb * 1024 * 1024
    written_bytes = 0
    line_count = 0
    start_time = time.time()

    # Pre-build a 1 MB memory block (~98% normal traffic, ~2% attacks) for fast disk generation
    block_lines = []
    block_size = 0
    while block_size < 1024 * 1024:
        line = random.choice(ATTACK_LINES) if random.random() < 0.02 else random.choice(NORMAL_LINES)
        block_lines.append(line)
        block_size += len(line)
    block_payload = "".join(block_lines)
    block_byte_len = len(block_payload.encode("utf-8"))

    print(f"Generating {target_mb} MB synthetic Apache log -> {filename} ...")
    with open(filename, "w", encoding="utf-8") as f:
        while written_bytes < target_bytes:
            f.write(block_payload)
            written_bytes += block_byte_len
            line_count += len(block_lines)

    elapsed = time.time() - start_time
    actual_mb = os.path.getsize(filename) / (1024 * 1024)
    print(f"Done! Created {actual_mb:.1f} MB ({line_count:,} lines) in {elapsed:.2f}s.")


if __name__ == "__main__":
    generate_log(OUTPUT_FILE, TARGET_SIZE_MB)