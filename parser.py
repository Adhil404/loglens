import re
from typing import Dict, Optional

# Robust Regex supporting both Apache/Nginx Common Log Format (CLF) and Combined Log Format
LOG_PATTERN = re.compile(
    r'^(?P<ip>(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]+)\s+'   # IPv4 or IPv6 address
    r'(?P<ident>\S+)\s+'                                  # Identd (usually -)
    r'(?P<user>\S+)\s+'                                   # Auth user (usually -)
    r'\[(?P<timestamp>[^\]]+)\]\s+'                       # Timestamp inside [ ]
    r'"(?P<method>[A-Z]+)\s+'                             # HTTP Method (GET, POST, etc.)
    r'(?P<path>.+?)'                                      # Request Path (allows spaces in raw payloads)
    r'(?:\s+HTTP/\d(?:\.\d)?)?"\s+'                       # Optional HTTP version
    r'(?P<status>\d{3})\s+'                               # 3-digit HTTP Status Code
    r'(?P<bytes>\d+|-)'                                   # Response size in bytes or '-'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<user_agent>[^"]*)")?$'  # Optional Referer & User Agent
)


def parse_log_line(line: str, line_number: int = 0) -> Optional[Dict[str, object]]:
    cleaned = line.strip()
    if not cleaned:
        return None

    match = LOG_PATTERN.match(cleaned)
    if not match:
        return None

    data = match.groupdict()
    return {
        "line_number": line_number,
        "ip": data["ip"],
        "timestamp": data["timestamp"],
        "method": data["method"],
        "path": data["path"],
        "status": int(data["status"]),
        "bytes": int(data["bytes"]) if data["bytes"].isdigit() else 0,
        "user_agent": data.get("user_agent") or "Unknown",
    }