import json
import re
from urllib.parse import unquote
from collections import defaultdict
from typing import Dict, List


class ThreatDetector:
    def __init__(self, signatures_path: str = "signatures.json", brute_force_threshold: int = 3):
        self.brute_force_threshold = brute_force_threshold
        self.signatures = self._load_signatures(signatures_path)
        self.failed_logins_by_ip = defaultdict(int)
        self.ip_attack_counts = defaultdict(int)
        self.attack_type_counts = defaultdict(int)
        self.hourly_attack_counts = defaultdict(int)

    def _load_signatures(self, path: str) -> List[Dict]:
        with open(path, "r", encoding="utf-8") as f:
            raw_sigs = json.load(f)

        compiled = []
        for sig in raw_sigs:
            compiled.append({
                "id": sig["id"],
                "type": sig["type"],
                "name": sig["name"],
                "severity": sig["severity"],
                "regexes": [re.compile(p) for p in sig["patterns"]],
            })
        return compiled

    def _extract_hour_bucket(self, timestamp: str) -> str:
        parts = timestamp.split(":")
        if len(parts) >= 2:
            return f"{parts[0]} {parts[1]}:00"
        return timestamp

    def analyze_entry(self, entry: Dict) -> List[Dict]:
        alerts = []
        decoded_path = unquote(entry["path"])
        target_text = f"{decoded_path} {entry['user_agent']}"

        # 1. Check against signatures.json (SQLi, XSS, Directory Traversal, Scanners)
        for sig in self.signatures:
            for pattern in sig["regexes"]:
                if pattern.search(target_text):
                    alerts.append({
                        "line_number": entry["line_number"],
                        "ip": entry["ip"],
                        "timestamp": entry["timestamp"],
                        "type": sig["type"],
                        "name": sig["name"],
                        "severity": sig["severity"],
                        "evidence": entry["path"],
                    })
                    break

        # 2. Check for Brute Force (3 or more 401 Unauthorized responses per IP)
        if entry["status"] == 401:
            self.failed_logins_by_ip[entry["ip"]] += 1
            if self.failed_logins_by_ip[entry["ip"]] == self.brute_force_threshold:
                alerts.append({
                    "line_number": entry["line_number"],
                    "ip": entry["ip"],
                    "timestamp": entry["timestamp"],
                    "type": "brute_force",
                    "name": f"Brute Force Login Attempt ({self.brute_force_threshold}+ 401s)",
                    "severity": "high",
                    "evidence": f"{entry['method']} {entry['path']} (Status 401)",
                })

        # 3. Group stats by IP, Attack Type, and Hour
        if alerts:
            hour_bucket = self._extract_hour_bucket(entry["timestamp"])
            for alert in alerts:
                self.ip_attack_counts[entry["ip"]] += 1
                self.attack_type_counts[alert["type"]] += 1
                self.hourly_attack_counts[hour_bucket] += 1

        return alerts

    def get_summary_report(self) -> Dict:
        top_attackers = sorted(
            [{"ip": ip, "attack_count": count} for ip, count in self.ip_attack_counts.items()],
            key=lambda x: x["attack_count"],
            reverse=True,
        )
        return {
            "total_alerts": sum(self.attack_type_counts.values()),
            "attacks_by_type": dict(self.attack_type_counts),
            "attacks_per_hour": dict(self.hourly_attack_counts),
            "top_attackers": top_attackers[:10],
        }