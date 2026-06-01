from collections import defaultdict
from datetime import datetime, timedelta
from typing import Optional

from sentinel_auth.models.event import SecurityEvent

SUSPICIOUS_TYPES = {"CONNECTION_CLOSED", "DID_NOT_RECEIVE_IDENT"}


class SuspiciousDetector:
    def __init__(self, threshold: int = 5, window_minutes: int = 5):
        self.threshold = threshold
        self.window = timedelta(minutes=window_minutes)
        self.events: dict[str, list[datetime]] = defaultdict(list)
        self.last_alerted: set[str] = set()

    def process(self, event: SecurityEvent) -> Optional[dict]:
        if event.event_type not in SUSPICIOUS_TYPES:
            return None
        ip = event.source_ip
        self.events[ip].append(event.timestamp)
        recent = [t for t in self.events[ip] if event.timestamp - t <= self.window]
        self.events[ip] = recent
        if len(recent) >= self.threshold and ip not in self.last_alerted:
            self.last_alerted.add(ip)
            return {
                "severity": "MEDIUM",
                "type": "RECON_SCAN",
                "ip": ip,
                "events": len(recent),
                "details": f"{len(recent)} suspicious connections in {self.window}",
            }
        return None
