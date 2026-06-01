from collections import defaultdict
from datetime import datetime, timedelta
from typing import Optional

from sentinel_auth.models.event import SecurityEvent

FAILURE_TYPES = {"FAILED_LOGIN", "INVALID_USER", "AUTH_FAILURE"}


class BruteforceDetector:
    def __init__(self, thresholds: Optional[list[int]] = None, window_minutes: int = 5):
        if thresholds is None:
            thresholds = [3, 10, 25]
        self.thresholds = sorted(set(int(t) for t in thresholds))
        self.window = timedelta(minutes=window_minutes)
        self.attempts: dict[str, list[tuple[datetime, str, str]]] = defaultdict(list)
        self.last_alerted: dict[str, int] = {}

    def process(self, event: SecurityEvent) -> Optional[dict]:
        if event.event_type not in FAILURE_TYPES:
            return None
        ip = event.source_ip
        self.attempts[ip].append((event.timestamp, event.username or '?', event.event_type))
        recent = [(t, u, et) for t, u, et in self.attempts[ip] if event.timestamp - t <= self.window]
        self.attempts[ip] = recent
        count = len(recent)
        last = self.last_alerted.get(ip, 0)
        for thr in self.thresholds:
            if count >= thr and thr > last:
                self.last_alerted[ip] = thr
                users = sorted(set(u for _, u, _ in recent))
                methods = sorted(set(et for _, _, et in recent))
                return {
                    "severity": "HIGH",
                    "type": "SSH_BRUTEFORCE",
                    "ip": ip,
                    "attempts": count,
                    "threshold": thr,
                    "users": ", ".join(users),
                    "methods": ", ".join(methods),
                }
        return None
