from typing import Optional

from sentinel_auth.models.event import SecurityEvent


class RootLoginDetector:
    def process(self, event: SecurityEvent) -> Optional[dict]:
        if event.event_type == "SUCCESS_LOGIN" and event.username == "root":
            return {"severity": "CRITICAL", "type": "ROOT_LOGIN", "ip": event.source_ip}
        return None
