from dataclasses import dataclass
from datetime import datetime
from typing import Optional


@dataclass
class SecurityEvent:
    timestamp: datetime
    event_type: str
    username: Optional[str]
    source_ip: Optional[str]
    raw_log: str
