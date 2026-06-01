import re
from datetime import datetime
from typing import Optional

from sentinel_auth.models.event import SecurityEvent

SYSLOG_TS_RE = re.compile(r'^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})')
ISO_TS_RE = re.compile(r'^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})')

FAILED_RE = re.compile(r"Failed password for (?:invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+)")
SUCCESS_RE = re.compile(r"Accepted password for (\S+) from (\d+\.\d+\.\d+\.\d+)")
INVALID_USER_RE = re.compile(r"Invalid user (\S+) from (\d+\.\d+\.\d+\.\d+)")
AUTH_FAILURE_RE = re.compile(r"authentication failure.*rhost=(\d+\.\d+\.\d+\.\d+)")
CONNECTION_CLOSED_RE = re.compile(r"Connection closed by authenticating user (\S+) (\d+\.\d+\.\d+\.\d+)")
DID_NOT_RECEIVE_RE = re.compile(r"Did not receive identification.*from (\d+\.\d+\.\d+\.\d+)")


def parse_timestamp(line: str) -> datetime:
    m = SYSLOG_TS_RE.match(line)
    if m:
        try:
            ts = datetime.strptime(m.group('ts'), '%b %d %H:%M:%S')
            return ts.replace(year=datetime.now().year)
        except Exception:
            return datetime.now()
    m = ISO_TS_RE.match(line)
    if m:
        try:
            return datetime.strptime(m.group('ts'), '%Y-%m-%dT%H:%M:%S')
        except Exception:
            return datetime.now()
    return datetime.now()


_EVENT_TYPES = [
    (FAILED_RE, "FAILED_LOGIN", 1, 2),
    (INVALID_USER_RE, "INVALID_USER", 1, 2),
    (SUCCESS_RE, "SUCCESS_LOGIN", 1, 2),
    (AUTH_FAILURE_RE, "AUTH_FAILURE", 0, 1),
    (CONNECTION_CLOSED_RE, "CONNECTION_CLOSED", 1, 2),
    (DID_NOT_RECEIVE_RE, "DID_NOT_RECEIVE_IDENT", 0, 1),
]


class AuthLogParser:
    def parse(self, line: str) -> Optional[SecurityEvent]:
        ts = parse_timestamp(line)
        for regex, etype, user_group, ip_group in _EVENT_TYPES:
            m = regex.search(line)
            if m:
                username = m.group(user_group) if user_group else None
                source_ip = m.group(ip_group)
                return SecurityEvent(ts, etype, username, source_ip, line)
        return None
