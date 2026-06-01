import sqlite3
from typing import Optional

from sentinel_auth.config import get
from sentinel_auth.models.event import SecurityEvent


class EventDatabase:
    def __init__(self, db_file: Optional[str] = None):
        if db_file is None:
            db_file = get('database')
        self.conn = sqlite3.connect(db_file)
        self.conn.execute(
            'CREATE TABLE IF NOT EXISTS events('
            'id INTEGER PRIMARY KEY,'
            'timestamp TEXT,'
            'event_type TEXT,'
            'username TEXT,'
            'source_ip TEXT,'
            'raw_log TEXT)'
        )

    def save_event(self, event: SecurityEvent) -> None:
        self.conn.execute(
            'INSERT INTO events(timestamp,event_type,username,source_ip,raw_log) VALUES(?,?,?,?,?)',
            (str(event.timestamp), event.event_type, event.username, event.source_ip, event.raw_log),
        )
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()
