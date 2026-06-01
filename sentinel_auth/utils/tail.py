import os
import shutil
import subprocess
import time
from datetime import datetime, timedelta
from typing import Iterator, Optional

from sentinel_auth.parsers.authlog import parse_timestamp


def follow(path: str) -> Iterator[str]:
    last_dev_inode: Optional[tuple[int, int]] = None
    f: Optional[open] = None

    while True:
        try:
            stat = os.stat(path)
            current = (stat.st_dev, stat.st_ino)
        except OSError:
            current = None

        if current is not None and last_dev_inode is not None and current != last_dev_inode:
            yield f"[logrotate] {path} was rotated, reopening...\n"
            if f:
                f.close()
                f = None

        if current is not None and (f is None or current != last_dev_inode):
            last_dev_inode = current
            f = open(path, 'r', encoding='utf-8', errors='ignore')
            f.seek(0, 2)

        if f is None:
            time.sleep(1)
            continue

        try:
            line = f.readline()
        except ValueError:
            f.close()
            f = None
            time.sleep(0.1)
            continue

        if not line:
            time.sleep(0.1)
            continue
        yield line


def read_recent(path: str, minutes: int = 60, max_lines: int = 20000) -> Iterator[str]:
    cutoff = datetime.now() - timedelta(minutes=minutes)
    try:
        with open(path, 'r', encoding='utf-8', errors='ignore') as f:
            lines = f.readlines()[-max_lines:]
            for line in lines:
                ts = parse_timestamp(line)
                if ts and ts >= cutoff:
                    yield line
    except FileNotFoundError:
        return


def has_journalctl() -> bool:
    return shutil.which('journalctl') is not None


def follow_journal(unit: str = 'sshd') -> Iterator[str]:
    if not has_journalctl():
        raise RuntimeError('journalctl not available')
    cmd = ['journalctl', '-f', '-o', 'short-iso']
    if unit:
        cmd += ['-t', unit]
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    try:
        for line in p.stdout:
            yield line
    finally:
        try:
            p.terminate()
        except Exception:
            pass


def read_recent_journal(minutes: int = 60, unit: str = 'sshd') -> Iterator[str]:
    if not has_journalctl():
        return
    since_ts = (datetime.now() - timedelta(minutes=minutes)).strftime('%Y-%m-%d %H:%M:%S')
    cmd = ['journalctl', '--since', since_ts, '-o', 'short-iso']
    if unit:
        cmd += ['-t', unit]
    try:
        out = subprocess.check_output(cmd, stderr=subprocess.DEVNULL, text=True)
        for line in out.splitlines():
            yield line + '\n'
    except subprocess.CalledProcessError:
        return
