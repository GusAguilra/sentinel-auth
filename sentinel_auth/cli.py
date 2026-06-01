import argparse
import os
import signal
import sys
from collections import Counter
from datetime import datetime
from typing import Optional

from sentinel_auth import VERSION
from sentinel_auth.color import CLEAR, BOLD, DIM, GREEN, WHITE, RED, YELLOW, CYAN, info, ok, warn, error
from sentinel_auth.config import get
from sentinel_auth.parsers.authlog import AuthLogParser
from sentinel_auth.detectors.bruteforce import BruteforceDetector
from sentinel_auth.detectors.rootlogin import RootLoginDetector
from sentinel_auth.detectors.suspicious import SuspiciousDetector
from sentinel_auth.alerts.console import ConsoleAlert
from sentinel_auth.database.sqlite import EventDatabase
from sentinel_auth.utils.tail import follow, read_recent, has_journalctl, follow_journal, read_recent_journal

CLI_DESCRIPTION = 'SentinelAuth - authentication log monitor'
RUNNING = True

parser = AuthLogParser()
db = EventDatabase()
detectors = [
    BruteforceDetector(
        thresholds=get('bruteforce_thresholds'),
        window_minutes=get('bruteforce_window_minutes'),
    ),
    RootLoginDetector(),
    SuspiciousDetector(),
]

stats = {
    'total_events': 0,
    'total_alerts': 0,
    'by_type': Counter(),
    'by_ip': Counter(),
    'alerts': [],
    'start_time': datetime.now(),
}

INFO_TEXT = (
    f"{BOLD}SentinelAuth {VERSION}{CLEAR}\n"
    "Lightweight authentication monitor and intrusion detection tool for Linux systems.\n\n"
    f"{BOLD}What it does:{CLEAR}\n"
    "  Scans the authentication log for relevant security events.\n"
    "  Detects brute-force attempts (Failed password, Invalid user, Auth failure).\n"
    "  Detects recon scans (Connection closed, Did not receive identification).\n"
    "  Alerts on root logins and tracks all successful logins.\n"
    "  Supports processing recent historical logs before starting live monitoring.\n\n"
    f"{BOLD}Why use it:{CLEAR}\n"
    "  Helps identify potential intrusions or brute-force attacks against the server.\n"
    "  Enables auditing of suspicious behavior both before and during execution.\n"
    "  Provides a local proof-of-concept intrusion detection flow based on logs.\n\n"
    f"{BOLD}Key features:{CLEAR}\n"
    "  Progressive alert thresholds (e.g. 3, 10, 25 failed attempts).\n"
    "  Multi-pattern detection (failed, invalid, auth failure, recon).\n"
    "  Historical log processing for immediate context.\n"
    "  Local SQLite persistence for event recording.\n"
    "  Console alerts with severity-based formatting.\n"
)


def print_header() -> None:
    print()
    print(f"  {BOLD}{WHITE}SentinelAuth {VERSION}{CLEAR}")
    print(f"  {DIM}Lightweight authentication monitor{CLEAR}")
    print(f"  {DIM}Use --info for detailed help{CLEAR}")
    print()


def print_summary(signum=None, frame=None) -> None:
    global RUNNING
    if not RUNNING:
        return
    RUNNING = False

    elapsed = datetime.now() - stats['start_time']
    total_secs = int(elapsed.total_seconds())

    print()
    print(f"  {BOLD}{WHITE}══════════════════════════════════════{CLEAR}")
    print(f"  {BOLD}{WHITE}   SentinelAuth — Summary{CLEAR}")
    print(f"  {BOLD}{WHITE}══════════════════════════════════════{CLEAR}")
    print(f"  {BOLD}Runtime:{CLEAR} {total_secs // 60}m {total_secs % 60}s")
    print(f"  {BOLD}Events:{CLEAR} {stats['total_events']}")
    print(f"  {BOLD}Alerts:{CLEAR} {stats['total_alerts']}")
    print()
    if stats['by_type']:
        print(f"  {BOLD}Events by type:{CLEAR}")
        for etype, count in stats['by_type'].most_common():
            print(f"    {etype}: {count}")
        print()
    if stats['by_ip']:
        print(f"  {BOLD}Top IPs:{CLEAR}")
        for ip, count in stats['by_ip'].most_common(10):
            print(f"    {ip}: {count}")
        print()
    if stats['alerts']:
        print(f"  {BOLD}Alerts triggered:{CLEAR}")
        for a in stats['alerts'][-10:]:
            sev = a.get('severity', '')
            atype = a.get('type', '')
            ip = a.get('ip', '')
            print(f"    {sev:8s} {atype:20s} {ip}")
        print()
    print(f"  {BOLD}{WHITE}══════════════════════════════════════{CLEAR}")
    print()

    db.close()
    raise SystemExit(0)


def process_line(line: str, watch: bool = False) -> None:
    event = parser.parse(line)
    if not event:
        if watch and line.startswith('[logrotate]'):
            info(line.strip())
        return
    stats['total_events'] += 1
    stats['by_type'][event.event_type] += 1
    if event.source_ip:
        stats['by_ip'][event.source_ip] += 1
    db.save_event(event)

    if event.event_type == "SUCCESS_LOGIN":
        if event.username == "root":
            ConsoleAlert.send({
                "severity": "CRITICAL",
                "type": "ROOT_LOGIN",
                "ip": event.source_ip,
            })
        else:
            print(f"  {GREEN}→{CLEAR} Login: {event.username} from {event.source_ip}")
        return

    for d in detectors:
        alert = d.process(event)
        if alert:
            stats['total_alerts'] += 1
            stats['alerts'].append(alert)
            ConsoleAlert.send(alert)


def ask_historical_and_process(auth_log: str, minutes: Optional[int] = None) -> None:
    info(f"Monitoring {auth_log}")
    if minutes is None:
        try:
            prompt = f"{DIM}Read recent historical logs? (15/60/360/custom/no) [15]:{CLEAR} "
            ans = input(prompt).strip().lower()
        except KeyboardInterrupt:
            print()
            info("SentinelAuth stopped before starting historical processing")
            raise SystemExit(0)

        if ans == '' or ans == '15':
            minutes = 15
        elif ans in ('60', '360'):
            minutes = int(ans)
        elif ans == 'custom':
            try:
                custom_prompt = f"{DIM}Enter the number of minutes:{CLEAR} "
                minutes = int(input(custom_prompt).strip())
                if minutes < 0:
                    minutes = 0
            except KeyboardInterrupt:
                print()
                info("SentinelAuth stopped during history configuration")
                raise SystemExit(0)
            except Exception:
                minutes = 0
        elif ans == 'no':
            minutes = 0
        else:
            try:
                minutes = int(ans)
            except Exception:
                minutes = 0

    if minutes and minutes > 0:
        info(f"Reading last {minutes} minutes from {auth_log}...")
        for line in read_recent(auth_log, minutes=minutes):
            process_line(line)
        info("Finished processing historical logs")


def detect_log_source(auth_log: str) -> tuple[str, str]:
    candidates = [auth_log, '/var/log/secure']
    for p in candidates:
        try:
            if os.path.exists(p):
                if os.access(p, os.R_OK):
                    return ('file', p)
                else:
                    if os.geteuid() != 0:
                        warn(f"{p} exists but is not readable by this user.")
                        info("Re-run with elevated privileges (sudo) or run as root.")
                        if has_journalctl():
                            info("journalctl detected — attempting journald fallback.")
                            return ('journal', 'sshd')
                        else:
                            raise SystemExit(1)
                    else:
                        error(f"{p} exists but cannot be read (even as root).")
                        raise SystemExit(1)
        except PermissionError:
            if has_journalctl():
                return ('journal', 'sshd')
            raise
    if has_journalctl():
        return ('journal', 'sshd')
    error("No auth log file found and journalctl is not available.")
    raise SystemExit(1)


def run(watch: bool = False, history_minutes: Optional[int] = None) -> None:
    auth_log = get('auth_log')

    mode, source = detect_log_source(auth_log)
    if mode == 'file':
        info(f"Using log file: {source}")
        auth_log = source
        ask_historical_and_process(auth_log, minutes=history_minutes if watch else None)
        print()
        ok("Starting real-time monitoring (file)")
        print()
        for line in follow(auth_log):
            process_line(line, watch=watch)
    elif mode == 'journal':
        info("Using journald as log source")
        info("Reading recent entries from journald...")
        try:
            for line in read_recent_journal(minutes=history_minutes or 15, unit=source):
                process_line(line)
        except Exception:
            pass
        print()
        ok("Starting real-time monitoring (journald)")
        print()
        for line in follow_journal(unit=source):
            process_line(line)


def main() -> None:
    parser_args = argparse.ArgumentParser(description=CLI_DESCRIPTION)
    parser_args.add_argument('--version', action='version', version=VERSION)
    parser_args.add_argument('--info', action='store_true', help='Show detailed information and exit')
    parser_args.add_argument('-w', '--watch', action='store_true',
                             help='Non-interactive mode: skip historical prompt, start monitoring immediately')
    parser_args.add_argument('-m', '--minutes', type=int, default=None,
                             help='Minutes of history to read (requires --watch, default: 15)')
    args = parser_args.parse_args()

    if args.info:
        print(INFO_TEXT)
        raise SystemExit(0)

    signal.signal(signal.SIGINT, print_summary)

    print_header()
    run(watch=args.watch, history_minutes=args.minutes)


if __name__ == '__main__':
    main()
