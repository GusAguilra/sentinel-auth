# SentinelAuth

Lightweight authentication monitor and intrusion detection tool for Linux.

Scans `/var/log/auth.log` (or journald) for failed/successful SSH login attempts,
detects brute-force attacks with progressive thresholds, and alerts on root logins.

## Features

- **Real-time monitoring** — tails auth.log or journald
- **Historical analysis** — reviews recent logs at startup
- **Multi-pattern detection** — failed logins, invalid users, auth failures, connection closed, missing ident
- **Brute-force detection** — progressive thresholds (3, 10, 25 failures in 5 min)
- **Root login alerts** — immediate CRITICAL alert
- **Logrotate aware** — detects file rotation and reopens automatically
- **Exit summary** — shows event stats, top IPs, and alerts on Ctrl+C
- **Non-interactive mode** — `--watch` for automated/scripted runs
- **SQLite persistence** — all events recorded locally
- **Colored console output** — severity-based formatting
- **journald fallback** — works without auth.log via systemd-journald

## Quick start

```bash
# Install dependencies
pip install -r requirements.txt

# Run (requires root to read auth.log)
sudo python sentinelauth.py
```

## Install as a package

```bash
pip install -e .
sentinel-auth --info
```

## Configuration

Edit `config.yaml` to customize paths and thresholds:

```yaml
auth_log: /var/log/auth.log
database: sentinelauth.db
bruteforce_thresholds: [3, 10, 25]
bruteforce_window_minutes: 5
```

Environment variables override config file values:
- `SENTINEL_AUTH_LOG`
- `SENTINEL_DATABASE`

## Usage

```
python sentinelauth.py              # run interactively (asks for history)
python sentinelauth.py --watch      # non-interactive, skip prompt
python sentinelauth.py --watch --minutes 30  # read 30 min of history, no prompt
python sentinelauth.py --info       # detailed help
python -m sentinel_auth             # same as above
```

Press Ctrl+C to stop and see an event summary (events by type, top IPs, alerts triggered).

## Project structure

```
sentinel_auth/
├── alerts/        # Alert output channels (console)
├── cli.py         # Main CLI logic
├── color.py       # ANSI color helpers
├── config.py      # YAML + env var config loader
├── database/      # SQLite event storage
├── detectors/     # Threat detection engines
├── models/        # Data models
├── parsers/       # Log line parsers
└── utils/         # Log tailing utilities
```

## License

MIT
