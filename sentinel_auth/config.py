from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Optional

import yaml

DEFAULT_CONFIG = {
    'auth_log': '/var/log/auth.log',
    'database': 'sentinelauth.db',
    'bruteforce_thresholds': [3, 10, 25],
    'bruteforce_window_minutes': 5,
}

_config_cache: Optional[dict[str, Any]] = None


def _find_config() -> Path | None:
    candidates = [
        Path.cwd() / 'config.yaml',
        Path.cwd() / 'config.local.yaml',
        Path(__file__).parent.parent / 'config.yaml',
    ]
    for p in candidates:
        if p.exists():
            return p
    return None


def load() -> dict[str, Any]:
    global _config_cache
    if _config_cache is not None:
        return _config_cache

    cfg = dict(DEFAULT_CONFIG)

    config_path = _find_config()
    if config_path:
        with open(config_path) as f:
            cfg.update(yaml.safe_load(f) or {})

    cfg['auth_log'] = os.getenv('SENTINEL_AUTH_LOG', cfg['auth_log'])
    cfg['database'] = os.getenv('SENTINEL_DATABASE', cfg['database'])

    _config_cache = cfg
    return cfg


def get(key: str, default=None):
    return load().get(key, default)
