"""Append-only health history in data/history.jsonl. Holds event text only, never secrets."""
from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from pathlib import Path

_LOCK = threading.Lock()
HISTORY_FILE = "history.jsonl"
MAX_DETAIL = 300


def _path(data_dir: str | Path) -> Path:
    return Path(data_dir) / HISTORY_FILE


def record(data_dir: str | Path, event: str, detail: str) -> None:
    entry = {
        "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "event": event[:40],
        "detail": detail[:MAX_DETAIL],
    }
    path = _path(data_dir)
    with _LOCK:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")


def read_recent(data_dir: str | Path, limit: int = 100) -> list[dict]:
    path = _path(data_dir)
    if not path.exists():
        return []
    with _LOCK:
        lines = path.read_text(encoding="utf-8").splitlines()
    events = []
    for line in lines[-max(1, min(limit, 500)):]:
        try:
            events.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return list(reversed(events))
