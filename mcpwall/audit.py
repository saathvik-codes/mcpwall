"""Append-only audit log. Each line carries the hash of the line before it, so editing or deleting a past
entry breaks the chain and `mcpwall audit` reports where."""
from __future__ import annotations

import hashlib
import json
import threading
import time
from pathlib import Path

GENESIS = "0" * 64


def _digest(prev: str, body: dict) -> str:
    return hashlib.sha256((prev + json.dumps(body, sort_keys=True, ensure_ascii=False)).encode()).hexdigest()


class AuditLog:
    def __init__(self, path: str | Path | None):
        self.path = Path(path) if path else None
        self._lock = threading.Lock()
        self._prev = GENESIS
        self.entries: list[dict] = []   # kept in memory too, for tests and the bench
        if self.path and self.path.exists():
            lines = self.path.read_text(encoding="utf-8").splitlines()
            if lines:
                self._prev = json.loads(lines[-1])["hash"]

    def write(self, event: str, **data) -> dict:
        if "prev" in data or "hash" in data:
            raise ValueError("prev and hash are reserved for the chain")
        with self._lock:
            body = {"ts": round(time.time(), 3), "event": event, **data}
            entry = {**body, "prev": self._prev, "hash": _digest(self._prev, body)}
            self._prev = entry["hash"]
            self.entries.append(entry)
            if self.path:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                with self.path.open("a", encoding="utf-8") as f:
                    f.write(json.dumps(entry, ensure_ascii=False) + "\n")
            return entry


def verify(path: str | Path) -> tuple[bool, int, str]:
    """(ok, entries checked, message)."""
    prev = GENESIS
    n = 0
    for n, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        e = json.loads(line)
        body = {k: v for k, v in e.items() if k not in ("prev", "hash")}
        if e.get("prev") != prev:
            return False, n, f"line {n}: chain broken (an entry before it was removed or reordered)"
        if _digest(prev, body) != e.get("hash"):
            return False, n, f"line {n}: contents were edited after it was written"
        prev = e["hash"]
    return True, n, f"{n} entries, chain intact"
