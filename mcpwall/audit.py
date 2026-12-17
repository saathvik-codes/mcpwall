"""Append-only audit log. Each line carries the hash of the line before it, so editing or deleting a past
entry breaks the chain and `mcpwall audit` reports where.

The running proxy and the CLI (`mcpwall approve` in another terminal) both append to the same file, so each
write takes an exclusive lock on a sidecar file and chains onto the last line actually on disk, never onto a
hash remembered in memory.
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

GENESIS = "0" * 64


def _digest(prev: str, body: dict) -> str:
    return hashlib.sha256((prev + json.dumps(body, sort_keys=True, ensure_ascii=False)).encode()).hexdigest()


@contextmanager
def _file_lock(path: Path) -> Iterator[None]:
    """Exclusive lock across processes, on Windows and POSIX."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a+b") as f:
        if sys.platform == "win32":
            import msvcrt

            f.seek(0)
            while True:
                try:
                    msvcrt.locking(f.fileno(), msvcrt.LK_LOCK, 1)
                    break
                except OSError:   # LK_LOCK gives up after ~10 s; keep waiting
                    continue
            try:
                yield
            finally:
                f.seek(0)
                msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            fcntl.flock(f, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(f, fcntl.LOCK_UN)


def _last_hash(path: Path) -> str:
    """Hash of the last complete line, reading only the end of the file."""
    if not path.exists():
        return GENESIS
    with open(path, "rb") as f:
        f.seek(0, os.SEEK_END)
        size = f.tell()
        block = b""
        pos = size
        while pos > 0 and block.count(b"\n") < 2:
            step = min(4096, pos)
            pos -= step
            f.seek(pos)
            block = f.read(step) + block
    lines = [ln for ln in block.splitlines() if ln.strip()]
    return json.loads(lines[-1])["hash"] if lines else GENESIS


class AuditLog:
    def __init__(self, path: str | Path | None):
        self.path = Path(path) if path else None
        self._lock = threading.Lock()
        self._prev = GENESIS            # used only when there is no file
        self.entries: list[dict] = []   # kept in memory too, for tests and the bench

    def write(self, event: str, **data) -> dict:
        if "prev" in data or "hash" in data:
            raise ValueError("prev and hash are reserved for the chain")
        body = {"ts": round(time.time(), 3), "event": event, **data}
        with self._lock:
            if not self.path:
                entry = {**body, "prev": self._prev, "hash": _digest(self._prev, body)}
                self._prev = entry["hash"]
            else:
                with _file_lock(self.path.with_suffix(self.path.suffix + ".lock")):
                    prev = _last_hash(self.path)
                    entry = {**body, "prev": prev, "hash": _digest(prev, body)}
                    with self.path.open("a", encoding="utf-8") as f:
                        f.write(json.dumps(entry, ensure_ascii=False) + "\n")
            self.entries.append(entry)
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
