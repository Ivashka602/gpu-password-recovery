"""Статус в стиле hashcat (stdout, flush)."""
from __future__ import annotations

import sys
import time


def log(msg: str) -> None:
    print(msg, flush=True)


class ProgressReporter:
    def __init__(
        self,
        *,
        mode: str,
        hash_total: int,
        wordlist_total: int | None,
        status_interval: float = 30.0,
    ) -> None:
        self.mode = mode
        self.hash_total = hash_total
        self.wordlist_total = wordlist_total
        self.status_interval = status_interval
        self.checked = 0
        self.recovered = 0
        self.t0 = time.perf_counter()
        self._last_status = self.t0
        self._batch_no = 0

    def on_start(self, backend: str, hashes_path: str, wordlist_path: str) -> None:
        log(f"=== NIR dictionary attack | mode={self.mode} | backend={backend} ===")
        log(f"Hashes: {hashes_path} ({self.hash_total} digests)")
        wl = f"{wordlist_path}"
        if self.wordlist_total is not None:
            wl += f" ({self.wordlist_total} candidates)"
        log(f"Wordlist: {wl}")
        log("Status timer: on (Ctrl+C to abort)")
        log("---")

    def on_batch(self, batch_size: int, new_cracks: int = 0) -> None:
        self._batch_no += 1
        self.checked += batch_size
        self.recovered += new_cracks
        now = time.perf_counter()
        if now - self._last_status < self.status_interval and self.wordlist_total is not None:
            if self.checked < self.wordlist_total:
                return
        self._last_status = now
        self._print_status()

    def _print_status(self) -> None:
        elapsed = time.perf_counter() - self.t0
        speed = self.checked / elapsed if elapsed > 0 else 0.0
        parts = [
            f"Progress: {self.checked:,}",
            f"Recovered: {self.recovered}/{self.hash_total}",
            f"Speed: {speed:,.0f} H/s",
            f"Elapsed: {elapsed:.0f}s",
        ]
        if self.wordlist_total and self.wordlist_total > 0:
            pct = 100.0 * self.checked / self.wordlist_total
            parts[0] = f"Progress: {self.checked:,}/{self.wordlist_total:,} ({pct:.2f}%)"
            if speed > 0 and self.checked < self.wordlist_total:
                eta = (self.wordlist_total - self.checked) / speed
                parts.append(f"ETA: {eta:.0f}s")
        log(" | ".join(parts))

    def on_finish(self) -> None:
        self._print_status()
        log("---")
        log("Status: Exhausted (full wordlist pass)")
