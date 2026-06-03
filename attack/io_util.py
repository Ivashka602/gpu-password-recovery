from __future__ import annotations

from pathlib import Path


def load_salted_entries(path: Path) -> list[tuple[bytes, str]]:
    out: list[tuple[bytes, str]] = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        s = line.strip().split("#", 1)[0].strip()
        if not s or ":" not in s:
            continue
        h, salt = s.split(":", 1)
        h, salt = h.strip(), salt.strip()
        if len(h) % 2:
            raise ValueError(f"Нечётная длина hex: {h[:40]}...")
        out.append((bytes.fromhex(h), salt))
    if not out:
        raise ValueError(f"Нет записей hash:salt в {path}")
    return out


def count_wordlist_lines(path: Path, report_every: int = 10_000_000) -> int:
    n = 0
    with path.open(encoding="utf-8", errors="replace") as f:
        for line in f:
            if line.rstrip("\n\r"):
                n += 1
            if report_every and n > 0 and n % report_every == 0:
                print(f"  counted {n:,} lines...", flush=True)
    return n


def iter_wordlist_batches(path: Path, batch_size: int):
    batch: list[str] = []
    with path.open(encoding="utf-8", errors="replace") as f:
        for line in f:
            s = line.rstrip("\n\r")
            if not s:
                continue
            batch.append(s)
            if len(batch) >= batch_size:
                yield batch
                batch = []
    if batch:
        yield batch
