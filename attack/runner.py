from __future__ import annotations

import time
from dataclasses import dataclass
from pathlib import Path

from attack.gpu_salted_md5 import SaltedMd5Cuda
from attack.io_util import count_wordlist_lines, iter_wordlist_batches, load_salted_entries
from attack.modes import SALTED_MODES
from attack.progress import ProgressReporter, log

WORDLIST_BATCH = 65536


@dataclass
class AttackResult:
    mode: str
    backend: str
    hashes_total: int
    candidates_checked: int
    cracked: dict[str, str]
    elapsed_sec: float
    output_path: str | None = None


def _run_gpu_salted_md5(
    mode: str,
    entries: list[tuple[bytes, str]],
    wordlist: Path,
    smd5: SaltedMd5Cuda,
    prog: ProgressReporter,
) -> tuple[dict[str, str], int]:
    cracked: dict[str, str] = {}
    n_salts = len(entries)
    log(f"Uploading {n_salts:,} salts + digests to GPU...")
    smd5.init_salted_md5(mode, entries)
    log("Running dictionary attack (GPU pw×salt kernel)...")
    checked = 0
    for batch in iter_wordlist_batches(wordlist, WORDLIST_BATCH):
        before = len(cracked)
        for dig, pw in smd5.attack_salted_md5_batch(batch).items():
            cracked.setdefault(dig.hex(), pw)
        prog.on_batch(len(batch) * n_salts, len(cracked) - before)
        checked += len(batch) * n_salts
        if len(cracked) >= n_salts:
            break
    smd5.clear_salted_md5()
    return cracked, checked


def run_dictionary_attack(
    *,
    mode: str,
    hashes_file: Path,
    wordlist_file: Path,
    output_file: Path | None = None,
    status_interval: float = 30.0,
    count_wordlist: bool = True,
    wordlist_lines: int | None = None,
) -> AttackResult:
    mode = mode.lower().strip()
    if mode not in SALTED_MODES:
        raise ValueError(
            f"Режим {mode!r} не поддержан. Доступны: {', '.join(sorted(SALTED_MODES))}"
        )

    wl_total = wordlist_lines
    if count_wordlist and wl_total is None:
        log("Counting wordlist lines...")
        wl_total = count_wordlist_lines(wordlist_file)
        log(f"Wordlist lines: {wl_total:,}")

    t0 = time.perf_counter()

    log("Loading salted hashes...")
    entries = load_salted_entries(hashes_file)
    total = len(entries)
    wl_progress = wl_total * total if wl_total is not None else wl_total
    prog = ProgressReporter(
        mode=mode, hash_total=total, wordlist_total=wl_progress, status_interval=status_interval
    )
    prog.on_start("gpu_cuda", str(hashes_file), str(wordlist_file))
    smd5 = SaltedMd5Cuda()
    cracked, checked = _run_gpu_salted_md5(mode, entries, wordlist_file, smd5, prog)
    prog.on_finish()

    elapsed = time.perf_counter() - t0

    if output_file:
        lines = [f"{h}:{p}" for h, p in sorted(cracked.items())]
        output_file.parent.mkdir(parents=True, exist_ok=True)
        output_file.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")

    return AttackResult(
        mode=mode,
        backend="gpu_cuda",
        hashes_total=total,
        candidates_checked=checked,
        cracked=cracked,
        elapsed_sec=elapsed,
        output_path=str(output_file) if output_file else None,
    )
