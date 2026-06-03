#!/usr/bin/env python3
"""Словарная атака: солёный MD5 на GPU (CUDA)."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from attack.runner import run_dictionary_attack  # noqa: E402


def main() -> None:
    p = argparse.ArgumentParser(description="GPU словарная атака — солёный MD5 (NIR)")
    p.add_argument("--mode", required=True, choices=["md5_pass_salt", "md5_salt_pass"])
    p.add_argument("--hashes", type=Path, required=True, help="Файл hash:salt, по строке на запись")
    p.add_argument("--wordlist", type=Path, required=True)
    p.add_argument("-o", "--output", type=Path, default=None, help="Файл hex:password (по умолчанию cracked_<mode>.txt)")
    p.add_argument("--status-interval", type=float, default=30.0)
    p.add_argument("--wordlist-lines", type=int, default=None)
    p.add_argument("--skip-wordlist-count", action="store_true")
    args = p.parse_args()

    out = args.output or Path(f"cracked_{args.mode}.txt")

    try:
        result = run_dictionary_attack(
            mode=args.mode,
            hashes_file=args.hashes,
            wordlist_file=args.wordlist,
            output_file=out,
            status_interval=args.status_interval,
            count_wordlist=not args.skip_wordlist_count,
            wordlist_lines=args.wordlist_lines,
        )
    except FileNotFoundError as e:
        print(e, file=sys.stderr)
        sys.exit(2)
    except (ValueError, RuntimeError) as e:
        print(f"Ошибка: {e}", file=sys.stderr)
        sys.exit(1)

    print("---")
    print(f"mode={result.mode} backend={result.backend}")
    print(f"hashes={result.hashes_total} checked={result.candidates_checked}")
    print(f"cracked={len(result.cracked)}/{result.hashes_total}")
    print(f"elapsed_sec={result.elapsed_sec:.2f}")
    if result.output_path:
        print(f"output={result.output_path}")


if __name__ == "__main__":
    main()
