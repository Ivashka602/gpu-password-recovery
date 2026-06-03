"""GPU salted MD5: all salts resident on device, one kernel per wordlist batch."""
from __future__ import annotations

import ctypes
from pathlib import Path

from attack.modes import MODE_TO_ID

ROOT = Path(__file__).resolve().parents[1]
LIB = ROOT / "native" / "libdict_attack.so"
MAX_PW_LEN = 63
SUPPORTED_MODES = frozenset({"md5_pass_salt", "md5_salt_pass"})


class SaltedMd5Cuda:
    def __init__(self, lib_path: Path = LIB) -> None:
        if not lib_path.is_file():
            raise FileNotFoundError(
                f"Нет {lib_path}. Соберите: bash scripts/build_native.sh (WSL + nvcc)"
            )
        self._lib = ctypes.CDLL(str(lib_path))
        self._lib.nir_cuda_available.restype = ctypes.c_int
        self._lib.nir_salted_md5_set.argtypes = [
            ctypes.c_int,
            ctypes.POINTER(ctypes.c_uint8),
            ctypes.c_char_p,
            ctypes.POINTER(ctypes.c_int),
            ctypes.POINTER(ctypes.c_int),
            ctypes.c_int,
        ]
        self._lib.nir_salted_md5_set.restype = ctypes.c_int
        self._lib.nir_salted_md5_clear.restype = None
        self._lib.nir_salted_md5_attack_batch.argtypes = [
            ctypes.c_char_p,
            ctypes.POINTER(ctypes.c_int),
            ctypes.POINTER(ctypes.c_int),
            ctypes.c_int,
        ]
        self._lib.nir_salted_md5_attack_batch.restype = ctypes.c_int
        self._lib.nir_salted_md5_get_results.argtypes = [
            ctypes.POINTER(ctypes.c_int),
            ctypes.POINTER(ctypes.c_int),
            ctypes.c_char_p,
            ctypes.c_int,
        ]
        self._lib.nir_salted_md5_get_results.restype = ctypes.c_int
        if not self._lib.nir_cuda_available():
            raise RuntimeError("CUDA device not available")

        self._digests: list[bytes] = []
        self._n_salts = 0
        self._cracked_salt_idx: set[int] = set()

    def init_salted_md5(self, mode: str, entries: list[tuple[bytes, str]]) -> None:
        self.clear_salted_md5()
        if not entries:
            raise ValueError("empty salted entries")

        mode_id = MODE_TO_ID[mode]
        self._digests = [d for d, _ in entries]

        salt_parts: list[bytes] = []
        salt_off: list[int] = []
        salt_len: list[int] = []
        pos = 0
        for _, salt in entries:
            sb = salt.encode("utf-8", errors="ignore")
            salt_off.append(pos)
            salt_len.append(len(sb))
            salt_parts.append(sb)
            pos += len(sb)

        dig_flat = (ctypes.c_uint8 * (len(entries) * 16))()
        for i, d in enumerate(self._digests):
            hb = d[:16].ljust(16, b"\x00")[:16]
            for j, bb in enumerate(hb):
                dig_flat[i * 16 + j] = bb

        n = len(entries)
        off_a = (ctypes.c_int * n)(*salt_off)
        len_a = (ctypes.c_int * n)(*salt_len)
        rc = self._lib.nir_salted_md5_set(
            mode_id,
            dig_flat,
            b"".join(salt_parts),
            off_a,
            len_a,
            n,
        )
        if rc != 0:
            raise RuntimeError("nir_salted_md5_set failed")
        self._n_salts = n

    def clear_salted_md5(self) -> None:
        self._lib.nir_salted_md5_clear()
        self._digests = []
        self._n_salts = 0
        self._cracked_salt_idx = set()

    def _pack_passwords(self, words: list[str]) -> tuple[bytes, ctypes.Array, ctypes.Array, int] | None:
        blob_parts: list[bytes] = []
        offsets: list[int] = []
        lengths: list[int] = []
        pos = 0
        for w in words:
            if len(w) > MAX_PW_LEN:
                continue
            b = w.encode("utf-8", errors="ignore")
            offsets.append(pos)
            lengths.append(len(b))
            blob_parts.append(b)
            pos += len(b)
        if not offsets:
            return None
        n_pw = len(offsets)
        return (
            b"".join(blob_parts),
            (ctypes.c_int * n_pw)(*offsets),
            (ctypes.c_int * n_pw)(*lengths),
            n_pw,
        )

    def attack_salted_md5_batch(self, words: list[str]) -> dict[bytes, str]:
        if self._n_salts <= 0:
            return {}
        packed = self._pack_passwords(words)
        if packed is None:
            return {}

        blob, off_a, len_a, n_pw = packed
        new_hits = self._lib.nir_salted_md5_attack_batch(blob, off_a, len_a, n_pw)
        if new_hits < 0:
            raise RuntimeError("nir_salted_md5_attack_batch failed")
        if new_hits == 0 or len(self._cracked_salt_idx) >= self._n_salts:
            return {}

        n = self._n_salts
        found_a = (ctypes.c_int * n)()
        plen_a = (ctypes.c_int * n)()
        pw_buf = ctypes.create_string_buffer(n * MAX_PW_LEN)
        rc = self._lib.nir_salted_md5_get_results(found_a, plen_a, pw_buf, n)
        if rc != 0:
            raise RuntimeError("nir_salted_md5_get_results failed")

        new_hits: dict[bytes, str] = {}
        for i in range(n):
            if found_a[i] < 0 or i in self._cracked_salt_idx:
                continue
            plen = plen_a[i]
            if plen <= 0 or plen > MAX_PW_LEN:
                continue
            base = i * MAX_PW_LEN
            pw = pw_buf.raw[base : base + plen].decode("utf-8", errors="replace")
            new_hits[self._digests[i]] = pw
            self._cracked_salt_idx.add(i)
        return new_hits
