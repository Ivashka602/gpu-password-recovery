"""Режимы солёного MD5 (Hashcat -m 10 / -m 20)."""
from __future__ import annotations

SALTED_MODES = frozenset({"md5_pass_salt", "md5_salt_pass"})

MODE_TO_ID: dict[str, int] = {
    "md5_pass_salt": 10,
    "md5_salt_pass": 11,
}
