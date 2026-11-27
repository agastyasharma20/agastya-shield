"""Checksum validators.

Regex alone flags any 12-digit number as an Aadhaar. Real IDs carry a check
digit, so validating it removes most false positives. These are the official
algorithms used by UIDAI (Verhoeff), card networks (Luhn), GSTN and IBAN.
"""

from __future__ import annotations

import ipaddress
import math
from collections import Counter

# --- Verhoeff (Aadhaar) ------------------------------------------------------

_D = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6], [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4], [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
]
_P = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2], [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 5, 2, 8, 3],
]
_INV = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9]


def digits_only(value: str) -> str:
    return "".join(ch for ch in value if ch.isdigit())


def verhoeff_valid(number: str) -> bool:
    c = 0
    for i, digit in enumerate(reversed(digits_only(number))):
        c = _D[c][_P[i % 8][int(digit)]]
    return c == 0


def verhoeff_check_digit(number: str) -> str:
    """The digit to append to ``number`` to make it Verhoeff-valid."""
    c = 0
    for i, digit in enumerate(reversed(digits_only(number))):
        c = _D[c][_P[(i + 1) % 8][int(digit)]]
    return str(_INV[c])


def aadhaar_valid(value: str) -> bool:
    d = digits_only(value)
    # Aadhaar never starts with 0 or 1, and is never all the same digit.
    return len(d) == 12 and d[0] not in "01" and len(set(d)) > 1 and verhoeff_valid(d)


# --- Luhn (payment cards) ----------------------------------------------------


def luhn_valid(value: str) -> bool:
    d = digits_only(value)
    if not 13 <= len(d) <= 19 or len(set(d)) == 1:
        return False
    total = 0
    for i, ch in enumerate(reversed(d)):
        n = int(ch)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


# --- GSTIN -------------------------------------------------------------------

_GST_CHARS = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"


def gstin_check_char(first14: str) -> str:
    total = 0
    for i, ch in enumerate(first14.upper()):
        product = _GST_CHARS.index(ch) * (2 if i % 2 else 1)
        total += product // 36 + product % 36
    return _GST_CHARS[(36 - total % 36) % 36]


def gstin_valid(value: str) -> bool:
    v = value.upper()
    if len(v) != 15 or not v[:2].isdigit() or not 1 <= int(v[:2]) <= 38:
        return False
    try:
        return gstin_check_char(v[:14]) == v[14]
    except ValueError:
        return False


# --- IBAN (Europe and 80+ countries) -----------------------------------------


def iban_valid(value: str) -> bool:
    v = value.replace(" ", "").upper()
    if not 15 <= len(v) <= 34:
        return False
    rearranged = v[4:] + v[:4]
    try:
        numeric = "".join(str(int(ch, 36)) for ch in rearranged)
    except ValueError:
        return False
    return int(numeric) % 97 == 1


# --- Misc --------------------------------------------------------------------


def ipv4_valid(value: str) -> bool:
    try:
        ip = ipaddress.IPv4Address(value)
    except ValueError:
        return False
    # Version numbers like 1.2.3.4 are common in text; skip unspecified/loopback.
    return not (ip.is_unspecified or ip.is_loopback)


def ipv6_valid(value: str) -> bool:
    try:
        ip = ipaddress.IPv6Address(value)
    except ValueError:
        return False
    return not (ip.is_unspecified or ip.is_loopback)


# Two-letter codes used in Indian driving licences and vehicle registrations.
IN_STATE_CODES = frozenset(
    "AN AP AR AS BR CH CG DD DL DN GA GJ HP HR JH JK KA KL LA LD MH ML MN MP MZ NL OD OR "
    "PB PY RJ SK TN TR TS UK UP WB".split())


def shannon_entropy(value: str) -> float:
    """Bits per character. Random API keys score ~4.5+, English words ~3."""
    if not value:
        return 0.0
    counts = Counter(value)
    n = len(value)
    return -sum(c / n * math.log2(c / n) for c in counts.values())
