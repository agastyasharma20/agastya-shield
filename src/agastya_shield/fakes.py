"""Realistic, format-valid fake values for ``redact(mode="fake")``.

LLMs reason better about "riya@example.com" than about "<EMAIL_1>", and some
downstream code validates formats. Each fake:
  * has the same shape as the real value and passes the same checksum
    (a fake Aadhaar passes Verhoeff, a fake card passes Luhn);
  * uses reserved test ranges where they exist (example.com, 192.0.2.0/24,
    the 4000 0000 test card prefix) so it can't belong to a real person;
  * is deterministic: the n-th fake of a type is always the same.
"""

from __future__ import annotations

import random
import string
from typing import Callable, Dict, Optional

from . import validators as v

_UP = string.ascii_uppercase
_DIG = string.digits


def _rng(kind: str, n: int) -> random.Random:
    return random.Random(f"agastya-shield:{kind}:{n}")


def fake_email(n: int, original: str) -> str:
    return f"user{n}@example.com"


def fake_in_phone(n: int, original: str) -> str:
    r = _rng("phone", n)
    number = "9" + "".join(r.choice(_DIG) for _ in range(9))
    if original.startswith("+91"):
        sep = original[3] if len(original) > 3 and not original[3].isdigit() else ""
        return f"+91{sep}{number[:5]} {number[5:]}" if " " in original[4:] else f"+91{sep}{number}"
    return number


def fake_aadhaar(n: int, original: str) -> str:
    r = _rng("aadhaar", n)
    base = "9" + "".join(r.choice(_DIG) for _ in range(10))
    full = base + v.verhoeff_check_digit(base)
    sep = next((c for c in original if not c.isdigit()), "")
    return f"{full[:4]}{sep}{full[4:8]}{sep}{full[8:]}" if sep else full


def fake_pan(n: int, original: str) -> str:
    r = _rng("pan", n)
    entity = original[3] if len(original) == 10 else "P"  # keep holder type (P=person, C=company)
    return ("".join(r.choice(_UP) for _ in range(3)) + entity + r.choice(_UP)
            + "".join(r.choice(_DIG) for _ in range(4)) + r.choice(_UP))


def fake_gstin(n: int, original: str) -> str:
    state = original[:2] if original[:2].isdigit() else "27"
    first14 = state + fake_pan(n, original[2:12]) + "1Z"
    return first14 + v.gstin_check_char(first14)


def fake_ifsc(n: int, original: str) -> str:
    return f"FAKE0{n:06d}"


def fake_upi(n: int, original: str) -> str:
    return f"user{n}@upi"


def fake_card(n: int, original: str) -> str:
    r = _rng("card", n)
    base = "400000" + "".join(r.choice(_DIG) for _ in range(9))
    for check in _DIG:
        if v.luhn_valid(base + check):
            full = base + check
            break
    sep = next((c for c in original if not c.isdigit()), "")
    return sep.join(full[i:i + 4] for i in range(0, 16, 4)) if sep else full


def fake_iban(n: int, original: str) -> str:
    r = _rng("iban", n)
    country = original[:2].upper() if original[:2].isalpha() else "DE"
    bban = "".join(r.choice(_DIG) for _ in range(len(original.replace(" ", "")) - 4 or 18))
    rearranged = bban + country + "00"
    numeric = "".join(str(int(ch, 36)) for ch in rearranged)
    check = 98 - int(numeric) % 97
    iban = f"{country}{check:02d}{bban}"
    return " ".join(iban[i:i + 4] for i in range(0, len(iban), 4)) if " " in original else iban


def fake_ip(n: int, original: str) -> str:
    return f"192.0.2.{(n % 254) + 1}"  # TEST-NET-1, reserved for documentation


def fake_voter_id(n: int, original: str) -> str:
    r = _rng("epic", n)
    return "".join(r.choice(_UP) for _ in range(3)) + "".join(r.choice(_DIG) for _ in range(7))


def fake_ssn(n: int, original: str) -> str:
    return f"900-{(n % 99) + 1:02d}-{n % 10000:04d}"  # 9xx is never issued


_FAKE_FIRST = ["Aarav", "Diya", "Kabir", "Meera", "Rohan", "Ananya", "Vikram", "Isha", "Arjun",
               "Kavya", "Dev", "Nisha", "Aditya", "Pooja", "Siddharth", "Tara", "Neel", "Riya"]
_FAKE_LAST = ["Verma", "Iyer", "Khanna", "Rao", "Kapoor", "Menon", "Joshi", "Das", "Bose", "Gill"]


def fake_person(n: int, original: str) -> str:
    """Keeps the same number of name parts: 'Riya' -> 'Kabir', 'Riya Sharma' -> 'Kabir Rao'."""
    r = _rng("person", n)
    parts = [r.choice(_FAKE_FIRST)] + [r.choice(_FAKE_LAST) for _ in original.split()[1:]]
    return " ".join(parts)


def fake_dob(n: int, original: str) -> str:
    year = 1980 + n % 25
    if "-" in original and original[:4].isdigit():
        return f"{year}-01-{(n % 28) + 1:02d}"
    sep = next((c for c in original if c in "/-."), "/")
    if any(c.isalpha() for c in original):
        return f"{(n % 28) + 1} January {year}"
    return f"{(n % 28) + 1:02d}{sep}01{sep}{year}"


def fake_pincode(n: int, original: str) -> str:
    code = f"{999000 + n % 1000}"  # 9xxxxx is the Army Postal Service range, not a home address
    return f"{code[:3]} {code[3:]}" if " " in original else code


FAKERS: Dict[str, Callable[[int, str], str]] = {
    "PERSON": fake_person,
    "DATE_OF_BIRTH": fake_dob,
    "IN_PINCODE": fake_pincode,
    "EMAIL": fake_email,
    "IN_PHONE": fake_in_phone,
    "AADHAAR": fake_aadhaar,
    "PAN": fake_pan,
    "GSTIN": fake_gstin,
    "IFSC": fake_ifsc,
    "UPI_ID": fake_upi,
    "CREDIT_CARD": fake_card,
    "IBAN": fake_iban,
    "IP_ADDRESS": fake_ip,
    "VOTER_ID": fake_voter_id,
    "US_SSN": fake_ssn,
}


def faker_for(entity_type: str) -> Optional[Callable[[int, str], str]]:
    """The fake generator for a type, or None (secrets always get placeholders)."""
    return FAKERS.get(entity_type)
