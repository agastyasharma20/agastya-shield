"""Redact sensitive data before it reaches an LLM, and restore it afterwards."""

from __future__ import annotations

import hashlib
import re
from typing import Iterable, List, Optional, Tuple

from .pii import detect_pii
from .types import Entity, Vault

MODES = ("placeholder", "mask", "hash", "remove")


def _mask(value: str) -> str:
    """Keep the last 4 characters: 'ABCDE1234F' -> '******234F'."""
    keep = 4 if len(value) > 8 else 2
    return "*" * (len(value) - keep) + value[-keep:]


def _hash(entity_type: str, value: str) -> str:
    digest = hashlib.sha256(value.encode()).hexdigest()[:10]
    return f"<{entity_type}:{digest}>"


def redact(text: str, mode: str = "placeholder", vault: Optional[Vault] = None,
           types: Optional[Iterable[str]] = None, exclude: Optional[Iterable[str]] = None
           ) -> Tuple[str, Vault]:
    """Replace sensitive data in ``text``.

    Modes:
        placeholder  "<EMAIL_1>" - reversible with ``restore`` (default)
        mask         "******234F" - keeps the last few characters
        hash         "<EMAIL:3f2a9c1b0d>" - same input always gives same hash
        remove       "[REDACTED]"

    Pass the same ``vault`` across calls to keep placeholders consistent
    over a whole conversation.

    Returns:
        (redacted_text, vault)

    Example:
        >>> safe, vault = redact("Mail me at riya@example.com")
        >>> safe
        'Mail me at <EMAIL_1>'
    """
    if mode not in MODES:
        raise ValueError(f"mode must be one of {MODES}")
    vault = vault if vault is not None else Vault()
    entities = detect_pii(text, types=types, exclude=exclude)

    pieces: List[str] = []
    last = 0
    for e in entities:
        pieces.append(text[last:e.start])
        if mode == "placeholder":
            pieces.append(vault.placeholder_for(e.type, e.value))
        elif mode == "mask":
            pieces.append(_mask(e.value))
        elif mode == "hash":
            pieces.append(_hash(e.type, e.value))
        else:
            pieces.append("[REDACTED]")
        last = e.end
    pieces.append(text[last:])
    return "".join(pieces), vault


# LLMs sometimes rewrite "<EMAIL_1>" as "[EMAIL_1]", "EMAIL_1" or "<EMAIL 1>".
_PLACEHOLDER_RE = re.compile(r"[<\[{]?\b([A-Z][A-Z_]*?)[_ ](\d+)\b[>\]}]?")


def restore(text: str, vault: Vault) -> str:
    """Put the original values back into an LLM response."""
    if not len(vault):
        return text

    def swap(m: re.Match) -> str:
        key = f"<{m.group(1)}_{m.group(2)}>"
        return vault.mapping.get(key, m.group(0))

    return _PLACEHOLDER_RE.sub(swap, text)


def has_pii(text: str, types: Optional[Iterable[str]] = None) -> bool:
    return bool(detect_pii(text, types=types))


def summarize(entities: List[Entity]) -> dict:
    """Count entities by type: {'EMAIL': 2, 'AADHAAR': 1}."""
    out: dict = {}
    for e in entities:
        out[e.type] = out.get(e.type, 0) + 1
    return out
