"""Redact sensitive data before it reaches an LLM, and restore it afterwards."""

from __future__ import annotations

import copy
import hashlib
import hmac
import re
import secrets
from typing import (AsyncIterable, AsyncIterator, Iterable, Iterator, List, Optional, Sequence,
                    Tuple, Union)

from .fakes import faker_for
from .pii import detect_pii
from .types import Entity, Vault

MODES = ("placeholder", "fake", "mask", "hash", "remove")

# Used by mode="hash" when no key is given. It changes every time Python starts,
# so hashes are only stable within one process. Pass your own `key` for hashes
# that stay the same across runs.
_PROCESS_KEY = secrets.token_bytes(32)


def _mask(value: str) -> str:
    """Keep the last 4 characters: 'ABCDE1234F' -> '******234F'."""
    keep = 4 if len(value) > 8 else 2
    return "*" * (len(value) - keep) + value[-keep:]


def _hash(entity_type: str, value: str, key: Optional[Union[str, bytes]]) -> str:
    """Keyed hash (HMAC-SHA256).

    A plain SHA-256 of an Aadhaar number can be reversed by trying all
    possible numbers, so the hash is always keyed.
    """
    k = key.encode() if isinstance(key, str) else (key or _PROCESS_KEY)
    digest = hmac.new(k, value.encode(), hashlib.sha256).hexdigest()[:12]
    return f"<{entity_type}:{digest}>"


def redact(text: str, mode: str = "placeholder", vault: Optional[Vault] = None,
           types: Optional[Iterable[str]] = None, exclude: Optional[Iterable[str]] = None,
           allow: Optional[Iterable[str]] = None, key: Optional[Union[str, bytes]] = None
           ) -> Tuple[str, Vault]:
    """Replace sensitive data in ``text``.

    Modes:
        placeholder  "<EMAIL_1>" - reversible with ``restore`` (default)
        fake         "user1@example.com" - realistic, format-valid, reversible
        mask         "******234F" - keeps the last few characters
        hash         "<EMAIL:3f2a9c1b0d4e>" - keyed HMAC, stable for the same key
        remove       "[REDACTED]"

    Args:
        vault: pass the same vault across calls to keep replacements
            consistent over a whole conversation.
        allow: values to leave untouched, e.g. your own support email.
        key: secret key for ``mode="hash"`` (default: random per process).

    Returns:
        (redacted_text, vault)

    Example:
        >>> safe, vault = redact("Mail me at riya@example.org")
        >>> safe
        'Mail me at <EMAIL_1>'
    """
    if mode not in MODES:
        raise ValueError(f"mode must be one of {MODES}")
    vault = vault if vault is not None else Vault()
    allowed = {a.strip().lower() for a in allow} if allow else set()
    entities = [e for e in detect_pii(text, types=types, exclude=exclude)
                if e.value.strip().lower() not in allowed]

    pieces: List[str] = []
    last = 0
    for e in entities:
        pieces.append(text[last:e.start])
        if mode == "placeholder":
            pieces.append(vault.placeholder_for(e.type, e.value))
        elif mode == "fake":
            faker = faker_for(e.type)
            if faker is None:
                pieces.append(vault.placeholder_for(e.type, e.value))
            else:
                pieces.append(vault.fake_for(e.type, e.value, lambda n, f=faker, o=e.value: f(n, o)))
        elif mode == "mask":
            pieces.append(_mask(e.value))
        elif mode == "hash":
            pieces.append(_hash(e.type, e.value, key))
        else:
            pieces.append("[REDACTED]")
        last = e.end
    pieces.append(text[last:])
    return "".join(pieces), vault


# LLMs sometimes rewrite "<EMAIL_1>" as "[EMAIL_1]", "EMAIL_1" or "<EMAIL 1>".
_PLACEHOLDER_RE = re.compile(r"[<\[{]?\b([A-Z][A-Z0-9_]*?)[_ ](\d+)\b[>\]}]?")


def _fake_re(vault: Vault) -> Optional["re.Pattern"]:
    if not vault.fakes:
        return None
    keys = sorted(vault.fakes, key=len, reverse=True)
    return re.compile("|".join(re.escape(k) for k in keys))


def restore(text: str, vault: Vault) -> str:
    """Put the original values back into an LLM response."""
    if not len(vault):
        return text

    def swap(m: "re.Match") -> str:
        key = f"<{m.group(1)}_{m.group(2)}>"
        return vault.mapping.get(key, m.group(0))

    fakes = _fake_re(vault)
    if fakes is not None:
        text = fakes.sub(lambda m: vault.mapping[m.group(0)], text)
    return _PLACEHOLDER_RE.sub(swap, text)


# ------------------------------------------------------------------ streaming

def _protected_spans(buf: str, vault: Vault, fakes) -> List[Tuple[int, int]]:
    spans = [m.span() for m in _PLACEHOLDER_RE.finditer(buf)]
    if fakes is not None:
        spans += [m.span() for m in fakes.finditer(buf)]
    return spans


def _holdback(vault: Vault) -> int:
    return max((len(k) for k in vault.mapping), default=0) + 4


def _safe_cut(buf: str, vault: Vault, fakes, hold: int) -> int:
    """How much of ``buf`` can be emitted without splitting a placeholder."""
    cut = len(buf) - hold
    if cut <= 0:
        return 0
    for start, end in _protected_spans(buf, vault, fakes):
        if start < cut < end:
            cut = start
    return cut


def restore_stream(chunks: Iterable[str], vault: Vault) -> Iterator[str]:
    """Restore placeholders in a streamed LLM response.

    Streaming APIs can split "<EMAIL_1>" across chunks ("<EMA" + "IL_1>").
    This holds back just enough text to never emit half a placeholder, so
    users still see the reply appear live.

    Example:
        >>> for piece in restore_stream(llm_stream, vault):
        ...     print(piece, end="")
    """
    fakes = _fake_re(vault)
    hold = _holdback(vault)
    buf = ""
    for chunk in chunks:
        buf += chunk
        cut = _safe_cut(buf, vault, fakes, hold)
        if cut:
            yield restore(buf[:cut], vault)
            buf = buf[cut:]
    if buf:
        yield restore(buf, vault)


async def arestore_stream(chunks: AsyncIterable[str], vault: Vault) -> AsyncIterator[str]:
    """Async version of ``restore_stream``."""
    fakes = _fake_re(vault)
    hold = _holdback(vault)
    buf = ""
    async for chunk in chunks:
        buf += chunk
        cut = _safe_cut(buf, vault, fakes, hold)
        if cut:
            yield restore(buf[:cut], vault)
            buf = buf[cut:]
    if buf:
        yield restore(buf, vault)


# ------------------------------------------------------------- chat messages

DEFAULT_ROLES = ("user", "tool", "function")


def _map_content(content, fn):
    """Apply ``fn`` to the text of a message's content (str or list of parts)."""
    if isinstance(content, str):
        return fn(content)
    if isinstance(content, list):
        out = []
        for part in content:
            if isinstance(part, dict) and isinstance(part.get("text"), str):
                part = {**part, "text": fn(part["text"])}
            elif isinstance(part, str):
                part = fn(part)
            out.append(part)
        return out
    return content


def message_text(message: dict) -> str:
    """Plain text of an OpenAI / Anthropic style chat message."""
    parts: List[str] = []
    _map_content(message.get("content"), lambda t: parts.append(t) or t)
    return "\n".join(parts)


def redact_messages(messages: Sequence[dict], vault: Optional[Vault] = None,
                    roles: Sequence[str] = DEFAULT_ROLES, **redact_kwargs
                    ) -> Tuple[List[dict], Vault]:
    """Redact a list of chat messages (OpenAI / Anthropic format).

    Only messages whose role is in ``roles`` are touched - by default user and
    tool messages, not your own system prompt. Content can be a string or a
    list of parts like ``[{"type": "text", "text": "..."}]``. The input list is
    not modified.
    """
    vault = vault if vault is not None else Vault()
    out = []
    for msg in messages:
        msg = copy.deepcopy(msg)
        if msg.get("role") in roles:
            msg["content"] = _map_content(
                msg.get("content"), lambda t: redact(t, vault=vault, **redact_kwargs)[0])
        out.append(msg)
    return out, vault


def has_pii(text: str, types: Optional[Iterable[str]] = None) -> bool:
    return bool(detect_pii(text, types=types))


def summarize(entities: List[Entity]) -> dict:
    """Count entities by type: {'EMAIL': 2, 'AADHAAR': 1}."""
    out: dict = {}
    for e in entities:
        out[e.type] = out.get(e.type, 0) + 1
    return out
