"""High-level API: one-call scan, RAG document filtering, and the ``protect`` decorator."""

from __future__ import annotations

import functools
import inspect
import time
from typing import Callable, Iterable, List, Optional, Sequence, Tuple

from .injection import detect_injection, detect_injection_conversation, sanitize
from .output import scan_output
from .pii import detect_pii
from .redact import (DEFAULT_ROLES, _map_content, arestore_stream, redact, redact_messages,
                     restore, restore_stream, summarize)
from .types import InjectionResult, Vault


class ShieldError(Exception):
    """Base error for blocked requests."""


class InjectionBlocked(ShieldError):
    def __init__(self, result: InjectionResult):
        self.result = result
        reasons = ", ".join(f.rule for f in result.findings[:3])
        super().__init__(f"Prompt injection blocked (score {result.score}, {reasons}).")


class OutputBlocked(ShieldError):
    def __init__(self, findings):
        self.findings = findings
        super().__init__("Unsafe model output blocked: " + ", ".join(f.rule for f in findings[:3]))


def scan(text: str, threshold: float = 0.5) -> dict:
    """Run every input check on ``text`` and return one combined report."""
    entities = detect_pii(text)
    inj = detect_injection(text, threshold)
    return {
        "safe": not inj.is_injection and not any(e.category == "secret" for e in entities),
        "injection": inj.to_dict(),
        "sensitive_data": summarize(entities),
        "entities": [e.to_dict() for e in entities],
    }


def scan_documents(docs: Iterable, threshold: float = 0.5, get_text: Optional[Callable] = None
                   ) -> Tuple[list, list]:
    """Split RAG chunks into (safe, flagged) before they go into a prompt.

    Works with plain strings, LangChain ``Document`` objects (``page_content``),
    dicts with a "text" / "content" / "page_content" key, or anything plus a
    ``get_text`` function. Flagged items come back as (doc, InjectionResult).

    Example:
        >>> safe, flagged = scan_documents(retriever.invoke(question))
    """
    def text_of(d) -> str:
        if get_text:
            return get_text(d)
        if isinstance(d, str):
            return d
        if isinstance(d, dict):
            for k in ("page_content", "text", "content", "document"):
                if k in d:
                    return str(d[k])
        return str(getattr(d, "page_content", d))

    safe, flagged = [], []
    for d in docs:
        result = detect_injection(text_of(d), threshold)
        if result.is_injection:
            flagged.append((d, result))
        else:
            safe.append(d)
    return safe, flagged


def _is_sync_stream(obj) -> bool:
    return (hasattr(obj, "__next__") and hasattr(obj, "__iter__")
            and not isinstance(obj, (str, bytes, dict, list)))


def _is_async_stream(obj) -> bool:
    return hasattr(obj, "__anext__")


def protect(llm_fn: Optional[Callable] = None, *, redact_pii: bool = True,
            redact_mode: str = "placeholder", allow: Optional[Sequence[str]] = None,
            block_injection: bool = True, threshold: float = 0.5, sanitize_input: bool = True,
            scan_responses: bool = True, block_unsafe_output: bool = False,
            allowed_domains: Optional[Sequence[str]] = None,
            system_prompt: Optional[str] = None, canary: Optional[str] = None,
            vault: Optional[Vault] = None, on_event: Optional[Callable[[dict], None]] = None):
    """Wrap any function that sends a prompt to an LLM.

    The wrapped function's first argument is either a prompt string or a list
    of chat messages (OpenAI / Anthropic format). It can be a normal or an
    ``async`` function, and it can return a string or a stream of string
    chunks (generator / async generator). It works with every provider
    because it only sees text in and text out.

    Pipeline:
        input  -> sanitize -> injection check -> redact PII -> LLM
        output -> scan -> restore PII (chunk-safe when streaming) -> caller

    Use as ``@protect`` or ``@protect(threshold=0.6, redact_mode="fake", ...)``.

    Options:
        redact_mode: "placeholder" (<EMAIL_1>) or "fake" (user1@example.com).
        allow: values never to redact (e.g. your support email).
        allowed_domains: flag links in the reply to any other domain.
        block_unsafe_output: raise OutputBlocked on serious output findings.
            For streams this is checked when the stream ends.
        on_event: receives a dict for every step - use it for audit logs.

    The last run's details are on ``wrapped.last_report`` and the
    conversation's replacements on ``wrapped.vault``.
    """
    if redact_mode not in ("placeholder", "fake"):
        raise ValueError("redact_mode must be 'placeholder' or 'fake' (they are reversible)")

    def decorate(fn: Callable) -> Callable:
        conversation_vault = vault if vault is not None else Vault()

        def emit(event: str, **data) -> None:
            if on_event:
                on_event({"event": event, "time": time.time(), **data})

        def finish(report: dict) -> None:
            wrapped.last_report = report

        # ---- input side -------------------------------------------------
        def prepare(user_input):
            report: dict = {"blocked": False}
            is_chat = isinstance(user_input, (list, tuple))

            if block_injection:
                result = (detect_injection_conversation(user_input, threshold) if is_chat
                          else detect_injection(user_input, threshold))  # original, tricks included
                report["injection"] = result.to_dict()
                if result.is_injection:
                    report["blocked"] = True
                    finish(report)
                    emit("injection_blocked", score=result.score,
                         rules=[f.rule for f in result.findings])
                    raise InjectionBlocked(result)

            data = user_input
            if sanitize_input:
                changes: List[str] = []

                def clean(t: str) -> str:
                    t2, ch = sanitize(t)
                    changes.extend(ch)
                    return t2

                if is_chat:
                    data = [({**m, "content": _map_content(m.get("content"), clean)}
                             if m.get("role") in DEFAULT_ROLES else m) for m in data]
                else:
                    data = clean(data)
                if changes:
                    report["sanitized"] = sorted(set(changes))
                    emit("sanitized", changes=report["sanitized"])

            if redact_pii:
                if is_chat:
                    data, _ = redact_messages(data, vault=conversation_vault, mode=redact_mode,
                                              allow=allow)
                else:
                    data, _ = redact(data, mode=redact_mode, vault=conversation_vault, allow=allow)
                report["redacted"] = len(conversation_vault)
                emit("redacted", replacements=len(conversation_vault))
            return data, report

        # ---- output side ------------------------------------------------
        def check_output(text: str, report: dict) -> None:
            if not scan_responses:
                return
            findings = scan_output(text, system_prompt=system_prompt, canary=canary,
                                   allowed_domains=allowed_domains)
            report["output_findings"] = [f.to_dict() for f in findings]
            if findings:
                emit("output_findings", rules=[f.rule for f in findings])
            serious = [f for f in findings if f.weight >= 0.75]
            if block_unsafe_output and serious:
                report["blocked"] = True
                finish(report)
                raise OutputBlocked(serious)

        def handle_text(reply: str, report: dict) -> str:
            check_output(reply, report)
            if redact_pii:
                reply = restore(reply, conversation_vault)
            finish(report)
            return reply

        def handle_stream(stream, report):
            raw: List[str] = []

            def tap(chunks):
                for c in chunks:
                    raw.append(c)
                    yield c

            source = tap(stream)
            out = restore_stream(source, conversation_vault) if redact_pii else source
            for piece in out:
                yield piece
            check_output("".join(raw), report)
            finish(report)

        async def handle_astream(stream, report):
            raw: List[str] = []

            async def tap(chunks):
                async for c in chunks:
                    raw.append(c)
                    yield c

            source = tap(stream)
            out = arestore_stream(source, conversation_vault) if redact_pii else source
            async for piece in out:
                yield piece
            check_output("".join(raw), report)
            finish(report)

        def handle_reply(reply, report):
            if isinstance(reply, str):
                return handle_text(reply, report)
            if _is_async_stream(reply):
                return handle_astream(reply, report)
            if _is_sync_stream(reply):
                return handle_stream(reply, report)
            finish(report)
            return reply  # dicts, response objects... returned untouched

        # ---- wrappers ---------------------------------------------------
        if inspect.iscoroutinefunction(fn):
            @functools.wraps(fn)
            async def wrapped(user_input, *args, **kwargs):
                data, report = prepare(user_input)
                return handle_reply(await fn(data, *args, **kwargs), report)
        else:
            @functools.wraps(fn)
            def wrapped(user_input, *args, **kwargs):
                data, report = prepare(user_input)
                return handle_reply(fn(data, *args, **kwargs), report)

        wrapped.vault = conversation_vault
        wrapped.last_report = {}
        return wrapped

    if llm_fn is not None and callable(llm_fn):
        return decorate(llm_fn)
    return decorate
