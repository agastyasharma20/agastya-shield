"""High-level API: one-call scan, RAG document filtering, and the ``protect`` decorator."""

from __future__ import annotations

import functools
import time
from typing import Callable, Iterable, List, Optional, Tuple

from .injection import detect_injection, sanitize
from .output import scan_output
from .pii import detect_pii
from .redact import redact, restore, summarize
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


def protect(llm_fn: Optional[Callable] = None, *, redact_pii: bool = True,
            block_injection: bool = True, threshold: float = 0.5, sanitize_input: bool = True,
            scan_responses: bool = True, block_unsafe_output: bool = False,
            system_prompt: Optional[str] = None, canary: Optional[str] = None,
            vault: Optional[Vault] = None, on_event: Optional[Callable[[dict], None]] = None):
    """Wrap any function that sends a prompt to an LLM.

    The wrapped function must take the prompt string as its first argument
    and return the model's reply as a string. It works with every provider
    (OpenAI, Anthropic, Gemini, Ollama, LangChain...) because it only sees
    text in and text out.

    Pipeline:
        prompt -> sanitize -> injection check -> redact PII -> LLM
        reply  -> output scan -> restore PII -> caller

    Use as ``@protect`` or ``@protect(threshold=0.6, ...)``.

    ``on_event`` receives a dict for every step - use it for audit logs.
    The last run's details are on ``wrapped.last_report``.
    """
    def decorate(fn: Callable) -> Callable:
        conversation_vault = vault if vault is not None else Vault()

        def emit(event: str, **data) -> None:
            if on_event:
                on_event({"event": event, "time": time.time(), **data})

        @functools.wraps(fn)
        def wrapped(prompt: str, *args, **kwargs):
            report: dict = {"blocked": False}
            text = prompt

            if sanitize_input:
                text, changes = sanitize(text)
                if changes:
                    report["sanitized"] = changes
                    emit("sanitized", changes=changes)

            if block_injection:
                result = detect_injection(prompt, threshold)  # scan the original, tricks included
                report["injection"] = result.to_dict()
                if result.is_injection:
                    report["blocked"] = True
                    wrapped.last_report = report
                    emit("injection_blocked", score=result.score,
                         rules=[f.rule for f in result.findings])
                    raise InjectionBlocked(result)

            if redact_pii:
                text, _ = redact(text, vault=conversation_vault)
                report["redacted"] = len(conversation_vault)
                emit("redacted", placeholders=len(conversation_vault))

            reply = fn(text, *args, **kwargs)
            if not isinstance(reply, str):
                wrapped.last_report = report
                return reply

            if scan_responses:
                findings = scan_output(reply, system_prompt=system_prompt, canary=canary)
                # Placeholders are expected in the reply; don't flag them as PII.
                report["output_findings"] = [f.to_dict() for f in findings]
                if findings:
                    emit("output_findings", rules=[f.rule for f in findings])
                serious = [f for f in findings if f.weight >= 0.75]
                if block_unsafe_output and serious:
                    report["blocked"] = True
                    wrapped.last_report = report
                    raise OutputBlocked(serious)

            if redact_pii:
                reply = restore(reply, conversation_vault)

            wrapped.last_report = report
            return reply

        wrapped.vault = conversation_vault
        wrapped.last_report = {}
        return wrapped

    if llm_fn is not None and callable(llm_fn):
        return decorate(llm_fn)
    return decorate
