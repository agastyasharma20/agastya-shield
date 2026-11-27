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


class Shield:
    """A configured security pipeline, shared by ``protect`` and the client wrappers.

    One ``Shield`` = one conversation: it owns the vault, so placeholders stay
    consistent across turns. Use it directly when you control the LLM call:

        sh = Shield(redact_mode="fake", allowed_domains=["acme.com"])
        safe_messages, report = sh.prepare(messages)      # raises InjectionBlocked
        reply = sh.finish(call_llm(safe_messages), report)

    Options:
        redact_pii, redact_mode ("placeholder" | "fake"), allow
        block_injection, threshold, sanitize_input
        scan_responses, block_unsafe_output, allowed_domains, system_prompt, canary
        vault, on_event (receives a dict for every step - e.g. an ``AuditLog``)
        vault_scope: "shared" (default) keeps one vault for every call, so
            placeholders stay consistent across turns of ONE conversation.
            "call" gives each call its own vault - use it on servers that
            handle many users, so one user's data can never be restored into
            another user's reply. Chat APIs resend the whole history on every
            call, so "call" is still consistent within a conversation.
    """

    def __init__(self, *, redact_pii: bool = True, redact_mode: str = "placeholder",
                 allow: Optional[Sequence[str]] = None, block_injection: bool = True,
                 threshold: float = 0.5, sanitize_input: bool = True, scan_responses: bool = True,
                 block_unsafe_output: bool = False, allowed_domains: Optional[Sequence[str]] = None,
                 system_prompt: Optional[str] = None, canary: Optional[str] = None,
                 vault: Optional[Vault] = None, vault_scope: str = "shared",
                 on_event: Optional[Callable[[dict], None]] = None):
        if redact_mode not in ("placeholder", "fake"):
            raise ValueError("redact_mode must be 'placeholder' or 'fake' (they are reversible)")
        if vault_scope not in ("shared", "call"):
            raise ValueError("vault_scope must be 'shared' or 'call'")
        if vault is not None and vault_scope == "call":
            raise ValueError("pass either a vault (shared) or vault_scope='call', not both")
        self.vault_scope = vault_scope
        self.redact_pii = redact_pii
        self.redact_mode = redact_mode
        self.allow = allow
        self.block_injection = block_injection
        self.threshold = threshold
        self.sanitize_input = sanitize_input
        self.scan_responses = scan_responses
        self.block_unsafe_output = block_unsafe_output
        self.allowed_domains = allowed_domains
        self.system_prompt = system_prompt
        self.canary = canary
        self.vault = vault if vault is not None else Vault()
        self.on_event = on_event
        self.last_report: dict = {}
        self._on_done: Optional[Callable[[dict], None]] = None

    # ---------------------------------------------------------------- events
    def emit(self, event: str, **data) -> None:
        if self.on_event:
            self.on_event({"event": event, "time": time.time(), **data})

    def _done(self, report: dict) -> None:
        self.last_report = report
        if self._on_done is not None:
            self._on_done(report)

    # ------------------------------------------------------------ input side
    def prepare(self, user_input, *, system: Optional[str] = None):
        """Check, clean and redact a prompt string or a list of chat messages.

        Returns (safe_input, report). Raises ``InjectionBlocked``.
        ``system`` is an optional separate system prompt (Anthropic style); it is
        never redacted or blocked, only used for leak detection.
        """
        report: dict = {"blocked": False}
        report["vault"] = self.vault if self.vault_scope == "shared" else Vault()
        vault = report["vault"]
        is_chat = isinstance(user_input, (list, tuple))
        if system and not self.system_prompt:
            report["system_prompt"] = system

        if self.block_injection:
            result = (detect_injection_conversation(user_input, self.threshold) if is_chat
                      else detect_injection(user_input, self.threshold))  # original, tricks included
            report["injection"] = result.to_dict()
            if result.is_injection:
                report["blocked"] = True
                self._done(report)
                self.emit("injection_blocked", score=result.score,
                          rules=[f.rule for f in result.findings])
                raise InjectionBlocked(result)

        data = list(user_input) if is_chat else user_input
        if self.sanitize_input:
            changes: List[str] = []

            def clean(t: str) -> str:
                t2, ch = sanitize(t)
                changes.extend(ch)
                return t2

            if is_chat:
                data = [({**m, "content": _map_content(m.get("content"), clean)}
                         if isinstance(m, dict) and m.get("role") in DEFAULT_ROLES else m)
                        for m in data]
            else:
                data = clean(data)
            if changes:
                report["sanitized"] = sorted(set(changes))
                self.emit("sanitized", changes=report["sanitized"])

        if self.redact_pii:
            before = len(vault)
            if is_chat:
                data, _ = redact_messages(data, vault=vault, mode=self.redact_mode, allow=self.allow)
            else:
                data, _ = redact(data, mode=self.redact_mode, vault=vault, allow=self.allow)
            report["redacted"] = len(vault)
            if len(vault) != before:
                self.emit("redacted", new=len(vault) - before, total=len(vault))
        return data, report

    # ----------------------------------------------------------- output side
    def check_output(self, text: str, report: dict) -> None:
        """Scan a full reply; raises ``OutputBlocked`` if configured to."""
        if not self.scan_responses:
            return
        findings = scan_output(text, system_prompt=self.system_prompt or report.get("system_prompt"),
                               canary=self.canary, allowed_domains=self.allowed_domains)
        report["output_findings"] = [f.to_dict() for f in findings]
        if findings:
            self.emit("output_findings", rules=[f.rule for f in findings])
        serious = [f for f in findings if f.weight >= 0.75]
        if self.block_unsafe_output and serious:
            report["blocked"] = True
            self._done(report)
            self.emit("output_blocked", rules=[f.rule for f in serious])
            raise OutputBlocked(serious)

    def vault_for(self, report: dict) -> Vault:
        return report.get("vault") or self.vault

    def restore(self, text: str, report: Optional[dict] = None) -> str:
        if not self.redact_pii:
            return text
        return restore(text, self.vault_for(report or {}))

    def finish(self, reply: str, report: dict) -> str:
        """Scan and restore a complete text reply."""
        self.check_output(reply, report)
        self._done(report)
        return self.restore(reply, report)

    def stream(self, chunks: Iterable[str], report: dict):
        """Restore a stream of text chunks; scans the full text at the end."""
        raw: List[str] = []

        def tap(cs):
            for c in cs:
                raw.append(c)
                yield c

        source = tap(chunks)
        out = restore_stream(source, self.vault_for(report)) if self.redact_pii else source
        for piece in out:
            yield piece
        self.check_output("".join(raw), report)
        self._done(report)

    async def astream(self, chunks, report: dict):
        raw: List[str] = []

        async def tap(cs):
            async for c in cs:
                raw.append(c)
                yield c

        source = tap(chunks)
        out = arestore_stream(source, self.vault_for(report)) if self.redact_pii else source
        async for piece in out:
            yield piece
        self.check_output("".join(raw), report)
        self._done(report)

    def handle(self, reply, report: dict):
        """Route any reply type: str, sync stream, async stream, or other (untouched)."""
        if isinstance(reply, str):
            return self.finish(reply, report)
        if _is_async_stream(reply):
            return self.astream(reply, report)
        if _is_sync_stream(reply):
            return self.stream(reply, report)
        self._done(report)
        return reply


async def _await_then(sh: "Shield", pending, report: dict):
    return sh.handle(await pending, report)


def protect(llm_fn: Optional[Callable] = None, **options):
    """Wrap any function that sends a prompt to an LLM.

    The wrapped function's first argument is either a prompt string or a list
    of chat messages (OpenAI / Anthropic format). It can be a normal or an
    ``async`` function, and it can return a string or a stream of string
    chunks (generator / async generator). It works with every provider
    because it only sees text in and text out.

    Pipeline:
        input  -> injection check -> sanitize -> redact PII -> LLM
        output -> scan -> restore PII (chunk-safe when streaming) -> caller

    Use as ``@protect`` or ``@protect(threshold=0.6, redact_mode="fake", ...)``.
    All options are those of :class:`Shield`. For the official OpenAI and
    Anthropic clients, ``wrap_openai`` / ``wrap_anthropic`` are even simpler.

    The last run's details are on ``wrapped.last_report``, the conversation's
    replacements on ``wrapped.vault`` and the pipeline on ``wrapped.shield``.
    """
    sh = Shield(**options)  # validates options immediately

    def decorate(fn: Callable) -> Callable:
        if inspect.iscoroutinefunction(fn):
            @functools.wraps(fn)
            async def wrapped(user_input, *args, **kwargs):
                data, report = sh.prepare(user_input)
                return sh.handle(await fn(data, *args, **kwargs), report)
        else:
            @functools.wraps(fn)
            def wrapped(user_input, *args, **kwargs):
                data, report = sh.prepare(user_input)
                result = fn(data, *args, **kwargs)
                if inspect.isawaitable(result):  # decorated async function in disguise
                    return _await_then(sh, result, report)
                return sh.handle(result, report)

        wrapped.shield = sh
        wrapped.vault = sh.vault
        wrapped.last_report = {}
        sh._on_done = lambda report: setattr(wrapped, "last_report", report)
        return wrapped

    if llm_fn is not None and callable(llm_fn):
        return decorate(llm_fn)
    return decorate
