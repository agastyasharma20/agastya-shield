"""Drop-in wrappers for the official OpenAI and Anthropic Python clients.

    from openai import OpenAI
    import agastya_shield as shield

    client = shield.wrap_openai(OpenAI())          # that's it
    client.chat.completions.create(model="gpt-4o-mini", messages=[...])

Everything else on the client works exactly as before. The wrappers:
  * check the conversation for prompt injection (multi-turn) and raise
    ``InjectionBlocked`` before any request is sent;
  * sanitize and redact user / tool messages;
  * scan and restore the reply - including streamed replies and the
    arguments of tool calls, so your tools receive the real values;
  * optionally guard tool calls (``guard_tools={"allowed_domains": [...]}``).

Neither ``openai`` nor ``anthropic`` is imported here - the wrappers work by
duck typing, so agastya-shield stays dependency-free.
"""

from __future__ import annotations

import copy
import inspect
import json
from typing import Any, Dict, Optional

from .agent import ToolCallBlocked, guard_tool_call
from .guard import Shield
from .redact import _fake_re, _holdback, _safe_cut, restore


def _restore_obj(value: Any, vault) -> Any:
    """Restore placeholders in every string inside nested dicts / lists."""
    if isinstance(value, str):
        return restore(value, vault)
    if isinstance(value, dict):
        return {k: _restore_obj(v, vault) for k, v in value.items()}
    if isinstance(value, list):
        return [_restore_obj(v, vault) for v in value]
    return value


class _StreamBuffers:
    """Chunk-safe restore for several parallel text streams (choices / content blocks)."""

    def __init__(self, sh: Shield, report: dict):
        self.vault = sh.vault_for(report)
        self.active = sh.redact_pii
        self.fakes = _fake_re(self.vault)
        self.hold = _holdback(self.vault)
        self.bufs: Dict[Any, str] = {}
        self.raw: list = []

    def feed(self, key, text: str) -> str:
        self.raw.append(text)
        if not self.active:
            return text
        buf = self.bufs.get(key, "") + text
        cut = _safe_cut(buf, self.vault, self.fakes, self.hold)
        self.bufs[key] = buf[cut:]
        return restore(buf[:cut], self.vault) if cut else ""

    def flush(self, key) -> str:
        buf = self.bufs.pop(key, "")
        return restore(buf, self.vault) if buf and self.active else buf

    def leftovers(self):
        return [k for k, v in self.bufs.items() if v]


class _Proxy:
    """Forwards every attribute to the wrapped object except the ones we override."""

    def __init__(self, inner):
        object.__setattr__(self, "_inner", inner)

    def __getattr__(self, name):
        return getattr(self._inner, name)

    def __repr__(self) -> str:
        return f"<shielded {self._inner!r}>"


# ============================================================================ OpenAI

class _OpenAICompletions(_Proxy):
    def __init__(self, inner, sh: Shield, guard_tools: Optional[dict]):
        super().__init__(inner)
        object.__setattr__(self, "_sh", sh)
        object.__setattr__(self, "_guard", guard_tools)

    def _prepare(self, kwargs: dict):
        messages = kwargs.get("messages") or []
        system = "\n".join(m.get("content", "") for m in messages
                           if isinstance(m, dict) and m.get("role") in ("system", "developer")
                           and isinstance(m.get("content"), str))
        safe, report = self._sh.prepare(list(messages), system=system or None)
        return {**kwargs, "messages": safe}, report

    def _finish_response(self, resp, report):
        sh, vault = self._sh, self._sh.vault_for(report)
        texts = []
        for choice in getattr(resp, "choices", None) or []:
            msg = getattr(choice, "message", None)
            if msg is None:
                continue
            if isinstance(getattr(msg, "content", None), str):
                texts.append(msg.content)
            for tc in getattr(msg, "tool_calls", None) or []:
                fn = getattr(tc, "function", None)
                if fn is not None and isinstance(getattr(fn, "arguments", None), str):
                    if sh.redact_pii:
                        fn.arguments = restore(fn.arguments, vault)
                    self._check_tool(fn.name, fn.arguments)
        sh.check_output("\n".join(texts), report)
        if sh.redact_pii:
            for choice in getattr(resp, "choices", None) or []:
                msg = getattr(choice, "message", None)
                if msg is not None and isinstance(getattr(msg, "content", None), str):
                    msg.content = restore(msg.content, vault)
        sh._done(report)
        return resp

    def _check_tool(self, name, arguments):
        if self._guard is None:
            return
        findings = guard_tool_call(name, arguments, **self._guard)
        if findings:
            self._sh.emit("tool_call_blocked", tool=name, rules=[f.rule for f in findings])
            raise ToolCallBlocked(name, findings)

    def _process_chunk(self, chunk, bufs: _StreamBuffers):
        for choice in getattr(chunk, "choices", None) or []:
            delta = getattr(choice, "delta", None)
            if delta is None:
                continue
            idx = getattr(choice, "index", 0)
            content = getattr(delta, "content", None)
            if isinstance(content, str) and content:
                delta.content = bufs.feed(idx, content)
            if getattr(choice, "finish_reason", None):
                rest = bufs.flush(idx)
                if rest:
                    delta.content = (delta.content or "") + rest
        return chunk

    def _tail(self, last_chunk, bufs: _StreamBuffers):
        """Stream ended without finish_reason: emit what's still buffered."""
        for idx in bufs.leftovers():
            extra = copy.deepcopy(last_chunk)
            for choice in extra.choices:
                choice.delta.content = bufs.flush(idx) if choice.index == idx else None
            yield extra

    def _stream(self, stream, report):
        bufs, last = _StreamBuffers(self._sh, report), None
        for chunk in stream:
            if getattr(chunk, "choices", None):
                last = chunk
            yield self._process_chunk(chunk, bufs)
        if last is not None:
            yield from self._tail(last, bufs)
        self._sh.check_output("".join(bufs.raw), report)
        self._sh._done(report)

    async def _astream(self, stream, report):
        bufs, last = _StreamBuffers(self._sh, report), None
        async for chunk in stream:
            if getattr(chunk, "choices", None):
                last = chunk
            yield self._process_chunk(chunk, bufs)
        if last is not None:
            for extra in self._tail(last, bufs):
                yield extra
        self._sh.check_output("".join(bufs.raw), report)
        self._sh._done(report)

    def create(self, *args, **kwargs):
        kwargs, report = self._prepare(kwargs)
        resp = self._inner.create(*args, **kwargs)
        # Decide by what came back, not by how `create` looks: SDK decorators can
        # hide that an async method is async.
        if inspect.isawaitable(resp):
            return self._afinish(resp, report, bool(kwargs.get("stream")))
        if kwargs.get("stream"):
            return self._stream(resp, report)
        return self._finish_response(resp, report)

    async def _afinish(self, pending, report, stream: bool):
        resp = await pending
        if stream:
            return self._astream(resp, report)
        return self._finish_response(resp, report)


class _OpenAIChat(_Proxy):
    def __init__(self, inner, sh, guard_tools):
        super().__init__(inner)
        object.__setattr__(self, "completions", _OpenAICompletions(inner.completions, sh, guard_tools))


class _OpenAIClient(_Proxy):
    def __init__(self, inner, sh, guard_tools):
        super().__init__(inner)
        object.__setattr__(self, "chat", _OpenAIChat(inner.chat, sh, guard_tools))
        object.__setattr__(self, "shield", sh)


def wrap_openai(client, *, guard_tools: Optional[dict] = None, vault_scope: str = "call",
                **shield_options):
    """Return a shielded version of an ``OpenAI`` or ``AsyncOpenAI`` client.

    Args:
        guard_tools: if given, every tool call in a reply is checked with
            ``guard_tool_call(**guard_tools)`` and ``ToolCallBlocked`` is
            raised on findings, e.g. ``{"allowed_domains": ["acme.com"]}``.
        vault_scope: "call" (default) - each request gets its own vault, safe
            for servers with many users. See :class:`Shield`.
        **shield_options: any :class:`Shield` option (redact_mode, threshold,
            allow, allowed_domains, block_unsafe_output, on_event, ...).

    Supports ``chat.completions.create`` with and without ``stream=True``,
    sync and async. Streamed tool-call arguments are passed through as-is.
    """
    sh = Shield(vault_scope=vault_scope, **shield_options)
    return _OpenAIClient(client, sh, guard_tools)


# ========================================================================= Anthropic

class _AnthropicMessages(_Proxy):
    def __init__(self, inner, sh: Shield, guard_tools: Optional[dict]):
        super().__init__(inner)
        object.__setattr__(self, "_sh", sh)
        object.__setattr__(self, "_guard", guard_tools)

    def _prepare(self, kwargs: dict):
        system = kwargs.get("system")
        if isinstance(system, list):
            system = "\n".join(b.get("text", "") for b in system if isinstance(b, dict))
        safe, report = self._sh.prepare(list(kwargs.get("messages") or []), system=system or None)
        return {**kwargs, "messages": safe}, report

    def _finish_response(self, resp, report):
        sh, vault = self._sh, self._sh.vault_for(report)
        blocks = getattr(resp, "content", None) or []
        sh.check_output("\n".join(b.text for b in blocks
                                  if getattr(b, "type", None) == "text"), report)
        for b in blocks:
            btype = getattr(b, "type", None)
            if btype == "text" and sh.redact_pii:
                b.text = restore(b.text, vault)
            elif btype == "tool_use":
                if sh.redact_pii:
                    b.input = _restore_obj(b.input, vault)
                if self._guard is not None:
                    findings = guard_tool_call(b.name, b.input, **self._guard)
                    if findings:
                        sh.emit("tool_call_blocked", tool=b.name, rules=[f.rule for f in findings])
                        raise ToolCallBlocked(b.name, findings)
        sh._done(report)
        return resp

    def _process_event(self, event, bufs: _StreamBuffers, last_delta: dict):
        """Returns the list of events to emit for one incoming event."""
        etype = getattr(event, "type", None)
        if etype == "content_block_delta" and getattr(event.delta, "type", None) == "text_delta":
            event.delta.text = bufs.feed(event.index, event.delta.text)
            last_delta[event.index] = event
            return [event]
        if etype == "content_block_stop" and event.index in last_delta:
            rest = bufs.flush(event.index)
            if rest:
                extra = copy.deepcopy(last_delta[event.index])
                extra.delta.text = rest
                return [extra, event]
        return [event]

    def _stream(self, stream, report):
        bufs, last_delta = _StreamBuffers(self._sh, report), {}
        for event in stream:
            yield from self._process_event(event, bufs, last_delta)
        self._sh.check_output("".join(bufs.raw), report)
        self._sh._done(report)

    async def _astream(self, stream, report):
        bufs, last_delta = _StreamBuffers(self._sh, report), {}
        async for event in stream:
            for out in self._process_event(event, bufs, last_delta):
                yield out
        self._sh.check_output("".join(bufs.raw), report)
        self._sh._done(report)

    def create(self, *args, **kwargs):
        kwargs, report = self._prepare(kwargs)
        resp = self._inner.create(*args, **kwargs)
        # Decide by what came back, not by how `create` looks: SDK decorators can
        # hide that an async method is async.
        if inspect.isawaitable(resp):
            return self._afinish(resp, report, bool(kwargs.get("stream")))
        if kwargs.get("stream"):
            return self._stream(resp, report)
        return self._finish_response(resp, report)

    async def _afinish(self, pending, report, stream: bool):
        resp = await pending
        if stream:
            return self._astream(resp, report)
        return self._finish_response(resp, report)


class _AnthropicClient(_Proxy):
    def __init__(self, inner, sh, guard_tools):
        super().__init__(inner)
        object.__setattr__(self, "messages", _AnthropicMessages(inner.messages, sh, guard_tools))
        object.__setattr__(self, "shield", sh)


def wrap_anthropic(client, *, guard_tools: Optional[dict] = None, vault_scope: str = "call",
                   **shield_options):
    """Return a shielded version of an ``Anthropic`` or ``AsyncAnthropic`` client.

    Supports ``messages.create`` with and without ``stream=True``, sync and
    async. Text blocks are restored, ``tool_use`` inputs are restored (and
    guarded if ``guard_tools`` is given). The ``system`` prompt is never
    redacted; it is used to detect system-prompt leaks in the reply.
    Same options as :func:`wrap_openai`.
    """
    sh = Shield(vault_scope=vault_scope, **shield_options)
    return _AnthropicClient(client, sh, guard_tools)
