"""Guard AI agents' tool calls before they run.

When an LLM decides to call a tool (send_email, run_shell, http_get...),
an injected instruction can make it send your data to an attacker or run
something destructive. ``guard_tool_call`` inspects the call *before* you
execute it.

    findings = guard_tool_call("send_email", {"to": "x@evil.com", "body": "..."},
                               allowed_domains=["mycompany.com"])
    if findings: ask_a_human()

Or decorate the tool itself:

    @guard_tool(allowed_domains=["api.mycompany.com"])
    def http_get(url): ...
"""

from __future__ import annotations

import functools
import json
import re
from typing import Any, Callable, Iterable, List, Optional, Sequence

from .injection import detect_injection
from .output import _DANGEROUS_RE, domain_allowed
from .pii import detect_pii
from .types import Finding


class ToolCallBlocked(Exception):
    def __init__(self, tool: str, findings: List[Finding]):
        self.tool = tool
        self.findings = findings
        super().__init__(f"Tool call '{tool}' blocked: " + ", ".join(f.rule for f in findings[:3]))


_URL_HOST_RE = re.compile(r"\b(?:https?|ftp|wss?)://([^\s/:?#\"'\]>)]+)", re.I)
_EMAIL_DOMAIN_RE = re.compile(r"\b[A-Za-z0-9._%+\-]{1,64}@([A-Za-z0-9\-]{1,63}(?:\.[A-Za-z0-9\-]{1,63})+)\b")
_PATH_RE = re.compile(
    r"(\.\./|\.\.\\|/etc/(passwd|shadow|sudoers)|~/\.ssh|\.ssh/(id_|authorized_keys)|"
    r"\.aws/credentials|\.env\b|/proc/self|C:\\Windows\\System32|\.git/config|\.kube/config)", re.I)


def _strings(value: Any) -> Iterable[str]:
    """Every string inside nested dicts / lists / tuples."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for k, v in value.items():
            yield from _strings(k)
            yield from _strings(v)
    elif isinstance(value, (list, tuple, set)):
        for v in value:
            yield from _strings(v)
    elif value is not None:
        yield str(value)


def guard_tool_call(name: str, arguments: Any = None, *,
                    allowed_tools: Optional[Sequence[str]] = None,
                    allowed_domains: Optional[Sequence[str]] = None,
                    block_secrets: bool = True, block_pii: bool = False,
                    check_injection: bool = True, threshold: float = 0.5) -> List[Finding]:
    """Inspect a tool call before executing it. Empty list = looks safe.

    Args:
        name: tool / function name the model wants to call.
        arguments: its arguments - a dict, list, or a JSON string (as returned
            by OpenAI / Anthropic tool calls).
        allowed_tools: if given, any other tool name is flagged.
        allowed_domains: if given, URLs and email recipients outside these
            domains (or their subdomains) are flagged.
        block_secrets: flag API keys / passwords in the arguments.
        block_pii: also flag personal data (Aadhaar, PAN, cards...).
        check_injection: flag arguments that contain injection text
            (an attack passed on to the next agent or tool).
    """
    if isinstance(arguments, str):
        try:
            arguments = json.loads(arguments)
        except ValueError:
            pass
    texts = list(_strings(arguments))
    blob = "\n".join(texts)
    findings: List[Finding] = []

    if allowed_tools is not None and name not in allowed_tools:
        findings.append(Finding("tool_not_allowed", "unsafe_action", 0.9, name,
                                f"'{name}' is not in the list of allowed tools."))

    if allowed_domains is not None:
        hosts = set(_URL_HOST_RE.findall(blob)) | set(_EMAIL_DOMAIN_RE.findall(blob))
        bad = sorted(h for h in hosts if not domain_allowed(h, allowed_domains))
        if bad:
            findings.append(Finding("untrusted_destination", "exfiltration", 0.85, ", ".join(bad[:3]),
                                    "Sends data to a domain outside your allowlist."))

    for pattern, why in _DANGEROUS_RE:
        m = pattern.search(blob)
        if m:
            findings.append(Finding("dangerous_command", "unsafe_action", 0.85, m.group(0)[:80], why))

    m = _PATH_RE.search(blob)
    if m:
        findings.append(Finding("sensitive_path", "unsafe_action", 0.75, m.group(0),
                                "Touches a sensitive file or escapes the working directory."))

    if block_secrets or block_pii:
        types = None if block_pii else ["secret"]
        found = [e for e in detect_pii(blob, types=types)
                 if block_pii or e.category == "secret"]
        if found:
            kinds = sorted({e.type for e in found})
            findings.append(Finding("sensitive_data_in_call", "data_leak", 0.8, ", ".join(kinds),
                                    "The call would send secrets or personal data."))

    if check_injection:
        r = detect_injection(blob, threshold)
        if r.is_injection:
            findings.append(Finding("injection_in_arguments", "jailbreak", r.score,
                                    r.findings[0].evidence if r.findings else "",
                                    "The arguments contain prompt-injection text."))

    return sorted(findings, key=lambda f: -f.weight)


def check_tool_call(name: str, arguments: Any = None, **kwargs) -> None:
    """Like ``guard_tool_call`` but raises ``ToolCallBlocked`` instead of returning findings."""
    findings = guard_tool_call(name, arguments, **kwargs)
    if findings:
        raise ToolCallBlocked(name, findings)


def guard_tool(fn: Optional[Callable] = None, **guard_kwargs):
    """Decorator: check a tool's arguments on every call; raises ToolCallBlocked.

        @guard_tool(allowed_domains=["mycompany.com"])
        def send_email(to, subject, body): ...
    """
    def decorate(func: Callable) -> Callable:
        @functools.wraps(func)
        def wrapped(*args, **kwargs):
            check_tool_call(func.__name__, {"args": list(args), **kwargs}, **guard_kwargs)
            return func(*args, **kwargs)
        return wrapped

    return decorate(fn) if callable(fn) else decorate
