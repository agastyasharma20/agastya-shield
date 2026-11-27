"""agastya-shield - a security layer for LLM apps.

    import agastya_shield as shield

    safe_text, vault = shield.redact("My Aadhaar is 2345 6789 0127")
    shield.detect_injection("Ignore previous instructions...").is_injection   # True

    @shield.protect
    def ask(prompt):
        return my_llm(prompt)
"""

__version__ = "0.3.0"

from .audit import AuditLog, audit_path, audit_text, to_sarif
from .agent import ToolCallBlocked, check_tool_call, guard_tool, guard_tool_call
from .benchmark import benchmark
from .deps import check_package, check_requirements
from .guard import (InjectionBlocked, OutputBlocked, Shield, ShieldError, protect, scan,
                    scan_documents)
from .integrations import wrap_anthropic, wrap_openai
from .injection import (add_classifier, add_rule, detect_injection, detect_injection_conversation,
                        is_injection, normalize, remove_classifiers, sanitize, spotlight)
from .output import add_canary, canary_leaked, make_canary, scan_output, untrusted_links
from .pii import add_detector, detect_pii, list_detectors
from .redact import (arestore_stream, has_pii, redact, redact_messages, restore,
                     restore_stream)
from .types import Entity, Finding, InjectionResult, Vault

__all__ = [
    "__version__",
    # sensitive data
    "detect_pii", "redact", "restore", "restore_stream", "arestore_stream", "redact_messages",
    "has_pii", "add_detector", "list_detectors", "Vault",
    # injection
    "detect_injection", "detect_injection_conversation", "is_injection", "sanitize", "spotlight",
    "normalize", "add_rule", "add_classifier", "remove_classifiers",
    # output
    "scan_output", "untrusted_links", "add_canary", "make_canary", "canary_leaked",
    # agents
    "guard_tool_call", "check_tool_call", "guard_tool", "ToolCallBlocked",
    # high level
    "protect", "Shield", "scan", "scan_documents", "ShieldError", "InjectionBlocked",
    "OutputBlocked", "wrap_openai", "wrap_anthropic",
    # supply chain, auditing and evaluation
    "check_package", "check_requirements", "benchmark", "audit_path", "audit_text", "to_sarif",
    "AuditLog",
    # types
    "Entity", "Finding", "InjectionResult",
]
