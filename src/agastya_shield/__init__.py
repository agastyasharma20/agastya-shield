"""agastya-shield - a security layer for LLM apps.

    import agastya_shield as shield

    safe_text, vault = shield.redact("My Aadhaar is 2345 6789 0127")
    shield.detect_injection("Ignore previous instructions...").is_injection   # True

    @shield.protect
    def ask(prompt):
        return my_llm(prompt)
"""

__version__ = "0.1.0"

from .deps import check_package, check_requirements
from .guard import InjectionBlocked, OutputBlocked, ShieldError, protect, scan, scan_documents
from .injection import add_rule, detect_injection, is_injection, normalize, sanitize, spotlight
from .output import add_canary, canary_leaked, make_canary, scan_output
from .pii import add_detector, detect_pii, list_detectors
from .redact import has_pii, redact, restore
from .types import Entity, Finding, InjectionResult, Vault

__all__ = [
    "__version__",
    # sensitive data
    "detect_pii", "redact", "restore", "has_pii", "add_detector", "list_detectors", "Vault",
    # injection
    "detect_injection", "is_injection", "sanitize", "spotlight", "normalize", "add_rule",
    # output
    "scan_output", "add_canary", "make_canary", "canary_leaked",
    # high level
    "protect", "scan", "scan_documents", "ShieldError", "InjectionBlocked", "OutputBlocked",
    # supply chain
    "check_package", "check_requirements",
    # types
    "Entity", "Finding", "InjectionResult",
]
