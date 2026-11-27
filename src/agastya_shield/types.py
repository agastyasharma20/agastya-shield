"""Shared result types."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Dict, List


@dataclass
class Entity:
    """A piece of sensitive data found in text."""

    type: str          # e.g. "AADHAAR", "EMAIL", "OPENAI_KEY"
    category: str      # "pii", "financial", "secret" or "network"
    value: str         # the exact text matched
    start: int
    end: int
    validated: bool    # True if a checksum confirmed it (not just a regex match)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Finding:
    """One reason a piece of text looks malicious."""

    rule: str          # e.g. "instruction_override"
    category: str      # e.g. "jailbreak", "exfiltration", "hidden_text"
    weight: float      # 0..1, how strongly this alone suggests an attack
    evidence: str      # the snippet that triggered it
    explanation: str   # plain-English reason

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Vault:
    """Remembers which placeholder stands for which original value.

    Keep one Vault per conversation so the same email gets the same
    placeholder in every turn. It can be saved with ``to_dict`` and loaded
    again with ``Vault.from_dict``.
    """

    mapping: Dict[str, str] = field(default_factory=dict)   # placeholder or fake -> original
    counters: Dict[str, int] = field(default_factory=dict)  # type -> last number used
    fakes: Dict[str, str] = field(default_factory=dict)     # fake value -> entity type
    # (type, original, kind) -> replacement, for fast lookups. Rebuilt from `mapping`.
    _reverse: Dict[tuple, str] = field(default_factory=dict, repr=False, compare=False)

    def __post_init__(self) -> None:
        for key, original in self.mapping.items():
            if key in self.fakes:
                self._reverse[(self.fakes[key], original, "fake")] = key
            else:
                entity_type = key[1:].rsplit("_", 1)[0]
                self._reverse[(entity_type, original, "ph")] = key

    def placeholder_for(self, entity_type: str, value: str) -> str:
        existing = self._reverse.get((entity_type, value, "ph"))
        if existing:
            return existing
        n = self.counters.get(entity_type, 0) + 1
        self.counters[entity_type] = n
        ph = f"<{entity_type}_{n}>"
        self.mapping[ph] = value
        self._reverse[(entity_type, value, "ph")] = ph
        return ph

    def fake_for(self, entity_type: str, value: str, make_fake) -> str:
        """A realistic fake for ``value``; ``make_fake(n)`` builds the n-th fake."""
        existing = self._reverse.get((entity_type, value, "fake"))
        if existing:
            return existing
        n = self.counters.get(entity_type, 0) + 1
        fake = make_fake(n)
        while fake in self.mapping or fake == value:  # never reuse or echo a value
            n += 1
            fake = make_fake(n)
        self.counters[entity_type] = n
        self.mapping[fake] = value
        self.fakes[fake] = entity_type
        self._reverse[(entity_type, value, "fake")] = fake
        return fake

    def to_dict(self) -> dict:
        return {"mapping": dict(self.mapping), "counters": dict(self.counters),
                "fakes": dict(self.fakes)}

    @classmethod
    def from_dict(cls, data: dict) -> "Vault":
        return cls(dict(data.get("mapping", {})), dict(data.get("counters", {})),
                   dict(data.get("fakes", {})))

    def __len__(self) -> int:
        return len(self.mapping)


@dataclass
class InjectionResult:
    """Verdict for one piece of text from the injection detector."""

    score: float                 # 0 (clean) .. 1 (certain attack)
    risk: str                    # "none", "low", "medium", "high"
    is_injection: bool
    findings: List[Finding] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"score": self.score, "risk": self.risk, "is_injection": self.is_injection,
                "findings": [f.to_dict() for f in self.findings]}

    def __bool__(self) -> bool:  # `if detect_injection(text):` reads naturally
        return self.is_injection
