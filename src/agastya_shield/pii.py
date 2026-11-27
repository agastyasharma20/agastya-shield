"""Detectors for personal data, financial identifiers and secrets.

Each detector is a dict with:
    type       name used in placeholders, e.g. <AADHAAR_1>
    category   pii / financial / secret / network
    pattern    compiled regex
    group      which regex group holds the value (0 = whole match)
    validate   optional function that confirms a match (checksums)
    priority   when two matches overlap, the higher priority wins

To add your own detector, call ``add_detector``.
"""

from __future__ import annotations

import bisect
import re
from typing import Callable, Iterable, List, Optional

from . import validators as v
from .types import Entity

DETECTORS: List[dict] = []


def add_detector(type: str, category: str, pattern: str, *, group: int = 0,
                 validate: Optional[Callable[[str], bool]] = None, priority: int = 50,
                 flags: int = 0, default: bool = True) -> None:
    """Register a detector. ``default=False`` means it only runs when asked for by name."""
    DETECTORS.append({
        "type": type, "category": category, "pattern": re.compile(pattern, flags),
        "group": group, "validate": validate, "priority": priority, "default": default,
    })


# ---------------------------------------------------------------- secrets ---
# Highest priority: a leaked key is worse than a leaked email.
add_detector("PRIVATE_KEY", "secret",
             r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----[\s\S]+?-----END (?:[A-Z]+ )*PRIVATE KEY-----",
             priority=100)
add_detector("ANTHROPIC_KEY", "secret", r"\bsk-ant-[A-Za-z0-9_\-]{20,}", priority=95)
add_detector("OPENAI_KEY", "secret", r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{20,}", priority=90)
add_detector("AWS_ACCESS_KEY", "secret", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", priority=90)
add_detector("GITHUB_TOKEN", "secret", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})",
             priority=90)
add_detector("GOOGLE_API_KEY", "secret", r"\bAIza[0-9A-Za-z_\-]{35}\b", priority=90)
add_detector("SLACK_TOKEN", "secret", r"\bxox[abposr]-[A-Za-z0-9\-]{10,}", priority=90)
add_detector("STRIPE_KEY", "secret", r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}", priority=90)
add_detector("RAZORPAY_KEY", "secret", r"\brzp_(?:live|test)_[A-Za-z0-9]{14,}", priority=90)
add_detector("HUGGINGFACE_TOKEN", "secret", r"\bhf_[A-Za-z0-9]{30,}", priority=90)
add_detector("JWT", "secret",
             r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}", priority=85)
add_detector("URL_CREDENTIALS", "secret", r"(?<=://)([^\s:/@]+:[^\s@/]+)(?=@)", group=1, priority=85)
add_detector("PASSWORD", "secret",
             r"(?i)\b(?:password|passwd|pwd|pass|secret|api[_-]?key|access[_-]?token|auth[_-]?token)"
             r"\s*[:=]\s*[\"']?([^\s\"',;]{4,})",
             group=1, priority=80)

# ------------------------------------------------------- India-specific -----
add_detector("AADHAAR", "pii", r"(?<![\d-])[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}(?![\d-])",
             validate=v.aadhaar_valid, priority=70)
add_detector("GSTIN", "financial", r"\b\d{2}[A-Z]{5}\d{4}[A-Z][1-9A-Z]Z[0-9A-Z]\b",
             validate=v.gstin_valid, priority=75)
add_detector("PAN", "financial", r"\b[A-Z]{3}[ABCFGHLJPTK][A-Z]\d{4}[A-Z]\b", priority=65)
add_detector("IFSC", "financial", r"\b[A-Z]{4}0[A-Z0-9]{6}\b", priority=60)
add_detector("IN_PASSPORT", "pii", r"\b[A-PR-WY][1-9]\d{6}\b", priority=40, default=False)
add_detector("VOTER_ID", "pii", r"\b[A-Z]{3}\d{7}\b", priority=52)
add_detector("IN_DRIVING_LICENCE", "pii",
             r"\b[A-Z]{2}[ -]?\d{2}[ -]?(?:19|20)\d{2}[ -]?\d{7}\b",
             validate=lambda s: s[:2] in v.IN_STATE_CODES, priority=62)
add_detector("ABHA_NUMBER", "pii", r"\b\d{2}-\d{4}-\d{4}-\d{4}\b", priority=63)
add_detector("ABHA_ADDRESS", "pii", r"\b[A-Za-z0-9._]{3,32}@abdm\b", priority=61)
add_detector("IN_VEHICLE_REG", "pii", r"\b[A-Z]{2}[ -]?\d{1,2}[ -]?[A-Z]{1,3}[ -]?\d{4}\b",
             validate=lambda s: s[:2] in v.IN_STATE_CODES, priority=45, default=False)
add_detector("IN_PHONE", "pii", r"(?<![\w+])(?:\+91[\-\s]?|91[\-\s]|0)?[6-9]\d{4}[\-\s]?\d{5}(?!\d)",
             priority=55)

# ----------------------------------------------------- international -------
# Lengths are bounded (RFC 5321 limits) so crafted input can't cause slow backtracking.
add_detector("EMAIL", "pii",
             r"(?<![A-Za-z0-9._%+\-])[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9\-]{1,63}"
             r"(?:\.[A-Za-z0-9\-]{1,63}){0,8}\.[A-Za-z]{2,24}\b",
             priority=60)
# UPI IDs look like emails without a dot in the domain: name@okaxis, 98xxxxxx@ybl
add_detector("UPI_ID", "financial", r"\b[A-Za-z0-9._\-]{2,64}@[A-Za-z]{2,32}\b(?![.\-@]?[A-Za-z0-9])",
             priority=58)
add_detector("CREDIT_CARD", "financial", r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)",
             validate=v.luhn_valid, priority=68)
add_detector("IBAN", "financial", r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b",
             validate=v.iban_valid, priority=66)
add_detector("IP_ADDRESS", "network", r"\b(?:\d{1,3}\.){3}\d{1,3}\b", validate=v.ipv4_valid,
             priority=30)
add_detector("IPV6_ADDRESS", "network", r"(?<![\w:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{1,4}(?![\w:])",
             validate=v.ipv6_valid, priority=30, default=False)
add_detector("UK_NINO", "pii",
             r"\b(?!BG|GB|NK|KN|TN|NT|ZZ)[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z] ?\d{2} ?\d{2} ?\d{2} ?[A-D]\b",
             priority=50)
add_detector("US_SSN", "pii", r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b", priority=50)

# ------------------------------------------------- context-aware (cue words) ---
# Names, birth dates and PIN codes have no fixed format, so these only match
# next to a cue ("my name is", "DOB:", "pincode") to keep false alarms low.

_NOT_NAMES = {
    "a", "an", "the", "not", "very", "so", "also", "just", "here", "there", "happy", "sorry",
    "fine", "good", "great", "ready", "sure", "unable", "interested", "looking", "writing", "trying",
    "going", "working", "from", "in", "at", "on", "new", "back", "done", "glad", "excited",
    "available", "free", "busy", "late", "okay", "ok", "well", "still", "currently", "now",
    "applying", "reaching", "calling", "following", "a student", "studying", "sharing", "hoping",
    "planning", "using", "learning", "building", "confused", "stuck", "afraid", "aware", "able",
    # greetings / audiences
    "world", "everyone", "all", "team", "guys", "folks", "friends", "sir", "madam", "mam", "maam",
    "there", "again", "bro", "bhai", "dost", "ji",
    # tech and products that follow "this is" / "hello"
    "python", "java", "javascript", "google", "chrome", "windows", "linux", "android", "ios",
    "github", "claude", "chatgpt", "gpt", "gemini", "openai", "anthropic", "excel", "word", "sql",
    "react", "django", "flask", "fastapi", "docker", "version", "chapter", "section", "part",
    "step", "page", "my", "our", "your", "it", "this", "that", "what", "how", "why",
    # calendar words
    "monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday", "january",
    "february", "march", "april", "june", "july", "august", "september", "october", "november",
    "december", "today", "tomorrow", "yesterday", "morning", "evening",
}
_NAME = r"([A-Z][a-z]{1,20}(?:\s+[A-Z][a-z]{1,20}){0,2})"


def _real_name(value: str) -> bool:
    return value.split()[0].lower() not in _NOT_NAMES


add_detector("PERSON", "pii",
             r"(?:(?i:\bmy name is|\bi am|\bi'm|\bthis is|\bname\s*:|\bnamed|\bcalled|\bsigned,?|"
             r"\bregards,?|\bthanks,?|\bdear|\bhi|\bhello|\bhey)\s+|"
             r"\b(?:Mr|Mrs|Ms|Miss|Dr|Prof|Shri|Smt|Sri|Kumari)\.?\s+)" + _NAME + r"\b",
             group=1, validate=_real_name, priority=35)

_DATE = (r"(\d{1,2}[/\-.]\d{1,2}[/\-.](?:19|20)\d{2}|(?:19|20)\d{2}-\d{1,2}-\d{1,2}|"
         r"\d{1,2}(?:st|nd|rd|th)?\s+(?i:jan|feb|mar|apr|may|jun|jul|aug|sep|sept|oct|nov|dec)[a-z]*"
         r",?\s+(?:19|20)\d{2})")
add_detector("DATE_OF_BIRTH", "pii",
             r"(?i:\b(?:dob|d\.o\.b\.?|date of birth|birth ?date|born on|born))\s*[:\-]?\s*(?:is\s+)?"
             + _DATE, group=1, priority=58)

add_detector("IN_PINCODE", "pii",
             r"(?:(?i:\bpin ?code|\bpin|\bpostal code|\bpost code|\bzip(?: code)?)\s*(?:no\.?|number)?"
             r"\s*[:\-]?\s*|,\s*[A-Z][a-z]{2,}(?:\s[A-Z][a-z]+)?\s*[-,]?\s*)([1-8]\d{2}\s?\d{3})\b(?!\d)",
             group=1, priority=48)

# Off by default (noisy): long random-looking strings, e.g. unknown API keys.
add_detector("HIGH_ENTROPY_SECRET", "secret", r"\b[A-Za-z0-9_\-+/]{32,}\b",
             validate=lambda s: v.shannon_entropy(s) > 4.3 and any(c.isdigit() for c in s),
             priority=20, default=False)


def _select(types: Optional[Iterable[str]], exclude: Optional[Iterable[str]]) -> List[dict]:
    wanted = {t.upper() for t in types} if types else None
    skip = {t.upper() for t in exclude} if exclude else set()
    chosen = []
    for d in DETECTORS:
        if d["type"] in skip:
            continue
        if wanted is None and d["default"]:
            chosen.append(d)
        elif wanted is not None and (d["type"] in wanted or d["category"].upper() in wanted):
            chosen.append(d)
    return chosen


def detect_pii(text: str, types: Optional[Iterable[str]] = None,
               exclude: Optional[Iterable[str]] = None) -> List[Entity]:
    """Find sensitive data in ``text``.

    Args:
        types: only look for these (type names like "EMAIL" or categories like
            "secret"). Default: every detector that is on by default.
        exclude: type names to skip.

    Returns:
        Entities sorted by position, with overlaps resolved.
    """
    candidates = []
    for d in _select(types, exclude):
        for m in d["pattern"].finditer(text):
            value = m.group(d["group"])
            if not value:
                continue
            validated = False
            if d["validate"] is not None:
                if not d["validate"](value):
                    continue
                validated = True
            start, end = m.span(d["group"])
            candidates.append((d["priority"], Entity(d["type"], d["category"], value, start, end,
                                                     validated)))

    # Keep the best match where matches overlap: higher priority, then longer.
    # `starts`/`ends` stay sorted and non-overlapping, so a binary search finds neighbours.
    candidates.sort(key=lambda pe: (-pe[0], -(pe[1].end - pe[1].start), pe[1].start))
    starts: List[int] = []
    ends: List[int] = []
    taken: List[Entity] = []
    for _, ent in candidates:
        i = bisect.bisect_right(starts, ent.start)
        if i > 0 and ends[i - 1] > ent.start:      # overlaps the interval on the left
            continue
        if i < len(starts) and starts[i] < ent.end:  # overlaps the interval on the right
            continue
        starts.insert(i, ent.start)
        ends.insert(i, ent.end)
        taken.insert(i, ent)
    return taken


def list_detectors() -> List[dict]:
    """Names, categories and on/off-by-default status of all detectors."""
    return [{"type": d["type"], "category": d["category"], "default": d["default"]}
            for d in DETECTORS]
