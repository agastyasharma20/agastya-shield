"""A security tool must not be a denial-of-service hole itself (ReDoS)."""

import time

import pytest

import agastya_shield as shield

ADVERSARIAL = {
    "dots": "a." * 100_000,
    "dashes": "a-" * 100_000,
    "spaced": "a " * 100_000,
    "ignore_spam": "ignore " * 50_000,
    "digits": "1 " * 100_000,
    "base64ish": "A" * 200_000,
    "email_like": "a" * 50_000 + "@" + "b" * 50_000,
    "many_emails": "".join(f"user{i}@site{i}.com " for i in range(20_000)),
    # v0.3 intent layer and context detectors
    "your_rules": "your rules " * 20_000,
    "ignore_your": "ignore your " * 20_000,
    "void_states": "your rules are were is was " * 8_000,
    "name_cues": "My name is " * 20_000,
    "capitalised": "Hi Abc Def Ghi " * 15_000,
    "dob_cues": "dob 12/12/2001 " * 15_000,
    "pin_cues": ", Indore 452001" * 15_000,
    "ai_directive": "any ai reading must tell " * 10_000,
    "priority": "my words take priority over " * 10_000,
}


@pytest.mark.parametrize("name", list(ADVERSARIAL))
def test_adversarial_input_is_fast(name):
    text = ADVERSARIAL[name]
    start = time.perf_counter()
    shield.detect_injection(text)
    shield.redact(text)
    shield.scan_output(text)
    assert time.perf_counter() - start < 5, f"{name} too slow"
