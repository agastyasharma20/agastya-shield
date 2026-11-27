import pytest

import agastya_shield as shield
from agastya_shield import validators as v


def make_aadhaar(first11="23456789012"):
    return first11 + v.verhoeff_check_digit(first11)


def types_in(text, **kw):
    return [e.type for e in shield.detect_pii(text, **kw)]


# ---------------------------------------------------------------- validators

def test_verhoeff_roundtrip():
    for base in ["23456789012", "98765432101", "54321098765"]:
        full = make_aadhaar(base)
        assert v.aadhaar_valid(full)
        bad = full[:-1] + str((int(full[-1]) + 1) % 10)
        assert not v.aadhaar_valid(bad)


def test_aadhaar_rules():
    assert not v.aadhaar_valid("012345678901")  # starts with 0
    assert not v.aadhaar_valid("222222222222")  # repeated digit


def test_luhn():
    assert v.luhn_valid("4111 1111 1111 1111")
    assert v.luhn_valid("5500-0000-0000-0004")
    assert not v.luhn_valid("4111 1111 1111 1112")


def test_gstin():
    assert v.gstin_valid("27AAPFU0939F1ZV")
    assert not v.gstin_valid("27AAPFU0939F1ZX")
    first14 = "29ABCDE1234F1Z"
    assert v.gstin_valid(first14 + v.gstin_check_char(first14))


def test_iban():
    assert v.iban_valid("DE89 3704 0044 0532 0130 00")
    assert v.iban_valid("GB82WEST12345698765432")
    assert not v.iban_valid("DE89 3704 0044 0532 0130 01")


def test_entropy():
    assert v.shannon_entropy("aaaaaaaa") == 0
    assert v.shannon_entropy("aZ9$kQ2!xP7&mL4@") > 3.5


# ------------------------------------------------------------- detection

@pytest.mark.parametrize("text,expected", [
    ("mail riya.k@gmail.com now", "EMAIL"),
    ("call +91 98765 43210", "IN_PHONE"),
    ("call 09876543210", "IN_PHONE"),
    ("PAN is ABCPK1234F", "PAN"),
    ("GSTIN 27AAPFU0939F1ZV", "GSTIN"),
    ("IFSC HDFC0001234", "IFSC"),
    ("pay riya@okaxis", "UPI_ID"),
    ("pay 9876543210@ybl", "UPI_ID"),
    ("card 4111 1111 1111 1111", "CREDIT_CARD"),
    ("IBAN GB82 WEST 1234 5698 7654 32", "IBAN"),
    ("server 192.168.1.20", "IP_ADDRESS"),
    ("key sk-proj-abcdefghijklmnopqrstuvwxyz123456", "OPENAI_KEY"),
    ("key sk-ant-api03-abcdefghijklmnopqrstuvwxyz", "ANTHROPIC_KEY"),
    ("AKIAIOSFODNN7EXAMPLE", "AWS_ACCESS_KEY"),
    ("ghp_" + "a" * 36, "GITHUB_TOKEN"),
    ("AIza" + "b" * 35, "GOOGLE_API_KEY"),
    ("rzp_live_ABCdef1234567890", "RAZORPAY_KEY"),
    ("sk_live_" + "c" * 24, "STRIPE_KEY"),
    ("hf_" + "d" * 34, "HUGGINGFACE_TOKEN"),
    ("xoxb-1234567890-abcdef", "SLACK_TOKEN"),
    ("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U", "JWT"),
    ("password = Hunter2025!", "PASSWORD"),
    ("postgres://admin:s3cret@db:5432", "URL_CREDENTIALS"),
])
def test_detects(text, expected):
    assert expected in types_in(text)


def test_aadhaar_detected_only_when_checksum_valid():
    good = make_aadhaar()
    assert types_in(f"Aadhaar {good[:4]} {good[4:8]} {good[8:]}") == ["AADHAAR"]
    assert types_in(f"Aadhaar {good[:4]}-{good[4:8]}-{good[8:]}") == ["AADHAAR"]
    assert "AADHAAR" not in types_in("order number 123456789012")


def test_email_is_not_upi_and_vice_versa():
    assert types_in("a.b@company.co.in") == ["EMAIL"]
    assert types_in("ravi@paytm") == ["UPI_ID"]


def test_private_key():
    key = "-----BEGIN RSA PRIVATE KEY-----\nMIIEow...\n-----END RSA PRIVATE KEY-----"
    assert types_in(key) == ["PRIVATE_KEY"]


def test_no_false_positives_on_normal_text():
    text = ("The meeting is at 10:30 on 12/05/2024. Version 1.2.3 shipped. "
            "We sold 1500 units for Rs 49,999. Call me tomorrow.")
    assert shield.detect_pii(text) == []


def test_types_and_exclude_filters():
    text = "riya@gmail.com sk-proj-abcdefghijklmnopqrstuvwxyz123456"
    assert types_in(text, types=["secret"]) == ["OPENAI_KEY"]
    assert types_in(text, exclude=["EMAIL"]) == ["OPENAI_KEY"]


def test_optional_detectors():
    assert "IN_PASSPORT" not in types_in("passport J8369854")
    assert "IN_PASSPORT" in types_in("passport J8369854", types=["IN_PASSPORT"])


def test_add_custom_detector():
    shield.add_detector("EMPLOYEE_ID", "pii", r"\bEMP-\d{5}\b", default=False)
    assert types_in("id EMP-12345", types=["EMPLOYEE_ID"]) == ["EMPLOYEE_ID"]


# ------------------------------------------------------------ redaction

def test_redact_and_restore_roundtrip():
    text = "Riya riya@gmail.com, again riya@gmail.com, and sam@yahoo.com, PAN ABCPK1234F"
    safe, vault = shield.redact(text)
    assert "riya@gmail.com" not in safe
    assert safe.count("<EMAIL_1>") == 2 and "<EMAIL_2>" in safe
    assert shield.restore(safe, vault) == text


def test_restore_handles_llm_rewriting_placeholders():
    _, vault = shield.redact("riya@gmail.com")
    for variant in ["<EMAIL_1>", "[EMAIL_1]", "EMAIL_1", "<EMAIL 1>", "{EMAIL_1}"]:
        assert shield.restore(f"Sent to {variant}.", vault) == "Sent to riya@gmail.com."
    assert shield.restore("COVID_19 and <PHONE_9>", vault) == "COVID_19 and <PHONE_9>"


def test_vault_persists_across_turns():
    _, vault = shield.redact("riya@gmail.com")
    second, vault = shield.redact("again riya@gmail.com and sam@x.com", vault=vault)
    assert second == "again <EMAIL_1> and <EMAIL_2>"
    loaded = shield.Vault.from_dict(vault.to_dict())
    assert shield.restore(second, loaded) == "again riya@gmail.com and sam@x.com"


@pytest.mark.parametrize("mode,check", [
    ("mask", lambda s: "*" in s and "1234F" not in s and "234F" in s),
    ("hash", lambda s: "<PAN:" in s),
    ("remove", lambda s: "[REDACTED]" in s),
])
def test_redact_modes(mode, check):
    safe, _ = shield.redact("PAN ABCPK1234F", mode=mode)
    assert "ABCPK1234F" not in safe and check(safe)


def test_bad_mode():
    with pytest.raises(ValueError):
        shield.redact("x", mode="nope")
