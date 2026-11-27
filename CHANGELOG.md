# Changelog

## 0.3.0
**New**
- `wrap_openai(client)` / `wrap_anthropic(client)`: drop-in wrappers for the official SDKs. They cover sync, async and streaming; restore tool-call arguments so tools receive the real values; and accept `guard_tools=` to check tool calls before execution. Tested against the real SDKs via a mock HTTP transport.
- `Shield` class: the configured pipeline behind `protect` and the wrappers (`prepare` / `finish` / `stream` / `astream`).
- `vault_scope="call"`: one vault per request, so one user's data can never be restored into another user's reply. This is the default for the client wrappers.
- Compositional intent layer for injection: instruction references plus dismissal in either order, priority takeover, blank slate, impersonation of the developer or AI company, and new extraction wordings.
- Cyrillic/Greek look-alike letters are normalised (`Іgnоrе` -> `ignore`); spaced-out 3-letter words are joined.
- Italian and Portuguese instruction-override rules (8 languages total).
- Context-aware detectors `PERSON`, `DATE_OF_BIRTH`, `IN_PINCODE` (only next to cue words), with realistic fakes.
- `agastya-shield audit PATH`: scan a corpus or repo for poisoned documents and leaked secrets, with line numbers; text, JSON or **SARIF** for GitHub code scanning. Python: `audit_path`, `audit_text`, `to_sarif`.
- `AuditLog`: thread-safe JSON-lines audit trail for `on_event`; never stores content.
- Held-out benchmark v2 (now the default for `benchmark()`): recall 55% -> 90% at 100% precision versus v0.2.

**Fixed**
- `protect` no longer hides that an async function is async (`inspect.iscoroutinefunction` stays true), and it handles decorated async functions that return awaitables.

## 0.2.0
**New**
- `redact(mode="fake")`: realistic, checksum-valid, reversible fake values (Aadhaar passes Verhoeff, GSTIN keeps its state code, reserved test ranges for email/IP/cards).
- `restore_stream` / `arestore_stream`: restore placeholders in streamed replies without ever emitting half of one.
- `redact_messages`: OpenAI / Anthropic chat-message lists (string or multi-part content); system prompts untouched.
- `redact(allow=[...])`: values that are never redacted.
- `detect_injection_conversation`: catches attacks split across several turns.
- `guard_tool_call`, `check_tool_call`, `@guard_tool`: inspect an agent's tool calls before they run (allowlisted tools and domains, destructive commands, sensitive paths, secrets, injected text).
- `add_classifier`: plug in any ML model (e.g. a Hugging Face classifier); crashes are contained.
- `scan_output(allowed_domains=[...])` and `untrusted_links`.
- `protect()` now supports `async` functions, streaming (sync and async generators), chat-message input, `redact_mode="fake"`, `allow` and `allowed_domains`.
- Benchmark: bundled held-out and tuning datasets, `benchmark()` and `agastya-shield benchmark`.
- 8 new detectors: `VOTER_ID`, `IN_DRIVING_LICENCE`, `ABHA_NUMBER`, `ABHA_ADDRESS`, `UK_NINO`, `US_SSN`; optional `IN_VEHICLE_REG`, `IPV6_ADDRESS`.
- New injection rules: instruction dismissal, fake authority, AI-targeted document instructions, destructive commands in input, user-credential payloads.

**Changed**
- `mode="hash"` is now a keyed HMAC (plain SHA-256 of an ID number can be brute-forced). Pass `key=` for hashes that are stable across runs.
- Phrase rules also run on text without leetspeak decoding, so emails and URLs inside attacks are no longer mangled.
- Exfiltration rule now requires something sensitive to be sent (fewer false alarms like "email me at...").
- A bare `System:` line prefix is weak evidence on its own (no more false alarms on spec sheets).
- Minimum Python is 3.10. The CLI and demo print UTF-8 on Windows consoles.

## 0.1.0
- Sensitive-data detection and reversible redaction: 25 detectors, checksum validation for Aadhaar, GSTIN, cards and IBAN.
- Prompt-injection detection: 6 languages, invisible-Unicode, base64 and leetspeak de-obfuscation.
- `sanitize`, `spotlight`, canary tokens, output scanning.
- `protect` decorator, `scan_documents` for RAG, typosquat checker, CLI.
