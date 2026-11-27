"""Using agastya-shield with the official OpenAI or Anthropic client - one line.

    pip install agastya-shield openai anthropic
    export OPENAI_API_KEY=...  ANTHROPIC_API_KEY=...
    python examples/with_openai.py
"""

import agastya_shield as shield

audit = shield.AuditLog("shield-audit.jsonl", extra={"service": "kyc-bot"})
SYSTEM = "You are a helpful support assistant for an Indian fintech app."
QUESTION = "My PAN is ABCPK1234F and email riya@gmail.com - how do I update my KYC?"


def openai_demo():
    from openai import OpenAI

    client = shield.wrap_openai(
        OpenAI(),
        redact_mode="fake",                         # the model sees realistic fake values
        allowed_domains=["myfintech.example"],      # flag links to other sites in replies
        guard_tools={"allowed_domains": ["myfintech.example"]},
        on_event=audit,
    )
    resp = client.chat.completions.create(
        model="gpt-4o-mini",
        messages=[{"role": "system", "content": SYSTEM}, {"role": "user", "content": QUESTION}],
    )
    print(resp.choices[0].message.content)

    # Streaming works the same way - placeholders are restored chunk-safely.
    for chunk in client.chat.completions.create(
            model="gpt-4o-mini", stream=True,
            messages=[{"role": "user", "content": QUESTION}]):
        if chunk.choices and chunk.choices[0].delta.content:
            print(chunk.choices[0].delta.content, end="", flush=True)
    print()


def anthropic_demo():
    from anthropic import Anthropic

    client = shield.wrap_anthropic(Anthropic(), on_event=audit)
    resp = client.messages.create(model="claude-sonnet-4-5", max_tokens=400, system=SYSTEM,
                                  messages=[{"role": "user", "content": QUESTION}])
    print(resp.content[0].text)


if __name__ == "__main__":
    try:
        openai_demo()
    except shield.ShieldError as e:
        print("Blocked:", e)
    print("Audit summary:", audit.summary())
