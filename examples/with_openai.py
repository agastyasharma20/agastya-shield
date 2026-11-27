"""Using agastya-shield with a real LLM API (OpenAI shown; any provider works).

    pip install agastya-shield openai
    export OPENAI_API_KEY=...
    python examples/with_openai.py
"""

import agastya_shield as shield
from openai import OpenAI

client = OpenAI()
SYSTEM, CANARY = shield.add_canary("You are a helpful support assistant for an Indian fintech app.")

audit_log = []


@shield.protect(system_prompt=SYSTEM, canary=CANARY, block_unsafe_output=True,
                on_event=audit_log.append)
def ask(prompt: str) -> str:
    response = client.chat.completions.create(
        model="gpt-4o-mini",
        messages=[{"role": "system", "content": SYSTEM}, {"role": "user", "content": prompt}],
    )
    return response.choices[0].message.content


if __name__ == "__main__":
    print(ask("My PAN is ABCPK1234F and email riya@gmail.com - how do I update my KYC?"))
    print("Audit log:", audit_log)
