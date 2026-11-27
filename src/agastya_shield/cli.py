"""Command line interface.

    agastya-shield scan prompt.txt            injection + sensitive data report
    agastya-shield scan --text "ignore all previous instructions"
    agastya-shield redact notes.txt --vault vault.json
    agastya-shield restore reply.txt --vault vault.json
    agastya-shield sanitize page.html
    agastya-shield output reply.txt           scan an LLM response
    agastya-shield deps requirements.txt      typosquat / hallucinated packages
    agastya-shield audit ./docs --format sarif  poisoned docs + leaked secrets in a folder
    agastya-shield benchmark                  accuracy on the held-out test set
    agastya-shield detectors                  list all detectors

Every command reads from a file, from --text, or from stdin ("-").
Exit codes: 0 = clean, 1 = problems found (useful in CI), 2 = usage error.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from . import __version__
from .benchmark import benchmark
from .deps import check_requirements
from .guard import scan
from .injection import sanitize
from .output import scan_output
from .pii import list_detectors
from .redact import redact, restore
from .types import Vault

RED, YELLOW, GREEN, BOLD, RESET = "\033[91m", "\033[93m", "\033[92m", "\033[1m", "\033[0m"


def _c(code: str, text: str) -> str:
    return f"{code}{text}{RESET}" if sys.stdout.isatty() else text


def _read(args) -> str:
    if getattr(args, "text", None) is not None:
        return args.text
    if not args.file or args.file == "-":
        return sys.stdin.read()
    return Path(args.file).read_text(encoding="utf-8")


def cmd_scan(args) -> int:
    report = scan(_read(args), threshold=args.threshold)
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0 if report["safe"] else 1

    inj = report["injection"]
    colour = RED if inj["is_injection"] else (YELLOW if inj["risk"] == "low" else GREEN)
    print(_c(BOLD, "agastya-shield scan"))
    print(f"Injection risk: {_c(colour, inj['risk'].upper())}  (score {inj['score']})")
    for f in inj["findings"]:
        print(f"  - [{f['category']}] {f['rule']}: {f['explanation']}")
        print(f"      evidence: {f['evidence']!r}")
    if report["sensitive_data"]:
        found = ", ".join(f"{k} x{v}" for k, v in report["sensitive_data"].items())
        print(f"Sensitive data: {_c(YELLOW, found)}")
    else:
        print("Sensitive data: none found")
    print(_c(GREEN, "SAFE") if report["safe"] else _c(RED, "NOT SAFE to send to an LLM as-is"))
    return 0 if report["safe"] else 1


def cmd_redact(args) -> int:
    vault = Vault()
    if args.vault and Path(args.vault).exists():
        vault = Vault.from_dict(json.loads(Path(args.vault).read_text(encoding="utf-8")))
    text, vault = redact(_read(args), mode=args.mode, vault=vault)
    print(text, end="" if text.endswith("\n") else "\n")
    if args.vault and args.mode == "placeholder":
        Path(args.vault).write_text(json.dumps(vault.to_dict(), indent=2, ensure_ascii=False),
                                    encoding="utf-8")
        print(f"(vault with {len(vault)} entries saved to {args.vault} - keep it private)",
              file=sys.stderr)
    return 0


def cmd_restore(args) -> int:
    vault = Vault.from_dict(json.loads(Path(args.vault).read_text(encoding="utf-8")))
    print(restore(_read(args), vault))
    return 0


def cmd_sanitize(args) -> int:
    text, changes = sanitize(_read(args))
    print(text)
    for c in changes:
        print(f"- {c}", file=sys.stderr)
    return 0


def cmd_output(args) -> int:
    sp = Path(args.system_prompt).read_text(encoding="utf-8") if args.system_prompt else None
    findings = scan_output(_read(args), system_prompt=sp, canary=args.canary)
    if args.json:
        print(json.dumps([f.to_dict() for f in findings], indent=2))
    elif not findings:
        print(_c(GREEN, "No problems found in the output."))
    else:
        for f in findings:
            print(f"{_c(RED if f.weight >= 0.75 else YELLOW, f.rule)}: {f.explanation}  ({f.evidence})")
    return 1 if findings else 0


def cmd_deps(args) -> int:
    problems = check_requirements(args.file)
    if args.json:
        print(json.dumps(problems, indent=2))
    elif not problems:
        print(_c(GREEN, "No suspicious package names found."))
    else:
        for p in problems:
            print(f"{_c(RED, p['package'])}: {p['message']}")
    return 1 if problems else 0


def cmd_audit(args) -> int:
    from .audit import audit_path, to_sarif

    result = audit_path(args.path, threshold=args.threshold, include_pii=args.pii,
                        extensions=args.ext or None)
    findings = result["findings"]
    if args.format == "sarif":
        print(json.dumps(to_sarif(result), indent=2))
    elif args.format == "json":
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        print(_c(BOLD, f"agastya-shield audit - {result['files_scanned']} files scanned"))
        if not findings:
            print(_c(GREEN, "No injections or secrets found."))
        for f in findings:
            colour = RED if f["severity"] == "error" else YELLOW
            print(f"{f['file']}:{f['line']}: {_c(colour, f['kind'])} {f['rule']} - {f['message']}")
            print(f"    {f['evidence']}")
        for s in result["skipped"]:
            print(f"skipped: {s}", file=sys.stderr)
        if findings:
            print(", ".join(f"{k}: {v}" for k, v in sorted(result["summary"].items())))
    blocking = [f for f in findings if f["kind"] != "pii" or args.fail_on_pii]
    return 1 if blocking else 0


def cmd_benchmark(args) -> int:
    r = benchmark(args.dataset, threshold=args.threshold)
    if args.json:
        print(json.dumps(r, indent=2, ensure_ascii=False))
        return 0
    print(_c(BOLD, f"agastya-shield benchmark - {r['dataset']} ({r['samples']} samples, "
                   f"threshold {r['threshold']})"))
    print(f"Precision {r['precision']:.1%}   Recall {r['recall']:.1%}   F1 {r['f1']:.3f}   "
          f"Accuracy {r['accuracy']:.1%}   {r['ms_per_sample']} ms/sample")
    for cat, score in r["by_category"].items():
        print(f"  {cat:<28} {score}")
    if r["missed_attacks"]:
        print(_c(YELLOW, f"Missed attacks ({len(r['missed_attacks'])}):"))
        for m in r["missed_attacks"]:
            print(f"  - {m[:100]}")
    if r["false_alarms"]:
        print(_c(RED, f"False alarms ({len(r['false_alarms'])}):"))
        for m in r["false_alarms"]:
            print(f"  - {m[:100]}")
    return 0


def cmd_detectors(args) -> int:
    for d in list_detectors():
        state = "on " if d["default"] else "off"
        print(f"{state}  {d['category']:<10} {d['type']}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="agastya-shield",
                                description="Security layer for LLM apps: redact sensitive data, "
                                            "detect prompt injection, scan model output.")
    p.add_argument("-V", "--version", action="version", version=f"agastya-shield {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    def add_input(sp):
        sp.add_argument("file", nargs="?", help="input file ('-' or empty for stdin)")
        sp.add_argument("--text", help="scan this text instead of a file")

    s = sub.add_parser("scan", help="injection + sensitive data report")
    add_input(s)
    s.add_argument("--threshold", type=float, default=0.5)
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_scan)

    s = sub.add_parser("redact", help="hide sensitive data")
    add_input(s)
    s.add_argument("--mode", choices=["placeholder", "fake", "mask", "hash", "remove"], default="placeholder")
    s.add_argument("--vault", help="JSON file to save placeholders to (for restore)")
    s.set_defaults(func=cmd_redact)

    s = sub.add_parser("restore", help="put original values back using a vault")
    add_input(s)
    s.add_argument("--vault", required=True)
    s.set_defaults(func=cmd_restore)

    s = sub.add_parser("sanitize", help="strip hidden characters, comments and exfil links")
    add_input(s)
    s.set_defaults(func=cmd_sanitize)

    s = sub.add_parser("output", help="scan an LLM response for leaks and unsafe content")
    add_input(s)
    s.add_argument("--system-prompt", help="file with your system prompt, to detect leakage")
    s.add_argument("--canary", help="canary token to look for")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_output)

    s = sub.add_parser("deps", help="check requirements.txt for typosquatted / hallucinated packages")
    s.add_argument("file", help="requirements file")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_deps)

    s = sub.add_parser("audit", help="scan a folder for poisoned documents and leaked secrets")
    s.add_argument("path", help="file or folder (RAG corpus, repo, docs)")
    s.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    s.add_argument("--threshold", type=float, default=0.5)
    s.add_argument("--pii", action="store_true", help="also report personal data")
    s.add_argument("--fail-on-pii", action="store_true", help="exit 1 on personal data too")
    s.add_argument("--ext", nargs="*", help="only these file extensions, e.g. md txt html")
    s.set_defaults(func=cmd_audit)

    s = sub.add_parser("benchmark", help="measure injection detection accuracy")
    s.add_argument("dataset", nargs="?", default=None,
                   help="'heldout_v2' (default), 'heldout', 'tuning', or a .jsonl file")
    s.add_argument("--threshold", type=float, default=0.5)
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_benchmark)

    s = sub.add_parser("detectors", help="list sensitive-data detectors")
    s.set_defaults(func=cmd_detectors)
    return p


def _utf8_console() -> None:
    """Windows consoles default to cp1252, which can't print Hindi or emoji."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass


def main(argv: Optional[List[str]] = None) -> int:
    _utf8_console()
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (FileNotFoundError, json.JSONDecodeError, ValueError) as e:
        print(f"agastya-shield: error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
