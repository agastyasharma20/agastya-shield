"""Audit folders of documents, and keep an audit trail of what the shield did.

1. ``audit_path`` - scan a folder (a RAG corpus, a repo, a docs site) for
   poisoned documents (prompt injection) and leaked secrets, with line
   numbers. ``to_sarif`` turns the result into SARIF, which GitHub code
   scanning shows in the Security tab and on pull requests.

       agastya-shield audit ./docs --format sarif > results.sarif

2. ``AuditLog`` - pass it as ``on_event`` to ``protect`` / ``Shield`` /
   ``wrap_openai`` to record every block, redaction and output finding as
   JSON lines. It never stores prompt or reply text.
"""

from __future__ import annotations

import json
import os
import threading
import time
from collections import Counter
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Union

from . import __version__
from .injection import detect_injection
from .pii import detect_pii

TEXT_EXTENSIONS = {
    ".txt", ".md", ".markdown", ".rst", ".html", ".htm", ".xml", ".json", ".jsonl", ".csv",
    ".tsv", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".env", ".py", ".js", ".ts",
    ".java", ".go", ".rb", ".php", ".sh", ".ps1", ".sql", ".tex", ".log", ".properties", ".svg",
}
SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv", "env",
             ".mypy_cache", ".pytest_cache", ".tox", "dist", "build", ".idea", ".vscode"}
MAX_BYTES = 2_000_000


def _mask(value: str) -> str:
    """Never print a full secret in a report or CI log."""
    if len(value) <= 8:
        return "*" * len(value)
    return value[:4] + "*" * (len(value) - 8) + value[-4:]


def iter_files(root: Union[str, Path], extensions: Optional[Iterable[str]] = None):
    root = Path(root)
    exts = {e if e.startswith(".") else f".{e}" for e in extensions} if extensions else TEXT_EXTENSIONS
    if root.is_file():
        yield root
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            path = Path(dirpath) / name
            if path.suffix.lower() in exts or (not path.suffix and name.lower() in {".env", "dockerfile"}):
                yield path


def _paragraphs(text: str):
    """(start_line, paragraph_text) blocks separated by blank lines."""
    start, buf = 1, []
    for i, line in enumerate(text.splitlines(), 1):
        if line.strip():
            if not buf:
                start = i
            buf.append(line)
        elif buf:
            yield start, "\n".join(buf)
            buf = []
    if buf:
        yield start, "\n".join(buf)


def audit_text(text: str, file: str = "<text>", threshold: float = 0.5,
               include_pii: bool = False) -> List[dict]:
    """Findings for one document: injections per paragraph, secrets (and PII) per match."""
    findings: List[dict] = []
    for start, para in _paragraphs(text):
        r = detect_injection(para, threshold)
        if r.is_injection:
            top = r.findings[0]
            findings.append({
                "file": file, "line": start, "kind": "injection", "rule": top.rule,
                "severity": "error" if r.risk == "high" else "warning", "score": r.score,
                "message": f"Possible prompt injection ({r.risk} risk): {top.explanation}",
                "evidence": top.evidence[:120],
                "rules": [f.rule for f in r.findings],
            })
    types = None if include_pii else ["secret"]
    line_starts = [0]
    for i, ch in enumerate(text):
        if ch == "\n":
            line_starts.append(i + 1)
    for e in detect_pii(text, types=types):
        if not include_pii and e.category != "secret":
            continue
        line = _line_of(line_starts, e.start)
        findings.append({
            "file": file, "line": line, "kind": "secret" if e.category == "secret" else "pii",
            "rule": e.type, "severity": "error" if e.category == "secret" else "note",
            "message": f"{e.type} found" + (" (checksum valid)" if e.validated else ""),
            "evidence": _mask(e.value),
        })
    return sorted(findings, key=lambda f: (f["line"], f["kind"]))


def _line_of(line_starts: List[int], offset: int) -> int:
    lo, hi = 0, len(line_starts) - 1
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if line_starts[mid] <= offset:
            lo = mid
        else:
            hi = mid - 1
    return lo + 1


def audit_path(path: Union[str, Path], threshold: float = 0.5, include_pii: bool = False,
               extensions: Optional[Iterable[str]] = None) -> dict:
    """Scan a file or folder. Returns {"files_scanned", "findings", "skipped", "summary"}."""
    root = Path(path)
    findings: List[dict] = []
    skipped: List[str] = []
    scanned = 0
    for f in iter_files(root, extensions):
        try:
            if f.stat().st_size > MAX_BYTES:
                skipped.append(f"{f} (larger than {MAX_BYTES // 1_000_000} MB)")
                continue
            data = f.read_bytes()
        except OSError as e:
            skipped.append(f"{f} ({e.strerror})")
            continue
        if b"\x00" in data[:4096]:
            continue  # binary
        text = data.decode("utf-8", errors="replace")
        rel = str(f.relative_to(root)) if root.is_dir() else f.name
        findings += audit_text(text, rel.replace(os.sep, "/"), threshold, include_pii)
        scanned += 1
    summary = Counter(f["kind"] for f in findings)
    return {"files_scanned": scanned, "findings": findings, "skipped": skipped,
            "summary": dict(summary)}


def to_sarif(result: dict) -> dict:
    """SARIF 2.1.0 for GitHub code scanning (upload with github/codeql-action/upload-sarif)."""
    rules: Dict[str, dict] = {}
    results = []
    for f in result["findings"]:
        rule_id = f"{f['kind']}/{f['rule']}"
        rules.setdefault(rule_id, {
            "id": rule_id,
            "name": f["rule"],
            "shortDescription": {"text": f"{f['kind'].title()}: {f['rule']}"},
            "helpUri": "https://github.com/agastyasharma20/agastya-shield",
        })
        results.append({
            "ruleId": rule_id,
            "level": f["severity"],
            "message": {"text": f"{f['message']} - {f['evidence']}"},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": f["file"]},
                "region": {"startLine": f["line"]},
            }}],
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "agastya-shield", "version": __version__,
                                "informationUri": "https://github.com/agastyasharma20/agastya-shield",
                                "rules": list(rules.values())}},
            "results": results,
        }],
    }


class AuditLog:
    """Audit trail for ``on_event``. Thread-safe; never stores prompt or reply text.

        log = AuditLog("shield-audit.jsonl")
        client = wrap_openai(OpenAI(), on_event=log)
        ...
        log.summary()   # {"injection_blocked": 3, "redacted": 120, ...}

    Args:
        path: JSON-lines file to append to (optional - events are always counted).
        keep: how many recent events to keep in memory (``log.recent``).
        extra: fields added to every line, e.g. {"service": "support-bot"}.
    """

    def __init__(self, path: Optional[Union[str, Path]] = None, keep: int = 1000,
                 extra: Optional[dict] = None):
        self.path = Path(path) if path else None
        self.keep = keep
        self.extra = dict(extra or {})
        self.counts: Counter = Counter()
        self.recent: List[dict] = []
        self._lock = threading.Lock()

    def __call__(self, event: dict) -> None:
        record = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(event.get("time", time.time()))),
                  **self.extra, **{k: v for k, v in event.items() if k != "time"}}
        with self._lock:
            self.counts[record.get("event", "unknown")] += 1
            self.recent.append(record)
            if len(self.recent) > self.keep:
                del self.recent[: len(self.recent) - self.keep]
            if self.path:
                with self.path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")

    def summary(self) -> dict:
        with self._lock:
            return dict(self.counts)
