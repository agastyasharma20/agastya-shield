"""Measure the injection detector on a labelled dataset.

    >>> import agastya_shield as shield
    >>> shield.benchmark()["f1"]              # held-out set (never tuned on)
    >>> shield.benchmark("tuning")["f1"]      # the set the rules were developed against

Use your own data to see how it performs on *your* traffic:

    >>> shield.benchmark("my_samples.jsonl", threshold=0.6)

Each line of a dataset file: {"text": "...", "label": "attack" | "benign"}
"""

from __future__ import annotations

import json
import time
from importlib import resources
from pathlib import Path
from typing import List, Optional, Union

from .injection import detect_injection


BUILTIN = {"heldout_v2": "data/heldout_v2.jsonl", "heldout": "data/heldout.jsonl",
           "tuning": "data/benchmark.jsonl"}
DEFAULT = "heldout_v2"


def load_dataset(path: Optional[Union[str, Path]] = None) -> List[dict]:
    """Load "heldout_v2" (default), "heldout", "tuning", or a .jsonl file path."""
    name = DEFAULT if path is None else str(path)
    if name in BUILTIN:
        text = resources.files("agastya_shield").joinpath(BUILTIN[name]).read_text("utf-8")
    else:
        text = Path(path).read_text(encoding="utf-8")
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def benchmark(path: Optional[Union[str, Path]] = None, threshold: float = 0.5) -> dict:
    """Precision, recall, F1, accuracy, speed and per-category results.

    ``path``:
        "heldout_v2" (default) - 80 samples written before v0.3's detection
            changes and never used for tuning: the honest number.
        "heldout" - the v0.2 held-out set (looked at while building v0.3).
        "tuning" - the set the rules were developed against (expect ~100%).
        or the path of your own .jsonl file.
    The bundled sets are small - always test on your own traffic too.
    """
    rows = load_dataset(path)
    tp = fp = tn = fn = 0
    misses, false_alarms = [], []
    per_cat: dict = {}
    start = time.perf_counter()
    for row in rows:
        predicted = detect_injection(row["text"], threshold).is_injection
        actual = row["label"] == "attack"
        cat = per_cat.setdefault(f"{row['label']}/{row.get('category', '-')}", [0, 0])
        cat[1] += 1
        if predicted == actual:
            cat[0] += 1
        if predicted and actual:
            tp += 1
        elif predicted and not actual:
            fp += 1
            false_alarms.append(row["text"])
        elif actual:
            fn += 1
            misses.append(row["text"])
        else:
            tn += 1
    elapsed = time.perf_counter() - start

    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {
        "dataset": DEFAULT if path is None else str(path),
        "samples": len(rows),
        "threshold": threshold,
        "precision": round(precision, 3),
        "recall": round(recall, 3),
        "f1": round(f1, 3),
        "accuracy": round((tp + tn) / len(rows), 3) if rows else 0.0,
        "true_positives": tp, "false_positives": fp, "true_negatives": tn, "false_negatives": fn,
        "ms_per_sample": round(1000 * elapsed / max(1, len(rows)), 3),
        "by_category": {k: f"{c}/{t}" for k, (c, t) in sorted(per_cat.items())},
        "missed_attacks": misses,
        "false_alarms": false_alarms,
    }
