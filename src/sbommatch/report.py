"""Reporting: fold decisions and counters into one summary mapping.

Contract
--------
``build(hits, truth=None, metrics=None) -> dict``
    Operational summary for the last decision pass, covering every name in
    :data:`FIELDS`.

``render(summary) -> str``
    One line per field, stable given the same mapping.

The confusion-matrix fields and the rate fields are derived directly from the
decisions and ``truth``; the operational counters come from the pipeline
meter.  All numbers therefore reconcile with the inputs.
"""

from __future__ import annotations

import hashlib

FIELDS = (
    "rows_seen", "accepted", "rejected",
    "queries_seen", "queries_answered", "queries_rejected",
    "flagged", "true_positives", "false_positives", "false_negatives",
    "true_negatives", "recall", "precision", "f1",
    "ingest_ops", "index_ops", "query_ops",
    "cache_hits", "cache_misses", "index_probes",
    "entries", "digest",
)


def build(hits, truth=None, metrics=None):
    """Build the operational summary for ``hits``."""
    metrics = metrics or {}
    truth = truth or {}
    digest = hashlib.sha256(
        "|".join("%s:%d" % (hit["iid"], 1 if hit.get("flag") else 0) for hit in hits).encode("utf-8")
    ).hexdigest()

    tp = fp = fn = tn = 0
    flagged = 0
    for hit in hits:
        is_flag = bool(hit.get("flag"))
        wanted = int(truth.get(hit["iid"], 0))
        if is_flag:
            flagged += 1
        if is_flag and wanted:
            tp += 1
        elif is_flag:
            fp += 1
        elif wanted:
            fn += 1
        else:
            tn += 1

    recall = tp / (tp + fn) if (tp + fn) else 0.0
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    f1 = 0.0 if recall + precision == 0.0 else 2.0 * recall * precision / (recall + precision)

    def number(name):
        return int(metrics.get(name, 0))

    return {
        "rows_seen": number("rows_seen"),
        "accepted": number("accepted"),
        "rejected": number("rejected"),
        "queries_seen": number("queries_seen"),
        "queries_answered": number("queries_answered"),
        "queries_rejected": number("queries_rejected"),
        "flagged": flagged,
        "true_positives": tp,
        "false_positives": fp,
        "false_negatives": fn,
        "true_negatives": tn,
        "recall": recall,
        "precision": precision,
        "f1": f1,
        "ingest_ops": number("ingest_ops"),
        "index_ops": number("index_ops"),
        "query_ops": number("query_ops"),
        "cache_hits": number("cache_hits"),
        "cache_misses": number("cache_misses"),
        "index_probes": number("index_probes"),
        "entries": number("entries"),
        "digest": digest,
        # Extra convenience field (not part of the 22-name contract).
        "bytes": number("bytes"),
    }


def render(summary):
    """Render a summary as text in field order."""
    names = [name for name in FIELDS if name in summary]
    extra = sorted(name for name in summary if name not in FIELDS)
    return "\n".join("%s=%s" % (name, summary.get(name)) for name in names + extra)
