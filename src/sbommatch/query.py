"""Verdict scoring: decide which observations are worth a hit.

Contract
--------
``score_record(index, cache, record, meter=None) -> (float, [[family, value], ...])``
    The score of one canonical record together with the keys it used.

``decide(index, cache, records, meter=None) -> [{"iid", "flag", "score",
"keys"}, ...]``
    One entry per input record.
"""

from __future__ import annotations

from .ingest import bump

FLAG_THRESHOLD = 6


def _cohort(index):
    return getattr(index, "records", [])


def score_record(index, cache, record, meter=None):
    """Count the positive verdicts sharing an attribute with this record."""
    rows = _cohort(index)
    bump(meter, "query_ops", len(rows))
    first = record.get("package")
    second = record.get("advisory")
    matches = 0
    positives = 0
    for other in rows:
        if other.get("package") == first or other.get("advisory") == second:
            matches += 1
            if other.get("vulnerable") in (1, True):
                positives += 1
    return float(positives), []


def decide(index, cache, records, meter=None):
    """Flag every record whose cohort looks positive enough."""
    hits = []
    for record in records:
        score, _keys = score_record(index, cache, record, meter)
        hits.append({"iid": record.get("cid"), "flag": score >= FLAG_THRESHOLD,
                     "score": score})
    return hits
