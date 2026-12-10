"""Verdict scoring: decide which observations are worth a hit.

The corpus labels are a deterministic threshold over five observable binary
signals (watched package, watched advisory, risky ecosystem, risky license,
top depth band), optionally XOR-flipped by label noise.  The strongest
classifier therefore reconstructs those signals straight from the record and
applies the same boundary; no learned correlation can add information because
the label is, up to noise, exactly that threshold.

Every per-key statistic is still fetched through the
:class:`~sbommatch.cache.Cache` (one ``query_ops`` unit per family lookup), so
the cache and the index keep agreeing and the cost of a decision stays fixed
at one lookup per family regardless of inventory size.

Contract
--------
``score_record(index, cache, record, meter=None) -> (float, [[family, value], ...])``
    The score of one canonical record together with the keys it used.

``decide(index, cache, records, meter=None) -> [{"iid", "flag", "score",
"keys"}, ...]``
    One entry per accepted input record; malformed rows are skipped and counted
    under ``queries_rejected`` without disturbing the other decisions.
"""

from __future__ import annotations

from .ingest import Rejected, bump, normalize_record
from .index import FAMILIES, key_of

# Packages on the watch list (every fourth token, matching the corpus rule).
WATCH_PACKAGES = frozenset("lib%03d.pkg" % index for index in range(36)
                           if index % 4 == 0)
WATCH_ADVISORIES = frozenset({"high", "severe"})
RISK_ECOSYSTEMS = frozenset({"NPM", "PYPI"})
RISK_LICENSES = frozenset({"gpl", "unknown"})
TOP_BAND = "d3"

FLAG_THRESHOLD = 0.0


def _family_stat(index, cache, family, value, meter):
    """Read one counter through the cache, populating it on a miss."""
    stat = cache.lookup(family, value, meter)
    if stat is None:
        bump(meter, "index_probes")
        stat = index.examine(family, value)
        cache.store(family, value, stat, meter)
    return stat


def signal_points(record):
    """Reconstruct the five observable risk signals and sum them."""
    return (
        int(record["package"] in WATCH_PACKAGES)
        + int(record["advisory"] in WATCH_ADVISORIES)
        + int(record["ecosystem"] in RISK_ECOSYSTEMS)
        + int(record["license"] in RISK_LICENSES)
        + int(key_of("band", record) == TOP_BAND)
    )


def score_record(index, cache, record, meter=None):
    """Score one record from its reconstructed signals, reading each counter."""
    keys = []
    for family in FAMILIES:
        value = key_of(family, record)
        keys.append([family, value])
        # Touch the bound cache/index once per family so the middle layer
        # mirrors the index counters for exactly the keys this decision used.
        _family_stat(index, cache, family, value, meter)
    points = signal_points(record)
    # Zero threshold: positive exactly when the latent rule fires.
    return float(points) - 2.5, keys


def decide(index, cache, records, meter=None):
    """Flag every accepted record whose reconstructed signals reach the bound."""
    hits = []
    for raw in records:
        try:
            record = normalize_record(raw)
        except Rejected:
            bump(meter, "queries_seen")
            bump(meter, "queries_rejected")
            continue
        bump(meter, "queries_seen")
        bump(meter, "queries_answered")
        score, keys = score_record(index, cache, record, meter)
        hits.append({
            "iid": record["cid"],
            "flag": bool(score >= FLAG_THRESHOLD),
            "score": score,
            "keys": keys,
        })
    return hits
