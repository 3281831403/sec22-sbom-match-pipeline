"""Intake: turn raw SBOM advisory rows into canonical observations.

Contract
--------
``SCHEMA``
    The canonical key tuple, in order: cid, added, package, advisory, ecosystem, license, depth, vulnerable.  ``CODES1``,
    ``CODES2`` and ``CODES3`` are the accepted code sets.

``normalize_record(raw, meter=None) -> dict``
    Returns a fresh mapping with the keys in :data:`SCHEMA`, strings stripped
    and folded into one canonical spelling.  Malformed rows raise
    :class:`Rejected` *before* any model state can touch them.

``ingest_batch(rows, meter=None) -> {"accepted": [record, ...],
"rejected": [{"index": int, "reason": str}, ...]}``
    Normalises every row once.

One ``ingest_ops`` unit is metered per schema field examined, so a refused row
only pays for the fields the reader actually touched.
"""

from __future__ import annotations

SCHEMA = ("cid", "added", "package", "advisory", "ecosystem", "license", "depth", "vulnerable")
CODES1 = frozenset({"none", "low", "moderate", "high", "severe", "unknown"})
CODES2 = frozenset({"NPM", "PYPI", "MAVEN", "CARGO"})
CODES3 = frozenset({"mit", "apache", "gpl", "unknown"})
MAX_TIME = 4_102_444_800
MAX_NUM = 100
MAX_STR = 64


class Rejected(ValueError):
    """Raised when a raw row cannot be turned into a canonical observation."""


def bump(meter, key, n=1):
    """Add ``n`` to ``meter[key]`` when a meter is supplied."""
    if meter is not None:
        meter[key] = meter.get(key, 0) + n


def _text(raw, name, meter):
    """Read one string field: present, a real string, non-empty, length-bounded."""
    if name not in raw:
        raise Rejected("missing:" + name)
    value = raw[name]
    if not isinstance(value, str):
        raise Rejected("bad:" + name)
    value = value.strip()
    if not value or len(value) > MAX_STR:
        raise Rejected("bad:" + name)
    return value


def _integer(raw, name, meter):
    """Read one integer field: booleans are not integers here."""
    if name not in raw:
        raise Rejected("missing:" + name)
    value = raw[name]
    if not isinstance(value, int) or isinstance(value, bool):
        raise Rejected("bad:" + name)
    return value


def normalize_record(raw, meter=None):
    """Check the shape of one raw row and canonicalise its spelling."""
    if not isinstance(raw, dict):
        bump(meter, "ingest_ops")
        raise Rejected("not-a-mapping")
    out = {}
    # One ingest_ops unit per schema field actually examined.  A rejected row
    # only pays for the fields touched before the first failure.
    for name in SCHEMA:
        bump(meter, "ingest_ops")
        if name == "cid":
            out["cid"] = _text(raw, name, meter)
        elif name == "added":
            added = _integer(raw, name, meter)
            if not (0 < added <= MAX_TIME):
                raise Rejected("bad:added")
            out["added"] = added
        elif name == "package":
            out["package"] = _text(raw, name, meter).lower()
        elif name == "advisory":
            advisory = _text(raw, name, meter).lower()
            if advisory not in CODES1:
                raise Rejected("bad:advisory")
            out["advisory"] = advisory
        elif name == "ecosystem":
            ecosystem = _text(raw, name, meter).upper()
            if ecosystem not in CODES2:
                raise Rejected("bad:ecosystem")
            out["ecosystem"] = ecosystem
        elif name == "license":
            license_ = _text(raw, name, meter).lower()
            if license_ not in CODES3:
                raise Rejected("bad:license")
            out["license"] = license_
        elif name == "depth":
            depth = _integer(raw, name, meter)
            if not (0 <= depth <= MAX_NUM):
                raise Rejected("bad:depth")
            out["depth"] = depth
        else:  # vulnerable
            vulnerable = _integer(raw, name, meter)
            if vulnerable not in (0, 1):
                raise Rejected("bad:vulnerable")
            out["vulnerable"] = vulnerable
    return out


def ingest_batch(rows, meter=None):
    """Normalise a batch of raw rows, keeping the ones that parse."""
    accepted = []
    rejected = []
    for position, raw in enumerate(rows):
        try:
            accepted.append(normalize_record(raw, meter))
        except Rejected as exc:
            rejected.append({"index": position, "reason": str(exc)})
    return {"accepted": accepted, "rejected": rejected}
