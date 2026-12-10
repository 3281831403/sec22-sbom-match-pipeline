"""Pipeline: the entry point that wires intake, index, cache, query, report.

Contract
--------
``Pipeline()``
    Empty model.

``Pipeline.ingest(rows) -> {"accepted": int, "rejected": int}``
    Normalises a batch and folds only the accepted observations into the
    index.  Refused rows never touch the index or the cache.  Any growth
    invalidates cached counters, so stale numbers cannot be read afterwards.

``Pipeline.query(rows) -> [hit, ...]``
    One decision per accepted query row; malformed queries are skipped.

``Pipeline.snapshot() -> bytes`` / ``Pipeline.load(data)``
    One order-independent byte string for the whole model state, with
    write/read round-trip equality.

``Pipeline.metrics() -> dict``
    Counter mapping.

``Pipeline.report(truth=None) -> dict``
    :func:`report.build` over the last decisions.
"""

from __future__ import annotations

from . import cache as cache_module
from . import index as index_module
from . import ingest
from . import query as query_module
from . import report as report_module

HEADER = b"SMP1"


class Pipeline:
    """Model state for one observation corpus."""

    def __init__(self, capacity=cache_module.DEFAULT_CAPACITY):
        self._index = index_module.Index()
        self._cache = cache_module.Cache(self._index, capacity=capacity)
        self._meter = {}
        self._hits = []

    @property
    def index(self):
        return self._index

    @property
    def cache(self):
        return self._cache

    @cache.setter
    def cache(self, value):
        # Allow a caller to bind a purpose-built middle layer (e.g. capacity 0/1).
        self._cache = value

    def ingest(self, rows):
        rows = list(rows)
        batch = ingest.ingest_batch(rows, self._meter)
        accepted = batch["accepted"]
        rejected = batch["rejected"]
        for record in accepted:
            self._index.add(record, self._meter)
        if accepted:
            # Counters cached before this growth are no longer authoritative.
            self._cache.invalidate()
        ingest.bump(self._meter, "rows_seen", len(rows))
        ingest.bump(self._meter, "accepted", len(accepted))
        ingest.bump(self._meter, "rejected", len(rejected))
        return {"accepted": len(accepted), "rejected": len(rejected)}

    def query(self, rows):
        rows = list(rows)
        self._hits = query_module.decide(self._index, self._cache, rows, self._meter)
        return self._hits

    def metrics(self):
        return dict(self._meter)

    def snapshot(self):
        return HEADER + self._index.dump()

    @classmethod
    def load(cls, data):
        """Restore a pipeline from :meth:`snapshot` bytes.

        Also accepts a bare ``SMX1`` index frame (the output of
        :meth:`index.Index.dump`), so either packaging entry point round-trips.
        """
        if data.startswith(HEADER):
            frame = data[len(HEADER):]
        elif data.startswith(index_module.HEADER):
            frame = data
        else:
            raise ValueError("bad snapshot header")
        pipe = cls()
        pipe._index = index_module.Index.load(frame)
        pipe._cache = cache_module.Cache(pipe._index)
        return pipe

    def report(self, truth=None):
        meter = dict(self._meter)
        meter["entries"] = self._index.entries()
        meter["bytes"] = len(self.snapshot())
        return report_module.build(self._hits, truth, meter)


def run(rows, queries, truth=None):
    """Ingest a batch, answer the queries and summarise one run."""
    pipe = Pipeline()
    pipe.ingest(rows)
    hits = pipe.query(queries)
    summary = pipe.report(truth)
    return {"decisions": hits, "report": summary, "snapshot": pipe.snapshot()}
