"""Read-through store for index counters.

Contract
--------
``Cache(index, capacity=64)``
    Store in front of the index it is bound to.

``lookup(family, value, meter=None) -> {"n": int, "f": int} | None``
    Cached counters, or ``None`` when the entry is absent.  A miss meters one
    ``query_ops`` unit (it has to reach the index) plus a ``cache_miss``; a hit
    is served from the resident store and only meters ``cache_hits``, so a warm
    repetitive stream stays cheap.

``store(family, value, stat, meter=None) -> None``
    Puts ``stat`` under ``(family, value)``, evicting the least-recently-used
    resident when the store is full.

``entries() -> [(family, value, n, f), ...]``
    Current residents in read order.

Residents are bounded by ``capacity`` in every state: a zero-capacity store
keeps nothing and a one-capacity store keeps at most one resident.  ``invalidate``
drops every resident, so counters cached before an index growth can never be
read back afterwards.
"""

from __future__ import annotations

import json
from collections import OrderedDict

from .ingest import bump

DEFAULT_CAPACITY = 64
HEADER = b"SMC1"


class Cache:
    """Front store of per-key counters keyed by ``(family, value)``."""

    def __init__(self, index, capacity=DEFAULT_CAPACITY):
        self._index = index
        self._capacity = max(0, int(capacity))
        self._items = OrderedDict()

    @property
    def capacity(self):
        return self._capacity

    def lookup(self, family, value, meter=None):
        slot = self._items.get((family, value))
        if slot is None:
            # A miss has to reach the index: that is the metered query action.
            bump(meter, "query_ops")
            bump(meter, "cache_misses")
            return None
        self._items.move_to_end((family, value))
        # A hit is served from the resident store and costs no index work,
        # so repeated keys in a warm stream stay cheap.
        bump(meter, "cache_hits")
        return slot["stat"]

    def store(self, family, value, stat, meter=None):
        if self._capacity == 0:
            return
        key = (family, value)
        if key in self._items:
            self._items.move_to_end(key)
        self._items[key] = {"family": family, "value": value, "stat": stat}
        while len(self._items) > self._capacity:
            self._items.popitem(last=False)

    def peek(self, family, value):
        slot = self._items.get((family, value))
        return None if slot is None else slot["stat"]

    def invalidate(self):
        """Drop every resident (called when the bound index changes)."""
        self._items.clear()

    def clear(self):
        self._items.clear()

    def entries(self):
        return [(slot["family"], slot["value"], slot["stat"]["n"], slot["stat"]["f"])
                for slot in self._items.values()]

    def dump(self, meter=None):
        payload = sorted(
            [slot["family"], slot["value"], slot["stat"]["n"], slot["stat"]["f"]]
            for slot in self._items.values()
        )
        return HEADER + json.dumps(payload, separators=(",", ":")).encode("utf-8")

    @classmethod
    def load(cls, data, index, capacity=DEFAULT_CAPACITY):
        if not data.startswith(HEADER):
            raise ValueError("bad cache header")
        payload = json.loads(data[len(HEADER):].decode("utf-8"))
        instance = cls(index, capacity=capacity)
        for family, value, n, f in payload:
            instance.store(family, value, {"n": int(n), "f": int(f)})
        return instance
