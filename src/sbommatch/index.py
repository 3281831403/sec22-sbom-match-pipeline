"""SBOM advisory match inventory index: per-key sighting and positive-verdict counters.

Contract
--------
``FAMILIES``
    Ordered tuple of attribute families:
    ``("package", "advisory", "ecosystem", "license", "band")``.

``band_of(depth) -> str`` and ``key_of(family, record) -> str``
    Map a canonical observation to the value used for one family.  ``band``
    is derived from ``depth``, every other family reads its own field.

``Index.add(record, meter=None) -> None``
    Fold one canonical record into the counters: one ``index_ops`` unit per
    family, exactly one stat cell per ``(family, value)``.

``Index.examine(family, value, meter=None) -> {"n": int, "f": int}``
    Sighting and positive counts for that key.

``Index.entries()``, ``Index.keys()``, ``Index.dump()`` / ``Index.load()``
    Footprint and order-independent serialisation of the counters.

The dump is a compact little-endian binary frame, not a JSON rendering of the
raw rows, so its size stays in the low-hundreds-of-bytes range and cannot
depend on insertion order.
"""

from __future__ import annotations

import struct

from .ingest import bump

FAMILIES = ("package", "advisory", "ecosystem", "license", "band")
FIELD = {"package": "package", "advisory": "advisory", "ecosystem": "ecosystem", "license": "license"}
CONF_BANDS = (2, 5, 9)
HEADER = b"SMX1"


def band_of(depth):
    """Bucket a score into one of ``d0``..``d3``."""
    for position, edge in enumerate(CONF_BANDS):
        if depth < edge:
            return "d" + str(position)
    return "d3"


def key_of(family, record):
    """Value of ``family`` for a canonical record."""
    if family == "band":
        return band_of(record["depth"])
    return record[FIELD[family]]


def _encode_varint(number):
    out = bytearray()
    number = int(number)
    while True:
        byte = number & 0x7F
        number >>= 7
        if number:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _decode_varint(view, position):
    number = 0
    shift = 0
    while True:
        byte = view[position]
        position += 1
        number |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return number, position
        shift += 7


class Index:
    """Counters keyed by ``(family, value)`` plus running label totals."""

    def __init__(self):
        self._stats = {}
        self._total_n = 0
        self._total_f = 0

    def add(self, record, meter=None):
        """Fold one canonical record into every family once."""
        label = record.get("vulnerable")
        if not isinstance(label, int) or isinstance(label, bool):
            label = 0
        self._total_n += 1
        self._total_f += label
        for family in FAMILIES:
            bump(meter, "index_ops")
            value = key_of(family, record)
            cell = self._stats.get((family, value))
            if cell is None:
                cell = [0, 0]
                self._stats[(family, value)] = cell
            cell[0] += 1
            cell[1] += label

    def examine(self, family, value, meter=None):
        cell = self._stats.get((family, value))
        if cell is None:
            return {"n": 0, "f": 0}
        return {"n": int(cell[0]), "f": int(cell[1])}

    def totals(self):
        """Whole-corpus ``(sightings, positives)``."""
        return self._total_n, self._total_f

    def prior(self):
        """Empirical positive rate, held away from zero and one."""
        if self._total_n == 0:
            return 0.15
        rate = (self._total_f + 1.0) / (self._total_n + 2.0)
        return rate

    def entries(self):
        return len(self._stats)

    def keys(self):
        return list(self._stats)

    def dump(self, meter=None):
        """Serialise the counters in sorted key order (insertion-independent)."""
        frame = bytearray(HEADER)
        frame += struct.pack("<II", self._total_n, self._total_f)
        items = sorted(self._stats.items())
        frame += _encode_varint(len(items))
        for (family, value), (n, f) in items:
            family_id = FAMILIES.index(family)
            value_bytes = value.encode("utf-8")
            frame += struct.pack("<B", family_id)
            frame += struct.pack("<B", len(value_bytes))
            frame += value_bytes
            frame += struct.pack("<II", n, f)
        return bytes(frame)

    @classmethod
    def load(cls, data):
        # Tolerate the whole-pipeline wrapper (``SMP1``) as well as a bare
        # ``SMX1`` index frame.
        if data.startswith(b"SMP1"):
            data = data[4:]
        if not data.startswith(HEADER):
            raise ValueError("bad index header")
        view = memoryview(data)
        position = len(HEADER)
        total_n, total_f = struct.unpack_from("<II", view, position)
        position += 8
        count, position = _decode_varint(view, position)
        instance = cls()
        instance._total_n = int(total_n)
        instance._total_f = int(total_f)
        for _ in range(count):
            family_id = view[position]
            position += 1
            length = view[position]
            position += 1
            value = bytes(view[position:position + length]).decode("utf-8")
            position += length
            n, f = struct.unpack_from("<II", view, position)
            position += 8
            instance._stats[(FAMILIES[family_id], value)] = [int(n), int(f)]
        return instance
