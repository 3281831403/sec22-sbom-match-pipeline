"""Deterministic SBOM advisory corpus used by the acceptance checks.

The corpus is generated from a seed only, so every check that names the same
seed and sizes sees exactly the same rows.
"""

import random

TOKENS = tuple("lib%03d.pkg" % index for index in range(36))
CODES1 = ("none", "low", "moderate", "high", "severe", "unknown")
CODES2 = ("NPM", "PYPI", "MAVEN", "CARGO")
CODES3 = ("mit", "apache", "gpl", "unknown")
WATCH_CODES1 = frozenset({"high", "severe"})
RISK_CODES2 = frozenset({"NPM", "PYPI"})
RISK_CODES3 = frozenset({"gpl", "unknown"})
BAND_EDGES = ((2, 5, 9))
NUMS = ((1, 3, 4, 6, 10, 14))
TOP_BAND = "d3"


def band_of(number):
    for position, edge in enumerate(BAND_EDGES):
        if number < edge:
            return "d" + str(position)
    return "d3"


def _row(rnd, position, tokens, watched, dirty, noise):
    token = tokens[rnd.randrange(len(tokens))]
    c1 = rnd.choice(CODES1)
    c2 = rnd.choice(CODES2)
    c3 = rnd.choice(CODES3)
    number = rnd.choice(NUMS)
    points = (
        int(c1 in WATCH_CODES1)
        + int(c2 in RISK_CODES2)
        + int(c3 in RISK_CODES3)
        + int(band_of(number) == TOP_BAND)
        + int(watched[token])
    )
    label = 1 if points >= 3 else 0
    if rnd.random() < noise:
        label ^= 1
    token_raw = token.upper() if rnd.random() < dirty else token
    c1_raw = " " + c1.upper() + " " if rnd.random() < dirty else c1
    c2_raw = c2.lower() if rnd.random() < dirty else c2
    c3_raw = c3.upper() if rnd.random() < dirty else c3
    return {
        "cid": "cid%05d" % position,
        "added": 1_700_000_000 + position,
        "package": token_raw,
        "advisory": c1_raw,
        "ecosystem": c2_raw,
        "license": c3_raw,
        "depth": number,
        "vulnerable": label,
    }


def make_corpus(seed, rows, queries, dirty=0.3, noise=0.03, focus=None):
    """Return ``(training_rows, query_rows)`` for one seed.

    ``focus`` limits the query rows to the first ``focus`` tokens, which
    produces a warm, repetitive query stream.
    """
    rnd = random.Random(seed)
    tokens = list(TOKENS)
    watched = {token: position % 4 == 0 for position, token in enumerate(tokens)}
    train = [_row(rnd, position, tokens, watched, dirty, noise) for position in range(rows)]
    query_tokens = tokens[:focus] if focus else tokens
    test = [_row(rnd, position + rows, query_tokens, watched, dirty, noise)
            for position in range(queries)]
    return train, test


def truth_of(rows):
    return {row["cid"]: row["vulnerable"] for row in rows}


def quality(decisions, truth):
    """Return ``(recall, precision, f1)`` of the flag column."""
    tp = fp = fn = 0
    for hit in decisions:
        wanted = truth.get(hit["iid"], 0)
        if hit["flag"] and wanted:
            tp += 1
        elif hit["flag"]:
            fp += 1
        elif wanted:
            fn += 1
    recall = tp / (tp + fn) if tp + fn else 0.0
    precision = tp / (tp + fp) if tp + fp else 0.0
    f1 = 0.0 if recall + precision == 0.0 else 2.0 * recall * precision / (recall + precision)
    return recall, precision, f1


def malformed_rows(count, seed=9001):
    """Rows that a strict reader must refuse."""
    out = []
    for position in range(count):
        kind = position % 6
        row = {
            "cid": "m%05d" % position,
            "added": 1_700_000_000 + position,
            "package": TOKENS[position % 20],
            "advisory": CODES1[0],
            "ecosystem": CODES2[0],
            "license": CODES3[0],
            "depth": 88,
            "vulnerable": 1,
        }
        if kind == 0:
            del row["package"]
        elif kind == 1:
            row["ecosystem"] = "PURPLE"
        elif kind == 2:
            row["depth"] = -5
        elif kind == 3:
            row["vulnerable"] = "yes"
        elif kind == 4:
            row["license"] = "dns-tunnel"
        else:
            row["added"] = 0
        out.append(row)
    return out
