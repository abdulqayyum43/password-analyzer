import math
from collections import Counter


def shannon_entropy(password: str) -> float:
    if not password:
        return 0.0
    counts = Counter(password)
    length = len(password)
    return -sum(
        (c / length) * math.log2(c / length)
        for c in counts.values()
    )


def pool_entropy(pool_size: int, length: int) -> float:
    if pool_size <= 0 or length <= 0:
        return 0.0
    return math.log2(pool_size) * length


CRACK_SPEED = 10_000_000_000  # 10 billion guesses/second (GPU worst case)

_TIME_LABELS = [
    (0, "instantly"),
    (1, "less than a second"),
    (60, "less than a minute"),
    (3_600, "less than an hour"),
    (86_400, "less than a day"),
    (2_592_000, "less than a month"),
    (31_536_000, "less than a year"),
    (3_153_600_000, "less than a century"),
    (float("inf"), "centuries or more"),
]


def crack_time_estimate(pool_size: int, length: int) -> str:
    if pool_size <= 0 or length <= 0:
        return "instantly"
    keyspace = pool_size ** length
    seconds = keyspace / CRACK_SPEED
    for threshold, label in _TIME_LABELS:
        if seconds <= threshold:
            return label
    return "centuries or more"
