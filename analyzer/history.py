def _edit_distance(a: str, b: str) -> int:
    """Standard Levenshtein distance."""
    m, n = len(a), len(b)
    dp = list(range(n + 1))
    for i in range(1, m + 1):
        prev = dp[0]
        dp[0] = i
        for j in range(1, n + 1):
            temp = dp[j]
            if a[i - 1] == b[j - 1]:
                dp[j] = prev
            else:
                dp[j] = 1 + min(prev, dp[j], dp[j - 1])
            prev = temp
    return dp[n]


def _similarity_ratio(a: str, b: str) -> float:
    """Returns 0.0 (completely different) to 1.0 (identical)."""
    max_len = max(len(a), len(b), 1)
    distance = _edit_distance(a.lower(), b.lower())
    return 1.0 - (distance / max_len)


def check_history(
    password: str,
    history: list[str],
    similarity_threshold: float = 0.75,
) -> dict:
    """
    Check if a password is too similar to any password in the history list.

    Returns:
        - too_similar: bool
        - most_similar_index: int (1-based position in history, 0 = none)
        - similarity_score: float (0.0 to 1.0)
    """
    if not history:
        return {"too_similar": False, "most_similar_index": 0, "similarity_score": 0.0}

    best_score = 0.0
    best_index = 0

    for i, old_password in enumerate(history, start=1):
        score = _similarity_ratio(password, old_password)
        if score > best_score:
            best_score = score
            best_index = i

    too_similar = best_score >= similarity_threshold

    return {
        "too_similar": too_similar,
        "most_similar_index": best_index if too_similar else 0,
        "similarity_score": round(best_score, 2),
    }
