from zxcvbn import zxcvbn as _zxcvbn

_SCORE_LABELS = ["Very Weak", "Weak", "Fair", "Strong", "Very Strong"]

_CRACK_DISPLAY_THRESHOLDS = [
    (1, "less than a second"),
    (60, "less than a minute"),
    (3_600, "less than an hour"),
    (86_400, "less than a day"),
    (2_592_000, "less than a month"),
    (31_536_000, "less than a year"),
    (3_153_600_000, "less than a century"),
    (float("inf"), "centuries or more"),
]


def _format_crack_time(seconds: float) -> str:
    for threshold, label in _CRACK_DISPLAY_THRESHOLDS:
        if seconds <= threshold:
            return label
    return "centuries or more"


def analyze(password: str) -> dict:
    """
    Run Dropbox's zxcvbn algorithm on the password.
    Returns score (0-4), label, crack time estimate, and top match pattern.
    """
    result = _zxcvbn(password)

    score = result["score"]  # 0-4
    crack_seconds = result["crack_times_seconds"]["offline_slow_hashing_1e4_per_second"]
    feedback = result.get("feedback", {})
    warning = feedback.get("warning", "")
    suggestions = [s for s in feedback.get("suggestions", []) if s]

    # Normalize score to 0-100 to match our own scorer
    normalized = int((score / 4) * 100)

    return {
        "score_0_4": score,
        "score_normalized": normalized,
        "label": _SCORE_LABELS[score],
        "crack_time_estimate": _format_crack_time(crack_seconds),
        "warning": warning,
        "suggestions": suggestions,
    }
