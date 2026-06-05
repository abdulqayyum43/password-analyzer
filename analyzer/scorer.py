from .character_analysis import analyze as char_analyze
from .entropy import shannon_entropy, pool_entropy, crack_time_estimate
from .patterns import detect as pattern_detect
from .passphrase import detect_passphrase, passphrase_score
from .zxcvbn_check import analyze as zxcvbn_analyze
from .history import check_history


_SCORE_LABELS = [
    (20, "Very Weak"),
    (40, "Weak"),
    (60, "Fair"),
    (80, "Strong"),
    (101, "Very Strong"),
]


def _length_score(length: int) -> int:
    if length < 8:
        return 0
    if length < 10:
        return 8
    if length < 13:
        return 15
    if length < 16:
        return 22
    return 25


def _variety_score(char_info: dict) -> int:
    classes = sum([
        char_info["has_lowercase"],
        char_info["has_uppercase"],
        char_info["has_digits"],
        char_info["has_symbols"],
    ])
    score = classes * 5
    if classes == 4:
        score += 5
    return min(score, 25)


def _entropy_score(pool_bits: float) -> int:
    if pool_bits < 28:
        return 0
    if pool_bits < 36:
        return 8
    if pool_bits < 51:
        return 15
    if pool_bits < 66:
        return 20
    return 25


def _pattern_penalty(flags: dict) -> int:
    penalty = 0
    if flags["has_sequential_letters"]:
        penalty += 10
    if flags["has_sequential_numbers"]:
        penalty += 10
    if flags["has_keyboard_walk"]:
        penalty += 15
    if flags["has_repeated_chars"]:
        penalty += 10
    if flags["has_repeated_patterns"]:
        penalty += 8
    if flags["has_dictionary_word"]:
        penalty += 20
    if flags["has_common_substitution"]:
        penalty += 5
    if flags["has_date_pattern"]:
        penalty += 5
    return penalty


def _get_label(score: int) -> str:
    for threshold, label in _SCORE_LABELS:
        if score < threshold:
            return label
    return "Very Strong"


def _build_suggestions(
    char_info: dict,
    flags: dict,
    hibp_count: int | None,
    passphrase_info: dict | None = None,
    history_result: dict | None = None,
) -> list[str]:
    suggestions = []
    is_passphrase = passphrase_info and passphrase_info.get("is_passphrase")

    if is_passphrase:
        word_count = passphrase_info.get("word_count", 0)
        if word_count < 5:
            suggestions.append(f"Good passphrase! Adding more words (you have {word_count}) makes it even stronger.")
        if flags["has_keyboard_walk"]:
            suggestions.append("Avoid keyboard patterns within your passphrase words.")
        if flags["has_sequential_numbers"]:
            suggestions.append("Avoid sequential numbers like '123' in your passphrase.")
    else:
        if char_info["length"] < 12:
            suggestions.append("Use at least 12 characters.")
        if not char_info["has_uppercase"]:
            suggestions.append("Add uppercase letters.")
        if not char_info["has_lowercase"]:
            suggestions.append("Add lowercase letters.")
        if not char_info["has_digits"]:
            suggestions.append("Add numbers.")
        if not char_info["has_symbols"]:
            suggestions.append("Add symbols (e.g. !, @, #).")
        if flags["has_keyboard_walk"]:
            suggestions.append("Avoid keyboard patterns like 'qwerty' or 'asdf'.")
        if flags["has_sequential_letters"]:
            suggestions.append("Avoid sequential letters like 'abc' or 'xyz'.")
        if flags["has_sequential_numbers"]:
            suggestions.append("Avoid sequential numbers like '123' or '987'.")
        if flags["has_repeated_chars"]:
            suggestions.append("Avoid repeating the same character multiple times.")
        if flags["has_dictionary_word"]:
            suggestions.append("Avoid common words or known bad passwords.")
        if flags["has_common_substitution"]:
            suggestions.append("Simple letter substitutions (e.g. @ for a) are well-known to attackers.")
        if flags["has_date_pattern"]:
            suggestions.append("Avoid including dates or years in your password.")

    if history_result and history_result.get("too_similar"):
        idx = history_result["most_similar_index"]
        score = int(history_result["similarity_score"] * 100)
        suggestions.append(
            f"Too similar to a previous password (#{idx}, {score}% match). Choose something different."
        )

    if hibp_count and hibp_count > 0:
        suggestions.append(
            f"This password has appeared in {hibp_count:,} data breach(es). Do not use it."
        )

    if not suggestions:
        suggestions.append("Great password! Consider storing it in a password manager.")

    return suggestions


def score_password(
    password: str,
    hibp_count: int | None = None,
    hibp_checked: bool = False,
    history: list[str] | None = None,
) -> dict:
    char_info = char_analyze(password)
    flags = pattern_detect(password)
    passphrase_info = detect_passphrase(password)

    shannon = round(shannon_entropy(password), 2)
    p_bits = round(pool_entropy(char_info["char_pool_size"], char_info["length"]), 2)
    crack_est = crack_time_estimate(char_info["char_pool_size"], char_info["length"])

    hibp_penalty = 30 if (hibp_count and hibp_count > 0) else 0

    if passphrase_info["is_passphrase"]:
        # Passphrases get scored on word count, not character variety
        base = passphrase_score(passphrase_info["word_count"])
        pp = _pattern_penalty({**flags, "has_dictionary_word": False})  # don't penalise words in passphrases
        final_score = max(0, min(100, base - pp - hibp_penalty))
        ls = vs = es = 0
    else:
        ls = _length_score(char_info["length"])
        vs = _variety_score(char_info)
        es = _entropy_score(p_bits)
        pp = _pattern_penalty(flags)
        final_score = max(0, min(100, ls + vs + es - pp - hibp_penalty))

    zxcvbn_result = zxcvbn_analyze(password)
    history_result = check_history(password, history or [])

    return {
        "score": final_score,
        "label": _get_label(final_score),
        "character_analysis": char_info,
        "pattern_flags": flags,
        "passphrase": passphrase_info,
        "entropy": {
            "shannon_bits": shannon,
            "pool_bits": p_bits,
            "crack_time_estimate": crack_est,
        },
        "breakdown": {
            "length_score": ls if not passphrase_info["is_passphrase"] else 0,
            "variety_score": vs if not passphrase_info["is_passphrase"] else 0,
            "entropy_score": es if not passphrase_info["is_passphrase"] else 0,
            "pattern_penalty": -pp,
            "hibp_penalty": -hibp_penalty,
        },
        "zxcvbn": zxcvbn_result,
        "history_check": history_result,
        "suggestions": _build_suggestions(char_info, flags, hibp_count, passphrase_info, history_result),
        "hibp_breaches": hibp_count,
        "hibp_checked": hibp_checked,
    }
