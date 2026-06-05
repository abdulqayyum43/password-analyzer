import re

LOWERCASE_POOL = 26
UPPERCASE_POOL = 26
DIGIT_POOL = 10
SYMBOL_POOL = 32


def analyze(password: str) -> dict:
    has_lower = bool(re.search(r"[a-z]", password))
    has_upper = bool(re.search(r"[A-Z]", password))
    has_digit = bool(re.search(r"\d", password))
    has_symbol = bool(re.search(r"[^a-zA-Z0-9]", password))

    pool = 0
    if has_lower:
        pool += LOWERCASE_POOL
    if has_upper:
        pool += UPPERCASE_POOL
    if has_digit:
        pool += DIGIT_POOL
    if has_symbol:
        pool += SYMBOL_POOL

    return {
        "length": len(password),
        "has_lowercase": has_lower,
        "has_uppercase": has_upper,
        "has_digits": has_digit,
        "has_symbols": has_symbol,
        "unique_chars": len(set(password)),
        "char_pool_size": pool,
    }
