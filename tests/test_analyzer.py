import pytest
from analyzer.entropy import shannon_entropy, pool_entropy, crack_time_estimate
from analyzer.patterns import detect
from analyzer.character_analysis import analyze
from analyzer.scorer import score_password


# ─── Entropy ───────────────────────────────────────────────────────────────────

def test_shannon_entropy_repeated_chars():
    # "aaaaaaaaaa" — all same char, minimal entropy
    assert shannon_entropy("aaaaaaaaaa") == pytest.approx(0.0, abs=0.01)


def test_shannon_entropy_varied():
    assert shannon_entropy("aB3!xY9@") > 2.0


def test_pool_entropy_empty():
    assert pool_entropy(0, 10) == 0.0
    assert pool_entropy(26, 0) == 0.0


def test_crack_time_short_password():
    estimate = crack_time_estimate(26, 4)
    assert estimate in ("instantly", "less than a second")


def test_crack_time_long_password():
    estimate = crack_time_estimate(94, 20)
    assert estimate == "centuries or more"


# ─── Pattern Detection ─────────────────────────────────────────────────────────

def test_sequential_letters_detected():
    flags = detect("abcdef123")
    assert flags["has_sequential_letters"] is True


def test_sequential_letters_reversed():
    flags = detect("zyxwvu99!")
    assert flags["has_sequential_letters"] is True


def test_sequential_numbers_detected():
    flags = detect("pass123go")
    assert flags["has_sequential_numbers"] is True


def test_keyboard_walk_detected():
    flags = detect("qwerty123")
    assert flags["has_keyboard_walk"] is True


def test_repeated_chars_detected():
    flags = detect("paaass")
    assert flags["has_repeated_chars"] is True


def test_dictionary_word_detected():
    flags = detect("password")
    assert flags["has_dictionary_word"] is True


def test_leet_substitution_detected():
    flags = detect("p@ssw0rd")
    assert flags["has_dictionary_word"] is True
    assert flags["has_common_substitution"] is True


def test_date_pattern_detected():
    flags = detect("john2024go")
    assert flags["has_date_pattern"] is True


def test_clean_password_no_flags():
    flags = detect("Tr0mb0n3$Velvet!")
    assert flags["has_keyboard_walk"] is False
    assert flags["has_dictionary_word"] is False
    assert flags["has_sequential_letters"] is False
    assert flags["has_sequential_numbers"] is False


# ─── Character Analysis ────────────────────────────────────────────────────────

def test_all_classes_detected():
    info = analyze("aB3!")
    assert info["has_lowercase"] is True
    assert info["has_uppercase"] is True
    assert info["has_digits"] is True
    assert info["has_symbols"] is True
    assert info["char_pool_size"] == 94  # 26+26+10+32


def test_digits_only():
    info = analyze("123456")
    assert info["has_lowercase"] is False
    assert info["has_uppercase"] is False
    assert info["has_digits"] is True
    assert info["has_symbols"] is False
    assert info["char_pool_size"] == 10


# ─── Scorer ────────────────────────────────────────────────────────────────────

def test_score_clamped_to_zero():
    result = score_password("aaa", hibp_count=9999999, hibp_checked=True)
    assert result["score"] == 0


def test_score_clamped_to_hundred():
    result = score_password("Tr0mb0n3$VelvetZ!xQ9#", hibp_count=0, hibp_checked=True)
    assert result["score"] <= 100


def test_terrible_password_very_weak():
    result = score_password("password", hibp_count=0, hibp_checked=True)
    assert result["score"] < 20
    assert result["label"] == "Very Weak"


def test_strong_password_label():
    result = score_password("X9!mKvPq#3Tz@wLn", hibp_count=0, hibp_checked=True)
    assert result["score"] >= 60


def test_hibp_breach_reduces_score():
    no_breach = score_password("MyPass!123XY", hibp_count=0, hibp_checked=True)
    breached = score_password("MyPass!123XY", hibp_count=100, hibp_checked=True)
    assert breached["score"] < no_breach["score"]


def test_suggestions_populated():
    result = score_password("abc", hibp_count=None, hibp_checked=False)
    assert len(result["suggestions"]) > 0


def test_hibp_not_checked_when_skipped():
    result = score_password("somepassword", hibp_count=None, hibp_checked=False)
    assert result["hibp_checked"] is False
    assert result["hibp_breaches"] is None
