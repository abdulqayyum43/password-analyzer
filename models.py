from pydantic import BaseModel, Field, field_validator
from typing import Optional


class AnalyzeRequest(BaseModel):
    password: str = Field(..., min_length=1, max_length=128)
    check_hibp: bool = Field(True, description="Whether to query HaveIBeenPwned")
    history: list[str] = Field(
        default=[],
        max_length=20,
        description="Previous passwords to check similarity against (max 20)",
    )
    webhook_url: Optional[str] = Field(
        None,
        description="URL to POST a notification to if a breach is detected",
    )

    @field_validator("password")
    @classmethod
    def no_null_bytes(cls, v: str) -> str:
        if "\x00" in v:
            raise ValueError("Password must not contain null bytes")
        return v


class CharacterAnalysis(BaseModel):
    length: int
    has_lowercase: bool
    has_uppercase: bool
    has_digits: bool
    has_symbols: bool
    unique_chars: int
    char_pool_size: int


class PatternFlags(BaseModel):
    has_sequential_letters: bool
    has_sequential_numbers: bool
    has_keyboard_walk: bool
    has_repeated_chars: bool
    has_repeated_patterns: bool
    has_dictionary_word: bool
    has_common_substitution: bool
    has_date_pattern: bool
    detected_language: Optional[str]


class EntropyInfo(BaseModel):
    shannon_bits: float
    pool_bits: float
    crack_time_estimate: str


class StrengthBreakdown(BaseModel):
    length_score: int
    variety_score: int
    entropy_score: int
    pattern_penalty: int
    hibp_penalty: int


class ZxcvbnResult(BaseModel):
    score_0_4: int
    score_normalized: int
    label: str
    crack_time_estimate: str
    warning: str
    suggestions: list[str]


class PassphraseInfo(BaseModel):
    is_passphrase: bool
    word_count: int
    separator: Optional[str]


class AnalyzeResponse(BaseModel):
    score: int
    label: str
    character_analysis: CharacterAnalysis
    pattern_flags: PatternFlags
    passphrase: PassphraseInfo
    entropy: EntropyInfo
    breakdown: StrengthBreakdown
    zxcvbn: ZxcvbnResult
    history_check: Optional["HistoryCheckResult"]
    suggestions: list[str]
    hibp_breaches: Optional[int]
    hibp_checked: bool


class HistoryCheckResult(BaseModel):
    too_similar: bool
    most_similar_index: int
    similarity_score: float


class BulkAnalyzeRequest(BaseModel):
    passwords: list[str] = Field(..., min_length=1, max_length=100)
    check_hibp: bool = Field(False, description="HIBP check per password — use sparingly in bulk mode")

    @field_validator("passwords")
    @classmethod
    def validate_passwords(cls, v: list[str]) -> list[str]:
        for p in v:
            if not p or len(p) > 128:
                raise ValueError("Each password must be 1-128 characters")
        return v


class BulkAnalyzeResponse(BaseModel):
    total: int
    results: list[AnalyzeResponse]


class ErrorResponse(BaseModel):
    error: str
    detail: str
    code: int


class KeyProvisionRequest(BaseModel):
    new_key: str = Field(..., min_length=16, max_length=128, pattern=r"^[A-Za-z0-9_.-]+$")
    tier: str = Field("free", pattern="^(free|pro|enterprise)$")
    expires_at: Optional[str] = Field(
        None,
        description="ISO 8601 expiry datetime e.g. 2026-12-31T23:59:59+00:00",
    )


class KeyProvisionResponse(BaseModel):
    key: str
    tier: str
    message: str
