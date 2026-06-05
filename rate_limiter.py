from slowapi import Limiter
from slowapi.util import get_remote_address
from fastapi import Request

_TIER_LIMITS = {
    "free": "60/minute",
    "pro": "300/minute",
    "enterprise": "10000/minute",  # effectively unlimited
}

DEFAULT_LIMIT = _TIER_LIMITS["free"]

# Set during app startup via set_key_store()
_key_store = None


def set_key_store(store) -> None:
    global _key_store
    _key_store = store


def get_api_key_from_request(request: Request) -> str:
    """Use API key as rate limit identity, fall back to IP."""
    return request.headers.get("X-API-Key") or get_remote_address(request)


def get_tier_limit(key: str) -> str:
    """
    Called by slowapi with the result of get_api_key_from_request (the key string).
    Returns the rate limit for the key's tier.
    """
    if _key_store:
        tier = _key_store.get_tier(key)
        return _TIER_LIMITS.get(tier, DEFAULT_LIMIT)
    return DEFAULT_LIMIT


limiter = Limiter(
    key_func=get_api_key_from_request,
    storage_uri="memory://",
)
