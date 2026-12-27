import hashlib
import secrets
from datetime import datetime, UTC
from fastapi import Security, HTTPException, status, Request
from fastapi.security import APIKeyHeader

API_KEY_HEADER = APIKeyHeader(name="X-API-Key", auto_error=False)
ADMIN_KEY_HEADER = APIKeyHeader(name="X-Admin-Secret", auto_error=False)


# SHA-256 of keys and secrets that were once published with this project.
# They are public, so they are always refused, even if they are configured.
REVOKED_SHA256 = {
    "1255558df586ae279007fffa27ec17451d1507f7ac5442add9ffbc070f9f623b",
    "165e143ac3458a7846a6e19fe534aa7215983828fd90aac6330bac4eabade2b9",
    "4f5535dd55e1db5d77ff289400766cccd6a6e98b2694338a3e61a392daf9399e",
    "5ee572ae8c2c48c4458af0bb29f50c931b42c56b7ec1decfb1db69fb3acdf903",
    "8b7d97010ec9acc1a411094749c5ba3819f184e12697778ddbf4472557d0aa89",
    "90635ed14c290e676c7a61a82893563e07649ee0ba27ac8d8c39978807e7bf92",
    "92809ab604c9377285fbbcf82c4f30db65f107ecfd7217c7e62c17a2b3be7633",
    "b3cf5152a10b7a596ff461bfb6e04203341d08239fc80a56ce135f187ef29e6e",
    "d4aeec6c192b215951fc477939fe56d39d5a6ca23447e25fc1006ba5a6e9782e",
    "d97e48fd5f0103c83d7ff43bab8cafe7b95b08eb7165d14edfb7ba5cfbdd2933",
    "e25dcda7a7c513d31cb469727bd4283c8d975f1778fb1efab4e28d2a761fda01",
    "e37675fd33e7e636a5cbefd5aa458cbcaa80a65ae4d10f42181f5d6a01086205",
    "eb6ddc2d8d810334f058d6a9ec7d1bcef0a321db7d960eff4e0359bca4e5cce9",
    "ecffa08172edab23fa2a48124149ecea9bd7724c543e8f8b6227a469f5ad2178",
}


def is_public_value(value: str) -> bool:
    return hashlib.sha256(value.encode()).hexdigest() in REVOKED_SHA256


class APIKeyStore:
    def __init__(self, initial_keys: set[str]):
        self._keys: dict[str, dict] = {
            k: {"active": True, "tier": "free", "expires_at": None}
            for k in (key.strip() for key in initial_keys)
            if k and not is_public_value(k)
        }
        # No key configured: create a private one, shown once in the server log
        self.first_key = None
        if not self._keys:
            self.first_key = secrets.token_urlsafe(32)
            self.add_key(self.first_key)

    def is_valid(self, key: str) -> bool:
        entry = self._keys.get(key)
        if not entry or not entry["active"]:
            return False
        # Check expiry
        expires_at = entry.get("expires_at")
        if expires_at and datetime.fromisoformat(expires_at) < datetime.now(UTC):
            return False
        return True

    def get_tier(self, key: str) -> str:
        return self._keys.get(key, {}).get("tier", "free")

    def add_key(self, key: str, tier: str = "free", expires_at: str | None = None) -> None:
        self._keys[key] = {"active": True, "tier": tier, "expires_at": expires_at}

    def revoke_key(self, key: str) -> bool:
        """Accepts a full key, or the id shown in the admin key list."""
        for known in self._keys:
            if hashlib.sha256(known.encode()).hexdigest()[:16] == key:
                key = known
                break
        if key in self._keys:
            self._keys[key]["active"] = False
            return True
        return False

    def all_keys(self) -> list[dict]:
        now = datetime.now(UTC)
        result = []
        for k, v in self._keys.items():
            expires_at = v.get("expires_at")
            expired = (
                bool(expires_at) and
                datetime.fromisoformat(expires_at) < now
            )
            result.append({
                "key": k[:8] + "...",
                "id": hashlib.sha256(k.encode()).hexdigest()[:16],
                "tier": v["tier"],
                "active": v["active"],
                "expires_at": expires_at,
                "expired": expired,
            })
        return result


def get_key_store(request: Request) -> APIKeyStore:
    return request.app.state.key_store


async def require_api_key(
    request: Request,
    api_key: str = Security(API_KEY_HEADER),
) -> str:
    store: APIKeyStore = request.app.state.key_store

    # Support RapidAPI proxy secret as an alternate auth path
    from config import settings
    rapidapi_secret = request.headers.get("X-RapidAPI-Proxy-Secret", "")
    if settings.rapidapi_proxy_secret and secrets.compare_digest(rapidapi_secret.encode(), settings.rapidapi_proxy_secret.encode()):
        return "rapidapi-proxy"

    if not api_key or not store.is_valid(api_key):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing API key. Pass it in the X-API-Key header.",
            headers={"WWW-Authenticate": "ApiKey"},
        )
    return api_key


async def require_admin(
    request: Request,
    admin_key: str = Security(ADMIN_KEY_HEADER),
) -> str:
    from config import settings
    expected = settings.admin_secret
    if (
        not expected or not admin_key or is_public_value(expected)
        or not secrets.compare_digest(admin_key.encode(), expected.encode())
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid or missing admin secret.",
        )
    return admin_key
