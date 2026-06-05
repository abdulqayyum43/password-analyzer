import httpx
from datetime import datetime, UTC


async def fire_webhook(
    client: httpx.AsyncClient,
    webhook_url: str,
    api_key: str,
    event: str,
    payload: dict,
) -> bool:
    """
    Send a POST to webhook_url with event data.
    Returns True if delivery succeeded, False otherwise.
    Never raises — webhook failures must not break the main request.
    """
    body = {
        "event": event,
        "timestamp": datetime.now(UTC).isoformat(),
        "api_key_prefix": api_key[:8] + "...",
        "data": payload,
    }
    try:
        resp = await client.post(webhook_url, json=body, timeout=5.0)
        return resp.is_success
    except Exception:
        return False
