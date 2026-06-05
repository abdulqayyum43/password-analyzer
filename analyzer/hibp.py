import hashlib
import httpx

HIBP_URL = "https://api.pwnedpasswords.com/range/{prefix}"


async def check_password(
    password: str,
    client: httpx.AsyncClient,
) -> int | None:
    """
    Returns the number of times this password appeared in known breaches.
    Returns None if the HIBP API is unreachable.
    Never sends more than the first 5 chars of the SHA1 hash.
    """
    sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]

    try:
        resp = await client.get(
            HIBP_URL.format(prefix=prefix),
            headers={"Add-Padding": "true"},
        )
        resp.raise_for_status()
    except (httpx.TimeoutException, httpx.HTTPStatusError, httpx.RequestError):
        return None

    for line in resp.text.splitlines():
        line_suffix, _, count = line.partition(":")
        if line_suffix.strip() == suffix:
            return int(count.strip())

    return 0
