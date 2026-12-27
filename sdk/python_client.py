"""
Password Strength Analyzer — Python SDK
Auto-generated from OpenAPI spec.
"""
import httpx
from typing import Optional


class PasswordAnalyzerClient:
    """Synchronous client for the Password Strength Analyzer API."""

    def __init__(self, api_key: str, base_url: str = "http://localhost:8000"):
        self.api_key = api_key
        self.base_url = base_url.rstrip("/")
        self._headers = {"X-API-Key": api_key, "Content-Type": "application/json"}

    def analyze(
        self,
        password: str,
        check_hibp: bool = True,
        history: list[str] | None = None,
        webhook_url: str | None = None,
    ) -> dict:
        """
        Analyze a single password.

        Args:
            password:    The password to analyze (1-128 chars).
            check_hibp:  Query HaveIBeenPwned (default True).
            history:     Up to 20 previous passwords to check similarity against.
            webhook_url: URL to notify if a breach is detected.

        Returns:
            dict with score, label, entropy, pattern_flags, suggestions, etc.
        """
        payload = {
            "password": password,
            "check_hibp": check_hibp,
            "history": history or [],
        }
        if webhook_url:
            payload["webhook_url"] = webhook_url

        resp = httpx.post(
            f"{self.base_url}/analyze",
            json=payload,
            headers=self._headers,
            timeout=10.0,
        )
        resp.raise_for_status()
        return resp.json()

    def analyze_bulk(
        self,
        passwords: list[str],
        check_hibp: bool = False,
    ) -> dict:
        """
        Analyze up to 100 passwords in one request.
        Requires Pro or Enterprise tier.

        Args:
            passwords:  List of passwords (max 100).
            check_hibp: Run HIBP check per password (default False).

        Returns:
            dict with total count and list of results.
        """
        resp = httpx.post(
            f"{self.base_url}/analyze/bulk",
            json={"passwords": passwords, "check_hibp": check_hibp},
            headers=self._headers,
            timeout=30.0,
        )
        resp.raise_for_status()
        return resp.json()

    def usage(self) -> dict:
        """Get your own API key usage statistics."""
        resp = httpx.get(
            f"{self.base_url}/usage",
            headers=self._headers,
            timeout=5.0,
        )
        resp.raise_for_status()
        return resp.json()

    def health(self) -> dict:
        """Check if the API is online."""
        resp = httpx.get(f"{self.base_url}/health", timeout=5.0)
        resp.raise_for_status()
        return resp.json()


# ─── Example usage ─────────────────────────────────────────────────────────────
if __name__ == "__main__":
    client = PasswordAnalyzerClient(api_key="YOUR_API_KEY")

    result = client.analyze("correct-horse-battery-staple", check_hibp=False)
    print(f"Score: {result['score']} — {result['label']}")
    print(f"Passphrase: {result['passphrase']['is_passphrase']}")
    for s in result["suggestions"]:
        print(f"  • {s}")
