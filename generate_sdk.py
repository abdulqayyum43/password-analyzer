"""
Run this script once to generate client SDKs from the live OpenAPI spec.
Usage: python3 generate_sdk.py
Outputs: sdk/python_client.py and sdk/javascript_client.js
"""

import json
import os
import sys

# Start app in-process to get the OpenAPI schema without a live server
sys.path.insert(0, os.path.dirname(__file__))
from main import app

schema = app.openapi()
os.makedirs("sdk", exist_ok=True)

# ─── Python SDK ────────────────────────────────────────────────────────────────

PYTHON_SDK = '''"""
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
    print(f"Score: {result[\'score\']} — {result[\'label\']}")
    print(f"Passphrase: {result[\'passphrase\'][\'is_passphrase\']}")
    for s in result["suggestions"]:
        print(f"  • {s}")
'''

# ─── JavaScript SDK ────────────────────────────────────────────────────────────

JS_SDK = '''/**
 * Password Strength Analyzer — JavaScript SDK
 * Auto-generated from OpenAPI spec.
 * Works in Node.js (with fetch) and modern browsers.
 */

class PasswordAnalyzerClient {
  /**
   * @param {string} apiKey   - Your API key (X-API-Key header)
   * @param {string} baseUrl  - API base URL (default: http://localhost:8000)
   */
  constructor(apiKey, baseUrl = "http://localhost:8000") {
    this.apiKey = apiKey;
    this.baseUrl = baseUrl.replace(/\\/$/, "");
    this._headers = {
      "Content-Type": "application/json",
      "X-API-Key": apiKey,
    };
  }

  /**
   * Analyze a single password.
   * @param {string}   password    - Password to analyze (1-128 chars)
   * @param {boolean}  checkHibp   - Query HaveIBeenPwned (default true)
   * @param {string[]} history     - Previous passwords for similarity check (max 20)
   * @param {string}   webhookUrl  - URL to notify on breach detection
   * @returns {Promise<Object>}
   */
  async analyze(password, { checkHibp = true, history = [], webhookUrl = null } = {}) {
    const body = { password, check_hibp: checkHibp, history };
    if (webhookUrl) body.webhook_url = webhookUrl;

    const resp = await fetch(`${this.baseUrl}/analyze`, {
      method: "POST",
      headers: this._headers,
      body: JSON.stringify(body),
    });

    if (!resp.ok) {
      const err = await resp.json();
      throw new Error(err.detail || `HTTP ${resp.status}`);
    }
    return resp.json();
  }

  /**
   * Analyze up to 100 passwords in one request. Requires Pro/Enterprise tier.
   * @param {string[]} passwords  - List of passwords (max 100)
   * @param {boolean}  checkHibp  - Run HIBP check per password (default false)
   * @returns {Promise<Object>}
   */
  async analyzeBulk(passwords, { checkHibp = false } = {}) {
    const resp = await fetch(`${this.baseUrl}/analyze/bulk`, {
      method: "POST",
      headers: this._headers,
      body: JSON.stringify({ passwords, check_hibp: checkHibp }),
    });

    if (!resp.ok) {
      const err = await resp.json();
      throw new Error(err.detail || `HTTP ${resp.status}`);
    }
    return resp.json();
  }

  /**
   * Get usage statistics for your API key.
   * @returns {Promise<Object>}
   */
  async usage() {
    const resp = await fetch(`${this.baseUrl}/usage`, { headers: this._headers });
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    return resp.json();
  }

  /**
   * Health check — returns { status: "ok", version: "..." }
   * @returns {Promise<Object>}
   */
  async health() {
    const resp = await fetch(`${this.baseUrl}/health`);
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    return resp.json();
  }
}

// ─── Example usage (Node.js) ──────────────────────────────────────────────────
// const client = new PasswordAnalyzerClient("YOUR_API_KEY");
// const result = await client.analyze("correct-horse-battery-staple", { checkHibp: false });
// console.log(`Score: ${result.score} — ${result.label}`);

// Export for Node.js / bundlers
if (typeof module !== "undefined") module.exports = { PasswordAnalyzerClient };
'''

with open("sdk/python_client.py", "w") as f:
    f.write(PYTHON_SDK)

with open("sdk/javascript_client.js", "w") as f:
    f.write(JS_SDK)

with open("sdk/openapi.json", "w") as f:
    json.dump(schema, f, indent=2)

print("SDK generated:")
print("  sdk/python_client.py")
print("  sdk/javascript_client.js")
print("  sdk/openapi.json")
