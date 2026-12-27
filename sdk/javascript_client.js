/**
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
    this.baseUrl = baseUrl.replace(/\/$/, "");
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
