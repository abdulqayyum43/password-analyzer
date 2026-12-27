# Password Analyzer

**Instant password intelligence — entropy, breach detection, and pattern analysis in one API**

Score any password in milliseconds. Password Analyzer combines real information theory, 8 pattern detectors, and k-anonymous HaveIBeenPwned breach checking into a single FastAPI endpoint. Know exactly how strong a password is — and whether it's already been compromised — without ever exposing it.

## Why Password Analyzer?

Password strength meters lie. "8 characters + uppercase + number + symbol" gives you `Password1!` — Shannon entropy: 24 bits, crackable in seconds. Password Analyzer uses real math: character pool size, Shannon entropy, and Zxcvbn-style heuristics. Then it checks against 12 billion breached passwords via k-anonymity — your password never leaves your server.

## What It Does

```
Request → FastAPI → API Key Auth → Rate Limiter
                          ↓
          ┌───────────────────────────────┐
          │     Parallel scoring pipeline  │
          │  Character Analysis            │
          │  Pattern Detection (8 checks)  │
          │  Shannon + Pool Entropy        │
          │  HaveIBeenPwned (k-anon)       │
          └───────────────────────────────┘
                          ↓
              Weighted Score (0–100)
              Label + Crack Time + Suggestions
```

## Quick Start

```bash
pip install -r requirements.txt
cp .env.example .env
uvicorn main:app --host 0.0.0.0 --port 8000
```

Analyze immediately:

```bash
curl -X POST http://localhost:8000/analyze \
  -H "X-API-Key: YOUR_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"password": "hunter2", "check_hibp": true}'
```

Interactive docs at **http://localhost:8000/docs**

## What You Get

| Feature | Description |
|---|---|
| 🔢 **Entropy Scoring** | Shannon bits + pool-size bits — the math that actually predicts crack time |
| 🔍 **8 Pattern Detectors** | Sequential letters/numbers, keyboard walks, l33t speak, repeated chars, date patterns |
| 💥 **Breach Check** | HaveIBeenPwned v3 k-anonymity — 12B+ breached passwords, zero password exposure |
| 📊 **Weighted Score** | 0–100 composite: length + variety + entropy, minus pattern and breach penalties |
| ⏱️ **Crack Time Estimate** | Human-readable at 10B guesses/sec: "3 seconds" or "centuries or more" |
| 🔑 **API Key Tiers** | Free / Pro / Enterprise — admin endpoints to provision and revoke |
| 📈 **Rate Limiting** | Tiered via slowapi — 60 req/min default, fully configurable |
| 🧪 **35 Tests** | Full unit + integration coverage out of the box |

## Scores

| Score | Label | What It Means |
|---|---|---|
| 0–19 | Very Weak | Crackable instantly |
| 20–39 | Weak | Minutes to hours |
| 40–59 | Fair | Days to weeks |
| 60–79 | Strong | Years |
| 80–100 | Very Strong | Centuries or more |

## Pattern Detection

| Flag | What It Catches |
|---|---|
| `has_sequential_letters` | `abc`, `xyz`, `qrst` |
| `has_sequential_numbers` | `123`, `987`, `456` |
| `has_keyboard_walk` | `qwerty`, `asdf`, `zxcvbn` |
| `has_repeated_chars` | `aaa`, `111`, `...` |
| `has_repeated_patterns` | `abab`, `123123` |
| `has_dictionary_word` | Top 10,000 common passwords |
| `has_common_substitution` | L33t speak — `p@ssw0rd`, `s3cur1ty` |
| `has_date_pattern` | Years and DOB formats — `1990`, `0101` |

## Privacy — How the Breach Check Works

Your password is never sent anywhere. Here's the exact flow:

```
Your password
     ↓
SHA-1 hash computed locally
     ↓
First 5 characters sent to HIBP API
     ↓
HIBP returns ~500 matching hash suffixes
     ↓
Full hash matched locally — password stays on your server
```

HIBP cannot tell which password you checked. Neither can anyone watching the network. This is the k-anonymity model, by Troy Hunt.

To skip the breach check entirely (offline mode):

```json
{"password": "...", "check_hibp": false}
```

## API Reference

### `POST /analyze` — Score a password

**Headers:** `X-API-Key: your-key` | `Content-Type: application/json`

**Request:**
```json
{"password": "MyP@ssw0rd!", "check_hibp": true}
```

**Response:**
```json
{
  "score": 72,
  "label": "Strong",
  "character_analysis": {
    "length": 11, "has_uppercase": true, "has_digits": true,
    "has_symbols": true, "unique_chars": 10, "char_pool_size": 94
  },
  "pattern_flags": {
    "has_keyboard_walk": false, "has_common_substitution": true
  },
  "entropy": {
    "shannon_bits": 3.45, "pool_bits": 72.6,
    "crack_time_estimate": "centuries or more"
  },
  "breakdown": {
    "length_score": 20, "variety_score": 25,
    "entropy_score": 25, "pattern_penalty": -5, "hibp_penalty": 0
  },
  "hibp_breaches": 0,
  "suggestions": ["Consider removing common substitutions like @ for a."]
}
```

### `GET /health` — Health check

No auth required. Returns `{"status": "ok", "version": "1.0.0"}`.

### `POST /admin/keys` — Provision API key

Header: `X-Admin-Secret: your-admin-secret`

```json
{"new_key": "client-key-abc", "tier": "pro"}
```

## Configuration

| Variable | Default | Description |
|---|---|---|
| `ADMIN_SECRET` | `change-me` | Admin endpoint password |
| `INITIAL_API_KEYS` | (none) | Pre-loaded API keys |
| `HIBP_TIMEOUT` | `3.0` | Seconds before breach check times out |
| `RATE_LIMIT_REQUESTS` | `60` | Requests per window |
| `RATE_LIMIT_WINDOW_SECONDS` | `60` | Rate limit window |
| `ENVIRONMENT` | `development` | `development` or `production` |

## Project Structure

```
password-analyzer/
├── main.py                  # FastAPI app + routes
├── config.py                # Environment settings
├── auth.py                  # API key store + tiers
├── rate_limiter.py          # slowapi per-key limits
├── models.py                # Pydantic request/response schemas
├── analyzer/
│   ├── scorer.py            # Master scoring engine (0–100)
│   ├── entropy.py           # Shannon + pool entropy calculation
│   ├── patterns.py          # 8 pattern detectors
│   ├── character_analysis.py
│   └── hibp.py              # k-anonymity breach check
└── tests/                   # 35 unit + integration tests
```

## Deploy

**Render / Railway / Fly.io:**
```bash
# Start command:
uvicorn main:app --host 0.0.0.0 --port $PORT
```

**Docker:**
```bash
docker build -t password-analyzer .
docker run -p 8000:8000 --env-file .env password-analyzer
```

---

Built by **Abdul Quyyam** · MIT License

## Security settings

- `ADMIN_SECRET`: admin endpoints stay off until you set a long random value.
- `INITIAL_API_KEYS`: your own keys, comma-separated. If empty, a private key is created at each start and shown in the server log.
- `ALLOW_PRIVATE_TARGETS`: `false` by default. Scans, links and webhooks cannot reach private or local addresses. Set it to `true` only on your own network.
- Put real values in `.env` or your host's secret settings, never in this repository.
