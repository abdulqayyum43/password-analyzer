from contextlib import asynccontextmanager

import httpx
from fastapi import FastAPI, Depends, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, FileResponse
from fastapi.staticfiles import StaticFiles
from slowapi.errors import RateLimitExceeded
from slowapi import _rate_limit_exceeded_handler

from config import settings
from auth import APIKeyStore, require_api_key, require_admin
from net_guard import GuardedTransport
from rate_limiter import limiter, get_tier_limit, set_key_store
from analytics import UsageTracker
from models import (
    AnalyzeRequest,
    AnalyzeResponse,
    BulkAnalyzeRequest,
    BulkAnalyzeResponse,
    KeyProvisionRequest,
    KeyProvisionResponse,
)
from analyzer.scorer import score_password
from analyzer.hibp import check_password as hibp_check
from webhooks import fire_webhook


@asynccontextmanager
async def lifespan(app: FastAPI):
    app.state.http_client = httpx.AsyncClient(
        transport=GuardedTransport(),
        headers={"User-Agent": settings.hibp_user_agent},
        timeout=settings.hibp_timeout,
    )
    app.state.key_store = APIKeyStore(
        set(settings.initial_api_keys.split(","))
    )
    set_key_store(app.state.key_store)
    if app.state.key_store.first_key:
        print(f"\nNo API key was configured. Private key for this run: {app.state.key_store.first_key}\n"
              "Set INITIAL_API_KEYS to keep a fixed key.\n", flush=True)
    app.state.tracker = UsageTracker()
    yield
    await app.state.http_client.aclose()


app = FastAPI(
    title="Password Strength Analyzer API",
    description=(
        "Analyze password strength with entropy scoring, pattern detection, "
        "and HaveIBeenPwned breach checking. Monetize via RapidAPI or direct subscription."
    ),
    version="1.0.0",
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url="/redoc",
)

app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)
app.mount("/static", StaticFiles(directory="static"), name="static")


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        content={
            "error": "Validation error",
            "detail": str(exc.errors()),
            "code": 422,
        },
    )


# ─── Routes ────────────────────────────────────────────────────────────────────

@app.get("/", include_in_schema=False)
async def demo_page():
    return FileResponse("static/index.html")


@app.get("/health", tags=["System"])
async def health():
    return {"status": "ok", "version": "1.0.0"}


@app.post(
    "/analyze",
    response_model=AnalyzeResponse,
    tags=["Password Analysis"],
    summary="Analyze password strength",
    description=(
        "Returns a 0-100 score with detailed breakdown: entropy, pattern flags, "
        "character analysis, zxcvbn second opinion, passphrase detection, "
        "password history similarity check, and optional HaveIBeenPwned breach count. "
        "Requires X-API-Key header."
    ),
)
@limiter.limit(get_tier_limit)
async def analyze_password(
    request: Request,
    body: AnalyzeRequest,
    api_key: str = Depends(require_api_key),
):
    hibp_count: int | None = None
    hibp_checked = False

    if body.check_hibp:
        hibp_count = await hibp_check(body.password, request.app.state.http_client)
        hibp_checked = True

    result = score_password(
        password=body.password,
        hibp_count=hibp_count,
        hibp_checked=hibp_checked,
        history=body.history,
    )

    # Fire webhook if breach detected and URL provided
    if body.webhook_url and hibp_count and hibp_count > 0:
        await fire_webhook(
            client=request.app.state.http_client,
            webhook_url=body.webhook_url,
            api_key=api_key,
            event="breach_detected",
            payload={
                "breach_count": hibp_count,
                "score": result["score"],
                "label": result["label"],
            },
        )

    # Record usage (never logs the raw password)
    request.app.state.tracker.record(
        api_key=api_key,
        score=result["score"],
        password_length=len(body.password),
        hibp_checked=hibp_checked,
    )

    return result


# ─── Bulk ──────────────────────────────────────────────────────────────────────

@app.post(
    "/analyze/bulk",
    response_model=BulkAnalyzeResponse,
    tags=["Password Analysis"],
    summary="Analyze up to 100 passwords in one request",
    description=(
        "Pro and Enterprise tier only. "
        "Analyze a batch of passwords. HIBP check is available but use sparingly — "
        "each password triggers a separate HIBP call."
    ),
)
@limiter.limit(get_tier_limit)
async def analyze_bulk(
    request: Request,
    body: BulkAnalyzeRequest,
    api_key: str = Depends(require_api_key),
):
    store: APIKeyStore = request.app.state.key_store
    tier = store.get_tier(api_key)
    if tier == "free":
        return JSONResponse(
            status_code=status.HTTP_403_FORBIDDEN,
            content={
                "error": "Bulk analysis requires Pro or Enterprise tier.",
                "detail": "Upgrade your API key tier to access /analyze/bulk.",
                "code": 403,
            },
        )

    results = []
    for pwd in body.passwords:
        hibp_count: int | None = None
        hibp_checked = False

        if body.check_hibp:
            hibp_count = await hibp_check(pwd, request.app.state.http_client)
            hibp_checked = True

        result = score_password(
            password=pwd,
            hibp_count=hibp_count,
            hibp_checked=hibp_checked,
        )
        request.app.state.tracker.record(
            api_key=api_key,
            score=result["score"],
            password_length=len(pwd),
            hibp_checked=hibp_checked,
        )
        results.append(result)

    return {"total": len(results), "results": results}


# ─── Analytics ─────────────────────────────────────────────────────────────────

@app.get(
    "/usage",
    tags=["Analytics"],
    summary="Get your own usage stats",
    description="Returns request count, avg score, score distribution, and more for your API key.",
)
async def my_usage(
    request: Request,
    api_key: str = Depends(require_api_key),
):
    return request.app.state.tracker.get_stats(api_key)


@app.get(
    "/admin/usage",
    tags=["Admin"],
    summary="Get usage stats for all API keys",
    description="Requires X-Admin-Secret header.",
)
async def all_usage(
    request: Request,
    _: str = Depends(require_admin),
):
    return request.app.state.tracker.get_all_stats()


# ─── Admin ─────────────────────────────────────────────────────────────────────

@app.post(
    "/admin/keys",
    response_model=KeyProvisionResponse,
    tags=["Admin"],
    summary="Provision a new API key",
    description="Requires X-Admin-Secret header.",
)
async def provision_key(
    body: KeyProvisionRequest,
    _: str = Depends(require_admin),
    request: Request = None,
):
    store: APIKeyStore = request.app.state.key_store
    store.add_key(body.new_key, body.tier, body.expires_at)
    return KeyProvisionResponse(
        key=body.new_key,
        tier=body.tier,
        message="API key provisioned successfully.",
    )


@app.get(
    "/admin/keys",
    tags=["Admin"],
    summary="List all API keys (masked)",
    description="Requires X-Admin-Secret header.",
)
async def list_keys(
    _: str = Depends(require_admin),
    request: Request = None,
):
    store: APIKeyStore = request.app.state.key_store
    return {"keys": store.all_keys()}


@app.delete(
    "/admin/keys/{key}",
    tags=["Admin"],
    summary="Revoke an API key",
    description="Requires X-Admin-Secret header.",
)
async def revoke_key(
    key: str,
    _: str = Depends(require_admin),
    request: Request = None,
):
    store: APIKeyStore = request.app.state.key_store
    revoked = store.revoke_key(key)
    if not revoked:
        return JSONResponse(
            status_code=status.HTTP_404_NOT_FOUND,
            content={"error": "Key not found", "code": 404},
        )
    return {"message": f"Key '{key[:8]}...' has been revoked."}
