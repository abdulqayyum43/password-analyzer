import os
os.environ["INITIAL_API_KEYS"] = "unit-test-key-1,unit-test-key-2"
os.environ["ADMIN_SECRET"] = "unit-test-admin"
import pytest
import httpx
from fastapi.testclient import TestClient
from unittest.mock import AsyncMock, patch

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from main import app

VALID_KEY = "unit-test-key-1"
ADMIN_SECRET = "unit-test-admin"


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


# ─── Auth ──────────────────────────────────────────────────────────────────────

def test_missing_api_key_returns_401(client):
    resp = client.post("/analyze", json={"password": "hello123"})
    assert resp.status_code == 401


def test_invalid_api_key_returns_401(client):
    resp = client.post(
        "/analyze",
        json={"password": "hello123"},
        headers={"X-API-Key": "not-a-real-key"},
    )
    assert resp.status_code == 401


def test_valid_api_key_passes(client):
    with patch("main.hibp_check", new=AsyncMock(return_value=0)):
        resp = client.post(
            "/analyze",
            json={"password": "MyStrongPass!99"},
            headers={"X-API-Key": VALID_KEY},
        )
    assert resp.status_code == 200


# ─── Health ────────────────────────────────────────────────────────────────────

def test_health_no_auth(client):
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"


# ─── Analyze ───────────────────────────────────────────────────────────────────

def test_analyze_response_shape(client):
    with patch("main.hibp_check", new=AsyncMock(return_value=0)):
        resp = client.post(
            "/analyze",
            json={"password": "TestPass!1"},
            headers={"X-API-Key": VALID_KEY},
        )
    data = resp.json()
    assert "score" in data
    assert "label" in data
    assert "entropy" in data
    assert "character_analysis" in data
    assert "pattern_flags" in data
    assert "suggestions" in data
    assert "hibp_checked" in data


def test_analyze_skip_hibp(client):
    resp = client.post(
        "/analyze",
        json={"password": "TestPass!1", "check_hibp": False},
        headers={"X-API-Key": VALID_KEY},
    )
    data = resp.json()
    assert resp.status_code == 200
    assert data["hibp_checked"] is False
    assert data["hibp_breaches"] is None


def test_analyze_hibp_breach_flagged(client):
    with patch("main.hibp_check", new=AsyncMock(return_value=54321)):
        resp = client.post(
            "/analyze",
            json={"password": "password"},
            headers={"X-API-Key": VALID_KEY},
        )
    data = resp.json()
    assert data["hibp_breaches"] == 54321
    assert data["hibp_checked"] is True
    assert any("breach" in s.lower() for s in data["suggestions"])


def test_analyze_empty_password_rejected(client):
    resp = client.post(
        "/analyze",
        json={"password": ""},
        headers={"X-API-Key": VALID_KEY},
    )
    assert resp.status_code == 422


def test_analyze_too_long_password_rejected(client):
    resp = client.post(
        "/analyze",
        json={"password": "a" * 129},
        headers={"X-API-Key": VALID_KEY},
    )
    assert resp.status_code == 422


# ─── Admin ─────────────────────────────────────────────────────────────────────

def test_admin_provision_key(client):
    resp = client.post(
        "/admin/keys",
        json={"new_key": "brand-new-key-xyz", "tier": "pro"},
        headers={"X-Admin-Secret": ADMIN_SECRET},
    )
    assert resp.status_code == 200
    assert resp.json()["key"] == "brand-new-key-xyz"


def test_admin_wrong_secret_forbidden(client):
    resp = client.post(
        "/admin/keys",
        json={"new_key": "some-key", "tier": "free"},
        headers={"X-Admin-Secret": "wrong-secret"},
    )
    assert resp.status_code == 403


def test_admin_list_keys(client):
    resp = client.get("/admin/keys", headers={"X-Admin-Secret": ADMIN_SECRET})
    assert resp.status_code == 200
    assert "keys" in resp.json()
