"""Checks that the service is closed by default."""
import asyncio
import hashlib
import os
import sys

import httpx
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
os.environ.setdefault("INITIAL_API_KEYS", "unit-test-key-1,unit-test-key-2")
os.environ.setdefault("ADMIN_SECRET", "unit-test-admin")

import auth
import net_guard


def test_old_public_keys_never_work():
    store = auth.APIKeyStore({"test-key-1", "test-key-2", ""})
    assert not store.is_valid("test-key-1")
    assert store.first_key and store.is_valid(store.first_key)


def test_own_keys_work():
    store = auth.APIKeyStore({" my-own-long-key "})
    assert store.is_valid("my-own-long-key") and store.first_key is None


@pytest.mark.parametrize("configured", ["", "change-me-in-production"])
def test_admin_is_off_without_a_private_secret(monkeypatch, configured):
    monkeypatch.setattr(auth.settings if hasattr(auth, "settings") else __import__("config").settings, "admin_secret", configured)
    with pytest.raises(auth.HTTPException):
        asyncio.run(auth.require_admin(None, configured))


def test_revoke_by_id():
    store = auth.APIKeyStore({"my-own-long-key"})
    assert store.revoke_key(hashlib.sha256(b"my-own-long-key").hexdigest()[:16])
    assert not store.is_valid("my-own-long-key")


@pytest.mark.parametrize("host", ["127.0.0.1", "localhost", "10.0.0.5", "192.168.1.1", "169.254.169.254", "::1", "::ffff:127.0.0.1", "0.0.0.0", "100.64.0.1", "2130706433"])
def test_private_addresses_are_blocked(host):
    assert not net_guard.is_public_host(host)


def test_public_address_is_allowed():
    assert net_guard.is_public_host("1.1.1.1")


@pytest.mark.parametrize("url", ["http://127.0.0.1:1/", "http://169.254.169.254/latest/meta-data", "http://[::1]/"])
def test_requests_to_private_addresses_fail(url):
    async def go():
        async with httpx.AsyncClient(transport=net_guard.GuardedTransport()) as client:
            await client.get(url)
    with pytest.raises(net_guard.BlockedAddress):
        asyncio.run(go())
