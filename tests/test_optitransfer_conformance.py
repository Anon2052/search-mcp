"""Optitransfer / x402-conformance fixes (2026-12-17).

1. Discovery manifest lists absolute ``url`` beside ``path`` in
   ``resources[]`` — P10 / DNS-discovery clients find 0 routes in a
   path-only manifest.
2. PAYMENT-REQUIRED header stays under 8,192 bytes on the paid
   routes (live 2026-12-17: 3,024 on /paid/search, 2,804 on
   /paid/fetch — already in budget, no trim needed; this guards it).
3. Strict-Transport-Security: max-age=31536000 on all responses,
   including 402 challenges (no includeSubDomains — subdomain host).
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

import search_mcp.x402 as x402_mod
from search_mcp.rest_app import create_app

BASE_PAY_TO = "0x000000000000000000000000000000000000dEaD"
SOL_PAY_TO = "So1anaPayToTest1111111111111111111111111111"
FEE_PAYER = "FeePayerTestSo1ana111111111111111111111111"
HSTS = "max-age=31536000"
HEADER_BUDGET = 8192


@pytest.fixture(autouse=True)
def _isolated_billing_db(monkeypatch, tmp_path):
    monkeypatch.setenv("BILLING_DB_PATH", str(tmp_path / "billing.db"))


@pytest.fixture(autouse=True)
def _no_network_discovery(monkeypatch):
    async def _stub_resolve():
        return None

    monkeypatch.setattr(x402_mod, "resolve_solana_fee_payer", _stub_resolve)
    monkeypatch.setattr(x402_mod, "_solana_fee_payer_cache", None)


def _enable(monkeypatch, **over):
    env = {
        "X402_ENABLED": "true",
        "X402_PAY_TO": BASE_PAY_TO,
        "X402_FACILITATOR_URL": "https://x402.test/facilitator",
        "X402_NETWORKS": "base,solana,arbitrum,polygon",
        "X402_PAY_TO_SOLANA": SOL_PAY_TO,
        "X402_SOLANA_FEE_PAYER": FEE_PAYER,
        "FREE_TIER_ENABLED": "false",
    }
    env.update(over)
    for k, v in env.items():
        monkeypatch.setenv(k, v)


# ---------------------------------------------------------- discovery URLs


def test_manifest_resources_carry_absolute_urls(monkeypatch):
    monkeypatch.delenv("X402_PUBLIC_BASE_URL", raising=False)
    manifest = x402_mod.discovery_manifest()
    assert manifest["resources"], "resources must not be empty"
    for resource in manifest["resources"]:
        assert resource["url"] == "https://search.ioconnex.dev/mcp"
        assert resource["path"] == "/mcp"


def test_manifest_urls_follow_public_base_url_env(monkeypatch):
    monkeypatch.setenv("X402_PUBLIC_BASE_URL", "https://search.example.test/")
    manifest = x402_mod.discovery_manifest()
    assert all(r["url"] == "https://search.example.test/mcp" for r in manifest["resources"])
    assert x402_mod.public_base_url() == "https://search.example.test"


# ------------------------------------------------------------ header size


@pytest.mark.parametrize("path", ["/paid/search", "/paid/fetch"])
def test_payment_required_header_under_budget(monkeypatch, path):
    _enable(monkeypatch)
    with TestClient(create_app()) as client:
        resp = client.post(path, json={})
    assert resp.status_code == 402
    assert len(resp.headers["payment-required"].encode()) < HEADER_BUDGET


# ------------------------------------------------------------------- HSTS


def test_hsts_on_plain_and_discovery_responses():
    with TestClient(create_app()) as client:
        for path in ("/health", "/.well-known/x402", "/.well-known/x402.json"):
            resp = client.get(path)
            assert resp.status_code == 200
            assert resp.headers["strict-transport-security"] == HSTS


def test_hsts_on_402_challenge(monkeypatch):
    _enable(monkeypatch)
    with TestClient(create_app()) as client:
        resp = client.post("/paid/search", json={})
    assert resp.status_code == 402
    assert resp.headers["strict-transport-security"] == HSTS
