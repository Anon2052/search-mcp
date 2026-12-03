"""PayAPI Dec 3, 2026 retest regressions.

Chet Parker's checker tests the canonical /paid/* URLs with a stock x402
v2 client. Two defects blocked listing: (1) /paid/* 402 challenges omitted
extensions.bazaar, so the checker could not build a request; (2) the M-1
authorization-window bound measured the total window, rejecting stock
clients (v2 validAfter=0, v1 backdated ~600s). These tests pin both fixes
and the surviving security bound on remaining lifetime.
"""

from __future__ import annotations

import time

from fastapi.testclient import TestClient

from search_mcp.rest_app import create_app
from tests.test_payment_batch import (  # noqa: F401
    _b64_json,
    _capturing_facilitator,
    _enable_x402,
    _v2_payload,
    stubbed_backends,
)


def test_paid_search_challenge_carries_bazaar(stubbed_backends, monkeypatch):  # noqa: F811 - pytest fixture parameter
    _enable_x402(monkeypatch)
    xc = TestClient(create_app())
    resp = xc.post("/paid/search", json={"query": "q"})
    assert resp.status_code == 402
    assert "bazaar" in resp.json()["extensions"]


def test_paid_search_v2_stock_client_window(stubbed_backends, monkeypatch):  # noqa: F811 - pytest fixture parameter
    _enable_x402(monkeypatch)
    _capturing_facilitator(monkeypatch)
    xc = TestClient(create_app())
    now = int(time.time())
    payload = _v2_payload(validAfter="0", validBefore=str(now + 300))
    resp = xc.post(
        "/paid/search", json={"query": "q"}, headers={"PAYMENT-SIGNATURE": _b64_json(payload)}
    )
    assert resp.status_code == 200


def test_overlong_remaining_window_still_rejected(stubbed_backends, monkeypatch):  # noqa: F811 - pytest fixture parameter
    _enable_x402(monkeypatch)
    _capturing_facilitator(monkeypatch)
    xc = TestClient(create_app())
    now = int(time.time())
    payload = _v2_payload(validAfter="0", validBefore=str(now + 3600))
    resp = xc.post(
        "/paid/search", json={"query": "q"}, headers={"PAYMENT-SIGNATURE": _b64_json(payload)}
    )
    assert resp.status_code == 402
    assert resp.json()["reason"] == "authorization validity window exceeds maximum"
