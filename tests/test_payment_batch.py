"""Payment-batch tests (2026-12-02): x402 v2 compatibility + MPP-evm.

Covers the three v2 items (true v2 challenge emission, PAYMENT-SIGNATURE
acceptance with Bazaar metadata forwarded to the facilitator, GET on paid
REST paths returning 402), v1 non-regression, cross-envelope replay, and
the MPP evm charge seams (challenge present only when MPP_ENABLED,
credential round-trip with Payment-Receipt, binding/nonce/terms rejects,
fail-closed when disabled). Facilitator calls are monkeypatched; the fake
records the exact body _facilitator_body would send.
"""

from __future__ import annotations

import base64
import json
import re
import secrets
import time

import pytest
from fastapi.testclient import TestClient

import search_mcp.x402 as x402_mod
from search_mcp import fetch as fetch_mod
from search_mcp import search as search_mod
from search_mcp.rest_app import create_app

BASE_PAY_TO = "0x000000000000000000000000000000000000dEaD"
PAYER = "0xPayer000000000000000000000000000000000001"
SOL_PAY_TO = "So1anaPayToTest1111111111111111111111111111"
FEE_PAYER = "FeePayerTestSo1ana111111111111111111111111"


@pytest.fixture(autouse=True)
def _isolated_billing_db(monkeypatch, tmp_path):
    """Replay claims + MPP challenge bindings persist — scratch DB per test."""
    monkeypatch.setenv("BILLING_DB_PATH", str(tmp_path / "billing.db"))


@pytest.fixture(autouse=True)
def _no_network_discovery(monkeypatch):
    async def _stub_resolve():
        return None

    monkeypatch.setattr(x402_mod, "resolve_solana_fee_payer", _stub_resolve)
    monkeypatch.setattr(x402_mod, "_solana_fee_payer_cache", None)


@pytest.fixture()
def stubbed_backends(monkeypatch):
    monkeypatch.setenv("SEARCH_API_KEY", "tvly-test")

    class FakeTavily:
        def __init__(self, api_key=None):
            pass

        def search(self, query, max_results=5, search_depth="basic"):
            return {"results": [{"title": "T", "url": "https://example.com/1", "content": "s1"}]}

    monkeypatch.setattr(search_mod, "TavilyClient", FakeTavily)
    monkeypatch.setattr(fetch_mod, "fetch_url", lambda url, timeout=20: "clean page text")


def _enable_x402(monkeypatch, **over):
    env = {
        "X402_ENABLED": "true",
        "X402_PAY_TO": BASE_PAY_TO,
        "X402_FACILITATOR_URL": "https://x402.test/facilitator",
        "FREE_TIER_ENABLED": "false",
    }
    env.update(over)
    for k, v in env.items():
        monkeypatch.setenv(k, v)


def _enable_mpp(monkeypatch, **over):
    _enable_x402(monkeypatch, MPP_ENABLED="true", **over)


def _capturing_facilitator(monkeypatch, valid=True):
    """Fake facilitator recording the exact bodies that would be POSTed."""
    calls = {"verify": [], "settle": []}

    async def fake_verify(payment_payload, requirements):  # noqa: ANN001, ANN202
        calls["verify"].append(x402_mod._facilitator_body(payment_payload, requirements))
        return {
            "isValid": valid,
            "invalidReason": None if valid else "insufficient funds",
            "payer": PAYER,
        }

    async def fake_settle(payment_payload, requirements):  # noqa: ANN001, ANN202
        calls["settle"].append(x402_mod._facilitator_body(payment_payload, requirements))
        return {"success": True, "transaction": "0xTxHash1", "network": "base", "payer": PAYER}

    monkeypatch.setattr(x402_mod, "facilitator_verify", fake_verify)
    monkeypatch.setattr(x402_mod, "facilitator_settle", fake_settle)
    return calls


def _auth(**over):
    now = int(time.time())
    auth = {
        "from": PAYER,
        "to": BASE_PAY_TO,
        "value": "10000",
        "validAfter": str(now - 60),
        "validBefore": str(now + 240),
        "nonce": "0x" + secrets.token_hex(32),
    }
    auth.update(over)
    return auth


def _v1_payload(signature=None, **auth_over):
    return {
        "x402Version": 1,
        "scheme": "exact",
        "network": "base",
        "payload": {
            "signature": signature or ("0x" + secrets.token_hex(32)),
            "authorization": _auth(**auth_over),
        },
    }


def _v2_payload(signature=None, accepted_over=None, **auth_over):
    accepted = {
        "scheme": "exact",
        "network": "eip155:8453",
        "amount": "10000",
        "asset": x402_mod.USDC_BASE_ADDRESS,
        "payTo": BASE_PAY_TO,
        "maxTimeoutSeconds": 300,
        "extra": {"name": "USD Coin", "version": "2"},
    }
    if accepted_over:
        accepted.update(accepted_over)
    return {
        "x402Version": 2,
        "accepted": accepted,
        "payload": {
            "signature": signature or ("0x" + secrets.token_hex(32)),
            "authorization": _auth(**auth_over),
        },
    }


def _b64_json(payload) -> str:
    return base64.b64encode(json.dumps(payload).encode()).decode()


def _parse_payment_challenge(header_value: str) -> dict:
    params = dict(re.findall(r'(\w+)="([^"]*)"', header_value))
    return params


def _mpp_challenge_from(resp) -> dict:
    for value in resp.headers.get_list("www-authenticate"):
        if value.startswith("Payment "):
            return _parse_payment_challenge(value)
    raise AssertionError("no MPP Payment challenge in WWW-Authenticate headers")


def _mpp_credential(challenge: dict, **payload_over) -> str:
    expires_at = x402_mod._parse_rfc3339(challenge["expires"])
    nonce = "0x" + x402_mod._keccak256((challenge["id"] + challenge["realm"]).encode()).hex()
    payload = {
        "type": "authorization",
        "from": PAYER,
        "to": BASE_PAY_TO,
        "value": "10000",
        "validAfter": "0",
        "validBefore": str(int(expires_at)),
        "nonce": nonce,
        "signature": "0x" + secrets.token_hex(65),
    }
    payload.update(payload_over)
    credential = {
        "challenge": {
            "id": challenge["id"],
            "realm": challenge["realm"],
            "method": challenge["method"],
            "intent": challenge["intent"],
            "request": challenge["request"],
            "expires": challenge["expires"],
        },
        "payload": payload,
    }
    token = base64.urlsafe_b64encode(json.dumps(credential).encode()).decode().rstrip("=")
    return f"Payment {token}"


# --------------------------------------------------------------- keccak


def test_keccak256_vectors():
    assert (
        x402_mod._keccak256(b"").hex()
        == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    )
    assert (
        x402_mod._keccak256(b"abc").hex()
        == "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
    )
    # Keccak-256 is NOT FIPS SHA3-256 (different padding, different digest).
    import hashlib

    assert x402_mod._keccak256(b"") != hashlib.sha3_256(b"").digest()


# --------------------------------------------------------------- v2 challenge


def test_v2_challenge_shape_and_headers(stubbed_backends, monkeypatch):
    _enable_x402(monkeypatch)
    xc = TestClient(create_app())
    resp = xc.post("/search", json={"query": "q"})
    assert resp.status_code == 402
    body = resp.json()
    assert body["x402Version"] == 2
    assert body["resource"]["url"] == "https://testserver/search"
    assert body["resource"]["mimeType"] == "application/json"
    assert body["accepts"] == [
        {
            "scheme": "exact",
            "network": "eip155:8453",
            "amount": "10000",
            "asset": x402_mod.USDC_BASE_ADDRESS,
            "payTo": BASE_PAY_TO,
            "maxTimeoutSeconds": 300,
            "extra": {"name": "USD Coin", "version": "2"},
        }
    ]
    # v1 block retained for v1 clients.
    assert body["paymentRequirements"]["maxAmountRequired"] == "10000"
    assert body["paymentRequirements"]["network"] == "base"
    assert "bazaar" in body["extensions"]

    # PAYMENT-REQUIRED decodes to the v2 PaymentRequired (foundation SDK).
    required = json.loads(base64.b64decode(resp.headers["payment-required"]))
    assert required["x402Version"] == 2
    assert required["accepts"][0]["network"] == "eip155:8453"
    assert required["accepts"][0]["amount"] == "10000"
    assert required["resource"]["url"] == "https://testserver/search"
    assert "bazaar" in required["extensions"]
    assert resp.headers["www-authenticate"] == "x402"
    # MPP off by default: no Payment challenge.
    assert len(resp.headers.get_list("www-authenticate")) == 1


# --------------------------------------------------------------- v2 acceptance


def test_v2_payment_signature_end_to_end(stubbed_backends, monkeypatch):
    _enable_x402(monkeypatch)
    calls = _capturing_facilitator(monkeypatch)
    xc = TestClient(create_app())
    resp = xc.post(
        "/search",
        json={"query": "q"},
        headers={"PAYMENT-SIGNATURE": _b64_json(_v2_payload())},
    )
    assert resp.status_code == 200

    # The facilitator saw a TRUE v2 body: version 2, v2 requirements, and
    # the payload enriched with resource + extensions.bazaar (the Bazaar
    # refresh lever) even though the client omitted both.
    verify_body = calls["verify"][0]
    assert verify_body["x402Version"] == 2
    assert verify_body["paymentRequirements"]["network"] == "eip155:8453"
    assert verify_body["paymentRequirements"]["amount"] == "10000"
    sent_payload = verify_body["paymentPayload"]
    assert sent_payload["resource"]["url"].endswith("/search")
    assert "bazaar" in sent_payload["extensions"]
    assert sent_payload["accepted"]["network"] == "eip155:8453"
    assert calls["settle"][0]["x402Version"] == 2

    # v2 receipt header: foundation SettleResponse shape.
    receipt = json.loads(base64.b64decode(resp.headers["payment-response"]))
    assert receipt["success"] is True
    assert receipt["transaction"] == "0xTxHash1"
    assert receipt["network"] == "eip155:8453"
    assert receipt["payer"] == PAYER


def test_v2_payload_via_x_payment_header(stubbed_backends, monkeypatch):
    _enable_x402(monkeypatch)
    _capturing_facilitator(monkeypatch)
    xc = TestClient(create_app())
    resp = xc.post(
        "/search",
        json={"query": "q"},
        headers={"X-Payment": _b64_json(_v2_payload())},
    )
    assert resp.status_code == 200
    assert "payment-response" in resp.headers


def test_payment_signature_requires_v2(stubbed_backends, monkeypatch):
    _enable_x402(monkeypatch)
    calls = _capturing_facilitator(monkeypatch)
    xc = TestClient(create_app())
    resp = xc.post(
        "/search",
        json={"query": "q"},
        headers={"PAYMENT-SIGNATURE": _b64_json(_v1_payload())},
    )
    assert resp.status_code == 402
    assert resp.json()["reason"] == "PAYMENT-SIGNATURE requires x402Version 2"
    assert calls["verify"] == []


def test_v2_accepted_terms_mismatch_rejected(stubbed_backends, monkeypatch):
    _enable_x402(monkeypatch)
    calls = _capturing_facilitator(monkeypatch)
    xc = TestClient(create_app())
    resp = xc.post(
        "/search",
        json={"query": "q"},
        headers={"PAYMENT-SIGNATURE": _b64_json(_v2_payload(accepted_over={"amount": "9999"}))},
    )
    assert resp.status_code == 402
    assert resp.json()["reason"] == "accepted amount mismatch"
    assert calls["verify"] == []

    payload = _v2_payload()
    del payload["accepted"]
    resp = xc.post(
        "/search", json={"query": "q"}, headers={"PAYMENT-SIGNATURE": _b64_json(payload)}
    )
    assert resp.status_code == 402
    assert resp.json()["reason"] == "missing accepted terms"
    assert calls["verify"] == []


def test_v1_payment_still_accepted_no_receipt(stubbed_backends, monkeypatch):
    _enable_x402(monkeypatch)
    calls = _capturing_facilitator(monkeypatch)
    xc = TestClient(create_app())
    resp = xc.post("/search", json={"query": "q"}, headers={"X-Payment": _b64_json(_v1_payload())})
    assert resp.status_code == 200
    # v1 body forwarded unchanged; no v2 receipt header on v1 payments.
    assert calls["verify"][0]["x402Version"] == 1
    assert calls["verify"][0]["paymentRequirements"]["maxAmountRequired"] == "10000"
    assert "payment-response" not in resp.headers


def test_facilitator_body_enrichment_never_overwrites_client_metadata():
    requirements = x402_mod.build_payment_requirements(
        x402_mod.Decimal("0.01"), "https://x.test/search", "desc"
    )
    payload = _v2_payload()
    payload["resource"] = {"url": "https://client.example/custom"}
    payload["extensions"] = {"bazaar": {"client": True}}
    body = x402_mod._facilitator_body(payload, requirements)
    assert body["paymentPayload"]["resource"] == {"url": "https://client.example/custom"}
    assert body["paymentPayload"]["extensions"]["bazaar"] == {"client": True}
    # v1 passthrough is byte-identical.
    v1 = _v1_payload()
    body_v1 = x402_mod._facilitator_body(v1, requirements)
    assert body_v1 == {
        "x402Version": 1,
        "paymentPayload": v1,
        "paymentRequirements": requirements,
    }


# --------------------------------------------------------------- cross-envelope replay


def test_cross_envelope_replay_v1_then_v2(stubbed_backends, monkeypatch):
    _enable_x402(monkeypatch)
    _capturing_facilitator(monkeypatch)
    xc = TestClient(create_app())
    signature = "0x" + secrets.token_hex(32)
    nonce = "0x" + secrets.token_hex(32)

    resp = xc.post(
        "/search",
        json={"query": "q"},
        headers={"X-Payment": _b64_json(_v1_payload(signature=signature, nonce=nonce))},
    )
    assert resp.status_code == 200

    # Same signature + nonce via the v2 envelope: duplicate.
    resp = xc.post(
        "/search",
        json={"query": "q"},
        headers={"PAYMENT-SIGNATURE": _b64_json(_v2_payload(signature=signature, nonce=nonce))},
    )
    assert resp.status_code == 402
    assert resp.json()["error"] == "duplicate_payment"


def test_cross_envelope_replay_mpp_then_x402(stubbed_backends, monkeypatch):
    _enable_mpp(monkeypatch)
    _capturing_facilitator(monkeypatch)
    xc = TestClient(create_app())

    challenge = _mpp_challenge_from(xc.post("/search", json={"query": "q"}))
    signature = "0x" + secrets.token_hex(65)
    credential = _mpp_credential(challenge, signature=signature)
    resp = xc.post("/search", json={"query": "q"}, headers={"Authorization": credential})
    assert resp.status_code == 200

    # The same authorization (signer + MPP-bound nonce) via X-Payment:
    # the (signer, nonce) replay pair collides even with a fresh window.
    nonce = "0x" + x402_mod._keccak256((challenge["id"] + challenge["realm"]).encode()).hex()
    resp = xc.post(
        "/search",
        json={"query": "q"},
        headers={"X-Payment": _b64_json(_v1_payload(signature=signature, nonce=nonce))},
    )
    assert resp.status_code == 402
    assert resp.json()["error"] == "duplicate_payment"


# --------------------------------------------------------------- GET -> 402


def test_get_paid_search_returns_402(stubbed_backends, monkeypatch):
    _enable_x402(monkeypatch)
    xc = TestClient(create_app())
    resp = xc.get("/paid/search")
    assert resp.status_code == 402
    assert resp.json()["error"] == "payment_required"
    assert "payment-required" in resp.headers
    # Plain REST paths behave the same for unpaid probes.
    assert xc.get("/search").status_code == 402


def test_get_with_credential_falls_through_to_405(stubbed_backends, monkeypatch):
    _enable_x402(monkeypatch)
    _capturing_facilitator(monkeypatch)
    xc = TestClient(create_app())
    resp = xc.get("/paid/search", headers={"X-Payment": _b64_json(_v1_payload())})
    assert resp.status_code == 405


# --------------------------------------------------------------- MPP


def test_mpp_challenge_present_when_enabled(stubbed_backends, monkeypatch):
    _enable_mpp(monkeypatch)
    xc = TestClient(create_app())
    resp = xc.post("/search", json={"query": "q"})
    assert resp.status_code == 402
    values = resp.headers.get_list("www-authenticate")
    assert len(values) == 2
    assert values[0] == "x402"

    challenge = _mpp_challenge_from(resp)
    assert challenge["method"] == "evm"
    assert challenge["intent"] == "charge"
    assert challenge["realm"] == "testserver"
    assert x402_mod._parse_rfc3339(challenge["expires"]) > time.time()
    request = json.loads(
        base64.urlsafe_b64decode(challenge["request"] + "=" * (-len(challenge["request"]) % 4))
    )
    assert request["amount"] == "10000"
    assert request["currency"] == x402_mod.USDC_BASE_ADDRESS
    assert request["recipient"] == BASE_PAY_TO
    details = request["methodDetails"]
    assert details["chainId"] == 8453
    assert details["permit2Address"] == x402_mod.PERMIT2_ADDRESS
    assert details["credentialTypes"] == ["authorization"]
    assert details["decimals"] == 6


def test_mpp_credential_round_trip(stubbed_backends, monkeypatch):
    _enable_mpp(monkeypatch)
    calls = _capturing_facilitator(monkeypatch)
    xc = TestClient(create_app())
    challenge = _mpp_challenge_from(xc.post("/search", json={"query": "q"}))
    resp = xc.post(
        "/search",
        json={"query": "q"},
        headers={"Authorization": _mpp_credential(challenge)},
    )
    assert resp.status_code == 200

    # Settled through the facilitator as a v2 payload carrying Bazaar
    # metadata (MPP settlements refresh the catalog like v2 ones).
    verify_body = calls["verify"][0]
    assert verify_body["x402Version"] == 2
    assert "bazaar" in verify_body["paymentPayload"]["extensions"]
    auth = verify_body["paymentPayload"]["payload"]["authorization"]
    assert auth["value"] == "10000"
    assert auth["validAfter"] == "0"

    receipt_raw = resp.headers["payment-receipt"]
    receipt = json.loads(base64.urlsafe_b64decode(receipt_raw + "=" * (-len(receipt_raw) % 4)))
    assert receipt["method"] == "evm"
    assert receipt["challengeId"] == challenge["id"]
    assert receipt["reference"] == "0xTxHash1"
    assert receipt["status"] == "success"
    assert receipt["chainId"] == 8453
    assert "payment-response" not in resp.headers

    # The challenge is single-use: replaying the credential is rejected
    # (binding consumed; the replay claim would also collide).
    resp = xc.post(
        "/search",
        json={"query": "q"},
        headers={"Authorization": _mpp_credential(challenge)},
    )
    assert resp.status_code == 402


def test_mpp_rejects_wrong_nonce_and_tampered_echo(stubbed_backends, monkeypatch):
    _enable_mpp(monkeypatch)
    calls = _capturing_facilitator(monkeypatch)
    xc = TestClient(create_app())
    challenge = _mpp_challenge_from(xc.post("/search", json={"query": "q"}))

    resp = xc.post(
        "/search",
        json={"query": "q"},
        headers={"Authorization": _mpp_credential(challenge, nonce="0x" + secrets.token_hex(32))},
    )
    assert resp.status_code == 402
    assert resp.json()["reason"] == "MPP nonce mismatch"

    tampered = dict(challenge, realm="evil.example")
    resp = xc.post(
        "/search",
        json={"query": "q"},
        headers={"Authorization": _mpp_credential(tampered)},
    )
    assert resp.status_code == 402
    assert resp.json()["reason"] in ("MPP challenge echo mismatch", "unknown MPP challenge")
    assert calls["verify"] == []


def test_mpp_terms_parity_rejects(stubbed_backends, monkeypatch):
    _enable_mpp(monkeypatch)
    calls = _capturing_facilitator(monkeypatch)
    xc = TestClient(create_app())
    challenge = _mpp_challenge_from(xc.post("/search", json={"query": "q"}))

    resp = xc.post(
        "/search",
        json={"query": "q"},
        headers={
            "Authorization": _mpp_credential(
                challenge, to="0xEvil000000000000000000000000000000000001"
            )
        },
    )
    assert resp.status_code == 402
    assert resp.json()["reason"] == "authorization recipient mismatch"

    resp = xc.post(
        "/search",
        json={"query": "q"},
        headers={"Authorization": _mpp_credential(challenge, value="9999")},
    )
    assert resp.status_code == 402
    assert resp.json()["reason"] == "authorization value mismatch"

    expires_at = x402_mod._parse_rfc3339(challenge["expires"])
    resp = xc.post(
        "/search",
        json={"query": "q"},
        headers={
            "Authorization": _mpp_credential(challenge, validBefore=str(int(expires_at) + 3600))
        },
    )
    assert resp.status_code == 402
    assert resp.json()["reason"] == "authorization validity exceeds challenge expiry"
    assert calls["verify"] == []


def test_mpp_expired_challenge_rejected(stubbed_backends, monkeypatch):
    _enable_mpp(monkeypatch)
    calls = _capturing_facilitator(monkeypatch)
    xc = TestClient(create_app())
    challenge = _mpp_challenge_from(xc.post("/search", json={"query": "q"}))
    # Force-expire the stored binding.
    from search_mcp import billing as billing_mod

    record = billing_mod.get_mpp_challenge(challenge["id"])
    assert record is not None
    record["expires_at"] = time.time() - 10
    record["expires"] = x402_mod._rfc3339(record["expires_at"])
    billing_mod.consume_mpp_challenge(challenge["id"])
    billing_mod.store_mpp_challenge(record)
    challenge = dict(challenge, expires=record["expires"])

    resp = xc.post(
        "/search",
        json={"query": "q"},
        headers={"Authorization": _mpp_credential(challenge)},
    )
    assert resp.status_code == 402
    assert resp.json()["reason"] in ("unknown MPP challenge", "MPP challenge expired")
    assert calls["verify"] == []


def test_mpp_credential_ignored_when_disabled(stubbed_backends, monkeypatch):
    _enable_x402(monkeypatch)  # MPP_ENABLED unset
    calls = _capturing_facilitator(monkeypatch)
    xc = TestClient(create_app())
    resp = xc.post("/search", json={"query": "q"})
    assert len(resp.headers.get_list("www-authenticate")) == 1

    # A Payment credential while MPP is off counts as no credential.
    fake_challenge = {
        "id": "x",
        "realm": "testserver",
        "method": "evm",
        "intent": "charge",
        "request": "e30",
        "expires": x402_mod._rfc3339(time.time() + 300),
    }
    resp = xc.post(
        "/search",
        json={"query": "q"},
        headers={"Authorization": _mpp_credential(fake_challenge)},
    )
    assert resp.status_code == 402
    assert resp.json()["error"] == "payment_required"
    assert "reason" not in resp.json()
    assert calls["verify"] == []


def test_mpp_fail_closed_without_valid_base_leg(monkeypatch):
    monkeypatch.setenv("MPP_ENABLED", "true")
    monkeypatch.delenv("X402_ENABLED", raising=False)
    assert x402_mod.mpp_effective_enabled() is False
    _enable_mpp(monkeypatch, X402_NETWORKS="solana", X402_PAY_TO_SOLANA=SOL_PAY_TO)
    # x402 effective-enabled needs a servable leg; Base not requested ->
    # MPP (a Base-leg feature) stays off.
    assert x402_mod.mpp_effective_enabled() is False


def test_bearer_authorization_is_not_a_payment_credential(stubbed_backends, monkeypatch):
    _enable_mpp(monkeypatch)
    calls = _capturing_facilitator(monkeypatch)
    xc = TestClient(create_app())
    resp = xc.post("/search", json={"query": "q"}, headers={"Authorization": "Bearer abc123"})
    assert resp.status_code == 402
    assert resp.json()["error"] == "payment_required"
    assert calls["verify"] == []


# --------------------------------------------------------------- Solana v2


def test_solana_v2_payload_accepted(stubbed_backends, monkeypatch):
    _enable_x402(
        monkeypatch,
        X402_NETWORKS="base,solana",
        X402_PAY_TO_SOLANA=SOL_PAY_TO,
        X402_SOLANA_FEE_PAYER=FEE_PAYER,
    )
    calls = _capturing_facilitator(monkeypatch)
    xc = TestClient(create_app())
    payload = {
        "x402Version": 2,
        "accepted": {
            "scheme": "exact",
            "network": x402_mod.SOLANA_CAIP2,
            "amount": "10000",
            "asset": x402_mod.USDC_SOLANA_MINT,
            "payTo": SOL_PAY_TO,
            "maxTimeoutSeconds": 300,
            "extra": {"feePayer": FEE_PAYER},
        },
        "payload": {"transaction": base64.b64encode(b"\x01\x02\x03test").decode()},
    }
    resp = xc.post(
        "/search", json={"query": "q"}, headers={"PAYMENT-SIGNATURE": _b64_json(payload)}
    )
    assert resp.status_code == 200
    verify_body = calls["verify"][0]
    assert verify_body["x402Version"] == 2
    assert verify_body["paymentRequirements"]["network"] == x402_mod.SOLANA_CAIP2
    assert verify_body["paymentRequirements"]["extra"]["feePayer"] == FEE_PAYER
    receipt = json.loads(base64.b64decode(resp.headers["payment-response"]))
    assert receipt["network"] == x402_mod.SOLANA_CAIP2
