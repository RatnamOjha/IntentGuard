from __future__ import annotations

import os
import sys
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).parents[1] / "src"))

from intentguard import PolicyEngine  # noqa: E402
from intentguard.api import create_app  # noqa: E402
from intentguard.auth import JwksAuthenticator  # noqa: E402
from tests.jwt_test_support import AUDIENCE, ISSUER, JWKS, bearer  # noqa: E402


def customer_headers(customer_id: str = "public-demo-session-1"):
    return bearer(
        subject=customer_id,
        roles=["customer"],
        customer_id=customer_id,
        agent_id="agt_refund_01",
    )


def authenticator():
    return JwksAuthenticator(
        issuer=ISSUER,
        audience=AUDIENCE,
        jwks=JWKS,
        minimum_rsa_bits=512,
    )


def test_public_demo_consent_is_disabled_by_default():
    with patch.dict(os.environ, {}, clear=True):
        client = TestClient(
            create_app(PolicyEngine(), authenticator=authenticator())
        )
        response = client.post(
            "/v1/public-demo/refund-consent",
            headers=customer_headers(),
        )
    assert response.status_code == 404


def test_public_demo_consent_is_customer_scoped_and_bounded():
    customer_id = "public-demo-session-2"
    with patch.dict(os.environ, {"INTENTGUARD_PUBLIC_DEMO": "1"}, clear=True):
        client = TestClient(
            create_app(PolicyEngine(), authenticator=authenticator())
        )
        response = client.post(
            "/v1/public-demo/refund-consent",
            headers=customer_headers(customer_id),
        )
        intents = client.get(
            "/v1/agent/intents",
            params={"customer_id": customer_id, "agent_id": "agt_refund_01"},
            headers=customer_headers(customer_id),
        )
        operator_data = client.get("/v1/agents", headers=customer_headers(customer_id))

    assert response.status_code == 200
    assert response.json()["status"] == "consent_recorded"
    assert response.json()["max_amount"] == "500"
    assert response.json()["action"] == "refund_order"
    scoped = [item for item in intents.json() if item["intent_id"] == response.json()["intent_id"]]
    assert len(scoped) == 1
    assert scoped[0]["customer_id"] == customer_id
    assert scoped[0]["max_amount"] == 500
    assert operator_data.status_code == 403


def test_public_demo_seeds_only_when_explicitly_enabled():
    with patch.dict(os.environ, {"INTENTGUARD_PUBLIC_DEMO": "1"}, clear=True):
        engine = PolicyEngine()
        client = TestClient(create_app(engine, authenticator=authenticator()))
        response = client.post(
            "/v1/public-demo/refund-consent",
            headers=customer_headers("public-demo-session-3"),
        )
    assert response.status_code == 200
    assert any(agent["agent_id"] == "agt_refund_01" for agent in engine.list_agent_states())
