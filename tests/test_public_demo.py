from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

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


class PublicDemoConsentTest(unittest.TestCase):
    def test_consent_is_disabled_by_default(self) -> None:
        with patch.dict(os.environ, {}, clear=True):
            client = TestClient(
                create_app(PolicyEngine(), authenticator=authenticator())
            )
            response = client.post(
                "/v1/public-demo/refund-consent",
                headers=customer_headers(),
            )
        self.assertEqual(404, response.status_code)

    def test_consent_is_customer_scoped_and_bounded(self) -> None:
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
            operator_data = client.get(
                "/v1/agents", headers=customer_headers(customer_id)
            )

        self.assertEqual(200, response.status_code)
        self.assertEqual("consent_recorded", response.json()["status"])
        self.assertEqual("500", response.json()["max_amount"])
        self.assertEqual("refund_order", response.json()["action"])
        scoped = [
            item for item in intents.json()
            if item["intent_id"] == response.json()["intent_id"]
        ]
        self.assertEqual(1, len(scoped))
        self.assertEqual(customer_id, scoped[0]["customer_id"])
        self.assertEqual(500, scoped[0]["max_amount"])
        self.assertEqual(403, operator_data.status_code)

    def test_demo_agent_is_seeded_only_when_explicitly_enabled(self) -> None:
        with patch.dict(os.environ, {"INTENTGUARD_PUBLIC_DEMO": "1"}, clear=True):
            engine = PolicyEngine()
            client = TestClient(create_app(engine, authenticator=authenticator()))
            response = client.post(
                "/v1/public-demo/refund-consent",
                headers=customer_headers("public-demo-session-3"),
            )
        self.assertEqual(200, response.status_code)
        self.assertTrue(
            any(agent["agent_id"] == "agt_refund_01" for agent in engine.list_agent_states())
        )
