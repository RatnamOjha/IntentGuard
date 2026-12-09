from __future__ import annotations

import sys
import unittest
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / "src"))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from intentguard.booking_connector import (
    EngineGovernanceGateway,
    InMemoryExecutionStore,
    MockRefundProvider,
    ProtectedBookingConnector,
    ProtectedRefundConnector,
    RefundProviderResult,
    create_connector_app,
)
from intentguard.execution_lease import (
    ExecutionLeaseSigner,
    ExecutionLeaseVerifier,
    InMemoryLeaseKeyRegistry,
)
from intentguard.models import (
    ActionRequest,
    AgentProfile,
    ClaimReason,
    EvidenceArtifact,
    EvidenceKind,
    IntentPassport,
    RefundClaim,
)
from intentguard.policy_engine import PolicyEngine


class ProtectedRefundWorkflowTest(unittest.TestCase):
    def setUp(self) -> None:
        self.now = datetime.now(timezone.utc)
        self.keys = InMemoryLeaseKeyRegistry()
        self.engine = PolicyEngine(
            lease_signer=ExecutionLeaseSigner(
                Ed25519PrivateKey.generate(),
                issuer="intentguard-test-gateway",
                audience="refund-test",
                key_registry=self.keys,
            )
        )
        self.engine.register_agent(
            AgentProfile(
                "refund-agent",
                "Refund Agent",
                frozenset({"refund_order"}),
                Decimal(500),
                Decimal(5000),
            )
        )
        self.engine.register_intent(
            IntentPassport(
                "refund-intent",
                "customer-01",
                "refund-agent",
                "refund_order",
                Decimal(500),
                "INR",
                self.now + timedelta(hours=1),
            )
        )
        self.store = InMemoryExecutionStore()
        gateway = EngineGovernanceGateway(self.engine)
        verifier = ExecutionLeaseVerifier(audience="refund-test", key_registry=self.keys)
        self.provider = MockRefundProvider()
        self.refund = ProtectedRefundConnector(
            verifier=verifier,
            governance=gateway,
            execution_store=self.store,
            provider=self.provider,
        )
        booking = ProtectedBookingConnector(
            verifier=verifier,
            governance=gateway,
            execution_store=InMemoryExecutionStore(),
        )
        self.client = TestClient(create_connector_app(booking, refund_connector=self.refund))

    def authorize(self, request_id: str = "refund-request-1"):
        return self.engine.authorize_action(
            ActionRequest(
                request_id=request_id,
                agent_id="refund-agent",
                customer_id="customer-01",
                action="refund_order",
                amount=Decimal(100),
                currency="INR",
                intent_id="refund-intent",
                risk_score=0,
                claim=RefundClaim(
                    reason=ClaimReason.DEFECT,
                    order_value=Decimal(100),
                    days_since_delivery=1,
                    evidence=frozenset({"photo"}),
                    order_reference="ORDER-42",
                    artifacts=(
                        EvidenceArtifact(EvidenceKind.PHOTO, "photo-42"),
                    ),
                ),
            ),
            now=self.now,
        )

    @staticmethod
    def payload(result) -> dict[str, object]:
        return {
            "request_id": result.decision.request_id,
            "reservation_id": result.reservation.reservation_id,
            "agent_id": "refund-agent",
            "customer_id": "customer-01",
            "action": "refund_order",
            "order_reference": "ORDER-42",
            "amount": "100",
            "currency": "INR",
            "lease_token": result.lease.token,
        }

    def test_allowed_refund_runs_through_signed_connector_and_commits(self) -> None:
        result = self.authorize()
        self.assertEqual("allow", result.decision.decision.value)
        response = self.client.post("/v1/refunds", json=self.payload(result))
        self.assertEqual(200, response.status_code, response.text)
        self.assertEqual("refunded", response.json()["status"])
        self.assertEqual("ORDER-42", response.json()["order_reference"])
        self.assertIn("no external payment", response.json()["message"])
        self.assertEqual(
            "committed",
            self.engine.get_reservation(result.reservation.reservation_id).status.value,
        )
        event = self.engine.audit_ledger.events[-1]
        self.assertEqual("connector.refund.succeeded", event.event_type)
        self.assertEqual("ORDER-42", event.payload["order_reference"])
        self.assertTrue(event.payload["demo_rail"])

    def test_order_reference_tampering_is_refused(self) -> None:
        result = self.authorize()
        payload = self.payload(result)
        payload["order_reference"] = "ORDER-OTHER"
        response = self.client.post("/v1/refunds", json=payload)
        self.assertEqual(409, response.status_code)
        self.assertIn("order_reference", response.json()["detail"])
        self.assertEqual({}, self.provider.refunds)

    def test_changed_amount_is_refused_and_retry_is_idempotent(self) -> None:
        result = self.authorize()
        payload = self.payload(result)
        changed = {**payload, "amount": "101"}
        self.assertEqual(409, self.client.post("/v1/refunds", json=changed).status_code)
        first = self.client.post("/v1/refunds", json=payload)
        second = self.client.post("/v1/refunds", json=payload)
        self.assertEqual(200, first.status_code)
        self.assertEqual(200, second.status_code)
        self.assertEqual(first.json()["provider_reference"], second.json()["provider_reference"])
        self.assertTrue(second.json()["idempotent_replay"])
        self.assertEqual(1, len(self.provider.refunds))

    def test_new_request_id_cannot_refund_the_same_order_twice(self) -> None:
        first = self.authorize("first-request")
        second = self.authorize("second-request")
        first_response = self.client.post("/v1/refunds", json=self.payload(first))
        second_response = self.client.post("/v1/refunds", json=self.payload(second))
        self.assertEqual("refunded", first_response.json()["status"])
        self.assertEqual("duplicate", second_response.json()["status"])
        self.assertEqual(1, len(self.provider.refunds))
        self.assertEqual(
            "released",
            self.engine.get_reservation(second.reservation.reservation_id).status.value,
        )

    def test_fleet_stop_invalidates_the_refund_lease(self) -> None:
        result = self.authorize()
        self.engine.stop_fleet(reason="test stop")
        response = self.client.post("/v1/refunds", json=self.payload(result))
        self.assertEqual(409, response.status_code)
        self.assertIn("fleet stop", response.json()["detail"])
        self.assertEqual({}, self.provider.refunds)

    def test_stop_during_provider_call_returns_reconciliation_status(self) -> None:
        class StopDuringRefund:
            def refund(inner_self, command):
                self.engine.stop_fleet(reason="stop during refund")
                return RefundProviderResult(
                    "demo-refund-after-stop",
                    False,
                    command.amount,
                    command.currency,
                )

        result = self.authorize()
        self.refund.provider = StopDuringRefund()
        response = self.client.post("/v1/refunds", json=self.payload(result))
        self.assertEqual(200, response.status_code, response.text)
        self.assertEqual("reconciliation_required", response.json()["status"])
        self.assertIn("reconcile", response.json()["message"])

    def test_connector_commit_records_refund_details_in_gateway_audit(self) -> None:
        from intentguard.api import create_app
        from tests.jwt_test_support import bearer
        from tests.test_api import test_authenticator

        result = self.authorize()
        client = TestClient(
            create_app(self.engine, authenticator=test_authenticator())
        )
        response = client.post(
            f"/v1/connectors/reservations/{result.reservation.reservation_id}/refund-commit",
            json={
                "lease_id": result.lease.lease_id,
                "order_reference": "ORDER-42",
                "provider_reference": "demo-refund-1",
                "amount": "100",
                "currency": "INR",
            },
            headers=bearer(subject="refund-connector", roles=["connector"]),
        )
        self.assertEqual(200, response.status_code, response.text)
        event = self.engine.audit_ledger.events[-1]
        self.assertEqual("connector.refund.succeeded", event.event_type)
        self.assertEqual("demo-refund-1", event.payload["provider_reference"])


if __name__ == "__main__":
    unittest.main()
