"""Lease-checked simulated checkout. It never calls a payment provider."""

from __future__ import annotations

import hashlib
import json
from decimal import Decimal
from threading import RLock
from typing import Any, Protocol
from uuid import uuid4

from .execution_lease import ExecutionLeaseVerifier, LeaseVerificationError


class SimulatedRail(Protocol):
    def charge(self, request_id: str, amount: Decimal, currency: str) -> str: ...


class DemoPaymentRail:
    """Returns a demo reference and moves no real money."""

    def charge(self, request_id: str, amount: Decimal, currency: str) -> str:
        return f"simulated-{hashlib.sha256(request_id.encode()).hexdigest()[:18]}"


class ProtectedSimulatedCheckout:
    """Verify the signed, short-lived lease before the demo rail can succeed."""

    ACTION = "pay_external_merchant"
    AGENT_ID = "agt_shop_01"

    def __init__(self, *, engine: Any, verifier: ExecutionLeaseVerifier, rail: SimulatedRail | None = None) -> None:
        self.engine = engine
        self.verifier = verifier
        self.rail = rail or DemoPaymentRail()
        self._results: dict[str, tuple[str, dict[str, Any]]] = {}
        self._lock = RLock()

    def execute(
        self,
        *,
        request_id: str,
        reservation_id: str,
        lease_token: str,
        amount: Decimal,
        currency: str,
        cart_digest: str,
        approval_id: str,
    ) -> dict[str, Any]:
        fingerprint = hashlib.sha256(json.dumps({
            "request_id": request_id,
            "reservation_id": reservation_id,
            "amount": str(amount),
            "currency": currency,
            "cart_digest": cart_digest,
        }, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        with self._lock:
            previous = self._results.get(request_id)
            if previous:
                if previous[0] != fingerprint:
                    raise LeaseVerificationError("The checkout request ID was reused with different cart data.")
                return {**previous[1], "idempotent_replay": True}

            claims = self.verifier.verify(lease_token)
            expected_request = f"shop_{cart_digest[:20]}_{approval_id[-12:]}"
            if (
                claims.request_id != request_id
                or request_id != expected_request
                or claims.reservation_id != reservation_id
                or claims.agent_id != self.AGENT_ID
                or claims.action != self.ACTION
                or claims.amount != amount
                or claims.currency != currency
            ):
                raise LeaseVerificationError("Checkout does not match its signed execution lease.")
            if self.engine.fleet_stopped or self.engine.fleet_epoch != claims.fleet_epoch:
                raise LeaseVerificationError("The execution lease was invalidated by a fleet stop.")
            reservation = self.engine.get_reservation(reservation_id)
            if (
                reservation is None
                or reservation.request_id != request_id
                or reservation.amount != amount
                or reservation.currency != currency
            ):
                raise LeaseVerificationError("The checkout reservation does not match the approved cart.")

            try:
                payment_reference = self.rail.charge(request_id, amount, currency)
            except Exception:
                self.engine.release_reservation(reservation_id, reason="simulated_payment_failed")
                result = {
                    "status": "payment_failed",
                    "payment_reference": None,
                    "payment_rail": "simulated",
                    "idempotent_replay": False,
                }
                self.engine.audit_ledger.append("connector.shop_payment.failed", {
                    "request_id": request_id, "reservation_id": reservation_id,
                    "amount": amount, "currency": currency, "rail": "simulated",
                })
                self._results[request_id] = (fingerprint, result)
                return result

            if self.engine.fleet_stopped or self.engine.fleet_epoch != claims.fleet_epoch:
                self.engine.release_reservation(reservation_id, reason="fleet_stopped_during_simulated_checkout")
                raise LeaseVerificationError("The fleet stopped before checkout could be committed.")
            self.engine.commit_reservation(reservation_id, lease_id=claims.lease_id)
            result = {
                "status": "payment_succeeded",
                "payment_reference": payment_reference,
                "payment_rail": "simulated",
                "idempotent_replay": False,
            }
            self.engine.audit_ledger.append("connector.shop_payment.succeeded", {
                "request_id": request_id, "reservation_id": reservation_id,
                "amount": amount, "currency": currency, "rail": "simulated",
            })
            self._results[request_id] = (fingerprint, result)
            return result
