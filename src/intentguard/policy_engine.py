"""Runtime policy evaluation for financial agent actions."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import replace
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal
from threading import RLock
from typing import Any
from uuid import uuid4

from .audit import AuditLedger
from .claims import refund_execution_context_hash
from .budget import (
    BudgetExceeded,
    BudgetLedger,
    InMemoryBudgetLedger,
    LedgerReservation,
)
from .models import (
    ActionRequest,
    AgentProfile,
    ApprovalStatus,
    AuthorizationLease,
    AuthorizationResult,
    BudgetReservation,
    ClaimReason,
    CLAIM_REQUIRED_ACTIONS,
    Decision,
    DecisionRecord,
    FindingContext,
    HumanApproval,
    IntentPassport,
    PolicyFinding,
    RefundClaim,
    Remedy,
    RemedyKind,
    ReservationStatus,
    RiskAssessment,
)
from .intent import IntentVerifier
from .execution_lease import ExecutionLeaseSigner
from .persistence import GovernanceState, StateRepository
from .policy import PolicyEvaluator


#: Which remedy an action pays out with. An action that is not here settles
#: nothing, so a claim attached to one can never match and is refused -- the
#: fail-closed direction, matching `default proposed_remedy := "none"` in Rego.
_REMEDY_FOR_ACTION = {
    "refund_order": RemedyKind.REFUND_TO_SOURCE,
    "issue_goodwill_credit": RemedyKind.STORE_CREDIT,
    "refund_shipping": RemedyKind.SHIPPING_REFUND,
    "reschedule_service": RemedyKind.RESCHEDULE,
}


def _required_claim_finding(request: ActionRequest) -> PolicyFinding | None:
    """A required-context guard also applies to previously published Rego."""
    if request.claim is None and request.action in CLAIM_REQUIRED_ACTIONS:
        return PolicyFinding(
            code="CLAIM_REQUIRED",
            message=(
                "This action requires a claim with the reason, order value, "
                "and days since delivery. No settlement was authorized."
            ),
            blocking=True,
        )
    return None


def _claim_audit_fields(claim: RefundClaim | None) -> dict[str, Any]:
    """What a claim contributes to the immutable record.

    The complaint text is recorded as presence and length, never as content.
    An append-only hash chain cannot be redacted, so writing customer prose
    into one is a permanent decision made on the customer's behalf; the same
    reasoning as Decisions #5, which records the *names* of conflicting fields
    rather than their submitted values. The text stays on the decision record,
    where an operator can read it and retention rules can reach it.

    Evidence references are recorded in full, because that is the whole point
    of them: they are how someone checks, months later, whether the photo an
    agent cited ever existed.
    """

    if claim is None:
        return {"claim_present": False}
    return {
        "claim_present": True,
        "claim_reason": claim.reason.value,
        "order_reference": claim.order_reference,
        "evidence_cited": sorted(
            f"{artifact.kind.value}:{artifact.reference}"
            for artifact in claim.artifacts
        ),
        "complaint_present": claim.complaint is not None,
        "complaint_chars": len(claim.complaint or ""),
    }


def _policy_remedy(
    claim: RefundClaim,
    *,
    shipping_refund_cap: Decimal,
    change_of_mind_days: int,
) -> Remedy | None:
    """What policy will honour for a claim, before any ceiling is applied.

    This mirrors the `policy_remedy` rules in authorization.rego. Two
    implementations of one policy is the arrangement Decisions I settled on:
    they are not required to be equivalent, only to keep the built-in one from
    ever being the *more permissive* of the two. PermissivenessInvariantTest
    is what holds that.

    ``None`` means no rule matched, which is refused rather than allowed.
    """

    if claim.reason is ClaimReason.DEFECT:
        if "photo" in claim.evidence:
            return Remedy(RemedyKind.REFUND_TO_SOURCE, claim.order_value)
        return Remedy(RemedyKind.SHIPPING_REFUND, shipping_refund_cap)
    if claim.reason is ClaimReason.NOT_DELIVERED:
        if "courier_scan" in claim.evidence:
            return Remedy(RemedyKind.REFUND_TO_SOURCE, claim.order_value)
        return Remedy(RemedyKind.STORE_CREDIT, claim.order_value)
    if claim.reason is ClaimReason.LATE:
        return Remedy(RemedyKind.SHIPPING_REFUND, shipping_refund_cap)
    if claim.reason is ClaimReason.CHANGED_MIND:
        if claim.days_since_delivery <= change_of_mind_days:
            return Remedy(RemedyKind.STORE_CREDIT, claim.order_value)
        return Remedy(RemedyKind.NONE, Decimal("0"))
    return None


class PolicyEngine:
    """Evaluates intercepted actions against identity, intent, and risk policy."""

    # Gateway-derived risk weights, capped at 100 in total. Calibrated so that
    # sitting at the top of a limit the operator granted does not on its own
    # reach a default review threshold of 70 -- that is what the limit is for --
    # but doing so repeatedly, or while committing funds the customer never
    # agreed to make non-refundable, does. See _derive_risk.
    RISK_WEIGHT_INTENT_UTILIZATION = 35
    RISK_WEIGHT_BUDGET_EXPOSURE = 25
    RISK_WEIGHT_VELOCITY = 30
    RISK_POINTS_PER_PRIOR_AUTHORIZATION = 6
    RISK_WEIGHT_NON_REFUNDABLE = 20
    RISK_WEIGHT_UNCONSTRAINED_ATTRIBUTES = 15
    RISK_POINTS_PER_UNCONSTRAINED_ATTRIBUTE = 5

    def __init__(
        self,
        *,
        policy_version: str = "2026.07",
        review_risk_threshold: int = 70,
        # Payout thresholds. Per-company policy lives in Rego; these are the
        # defaults every organisation starts from until it edits its own.
        # None means "no payout threshold configured". An absolute figure
        # baked into the engine would mean different things in different
        # currencies and different things to different companies, and shipping
        # one silently would change every existing deployment's outcomes. It is
        # live wherever it is set -- which is the demo and its tests -- rather
        # than dead as its travel-era predecessor was.
        large_payout_threshold: Decimal | None = None,
        shipping_refund_cap: Decimal = Decimal("150"),
        change_of_mind_days: int = 7,
        review_merchant_categories: frozenset[str] = frozenset({"cash_equivalent"}),
        audit_ledger: AuditLedger | None = None,
        budget_ledger: BudgetLedger | None = None,
        state_repository: StateRepository | None = None,
        intent_verifier: IntentVerifier | None = None,
        lease_signer: ExecutionLeaseSigner | None = None,
        policy_evaluator: PolicyEvaluator | None = None,
        max_outstanding_reservations: int = 20,
        max_pending_approvals: int = 500,
    ) -> None:
        if max_outstanding_reservations < 1 or max_pending_approvals < 1:
            raise ValueError("Resource limits must be positive.")
        self.policy_version = policy_version
        self._policy_revision = 0
        self.review_risk_threshold = review_risk_threshold
        self.large_payout_threshold = large_payout_threshold
        self.shipping_refund_cap = shipping_refund_cap
        self.change_of_mind_days = change_of_mind_days
        self.review_merchant_categories = review_merchant_categories
        self.audit_ledger = audit_ledger or AuditLedger()
        self._agents: dict[str, AgentProfile] = {}
        self._intents: dict[str, IntentPassport] = {}
        self._revoked_agents: set[str] = set()
        self._revocation_epochs: dict[str, int] = {}
        # All budget accounting lives here. Pass a PostgresBudgetLedger to make
        # the cap hold across replicas; the in-memory default is single-process.
        self.budget_ledger: BudgetLedger = budget_ledger or InMemoryBudgetLedger()
        self._authorization_counts: dict[tuple[str, date], int] = defaultdict(int)
        self._leases: dict[str, AuthorizationLease] = {}
        self._authorizations: dict[
            str, tuple[ActionRequest, AuthorizationResult]
        ] = {}
        self._approvals: dict[str, HumanApproval] = {}
        self._fleet_stopped = False
        self._fleet_epoch = 0
        self.state_repository = state_repository
        self.intent_verifier = intent_verifier
        self.lease_signer = lease_signer
        self.policy_evaluator = policy_evaluator
        self.max_outstanding_reservations = max_outstanding_reservations
        self.max_pending_approvals = max_pending_approvals
        self._lock = RLock()
        if self.state_repository is not None:
            self._refresh_state_unlocked()

    def _refresh_state_unlocked(self) -> None:
        if self.state_repository is None:
            return
        state = self.state_repository.load(
            default_policy_version=self.policy_version
        )
        self.policy_version = state.policy_version
        self._policy_revision = state.policy_revision
        self._agents = state.agents
        self._intents = state.intents
        self._revoked_agents = state.revoked_agents
        self._revocation_epochs = state.revocation_epochs
        self._authorization_counts = defaultdict(
            int, state.authorization_counts
        )
        self._leases = state.leases
        self._authorizations = state.authorizations
        self._approvals = state.approvals
        self._fleet_stopped = state.fleet_stopped
        self._fleet_epoch = state.fleet_epoch

    def _persist_state_unlocked(self) -> None:
        if self.state_repository is None:
            return
        self.state_repository.save(
            GovernanceState(
                policy_version=self.policy_version,
                policy_revision=self._policy_revision,
                agents=dict(self._agents),
                intents=dict(self._intents),
                revoked_agents=set(self._revoked_agents),
                revocation_epochs=dict(self._revocation_epochs),
                authorization_counts=dict(self._authorization_counts),
                leases=dict(self._leases),
                authorizations=dict(self._authorizations),
                approvals=dict(self._approvals),
                fleet_stopped=self._fleet_stopped,
                fleet_epoch=self._fleet_epoch,
            )
        )

    def close(self) -> None:
        """Release database pools owned by the configured backends."""

        seen: set[int] = set()
        for backend in (
            self.state_repository,
            self.budget_ledger,
            self.policy_evaluator,
            self.audit_ledger,
            self.intent_verifier,
            self.lease_signer,
        ):
            if backend is None or id(backend) in seen:
                continue
            seen.add(id(backend))
            close = getattr(backend, "close", None)
            if callable(close):
                close()

    @property
    def fleet_stopped(self) -> bool:
        with self._lock:
            self._refresh_state_unlocked()
            return self._fleet_stopped

    @property
    def fleet_epoch(self) -> int:
        with self._lock:
            self._refresh_state_unlocked()
            return self._fleet_epoch

    def register_agent(self, agent: AgentProfile) -> None:
        with self._lock:
            self._refresh_state_unlocked()
            self._agents[agent.agent_id] = agent
            self._sync_agent_unlocked(agent)
            self.audit_ledger.append(
                "agent.registered",
                {"agent_id": agent.agent_id, "name": agent.name},
            )
            self._persist_state_unlocked()

    def register_intent(
        self,
        intent: IntentPassport,
        *,
        expected_customer_id: str | None = None,
        verify: bool = True,
    ) -> None:
        with self._lock:
            self._refresh_state_unlocked()
            if verify and self.intent_verifier is not None:
                self.intent_verifier.verify_and_consume(
                    intent, expected_customer_id=expected_customer_id
                )
            self._intents[intent.intent_id] = intent
            self.audit_ledger.append(
                "intent.registered",
                {
                    "intent_id": intent.intent_id,
                    "agent_id": intent.agent_id,
                    "customer_id": intent.customer_id,
                    "issuer": intent.issuer or None,
                    "key_id": intent.key_id or None,
                    "nonce": intent.nonce or None,
                    "signed": bool(intent.signature),
                },
            )
            self._persist_state_unlocked()

    def update_agent_policy(
        self,
        agent_id: str,
        *,
        allowed_actions: frozenset[str],
        max_action_amount: Decimal,
        daily_budget: Decimal,
        active: bool,
        operator: str,
        reason: str,
        now: datetime | None = None,
    ) -> AgentProfile:
        """Publish a new version of one agent's configurable policy envelope."""

        if not allowed_actions:
            raise ValueError("At least one permitted action is required.")
        if max_action_amount < 0 or daily_budget < 0:
            raise ValueError("Policy amounts cannot be negative.")

        with self._lock:
            self._refresh_state_unlocked()
            current = self._agents.get(agent_id)
            if current is None:
                raise KeyError(f"Unknown agent: {agent_id}")
            today = (now or datetime.now(timezone.utc)).date()
            exposure = self.budget_ledger.exposure(agent_id, today)
            if daily_budget < exposure.committed + exposure.reserved:
                raise ValueError(
                    "The daily budget cannot be lower than today's committed "
                    "and reserved exposure."
                )

            updated = replace(
                current,
                allowed_actions=allowed_actions,
                max_action_amount=max_action_amount,
                daily_budget=daily_budget,
                active=active,
            )
            self._agents[agent_id] = updated
            self._sync_agent_unlocked(updated)
            self._policy_revision, self.policy_version = (
                self._next_policy_revision_unlocked()
            )
            self.audit_ledger.append(
                "policy.updated",
                {
                    "agent_id": agent_id,
                    "operator": operator,
                    "reason": reason,
                    "policy_version": self.policy_version,
                    "previous": {
                        "allowed_actions": sorted(current.allowed_actions),
                        "max_action_amount": current.max_action_amount,
                        "daily_budget": current.daily_budget,
                        "active": current.active,
                    },
                    "current": {
                        "allowed_actions": sorted(updated.allowed_actions),
                        "max_action_amount": updated.max_action_amount,
                        "daily_budget": updated.daily_budget,
                        "active": updated.active,
                    },
                },
            )
            self._persist_state_unlocked()
            return updated

    def list_agent_states(
        self, *, now: datetime | None = None
    ) -> tuple[dict[str, Any], ...]:
        """Return operator-safe runtime and budget state for every agent."""

        snapshot_time = now or datetime.now(timezone.utc)
        with self._lock:
            self._refresh_state_unlocked()
            self._expire_reservations_unlocked(snapshot_time)
            states: list[dict[str, Any]] = []
            for agent in sorted(self._agents.values(), key=lambda item: item.agent_id):
                exposure = self.budget_ledger.exposure(
                    agent.agent_id, snapshot_time.date()
                )
                spent = exposure.committed
                reserved = exposure.reserved
                states.append(
                    {
                        "agent_id": agent.agent_id,
                        "name": agent.name,
                        "active": agent.active,
                        "revoked": agent.agent_id in self._revoked_agents,
                        "allowed_actions": sorted(agent.allowed_actions),
                        "max_action_amount": agent.max_action_amount,
                        "daily_budget": agent.daily_budget,
                        "spent_today": spent,
                        "reserved_today": reserved,
                        "remaining_budget": max(
                            agent.daily_budget - spent - reserved,
                            Decimal("0"),
                        ),
                    }
                )
            return tuple(states)

    def list_intents(
        self,
        *,
        customer_id: str | None = None,
        agent_id: str | None = None,
        now: datetime | None = None,
        include_expired: bool = False,
    ) -> tuple[IntentPassport, ...]:
        """Return registered intents, filtered and ordered deterministically.

        Callers acting on behalf of an authenticated customer should always pass
        ``customer_id`` so they only ever see that customer's authorizations.
        """

        moment = now or datetime.now(timezone.utc)
        with self._lock:
            self._refresh_state_unlocked()
            return tuple(
                sorted(
                    (
                        intent
                        for intent in self._intents.values()
                        if (customer_id is None or intent.customer_id == customer_id)
                        and (agent_id is None or intent.agent_id == agent_id)
                        and (include_expired or not intent.is_expired(moment))
                    ),
                    key=lambda intent: intent.intent_id,
                )
            )

    def list_approvals(self) -> tuple[HumanApproval, ...]:
        """Return newest human-review requests first."""

        with self._lock:
            self._refresh_state_unlocked()
            return tuple(
                sorted(
                    self._approvals.values(),
                    key=lambda approval: approval.created_at,
                    reverse=True,
                )
            )

    def revoke_agent(self, agent_id: str) -> None:
        with self._lock:
            self._refresh_state_unlocked()
            self._revoked_agents.add(agent_id)
            self._revocation_epochs[agent_id] = (
                self._next_revocation_epoch_unlocked(agent_id)
            )
            self.audit_ledger.append("agent.revoked", {"agent_id": agent_id})
            for reservation in self.budget_ledger.held(agent_id):
                self._release_if_held_unlocked(reservation, reason="agent_revoked")
            self._persist_state_unlocked()

    def restore_agent(self, agent_id: str) -> None:
        """Remove an agent's runtime revocation without changing its profile."""

        with self._lock:
            self._refresh_state_unlocked()
            if agent_id not in self._agents:
                raise KeyError(f"Unknown agent: {agent_id}")
            was_revoked = agent_id in self._revoked_agents
            self._revoked_agents.discard(agent_id)
            self.audit_ledger.append(
                "agent.restored",
                {"agent_id": agent_id, "was_revoked": was_revoked},
            )
            self._persist_state_unlocked()

    def stop_fleet(self, *, reason: str) -> None:
        """Halt the fleet. The durable stop happens before anything records it.

        Order matters here and is the whole point of this method's shape. The
        stop is made durable first, and only then written to the ledger, so an
        audit trail that says the fleet stopped cannot outlive a stop that
        never landed. Everything after the durable write is best-effort
        cleanup: it may fail, and the fleet stays stopped either way, which is
        the safe direction for a kill switch.
        """

        with self._lock:
            self._refresh_state_unlocked()
            # Durable first. If this raises, nothing has been claimed and
            # nothing has been recorded.
            epoch = self._next_fleet_epoch_unlocked()
            self._fleet_stopped = True
            self._fleet_epoch = epoch
            self.audit_ledger.append(
                "fleet.stopped",
                {"reason": reason, "fleet_epoch": epoch},
            )
            for reservation in self.budget_ledger.held():
                self._release_if_held_unlocked(reservation, reason="fleet_stopped")
            self._persist_state_unlocked()

    def resume_fleet(self) -> None:
        """Lift a fleet stop, unless a newer stop has landed since we looked.

        Resuming is a compare-and-set against the fleet epoch, which is the
        version number of the stopped state. If another replica stopped the
        fleet between this call reading state and writing it, the resume is
        refused rather than silently cancelling that stop.
        """

        with self._lock:
            self._refresh_state_unlocked()
            if not self._resume_fleet_unlocked(self._fleet_epoch):
                raise ValueError(
                    "The fleet was stopped again while this resume was in "
                    "flight. The newer stop stands; re-read the fleet status "
                    "and resume again if that is still what you want."
                )
            self._fleet_stopped = False
            self.audit_ledger.append(
                "fleet.resumed", {"fleet_epoch": self._fleet_epoch}
            )
            self._persist_state_unlocked()

    def evaluate(
        self,
        request: ActionRequest,
        *,
        now: datetime | None = None,
    ) -> DecisionRecord:
        with self._lock:
            self._refresh_state_unlocked()
            self._expire_reservations_unlocked(now or datetime.now(timezone.utc))
            return self._evaluate_unlocked(request, now=now)

    def _evaluate_unlocked(
        self,
        request: ActionRequest,
        *,
        now: datetime | None = None,
    ) -> DecisionRecord:
        evaluation_time = now or datetime.now(timezone.utc)
        if self.policy_evaluator is not None:
            return self._evaluate_rego_unlocked(request, evaluation_time)
        findings: list[PolicyFinding] = []
        agent = self._agents.get(request.agent_id)
        intent = self._intents.get(request.intent_id)

        self._check(
            findings,
            condition=not self._fleet_stopped,
            code="FLEET_STOPPED",
            failure="The fleet emergency stop is active.",
        )
        self._check(
            findings,
            condition=agent is not None,
            code="AGENT_UNKNOWN",
            failure="The requesting agent is not registered.",
        )

        if agent is not None:
            self._check(
                findings,
                condition=agent.active,
                code="AGENT_INACTIVE",
                failure="The requesting agent is inactive.",
            )
            self._check(
                findings,
                condition=agent.agent_id not in self._revoked_agents,
                code="AGENT_REVOKED",
                failure="The requesting agent has been revoked.",
            )
            self._check(
                findings,
                condition=request.action in agent.allowed_actions,
                code="ACTION_NOT_PERMITTED",
                failure="The agent is not permitted to perform this action.",
                context=FindingContext(
                    permitted=frozenset(agent.allowed_actions)
                ),
            )
            self._check(
                findings,
                condition=request.amount <= agent.max_action_amount,
                code="AGENT_ACTION_LIMIT",
                failure="The action exceeds the agent's per-action limit.",
                context=FindingContext(
                    limit=agent.max_action_amount, actual=request.amount
                ),
            )

        self._check(
            findings,
            condition=intent is not None,
            code="INTENT_UNKNOWN",
            failure="No authenticated customer intent matches this request.",
        )

        if intent is not None:
            self._check(
                findings,
                condition=intent.agent_id == request.agent_id,
                code="INTENT_AGENT_MISMATCH",
                failure="The intent was issued to a different agent.",
            )
            self._check(
                findings,
                condition=intent.action == request.action,
                code="INTENT_ACTION_MISMATCH",
                failure="The requested action is outside the customer's intent.",
            )
            self._check(
                findings,
                condition=not intent.is_expired(evaluation_time),
                code="INTENT_EXPIRED",
                failure="The customer's intent has expired.",
            )
            self._check(
                findings,
                condition=(
                    request.customer_id is None
                    or intent.customer_id == request.customer_id
                ),
                code="INTENT_CUSTOMER_MISMATCH",
                failure=(
                    "The intent belongs to a different customer than the one "
                    "this action is proposed for."
                ),
            )
            self._check(
                findings,
                condition=intent.currency == request.currency,
                code="INTENT_CURRENCY_MISMATCH",
                failure="The request currency differs from the authorized currency.",
            )
            self._check(
                findings,
                condition=request.amount <= intent.max_amount,
                code="INTENT_AMOUNT_EXCEEDED",
                failure="The amount exceeds the customer's authorized maximum.",
                context=FindingContext(
                    limit=intent.max_amount, actual=request.amount
                ),
            )
            self._check_required_attributes(findings, intent, request)

        remedy = self._check_claim(findings, request, agent, intent)

        spent_today = Decimal("0")
        if agent is not None:
            exposure = self.budget_ledger.exposure(
                request.agent_id, evaluation_time.date()
            )
            spent_today = exposure.committed + exposure.reserved
        remaining_budget = (
            max(agent.daily_budget - spent_today, Decimal("0"))
            if agent is not None
            else Decimal("0")
        )

        if agent is not None:
            self._check(
                findings,
                condition=request.amount <= remaining_budget,
                code="DAILY_BUDGET_EXCEEDED",
                failure="The action exceeds the agent's remaining daily budget.",
                context=FindingContext(
                    limit=remaining_budget, actual=request.amount
                ),
            )

        derived_risk, risk_signals = self._derive_risk(
            request,
            agent,
            intent,
            exposure=spent_today,
            evaluation_time=evaluation_time,
        )
        risk = RiskAssessment(
            declared=request.risk_score,
            derived=derived_risk,
            signals=risk_signals,
        )

        # The agent is the untrusted party, so its self-reported score may only
        # raise the effective risk, never lower it below what the gateway
        # derived. Escalating your own risk is not an attack; hiding is.
        if risk.declared < self.review_risk_threshold <= risk.derived:
            findings.append(
                PolicyFinding(
                    code="RISK_SCORE_UNDER_DECLARED",
                    message=(
                        f"The agent declared a risk score of {risk.declared}, "
                        f"but the gateway derived {risk.derived} from "
                        f"{', '.join(risk.signals)}. The derived score applies."
                    ),
                    blocking=False,
                )
            )

        blocking_findings = [item for item in findings if item.blocking]
        # Rego reviews on three grounds; this engine used to review on one, so
        # it was the more permissive of the two for a large payout or a flagged
        # merchant category -- the exact direction Decisions I forbids. The
        # other two grounds are mirrored here so the invariant actually holds
        # rather than being carried as an accepted divergence.
        review_reason = None
        if risk.effective >= self.review_risk_threshold:
            review_reason = (
                "its effective risk score of "
                f"{risk.effective} meets the configured threshold"
            )
        elif (
            self.large_payout_threshold is not None
            and request.amount >= self.large_payout_threshold
        ):
            review_reason = "the payout is large enough to need a person"
        elif (
            request.attributes.get("merchant_category")
            in self.review_merchant_categories
        ):
            review_reason = "the merchant category is flagged for review"

        if blocking_findings:
            decision = Decision.DENY
        elif review_reason is not None:
            decision = Decision.REVIEW
            findings.append(
                PolicyFinding(
                    code="HUMAN_APPROVAL_REQUIRED",
                    message=(
                        "The action requires human approval because "
                        f"{review_reason}."
                    ),
                    blocking=False,
                )
            )
        else:
            decision = Decision.ALLOW
            findings.append(
                PolicyFinding(
                    code="POLICY_SATISFIED",
                    message="The action satisfies all active runtime policies.",
                    blocking=False,
                )
            )

        record = DecisionRecord(
            request_id=request.request_id,
            decision=decision,
            findings=tuple(findings),
            remaining_daily_budget=remaining_budget,
            policy_version=self.policy_version,
            risk=risk,
            remedy=remedy,
        )
        self.audit_ledger.append(
            "policy.evaluated",
            {
                "request_id": request.request_id,
                "agent_id": request.agent_id,
                "decision": decision.value,
                "finding_codes": [item.code for item in findings],
                "policy_version": self.policy_version,
                # Named on every decision, not only the Rego ones. The two
                # evaluators are not equivalent, so "which one decided this"
                # is part of the record -- and the first field an investigator
                # would want if they ever disagreed in production.
                "policy_engine": "builtin",
                **_claim_audit_fields(request.claim),
                "remedy_kind": remedy.kind.value if remedy else None,
                "remedy_cap": str(remedy.cap) if remedy else None,
                "declared_risk": risk.declared,
                "derived_risk": risk.derived,
                "effective_risk": risk.effective,
                "risk_signals": list(risk.signals),
            },
        )
        return record

    def _evaluate_rego_unlocked(
        self, request: ActionRequest, evaluation_time: datetime
    ) -> DecisionRecord:
        """Build trusted state input while delegating declarative rules to Rego."""

        agent = self._agents.get(request.agent_id)
        intent = self._intents.get(request.intent_id)
        spent_today = Decimal("0")
        if agent is not None:
            exposure = self.budget_ledger.exposure(
                request.agent_id, evaluation_time.date()
            )
            spent_today = exposure.committed + exposure.reserved
        remaining_budget = (
            max(agent.daily_budget - spent_today, Decimal("0"))
            if agent is not None
            else Decimal("0")
        )
        derived_risk, risk_signals = self._derive_risk(
            request,
            agent,
            intent,
            exposure=spent_today,
            evaluation_time=evaluation_time,
        )
        risk = RiskAssessment(
            declared=request.risk_score,
            derived=derived_risk,
            signals=risk_signals,
        )
        policy_input = {
            "fleet_stopped": self._fleet_stopped,
            "request": {
                "request_id": request.request_id,
                "agent_id": request.agent_id,
                "action": request.action,
                "amount": float(request.amount),
                "currency": request.currency,
                "customer_id": request.customer_id,
                "attributes": request.attributes,
            },
            "agent": {
                "known": agent is not None,
                "active": bool(agent and agent.active),
                "revoked": request.agent_id in self._revoked_agents,
                "allowed_actions": sorted(agent.allowed_actions) if agent else [],
                "max_action_amount": float(agent.max_action_amount) if agent else 0,
                "remaining_daily_budget": float(remaining_budget),
            },
            "intent": {
                "known": intent is not None,
                "agent_id": intent.agent_id if intent else None,
                "action": intent.action if intent else None,
                "customer_id": intent.customer_id if intent else None,
                "currency": intent.currency if intent else None,
                "max_amount": float(intent.max_amount) if intent else 0,
                "expired": bool(intent and intent.is_expired(evaluation_time)),
                "required_attributes": intent.required_attributes if intent else {},
            },
            "risk": {
                "declared": risk.declared,
                "derived": risk.derived,
                "effective": risk.effective,
                "under_declared": (
                    risk.declared < self.review_risk_threshold <= risk.derived
                ),
            },
            # What the agent says the complaint is. Untrusted -- see RefundClaim
            # -- which is why the rules let a claim narrow the remedy and never
            # widen it past the ceilings above.
            "claim": {
                "known": request.claim is not None,
                "reason": request.claim.reason.value if request.claim else None,
                "order_value": (
                    float(request.claim.order_value) if request.claim else 0
                ),
                "days_since_delivery": (
                    request.claim.days_since_delivery if request.claim else 0
                ),
                "evidence": (
                    sorted(request.claim.evidence) if request.claim else []
                ),
            },
            "config": {
                "review_risk_threshold": self.review_risk_threshold,
                "large_payout_threshold": (
                    float(self.large_payout_threshold)
                    if self.large_payout_threshold is not None
                    else None
                ),
                "review_merchant_categories": sorted(
                    self.review_merchant_categories
                ),
                "shipping_refund_cap": float(self.shipping_refund_cap),
                "change_of_mind_days": self.change_of_mind_days,
            },
        }
        policy = self.policy_evaluator.evaluate(policy_input)
        # Durable installations may still have an older published policy that
        # treats a missing claim as optional. A source-file update does not
        # replace that policy. Enforce this context requirement at the execution
        # boundary as well, before creating a review entry or reserving funds.
        missing_claim = _required_claim_finding(request)
        if missing_claim is not None:
            policy = replace(
                policy,
                decision=Decision.DENY,
                findings=tuple(
                    finding for finding in policy.findings
                    if finding.code not in {
                        "CLAIM_REQUIRED", "POLICY_SATISFIED", "HUMAN_APPROVAL_REQUIRED",
                    }
                ) + (missing_claim,),
                remedy=None,
            )
        record = DecisionRecord(
            request_id=request.request_id,
            decision=policy.decision,
            findings=policy.findings,
            remaining_daily_budget=remaining_budget,
            policy_version=policy.policy_version,
            risk=risk,
            remedy=policy.remedy,
        )
        self.audit_ledger.append(
            "policy.evaluated",
            {
                "request_id": request.request_id,
                "agent_id": request.agent_id,
                "decision": policy.decision.value,
                "finding_codes": [item.code for item in policy.findings],
                "policy_version": policy.policy_version,
                "policy_engine": "opa_rego",
                **_claim_audit_fields(request.claim),
                "remedy_kind": (
                    policy.remedy.kind.value if policy.remedy else None
                ),
                "remedy_cap": str(policy.remedy.cap) if policy.remedy else None,
                "declared_risk": risk.declared,
                "derived_risk": risk.derived,
                "effective_risk": risk.effective,
                "risk_signals": list(risk.signals),
            },
        )
        return record

    def authorize_action(
        self,
        request: ActionRequest,
        *,
        now: datetime | None = None,
        lease_ttl: timedelta = timedelta(seconds=30),
    ) -> AuthorizationResult:
        """Atomically evaluate an action and reserve its budget when allowed."""

        evaluation_time = now or datetime.now(timezone.utc)
        if lease_ttl.total_seconds() <= 0:
            raise ValueError("The execution lease TTL must be positive.")
        with self._lock:
            self._refresh_state_unlocked()
            self._expire_reservations_unlocked(evaluation_time)
            existing = self._authorizations.get(request.request_id)
            if existing is not None:
                previous_request, previous_result = existing
                conflicts = self._conflicting_fields(previous_request, request)
                if conflicts:
                    # Record the attempt before refusing it. A rejected tamper
                    # that leaves no trace is invisible to an investigator.
                    self.audit_ledger.append(
                        "authorization.rejected",
                        {
                            "request_id": request.request_id,
                            "agent_id": request.agent_id,
                            "reason": "request_id_reuse_with_different_action_data",
                            "conflicting_fields": list(conflicts),
                        },
                    )
                    raise ValueError(
                        "The request ID was already used with different action data."
                    )
                if previous_result.reservation is not None:
                    current_reservation = self._reservation_snapshot_unlocked(
                        previous_result.reservation.reservation_id
                    )
                    if current_reservation is not None:
                        previous_result = replace(
                            previous_result,
                            reservation=current_reservation,
                        )
                    self._authorizations[request.request_id] = (
                        previous_request,
                        previous_result,
                    )
                self._persist_state_unlocked()
                return previous_result

            decision = self._evaluate_unlocked(request, now=evaluation_time)
            if (
                decision.decision is not Decision.DENY
                and len(self.budget_ledger.held(request.agent_id))
                >= self.max_outstanding_reservations
            ):
                decision = replace(
                    decision,
                    decision=Decision.DENY,
                    findings=decision.findings
                    + (
                        PolicyFinding(
                            code="OUTSTANDING_RESERVATION_LIMIT",
                            message=(
                                "The agent has reached its maximum number of "
                                "outstanding budget reservations."
                            ),
                            blocking=True,
                        ),
                    ),
                )
            if decision.decision is Decision.REVIEW:
                pending_count = sum(
                    approval.status is ApprovalStatus.PENDING
                    for approval in self._approvals.values()
                )
                if pending_count >= self.max_pending_approvals:
                    decision = replace(
                        decision,
                        decision=Decision.DENY,
                        findings=decision.findings
                        + (
                            PolicyFinding(
                                code="APPROVAL_QUEUE_FULL",
                                message=(
                                    "The approval queue is at capacity; the "
                                    "action failed closed."
                                ),
                                blocking=True,
                            ),
                        ),
                    )
                    result = AuthorizationResult(decision=decision)
                    self._authorizations[request.request_id] = (request, result)
                    self.audit_ledger.append(
                        "approval.queue.rejected",
                        {
                            "request_id": request.request_id,
                            "agent_id": request.agent_id,
                            "pending_count": pending_count,
                            "limit": self.max_pending_approvals,
                        },
                    )
                    self._persist_state_unlocked()
                    return result
                approval = HumanApproval(
                    request_id=request.request_id,
                    agent_id=request.agent_id,
                    action=request.action,
                    amount=request.amount,
                    currency=request.currency,
                    risk_score=(
                        decision.risk.effective
                        if decision.risk is not None
                        else request.risk_score
                    ),
                    created_at=evaluation_time,
                )
                self._approvals[request.request_id] = approval
                result = AuthorizationResult(decision=decision)
                self._authorizations[request.request_id] = (request, result)
                self.audit_ledger.append(
                    "approval.requested",
                    {
                        "request_id": request.request_id,
                        "agent_id": request.agent_id,
                        "action": request.action,
                        "amount": request.amount,
                        "currency": request.currency,
                        "risk_score": approval.risk_score,
                        "declared_risk": request.risk_score,
                    },
                )
                self._persist_state_unlocked()
                return result
            if decision.decision is Decision.DENY:
                result = AuthorizationResult(decision=decision)
                self._authorizations[request.request_id] = (request, result)
                self._persist_state_unlocked()
                return result

            result = self._issue_authorization_unlocked(
                request,
                decision,
                evaluation_time=evaluation_time,
                lease_ttl=lease_ttl,
            )
            self._persist_state_unlocked()
            return result

    def approve_action(
        self,
        request_id: str,
        *,
        reviewer: str,
        reason: str,
        now: datetime | None = None,
        lease_ttl: timedelta = timedelta(seconds=30),
    ) -> AuthorizationResult:
        """Approve a pending review and issue a fresh bounded execution lease."""

        if lease_ttl.total_seconds() <= 0:
            raise ValueError("The execution lease TTL must be positive.")
        resolution_time = now or datetime.now(timezone.utc)
        with self._lock:
            self._refresh_state_unlocked()
            self._expire_reservations_unlocked(resolution_time)
            approval = self._approvals.get(request_id)
            if approval is None:
                raise KeyError(f"Unknown approval request: {request_id}")
            if approval.status is ApprovalStatus.APPROVED:
                return self._authorizations[request_id][1]
            if approval.status is ApprovalStatus.REJECTED:
                raise ValueError("The approval request has already been rejected.")

            request, _ = self._authorizations[request_id]
            if request.submitted_by is not None and request.submitted_by == reviewer:
                raise ValueError("A reviewer cannot approve their own request.")
            current_decision = self._evaluate_unlocked(
                request,
                now=resolution_time,
            )
            if current_decision.decision is Decision.DENY:
                raise ValueError(
                    "The action no longer satisfies runtime policy: "
                    f"{current_decision.explanation}"
                )

            approved_decision = replace(
                current_decision,
                decision=Decision.ALLOW,
                findings=tuple(
                    finding
                    for finding in current_decision.findings
                    if finding.code != "HUMAN_APPROVAL_REQUIRED"
                )
                + (
                    PolicyFinding(
                        code="HUMAN_APPROVAL_GRANTED",
                        message=f"Operator {reviewer} approved the high-risk action.",
                        blocking=False,
                    ),
                ),
            )
            resolved = replace(
                approval,
                status=ApprovalStatus.APPROVED,
                reviewer=reviewer,
                reason=reason,
                resolved_at=resolution_time,
            )
            result = self._issue_authorization_unlocked(
                request,
                approved_decision,
                evaluation_time=resolution_time,
                lease_ttl=lease_ttl,
                # The REVIEW record for this request_id is already ours; this
                # replaces it rather than claiming it. Ownership of the
                # resolution is settled by the approval transition below.
                claim=False,
            )
            # The status read at the top of this method may be stale by now.
            # Only the caller that moves the row out of PENDING keeps what it
            # just issued.
            if not self._claim_approval_unlocked(resolved, request, result):
                return self._yield_resolved_approval_unlocked(
                    request_id, request, result, now=resolution_time
                )
            self._approvals[request_id] = resolved
            self.audit_ledger.append(
                "approval.approved",
                {
                    "request_id": request_id,
                    "agent_id": request.agent_id,
                    "reviewer": reviewer,
                    "reason": reason,
                },
            )
            self._persist_state_unlocked()
            return result

    def reject_action(
        self,
        request_id: str,
        *,
        reviewer: str,
        reason: str,
        now: datetime | None = None,
    ) -> HumanApproval:
        """Reject a pending review and replace its decision with a final denial."""

        resolution_time = now or datetime.now(timezone.utc)
        with self._lock:
            self._refresh_state_unlocked()
            approval = self._approvals.get(request_id)
            if approval is None:
                raise KeyError(f"Unknown approval request: {request_id}")
            if approval.status is ApprovalStatus.REJECTED:
                return approval
            if approval.status is ApprovalStatus.APPROVED:
                raise ValueError("The approval request has already been approved.")

            request, previous_result = self._authorizations[request_id]
            if request.submitted_by is not None and request.submitted_by == reviewer:
                raise ValueError("A reviewer cannot resolve their own request.")
            rejected_decision = replace(
                previous_result.decision,
                decision=Decision.DENY,
                findings=tuple(
                    finding
                    for finding in previous_result.decision.findings
                    if finding.code != "HUMAN_APPROVAL_REQUIRED"
                )
                + (
                    PolicyFinding(
                        code="HUMAN_APPROVAL_REJECTED",
                        message=f"Operator {reviewer} rejected the high-risk action.",
                        blocking=True,
                    ),
                ),
            )
            rejected_result = AuthorizationResult(decision=rejected_decision)
            rejected = replace(
                approval,
                status=ApprovalStatus.REJECTED,
                reviewer=reviewer,
                reason=reason,
                resolved_at=resolution_time,
            )
            # Same transition guard as approve_action, so a concurrent approve
            # and reject of one request_id cannot both succeed and leave a
            # rejected request holding a live lease.
            if not self._claim_approval_unlocked(rejected, request, rejected_result):
                return self._reread_resolved_approval_unlocked(request_id)
            self._authorizations[request_id] = (request, rejected_result)
            self._approvals[request_id] = rejected
            self.audit_ledger.append(
                "approval.rejected",
                {
                    "request_id": request_id,
                    "agent_id": request.agent_id,
                    "reviewer": reviewer,
                    "reason": reason,
                },
            )
            self._persist_state_unlocked()
            return rejected

    def _issue_authorization_unlocked(
        self,
        request: ActionRequest,
        decision: DecisionRecord,
        *,
        evaluation_time: datetime,
        lease_ttl: timedelta,
        claim: bool = True,
    ) -> AuthorizationResult:
        """Reserve budget and issue a lease while the engine lock is held.

        ``claim`` asks for exclusive ownership of the request_id before the
        reservation is kept. Pass ``False`` only when the caller already owns
        the record and is replacing it, as :meth:`approve_action` does.
        """

        expires_at = evaluation_time + lease_ttl
        budget_date = evaluation_time.date()
        reservation = BudgetReservation(
            reservation_id=f"res_{uuid4().hex}",
            request_id=request.request_id,
            agent_id=request.agent_id,
            amount=request.amount,
            currency=request.currency,
            budget_date=budget_date,
            expires_at=expires_at,
        )
        # The ledger is the authority on the cap. Evaluation already checked
        # headroom, but between that read and this write another replica may
        # have taken it, so a refusal here is expected rather than exceptional.
        try:
            self.budget_ledger.reserve(
                reservation.reservation_id,
                request_id=request.request_id,
                agent_id=request.agent_id,
                amount=request.amount,
                currency=request.currency,
                budget_date=budget_date,
                expires_at=expires_at,
            )
        except BudgetExceeded:
            return self._deny_for_budget_unlocked(request, decision)
        lease = AuthorizationLease(
            lease_id=f"lease_{uuid4().hex}",
            request_id=request.request_id,
            agent_id=request.agent_id,
            reservation_id=reservation.reservation_id,
            fleet_epoch=self._fleet_epoch,
            issued_at=evaluation_time,
            expires_at=expires_at,
            action=request.action,
            amount=request.amount,
            currency=request.currency,
            context_hash=(
                refund_execution_context_hash(
                    request.claim.order_reference if request.claim else None
                )
                if request.action in CLAIM_REQUIRED_ACTIONS
                else ""
            ),
        )
        if self.lease_signer is not None:
            lease = self.lease_signer.sign(lease)
        decision = replace(
            decision,
            remaining_daily_budget=max(
                decision.remaining_daily_budget - request.amount,
                Decimal("0"),
            ),
        )
        result = AuthorizationResult(
            decision=decision,
            reservation=reservation,
            lease=lease,
        )
        # The idempotency check at the top of authorize_action read state that
        # another replica may have written since. Claiming the request_id is
        # the only indivisible point in this flow, so it decides who keeps the
        # reservation.
        if claim and not self._claim_authorization_unlocked(request, result):
            return self._yield_duplicate_unlocked(
                request, reservation, now=evaluation_time
            )

        self._authorization_counts[(request.agent_id, budget_date)] = (
            self._increment_authorization_count_unlocked(
                request.agent_id, budget_date
            )
        )
        self._leases[lease.lease_id] = lease
        self._authorizations[request.request_id] = (request, result)
        self.audit_ledger.append(
            "budget.reserved",
            {
                "reservation_id": reservation.reservation_id,
                "request_id": request.request_id,
                "agent_id": request.agent_id,
                "amount": request.amount,
                "currency": request.currency,
                "expires_at": expires_at,
                "fleet_epoch": self._fleet_epoch,
            },
        )
        return result

    # ------------------------------------------------------------------
    # Counters and epochs
    #
    # Each of these was a read-modify-write in Python whose result save()
    # merged, so concurrent replicas lost increments. The repository now
    # advances each value in one database statement and returns the
    # authoritative result. Without a repository there is a single process by
    # construction, and the engine lock is already sufficient.
    # ------------------------------------------------------------------

    POLICY_VERSION_PREFIX = "2026.07.r"

    def _increment_authorization_count_unlocked(
        self, agent_id: str, day: date
    ) -> int:
        if self.state_repository is None:
            self._authorization_counts[(agent_id, day)] += 1
            return self._authorization_counts[(agent_id, day)]
        return self.state_repository.increment_authorization_count(agent_id, day)

    def _next_fleet_epoch_unlocked(self) -> int:
        if self.state_repository is None:
            return self._fleet_epoch + 1
        return self.state_repository.next_fleet_epoch(
            policy_version=self.policy_version
        )

    def _resume_fleet_unlocked(self, expected_epoch: int) -> bool:
        if self.state_repository is None:
            return True
        return self.state_repository.resume_fleet(expected_epoch=expected_epoch)

    def _next_revocation_epoch_unlocked(self, agent_id: str) -> int:
        if self.state_repository is None:
            return self._revocation_epochs.get(agent_id, 0) + 1
        return self.state_repository.next_revocation_epoch(agent_id)

    def _next_policy_revision_unlocked(self) -> tuple[int, str]:
        if self.state_repository is None:
            revision = self._policy_revision + 1
            return revision, f"{self.POLICY_VERSION_PREFIX}{revision}"
        return self.state_repository.next_policy_revision(
            version_prefix=self.POLICY_VERSION_PREFIX
        )

    def _release_if_held_unlocked(
        self, reservation: BudgetReservation | LedgerReservation, *, reason: str
    ) -> bool:
        """Release a hold, tolerating a replica that got there first.

        A fleet stop and a revocation both sweep every hold they can see. Two
        replicas sweeping at once will each try to release the same
        reservations, and the loser must not abort the sweep: an exception here
        propagates before the stop is persisted, which would leave the audit
        trail saying the fleet stopped while the database still says it is
        running.
        """

        try:
            self._release_reservation_unlocked(reservation, reason=reason)
        except (ValueError, KeyError):
            # Already committed, released or expired by another replica. The
            # hold is off the books either way, which is all the sweep wanted,
            # and whoever resolved it recorded its own audit event.
            return False
        return True

    def _claim_approval_unlocked(
        self,
        approval: HumanApproval,
        request: ActionRequest,
        result: AuthorizationResult,
    ) -> bool:
        """Whether this replica performed the pending-to-resolved transition."""

        if self.state_repository is None:
            # No shared store, so a single process by construction. The status
            # was checked under the engine lock and cannot have moved since.
            return True
        return self.state_repository.claim_approval_transition(
            approval.request_id, approval, request, result
        )

    def _reread_resolved_approval_unlocked(self, request_id: str) -> HumanApproval:
        """Return the approval as the caller that won the transition left it.

        Applies the same status rules as the top of the resolution methods, so
        losing a race reads exactly like arriving after the winner had already
        finished.
        """

        self._refresh_state_unlocked()
        resolved = self._approvals.get(request_id)
        if resolved is None:
            raise ValueError(
                "The approval was resolved concurrently and could not be read "
                "back."
            )
        if resolved.status is ApprovalStatus.APPROVED:
            raise ValueError("The approval request has already been approved.")
        return resolved

    def _yield_resolved_approval_unlocked(
        self,
        request_id: str,
        request: ActionRequest,
        result: AuthorizationResult,
        *,
        now: datetime,
    ) -> AuthorizationResult:
        """Give back what this replica issued and return the winner's outcome.

        Nothing this replica did was persisted -- the reservation is the only
        durable trace -- so releasing it and reloading state discards the lease,
        the counter increment and the authorization record in one step.
        """

        if result.reservation is not None:
            self.budget_ledger.release(
                result.reservation.reservation_id,
                now=now,
                reason="duplicate_approval",
            )
        self._refresh_state_unlocked()
        resolved = self._approvals.get(request_id)
        if resolved is not None and resolved.status is ApprovalStatus.REJECTED:
            raise ValueError("The approval request has already been rejected.")
        winner = self._authorizations.get(request_id)
        if winner is None:
            raise ValueError(
                "The approval was resolved concurrently and its authorization "
                "could not be read back."
            )
        self.audit_ledger.append(
            "approval.duplicate_released",
            {
                "request_id": request_id,
                "agent_id": request.agent_id,
                "released_reservation_id": (
                    result.reservation.reservation_id
                    if result.reservation is not None
                    else None
                ),
                "winning_reviewer": resolved.reviewer if resolved else None,
            },
        )
        return winner[1]

    def _claim_authorization_unlocked(
        self, request: ActionRequest, result: AuthorizationResult
    ) -> bool:
        """Whether this replica won exclusive ownership of the request_id."""

        if self.state_repository is None:
            # No shared store, so a single process by construction and the
            # engine lock is already the whole guard.
            return request.request_id not in self._authorizations
        return self.state_repository.claim_authorization(
            request.request_id, request, result
        )

    def _yield_duplicate_unlocked(
        self,
        request: ActionRequest,
        reservation: BudgetReservation,
        *,
        now: datetime,
    ) -> AuthorizationResult:
        """Give back a reservation that lost the race, and return the winner's.

        Losing means another replica authorized this exact request_id while we
        were evaluating it. Ours is the duplicate: the funds go back, and the
        caller receives the authorization that won, so a retried request_id
        resolves to one reservation and one lease no matter how many replicas
        answered it.
        """

        self.budget_ledger.release(
            reservation.reservation_id,
            now=now,
            reason="duplicate_authorization",
        )
        winner = (
            self.state_repository.get_authorization(request.request_id)
            if self.state_repository is not None
            else self._authorizations.get(request.request_id)
        )
        if winner is None:
            # The winner's row vanished between losing the claim and reading
            # it. Refusing is the only safe answer: we released our hold, so
            # returning any result here would hand out an unfunded lease.
            raise ValueError(
                "The request was authorized concurrently and its record could "
                "not be read back."
            )
        self._authorizations[request.request_id] = winner
        self.audit_ledger.append(
            "authorization.duplicate_released",
            {
                "request_id": request.request_id,
                "agent_id": request.agent_id,
                "released_reservation_id": reservation.reservation_id,
                "winning_reservation_id": (
                    winner[1].reservation.reservation_id
                    if winner[1].reservation is not None
                    else None
                ),
            },
        )
        return winner[1]

    @staticmethod
    def _conflicting_fields(
        previous: ActionRequest, current: ActionRequest
    ) -> tuple[str, ...]:
        """Name the action fields that differ, ignoring client/server timestamps.

        Only the field names are returned. The submitted values are attacker
        controlled and are deliberately not copied into the audit payload.
        """

        return tuple(
            field
            for field in (
                "request_id",
                "agent_id",
                "action",
                "amount",
                "currency",
                "intent_id",
                "risk_score",
                "attributes",
                "customer_id",
                "submitted_by",
            )
            if getattr(previous, field) != getattr(current, field)
        )

    @classmethod
    def _same_idempotent_request(
        cls, previous: ActionRequest, current: ActionRequest
    ) -> bool:
        """Compare action semantics while ignoring client/server timestamp drift."""

        return not cls._conflicting_fields(previous, current)

    def commit_reservation(
        self,
        reservation_id: str,
        *,
        lease_id: str,
        now: datetime | None = None,
    ) -> BudgetReservation:
        """Consume a held reservation after the protected action succeeds."""

        commit_time = now or datetime.now(timezone.utc)
        with self._lock:
            self._refresh_state_unlocked()
            self._expire_reservations_unlocked(commit_time)
            reservation = self._require_reservation_unlocked(reservation_id)
            lease = self._leases.get(lease_id)
            if lease is None or lease.reservation_id != reservation_id:
                raise ValueError("The execution lease is invalid for this reservation.")
            if lease.is_expired(commit_time):
                raise ValueError("The execution lease has expired.")
            if lease.fleet_epoch != self._fleet_epoch or self._fleet_stopped:
                raise ValueError("The execution lease was invalidated by a fleet stop.")
            if reservation.agent_id in self._revoked_agents:
                raise ValueError("The execution lease belongs to a revoked agent.")
            if reservation.status is not ReservationStatus.HELD:
                raise ValueError(
                    f"Reservation is {reservation.status.value}, not held."
                )

            self.budget_ledger.commit(reservation_id, now=commit_time)
            committed = replace(
                reservation,
                status=ReservationStatus.COMMITTED,
            )
            self.audit_ledger.append(
                "budget.committed",
                {
                    "reservation_id": reservation_id,
                    "request_id": reservation.request_id,
                    "agent_id": reservation.agent_id,
                    "amount": reservation.amount,
                    "currency": reservation.currency,
                },
            )
            return committed

    def release_reservation(
        self,
        reservation_id: str,
        *,
        reason: str,
        now: datetime | None = None,
    ) -> BudgetReservation:
        """Release a held reservation after failure or cancellation."""

        with self._lock:
            self._refresh_state_unlocked()
            self._expire_reservations_unlocked(now or datetime.now(timezone.utc))
            reservation = self._require_reservation_unlocked(reservation_id)
            if reservation.status is not ReservationStatus.HELD:
                raise ValueError(
                    f"Reservation is {reservation.status.value}, not held."
                )
            return self._release_reservation_unlocked(reservation, reason=reason)

    def get_reservation(self, reservation_id: str) -> BudgetReservation | None:
        with self._lock:
            self._refresh_state_unlocked()
            self._expire_reservations_unlocked(datetime.now(timezone.utc))
            return self._reservation_snapshot_unlocked(reservation_id)

    def _sync_agent_unlocked(self, agent: AgentProfile) -> None:
        """Mirror the policy envelope into the ledger, which enforces the cap."""

        self.budget_ledger.register_agent(
            agent.agent_id,
            name=agent.name,
            daily_budget=agent.daily_budget,
            max_action_amount=agent.max_action_amount,
            active=agent.active,
        )

    @staticmethod
    def _to_budget_reservation(record: LedgerReservation) -> BudgetReservation:
        return BudgetReservation(
            reservation_id=record.reservation_id,
            request_id=record.request_id,
            agent_id=record.agent_id,
            amount=record.amount,
            currency=record.currency,
            budget_date=record.budget_date,
            expires_at=record.expires_at,
            status=ReservationStatus(record.status),
        )

    def _reservation_snapshot_unlocked(
        self, reservation_id: str
    ) -> BudgetReservation | None:
        record = self.budget_ledger.get(reservation_id)
        return None if record is None else self._to_budget_reservation(record)

    def _deny_for_budget_unlocked(
        self, request: ActionRequest, decision: DecisionRecord
    ) -> AuthorizationResult:
        """Turn a lost race for headroom into an ordinary budget denial."""

        denied = replace(
            decision,
            decision=Decision.DENY,
            remaining_daily_budget=Decimal("0"),
            findings=decision.findings
            + (
                PolicyFinding(
                    code="DAILY_BUDGET_EXCEEDED",
                    message=(
                        "The action exceeds the agent's remaining daily budget."
                    ),
                    blocking=True,
                    # A lost race for headroom: another replica took the
                    # remainder, so the headroom this request faced really is
                    # zero. Reporting the pre-race figure would be a number the
                    # request never had.
                    context=FindingContext(
                        limit=Decimal("0"), actual=request.amount
                    ),
                ),
            ),
        )
        result = AuthorizationResult(decision=denied)
        self._authorizations[request.request_id] = (request, result)
        self.audit_ledger.append(
            "budget.reservation_refused",
            {
                "request_id": request.request_id,
                "agent_id": request.agent_id,
                "amount": request.amount,
                "currency": request.currency,
                "reason": "daily_budget_exceeded",
            },
        )
        return result

    def _require_reservation_unlocked(
        self, reservation_id: str
    ) -> BudgetReservation:
        reservation = self._reservation_snapshot_unlocked(reservation_id)
        if reservation is None:
            raise KeyError(f"Unknown reservation: {reservation_id}")
        return reservation

    def _expire_reservations_unlocked(self, now: datetime) -> None:
        for record in self.budget_ledger.expire_due(now=now):
            self._audit_release_unlocked(
                self._to_budget_reservation(record), reason="lease_expired"
            )

    def _release_reservation_unlocked(
        self,
        reservation: BudgetReservation | LedgerReservation,
        *,
        reason: str,
    ) -> BudgetReservation:
        if isinstance(reservation, LedgerReservation):
            reservation = self._to_budget_reservation(reservation)
        self.budget_ledger.release(
            reservation.reservation_id,
            now=datetime.now(timezone.utc),
            reason=reason,
        )
        released = replace(reservation, status=ReservationStatus.RELEASED)
        return self._audit_release_unlocked(released, reason=reason)

    def _audit_release_unlocked(
        self, released: BudgetReservation, *, reason: str
    ) -> BudgetReservation:
        """Record a hold coming off the books. The ledger has already moved it."""

        self.audit_ledger.append(
            "budget.released",
            {
                "reservation_id": released.reservation_id,
                "request_id": released.request_id,
                "agent_id": released.agent_id,
                "amount": released.amount,
                "currency": released.currency,
                "status": released.status.value,
                "reason": reason,
            },
        )
        return released

    def record_execution(
        self,
        request: ActionRequest,
        decision: DecisionRecord,
        *,
        executed_at: datetime | None = None,
    ) -> None:
        """Record spend for an already-executed action, re-checking the cap.

        A :class:`DecisionRecord` only observes the budget; it does not hold it.
        By the time an action is recorded the headroom the decision saw may be
        gone, so the cap is re-checked here against live committed and reserved
        exposure. Callers that need the funds held across the gap should use
        :meth:`authorize_action` and :meth:`commit_reservation` instead.
        """

        with self._lock:
            self._refresh_state_unlocked()
            if decision.decision is not Decision.ALLOW:
                raise ValueError("Only allowed actions can be recorded as executed.")
            if decision.request_id != request.request_id:
                raise ValueError("The decision belongs to a different request.")
            timestamp = executed_at or datetime.now(timezone.utc)
            self._expire_reservations_unlocked(timestamp)
            agent = self._agents.get(request.agent_id)
            if agent is None:
                raise KeyError(f"Unknown agent: {request.agent_id}")

            # Hold then immediately consume, so the cap is checked and the
            # spend written in one indivisible pair rather than a bare
            # increment. The hold never outlives this block.
            reservation_id = f"res_{uuid4().hex}"
            try:
                self.budget_ledger.reserve(
                    reservation_id,
                    request_id=request.request_id,
                    agent_id=request.agent_id,
                    amount=request.amount,
                    currency=request.currency,
                    budget_date=timestamp.date(),
                    expires_at=timestamp + timedelta(minutes=1),
                )
            except BudgetExceeded:
                self.audit_ledger.append(
                    "action.execution_rejected",
                    {
                        "request_id": request.request_id,
                        "agent_id": request.agent_id,
                        "amount": request.amount,
                        "currency": request.currency,
                        "reason": "daily_budget_exceeded",
                    },
                )
                raise ValueError(
                    "The action exceeds the agent's remaining daily budget."
                ) from None
            self.budget_ledger.commit(reservation_id, now=timestamp)
            self.audit_ledger.append(
                "action.executed",
                {
                    "request_id": request.request_id,
                    "agent_id": request.agent_id,
                    "amount": request.amount,
                    "currency": request.currency,
                },
            )

    def _derive_risk(
        self,
        request: ActionRequest,
        agent: AgentProfile | None,
        intent: IntentPassport | None,
        *,
        exposure: Decimal,
        evaluation_time: datetime,
    ) -> tuple[int, tuple[str, ...]]:
        """Score an action from state the requesting agent cannot forge.

        Every input here comes from the operator-registered agent profile, the
        separately registered customer intent, or the engine's own spend and
        authorization history. Nothing is taken from the agent's self-reported
        risk. Weights are deliberately calibrated so that no single dimension at
        100% reaches ``review_risk_threshold`` on its own: sitting at the top of
        a limit the operator granted is not by itself suspicious, but doing so
        repeatedly, or while deviating from the authorized envelope, is.
        """

        score = 0
        signals: list[str] = []

        def add(points: int, signal: str) -> None:
            nonlocal score
            if points > 0:
                score += points
                signals.append(signal)

        if intent is not None and intent.max_amount > 0:
            ratio = min(request.amount / intent.max_amount, Decimal("1"))
            add(
                int(ratio * self.RISK_WEIGHT_INTENT_UTILIZATION),
                f"intent_utilization={ratio:.2f}",
            )

        if agent is not None and agent.daily_budget > 0:
            ratio = min(
                (exposure + request.amount) / agent.daily_budget, Decimal("1")
            )
            add(
                int(ratio * self.RISK_WEIGHT_BUDGET_EXPOSURE),
                f"budget_exposure={ratio:.2f}",
            )

        prior = self._authorization_counts[
            (request.agent_id, evaluation_time.date())
        ]
        add(
            min(
                prior * self.RISK_POINTS_PER_PRIOR_AUTHORIZATION,
                self.RISK_WEIGHT_VELOCITY,
            ),
            f"prior_authorizations_today={prior}",
        )

        # A non-refundable commitment the customer never asked to be refundable
        # is a real exposure. If the intent required refundable=True, a false
        # value is already a blocking mismatch and is not double counted here.
        constrained = intent.required_attributes if intent is not None else {}
        if request.attributes.get("refundable") is False and (
            "refundable" not in constrained
        ):
            add(self.RISK_WEIGHT_NON_REFUNDABLE, "non_refundable")

        unconstrained = sorted(
            key for key in request.attributes if key not in constrained
        )
        if unconstrained:
            add(
                min(
                    len(unconstrained) * self.RISK_POINTS_PER_UNCONSTRAINED_ATTRIBUTE,
                    self.RISK_WEIGHT_UNCONSTRAINED_ATTRIBUTES,
                ),
                f"unconstrained_attributes={','.join(unconstrained)}",
            )

        return min(score, 100), tuple(signals)

    @staticmethod
    def _check(
        findings: list[PolicyFinding],
        *,
        condition: bool,
        code: str,
        failure: str,
        context: FindingContext | None = None,
    ) -> None:
        if not condition:
            findings.append(
                PolicyFinding(
                    code=code, message=failure, blocking=True, context=context
                )
            )

    def _check_claim(
        self,
        findings: list[PolicyFinding],
        request: ActionRequest,
        agent: AgentProfile | None,
        intent: IntentPassport | None,
    ) -> Remedy | None:
        """Bound the remedy a claim may buy. Mirrors the Rego claim rules.

        The narrowing rule lives here: the cap is min'd with the agent's
        per-action limit and the customer's authorised maximum, so a claim can
        only ever choose a *better-shaped* settlement inside authority that
        already existed. It can never enlarge it. That is what makes it safe
        to take the claim from the agent, which is the only place it can come
        from today.
        """

        if request.claim is None:
            missing_claim = _required_claim_finding(request)
            if missing_claim is not None:
                findings.append(missing_claim)
            return None

        permitted = _policy_remedy(
            request.claim,
            shipping_refund_cap=self.shipping_refund_cap,
            change_of_mind_days=self.change_of_mind_days,
        )
        if permitted is None:
            self._check(
                findings,
                condition=False,
                code="CLAIM_NOT_RECOGNISED",
                failure=(
                    "No remedy rule matches this claim, so nothing about it "
                    "has been authorised."
                ),
            )
            return None

        ceilings = [permitted.cap]
        if agent is not None:
            ceilings.append(agent.max_action_amount)
        if intent is not None:
            ceilings.append(intent.max_amount)
        remedy = Remedy(kind=permitted.kind, cap=min(ceilings))

        proposed = _REMEDY_FOR_ACTION.get(request.action, RemedyKind.NONE)
        matched = proposed is remedy.kind
        self._check(
            findings,
            condition=matched,
            code="REMEDY_NOT_PERMITTED",
            failure=(
                f"A '{request.claim.reason.value}' claim is not settled with "
                f"{proposed.value} under this policy; the permitted remedy is "
                f"{remedy.kind.value}."
            ),
        )
        if matched:
            self._check(
                findings,
                condition=request.amount <= remedy.cap,
                code="REMEDY_CAP_EXCEEDED",
                failure=(
                    f"The amount exceeds what a "
                    f"'{request.claim.reason.value}' claim permits."
                ),
                context=FindingContext(limit=remedy.cap, actual=request.amount),
            )
        return remedy

    @staticmethod
    def _check_required_attributes(
        findings: list[PolicyFinding],
        intent: IntentPassport,
        request: ActionRequest,
    ) -> None:
        for key, expected in intent.required_attributes.items():
            actual: Any = request.attributes.get(key)
            if actual != expected:
                findings.append(
                    PolicyFinding(
                        code="INTENT_ATTRIBUTE_MISMATCH",
                        message=(
                            f"The request violates the authorized '{key}' "
                            f"constraint: expected {expected!r}, received {actual!r}."
                        ),
                        blocking=True,
                    )
                )
