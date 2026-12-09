"""FastAPI enforcement gateway for IntentGuard."""

from __future__ import annotations

import base64
from binascii import Error as BinasciiError
import hashlib
import json
import os
import re
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from threading import Lock
from time import perf_counter
from typing import Any, Callable
from uuid import uuid4

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response, status
from fastapi.encoders import jsonable_encoder
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, Field

from .agent import GovernedAgent, build_planner
from .claims import ClaimPayload, EvidenceArtifactPayload
from .abuse import (
    AbuseLimits,
    RateLimiter,
    RateLimiterUnavailable,
    RedisSlidingWindowRateLimiter,
    RequestBodyLimitMiddleware,
    SlidingWindowRateLimiter,
)
from .auth import (
    AuthenticationError,
    AuthorizationError,
    JwksAuthenticator,
    Principal,
)
from .benchmark import api_probe_request, create_api_probe_engine, run_benchmark
from .audit import AuditRetentionPolicy, PostgresAuditLedger
from .budget import PostgresBudgetLedger
from .config import load_env_file
from .catalogue import (
    CATALOGUE,
    CatalogueQueryAssistant,
    ShoppingConstraints,
    search_catalogue,
)
from .shop_orders import ShopOrderRepository
from .intent import (
    InMemoryIntentKeyRegistry,
    InMemoryNonceStore,
    IntentReplayError,
    IntentSigningKey,
    IntentVerificationError,
    IntentVerifier,
    PostgresIntentKeyRegistry,
    PostgresNonceStore,
    validate_public_key,
)
from .execution_lease import (
    ExecutionLeaseVerifier,
    ExecutionLeaseSigner,
    InMemoryLeaseKeyRegistry,
    PostgresLeaseKeyRegistry,
    decode_lease_private_key,
)
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from .evidence import (
    EvidenceValidationError,
    InMemoryEvidenceStore,
    may_read as may_read_evidence,
)
from .models import (
    ActionRequest,
    AgentProfile,
    ClaimReason,
    EvidenceArtifact,
    EvidenceKind,
    IntentPassport,
    RefundClaim,
)
from .observability import install_observability, observation_fields, operation_span
from .policy_engine import PolicyEngine
from .persistence import PostgresStateRepository
from .policy import (
    InMemoryPolicyRepository,
    OpaCliPolicyEvaluator,
    PolicyEvaluationError,
    PolicyService,
    PostgresPolicyRepository,
    find_opa_executable,
    initial_policy,
)
from .shop_connector import ProtectedSimulatedCheckout
from .tenancy import (
    DEFAULT_ORG_ID,
    ApiKeyError,
    PostgresTenancyStore,
    TenancyStore,
    looks_like_api_key,
)


DEFAULT_CORS_ORIGINS = (
    "http://localhost:3000",
    "http://127.0.0.1:3000",
    "http://localhost:3001",
    "http://127.0.0.1:3001",
    "http://localhost:5173",
    "http://127.0.0.1:5173",
)


def configured_cors_origins() -> tuple[str, ...]:
    """Read a comma-separated origin allowlist, falling back to local UIs."""

    configured = os.getenv("INTENTGUARD_CORS_ORIGINS")
    if configured is None:
        return DEFAULT_CORS_ORIGINS
    return tuple(origin.strip() for origin in configured.split(",") if origin.strip())


POLICY_ENGINE_MODES = ("auto", "opa", "builtin")


class PolicyEngineMisconfigured(RuntimeError):
    """The requested policy engine cannot be provided as asked."""


def resolve_policy_engine(
    opa_executable: str | None, *, database_url: str | None
) -> str | None:
    """Decide which evaluator to run, and refuse to downgrade by accident.

    The built-in evaluator is not equivalent to Rego and is not meant to be:
    once policies are customer-editable Rego, no Python reimplementation can
    be. What it must never be is *more permissive*, and until this function
    existed the choice between them was made by a path lookup. A missing
    binary silently swapped the strict evaluator for the loose one, in the
    environment least likely to notice.

    ``INTENTGUARD_POLICY_ENGINE``:

    * ``opa`` -- require Rego. Refuse to start without it.
    * ``builtin`` -- run the built-in evaluator, deliberately.
    * ``auto`` (default) -- prefer Rego; fall back only where a fallback is
      obviously safe. A configured database means this is not a scratch demo,
      so ``auto`` refuses rather than downgrading. Say ``builtin`` to accept.
    """

    setting = os.getenv("INTENTGUARD_POLICY_ENGINE", "auto").strip().lower()
    if setting not in POLICY_ENGINE_MODES:
        raise PolicyEngineMisconfigured(
            f"INTENTGUARD_POLICY_ENGINE={setting!r} is not one of "
            f"{', '.join(POLICY_ENGINE_MODES)}."
        )
    if setting == "builtin":
        return None
    if setting == "opa":
        if not opa_executable:
            raise PolicyEngineMisconfigured(
                "INTENTGUARD_POLICY_ENGINE=opa, but no OPA binary was found. "
                "Install it with scripts/install-opa.sh, put it on PATH, or "
                "point INTENTGUARD_OPA_EXECUTABLE at it."
            )
        return opa_executable
    if opa_executable:
        return opa_executable
    if database_url:
        raise PolicyEngineMisconfigured(
            "No OPA binary was found, but INTENTGUARD_DATABASE_URL is set, so "
            "this looks like a deployment rather than a demo. The built-in "
            "evaluator is not equivalent to the Rego policy and must not be "
            "substituted silently. Install OPA, or set "
            "INTENTGUARD_POLICY_ENGINE=builtin to accept it deliberately."
        )
    return None


def configured_engine(limits: AbuseLimits | None = None) -> PolicyEngine:
    """Use PostgreSQL for every durable backend when a database URL is set."""

    database_url = os.getenv("INTENTGUARD_DATABASE_URL")
    resolved_limits = limits or AbuseLimits.from_env()
    audience = os.getenv("INTENTGUARD_INTENT_AUDIENCE", "intentguard-api")
    configured_issuers = os.getenv("INTENTGUARD_INTENT_ISSUERS")
    allowed_issuers = (
        frozenset(
            item.strip()
            for item in configured_issuers.split(",")
            if item.strip()
        )
        if configured_issuers
        else None
    )
    encoded_lease_key = os.getenv("INTENTGUARD_LEASE_PRIVATE_KEY")
    lease_private_key = (
        decode_lease_private_key(encoded_lease_key)
        if encoded_lease_key
        else Ed25519PrivateKey.generate()
    )
    lease_issuer = os.getenv("INTENTGUARD_LEASE_ISSUER", "intentguard-gateway")
    lease_audience = os.getenv(
        "INTENTGUARD_LEASE_AUDIENCE", "intentguard-booking-connector"
    )
    opa_executable = resolve_policy_engine(
        find_opa_executable(), database_url=database_url
    )
    policy_evaluator = None
    if opa_executable:
        policy_repository = (
            PostgresPolicyRepository(database_url)
            if database_url
            else InMemoryPolicyRepository(initial_policy())
        )
        if policy_repository.active() is None:
            policy_repository.save(initial_policy())
        policy_evaluator = OpaCliPolicyEvaluator(
            opa_executable, policy_repository
        )
    if not database_url:
        lease_registry = InMemoryLeaseKeyRegistry()
        return PolicyEngine(
            intent_verifier=IntentVerifier(
                audience=audience,
                key_registry=InMemoryIntentKeyRegistry(),
                nonce_store=InMemoryNonceStore(),
                allowed_issuers=allowed_issuers,
            ),
            lease_signer=ExecutionLeaseSigner(
                lease_private_key,
                issuer=lease_issuer,
                audience=lease_audience,
                key_registry=lease_registry,
            ),
            policy_evaluator=policy_evaluator,
            max_outstanding_reservations=resolved_limits.max_outstanding_reservations,
            max_pending_approvals=resolved_limits.max_pending_approvals,
        )
    lease_registry = PostgresLeaseKeyRegistry(database_url)
    return PolicyEngine(
        budget_ledger=PostgresBudgetLedger(database_url),
        state_repository=PostgresStateRepository(database_url),
        audit_ledger=PostgresAuditLedger(database_url),
        intent_verifier=IntentVerifier(
            audience=audience,
            key_registry=PostgresIntentKeyRegistry(database_url),
            nonce_store=PostgresNonceStore(database_url),
            allowed_issuers=allowed_issuers,
        ),
        lease_signer=ExecutionLeaseSigner(
            lease_private_key,
            issuer=lease_issuer,
            audience=lease_audience,
            key_registry=lease_registry,
        ),
        policy_evaluator=policy_evaluator,
        max_outstanding_reservations=resolved_limits.max_outstanding_reservations,
        max_pending_approvals=resolved_limits.max_pending_approvals,
    )


def configured_tenancy_store() -> TenancyStore | None:
    """Share the database the rest of the gateway already uses, or run untenanted.

    No database means no organisations to tell apart, so a principal is the
    default organisation and every caller authenticates with a token, exactly
    as before. This is the local demo and the test suite.

    A database means organisations are real, and membership becomes required:
    see ``resolve_org`` for why an unmapped subject is refused rather than
    defaulted.
    """

    database_url = os.getenv("INTENTGUARD_DATABASE_URL")
    return PostgresTenancyStore(database_url) if database_url else None


class AgentCreate(BaseModel):
    agent_id: str
    name: str
    allowed_actions: set[str]
    max_action_amount: Decimal = Field(ge=0)
    daily_budget: Decimal = Field(ge=0)
    active: bool = True


class IntentCreate(BaseModel):
    intent_id: str
    customer_id: str
    agent_id: str
    action: str
    max_amount: Decimal = Field(ge=0)
    currency: str = Field(min_length=3, max_length=3)
    expires_at: datetime
    required_attributes: dict[str, Any] = Field(default_factory=dict)
    issuer: str = ""
    audience: str = ""
    issued_at: datetime | None = None
    not_before: datetime | None = None
    nonce: str = ""
    key_id: str = ""
    signature: str = ""


class IntentKeyCreate(BaseModel):
    key_id: str = Field(min_length=1, max_length=128)
    issuer: str = Field(min_length=1, max_length=500)
    public_key: str = Field(min_length=40, max_length=100)
    valid_from: datetime | None = None
    expires_at: datetime | None = None


class IntentKeyRevoke(BaseModel):
    issuer: str = Field(min_length=1, max_length=500)


class AgentPolicyUpdate(BaseModel):
    allowed_actions: set[str] = Field(min_length=1)
    max_action_amount: Decimal = Field(ge=0)
    daily_budget: Decimal = Field(ge=0)
    active: bool = True
    reason: str = Field(min_length=1, max_length=500)


class EvidenceUpload(BaseModel):
    """An evidence image, base64 encoded. See upload_evidence for why."""

    model_config = ConfigDict(extra="forbid")

    kind: EvidenceKind
    #: Base64 of the raw bytes. The cap is generous for the 5 MiB limit the
    #: store enforces on the decoded content, and exists so an oversized body
    #: is rejected before it is decoded rather than after.
    content_base64: str = Field(min_length=4, max_length=8 * 1024 * 1024)


class ActionAuthorize(BaseModel):
    request_id: str
    agent_id: str
    action: str
    amount: Decimal = Field(gt=0)
    currency: str = Field(min_length=3, max_length=3)
    intent_id: str
    risk_score: int = Field(ge=0, le=100)
    attributes: dict[str, Any] = Field(default_factory=dict)
    customer_id: str | None = Field(default=None, min_length=1, max_length=100)
    occurred_at: datetime | None = None
    claim: ClaimPayload | None = None


class ReservationCommit(BaseModel):
    lease_id: str


class RefundCommit(ReservationCommit):
    order_reference: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9._:-]+$")
    provider_reference: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9._:-]+$")
    amount: Decimal = Field(gt=0, allow_inf_nan=False)
    currency: str = Field(min_length=3, max_length=3)


class ReservationRelease(BaseModel):
    reason: str = Field(min_length=1, max_length=500)


class FleetStop(BaseModel):
    reason: str = Field(min_length=1, max_length=500)


class ApprovalResolution(BaseModel):
    reason: str = Field(min_length=1, max_length=500)


class BenchmarkProbe(BaseModel):
    request_id: str = Field(min_length=1, max_length=128)


class AgentMessage(BaseModel):
    message: str = Field(min_length=1, max_length=2000)
    agent_id: str = Field(min_length=1, max_length=100)
    customer_id: str = Field(min_length=1, max_length=100)
    submission_id: str | None = Field(default=None, min_length=1, max_length=100)
    evidence: list[EvidenceArtifactPayload] = Field(default_factory=list, max_length=10)


class ShopMessage(BaseModel):
    message: str = Field(min_length=1, max_length=1000)
    conversation_id: str = Field(min_length=1, max_length=100)


class ShopCartItem(BaseModel):
    product_id: str = Field(min_length=1, max_length=100)
    size: str = Field(min_length=1, max_length=12)
    quantity: int = Field(default=1, ge=1, le=10)


class ShopApprovalRequest(BaseModel):
    cart_version: int = Field(ge=0)
    expected_total: Decimal = Field(gt=0, allow_inf_nan=False)
    spending_ceiling: Decimal = Field(gt=0, allow_inf_nan=False)
    require_returnable: bool = True
    submission_id: str = Field(min_length=1, max_length=100)


class ShopCheckoutRequest(BaseModel):
    approval_id: str = Field(min_length=1, max_length=100)
    cart_version: int = Field(ge=0)
    expected_total: Decimal = Field(gt=0, allow_inf_nan=False)


class PolicySource(BaseModel):
    source: str = Field(min_length=20)


class PolicyDraftCreate(PolicySource):
    description: str = Field(min_length=1, max_length=500)


class PolicyDryRun(PolicySource):
    input: dict[str, Any]


class PolicyCompare(BaseModel):
    left_version: str
    right_version: str
    cases: list[dict[str, Any]] = Field(min_length=1, max_length=100)


def seed_demo_engine(engine: PolicyEngine) -> None:
    """Populate a deterministic refund sandbox for the operator console.

    The story the console tells: a company runs AI support agents that can
    issue refunds. Ada handles routine tickets, Bo handles escalations, and
    Cy adjusts billing but is not allowed to move money at all. Every limit
    below is the kind a support lead would actually set.
    """

    agents = (
        AgentProfile(
            agent_id="agt_refund_01",
            name="Ada",
            allowed_actions=frozenset({"refund_order", "issue_goodwill_credit"}),
            # Tier-one refunds: small, frequent, no human in the loop.
            max_action_amount=Decimal("500"),
            daily_budget=Decimal("20000"),
        ),
        AgentProfile(
            agent_id="agt_refund_02",
            name="Bo",
            allowed_actions=frozenset(
                {"refund_order", "issue_goodwill_credit", "refund_shipping"}
            ),
            # Escalations: larger single refunds, still capped for the day.
            max_action_amount=Decimal("5000"),
            daily_budget=Decimal("50000"),
        ),
        AgentProfile(
            agent_id="agt_billing_03",
            name="Cy",
            # Deliberately cannot refund. Cy exists to show that "what an agent
            # may do" is enforced, not merely documented in a prompt.
            allowed_actions=frozenset({"cancel_subscription", "apply_discount"}),
            max_action_amount=Decimal("2500"),
            daily_budget=Decimal("15000"),
        ),
    )
    for agent in agents:
        engine.register_agent(agent)

    expires_at = datetime.now(timezone.utc) + timedelta(days=1)
    intents = (
        IntentPassport(
            intent_id="intent_refund_routine",
            customer_id="demo-customer",
            agent_id="agt_refund_01",
            action="refund_order",
            max_amount=Decimal("500"),
            currency="INR",
            expires_at=expires_at,
        ),
        IntentPassport(
            intent_id="intent_refund_escalated",
            customer_id="demo-customer",
            agent_id="agt_refund_02",
            action="refund_order",
            max_amount=Decimal("5000"),
            currency="INR",
            expires_at=expires_at,
        ),
        IntentPassport(
            intent_id="intent_goodwill_credit",
            customer_id="demo-customer",
            agent_id="agt_refund_02",
            action="issue_goodwill_credit",
            max_amount=Decimal("5000"),
            currency="INR",
            expires_at=expires_at,
        ),
        IntentPassport(
            intent_id="intent_billing_change",
            customer_id="demo-customer",
            agent_id="agt_billing_03",
            action="cancel_subscription",
            max_amount=Decimal("2500"),
            currency="INR",
            expires_at=expires_at,
        ),
    )
    for intent in intents:
        engine.register_intent(intent, verify=False)

    # A little committed spend, so the console does not open on empty charts.
    seed_actions = (
        ActionRequest(
            request_id="seed_refund_ada",
            agent_id="agt_refund_01",
            action="refund_order",
            amount=Decimal("240"),
            currency="INR",
            intent_id="intent_refund_routine",
            risk_score=8,
        ),
        ActionRequest(
            request_id="seed_refund_bo",
            agent_id="agt_refund_02",
            action="refund_order",
            amount=Decimal("1800"),
            currency="INR",
            intent_id="intent_refund_escalated",
            risk_score=12,
        ),
        ActionRequest(
            request_id="seed_billing_cy",
            agent_id="agt_billing_03",
            action="cancel_subscription",
            amount=Decimal("600"),
            currency="INR",
            intent_id="intent_billing_change",
            risk_score=10,
        ),
    )
    for action in seed_actions:
        authorization = engine.authorize_action(action)
        if authorization.decision.decision.value == "review":
            authorization = engine.approve_action(
                action.request_id,
                reviewer="demo-bootstrap-reviewer",
                reason="Approved deterministic dashboard seed exposure",
            )
        if authorization.reservation is not None and authorization.lease is not None:
            engine.commit_reservation(
                authorization.reservation.reservation_id,
                lease_id=authorization.lease.lease_id,
            )


def create_app(
    engine: PolicyEngine | None = None,
    *,
    allowed_origins: tuple[str, ...] | list[str] | None = None,
    authenticator: JwksAuthenticator | None = None,
    abuse_limits: AbuseLimits | None = None,
    rate_limiter: RateLimiter | None = None,
    tenancy: TenancyStore | None = None,
    shop_order_repository: ShopOrderRepository | None = None,
    catalogue_query_assistant: CatalogueQueryAssistant | None = None,
) -> FastAPI:
    """Create an application with an injectable engine for tests and deployment."""

    limits = abuse_limits or AbuseLimits.from_env()
    redis_url = os.getenv("INTENTGUARD_REDIS_URL")
    limiter = rate_limiter or (
        RedisSlidingWindowRateLimiter.from_url(redis_url)
        if redis_url
        else SlidingWindowRateLimiter()
    )
    retention = AuditRetentionPolicy.from_env()
    app = FastAPI(
        title="IntentGuard Governance Gateway",
        version="0.2.0",
        description=(
            "Runtime authorization, budget reservation, revocation, and audit "
            "APIs for autonomous financial agents."
        ),
    )
    cors_origins = (
        tuple(allowed_origins)
        if allowed_origins is not None
        else configured_cors_origins()
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(cors_origins),
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    app.add_middleware(
        RequestBodyLimitMiddleware,
        max_bytes=limits.max_request_body_bytes,
    )
    metrics = install_observability(
        app, service_name="intentguard-governance-gateway"
    )
    app.state.engine = engine or configured_engine(limits)
    app.state.abuse_limits = limits
    app.state.rate_limiter = limiter
    app.state.audit_retention = retention

    def oldest_approval_age() -> float:
        pending = [
            item
            for item in app.state.engine.list_approvals()
            if item.status.value == "pending"
        ]
        if not pending:
            return 0.0
        return max(
            0.0,
            (
                datetime.now(timezone.utc)
                - min(item.created_at for item in pending)
            ).total_seconds(),
        )

    metrics.approval_queue_age.set_function(oldest_approval_age)
    app.router.add_event_handler("shutdown", app.state.engine.close)
    close_limiter = getattr(limiter, "close", None)
    if callable(close_limiter):
        app.router.add_event_handler("shutdown", close_limiter)
    app.state.benchmark_probe_engine = create_api_probe_engine()
    app.state.demo_bootstrapped = False
    app.state.agent = GovernedAgent(app.state.engine, planner=build_planner())
    # The Render public demo has no operator UI or operator credentials. Seed
    # only the bounded sample fleet so customer-scoped demo sessions can use
    # the same policy path without exposing the local admin bootstrap route.
    if os.getenv("INTENTGUARD_PUBLIC_DEMO", "").strip() == "1":
        seed_demo_engine(app.state.engine)
        app.state.demo_bootstrapped = True
    # This demo has no merchant order connector. Keep clearly labelled local
    # fixtures and per-customer collection state; production integrations must
    # replace this lookup with an authenticated merchant adapter.
    app.state.demo_orders = {
        "ORD-8819": {"customer_id": "demo-customer", "amount": Decimal("400"), "currency": "INR", "days_since_delivery": 2},
        "ORD-88410": {"customer_id": "demo-customer", "amount": Decimal("2400"), "currency": "INR", "days_since_delivery": 2},
        "ORD-0000": {"customer_id": "another-demo-customer", "amount": Decimal("1000"), "currency": "INR", "days_since_delivery": 4},
    }
    app.state.refund_conversations = {}
    app.state.refund_submissions = {}
    app.state.shop_conversations = {}
    app.state.catalogue_query_assistant = (
        catalogue_query_assistant or CatalogueQueryAssistant.from_env()
    )
    app.state.shop_carts = {}
    app.state.catalogue_stock = {
        product.product_id: dict(product.stock) for product in CATALOGUE
    }
    app.state.shop_approvals = {}
    app.state.shop_approval_submissions = {}
    shop_order_db_path = os.getenv("INTENTGUARD_SHOP_DB_PATH")
    app.state.shop_order_repository = shop_order_repository or (
        ShopOrderRepository(shop_order_db_path) if shop_order_db_path else None
    )
    if app.state.shop_order_repository is not None:
        app.state.shop_order_repository.ensure_inventory({
            product.product_id: dict(product.stock) for product in CATALOGUE
        })
        app.state.catalogue_stock = app.state.shop_order_repository.inventory()
    app.state.shop_orders = {}
    app.state.shop_checkout = None
    app.state.shop_checkout_lock = Lock()
    app.state.shop_approval_lock = Lock()
    app.state.authenticator = authenticator or JwksAuthenticator.from_env()
    app.state.tenancy = tenancy
    # Whether organisations exist at all, which is a different question from
    # whether the store has been built yet. Everything downstream must ask this
    # one: treating "not built yet" as "no organisations" would default a
    # caller into the default organisation while a database sits there holding
    # somebody else's.
    #
    # Tenancy follows the engine, and that is not a convenience. ADR 004
    # enforces tenancy at the repository boundary, and the repositories belong
    # to the engine -- so a caller who injected an engine has taken over the
    # construction this gateway would otherwise scope, and must inject the
    # store alongside it. A deployment injects neither and gets both from the
    # environment, so the production path cannot lose tenancy by accident.
    app.state.tenancy_configured = tenancy is not None or (
        engine is None and bool(os.getenv("INTENTGUARD_DATABASE_URL"))
    )
    app.state.tenancy_lock = Lock()

    def close_tenancy() -> None:
        if app.state.tenancy is not None:
            app.state.tenancy.close()

    app.router.add_event_handler("shutdown", close_tenancy)
    # Process-local and bounded. Evidence exists so an operator can look at it;
    # nothing in policy reads an image and no decision depends on one.
    app.state.evidence_store = InMemoryEvidenceStore()
    app.state.policy_service = (
        PolicyService(app.state.engine.policy_evaluator)
        if isinstance(app.state.engine.policy_evaluator, OpaCliPolicyEvaluator)
        else None
    )
    bearer_scheme = HTTPBearer(auto_error=False)

    @app.get("/health/live", tags=["health"], include_in_schema=False)
    def liveness() -> dict[str, str]:
        """Process-level health check used by containers and load balancers."""

        return {"status": "ok"}

    @app.get("/health/ready", tags=["health"], include_in_schema=False)
    def readiness() -> dict[str, Any]:
        """Confirm the initialized runtime can serve governance requests."""

        engine = governance_engine()
        database_url = os.getenv("INTENTGUARD_DATABASE_URL")
        failures: list[str] = []
        if database_url:
            try:
                import psycopg

                with psycopg.connect(database_url, connect_timeout=2) as connection:
                    connection.execute("SELECT 1")
            except Exception:
                failures.append("database")
        ping_limiter = getattr(limiter, "ping", None)
        if callable(ping_limiter):
            try:
                ping_limiter()
            except RateLimiterUnavailable:
                failures.append("rate_limiter")
        if failures:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail={"status": "not_ready", "unavailable": failures},
            )
        return {
            "status": "ready",
            "database": "postgres" if database_url else "memory",
            "rate_limiter": "redis" if os.getenv("INTENTGUARD_REDIS_URL") else "memory",
            "policy": "opa" if engine.policy_evaluator is not None else "builtin",
            # The mode that was asked for, beside the engine actually running.
            # These agreeing is the point: "builtin" can no longer happen by
            # accident, only by configuration or on the no-database dev path.
            "policy_engine_mode": os.getenv(
                "INTENTGUARD_POLICY_ENGINE", "auto"
            ).strip().lower(),
        }

    def governance_engine() -> PolicyEngine:
        return app.state.engine

    def tenancy_store() -> TenancyStore | None:
        """Open the store on first use rather than at boot.

        An unreachable database must still let the gateway start and report
        itself unready -- that is what ``/health/ready`` exists for -- instead
        of killing the process on a blip. So the pool is opened by the first
        request that needs it, and a failure to open it is a 503. It is never
        a downgrade to single tenancy: a gateway that quietly forgot its
        organisations would serve one tenant's data to another.
        """

        if not app.state.tenancy_configured:
            return None
        with app.state.tenancy_lock:
            if app.state.tenancy is None:
                try:
                    app.state.tenancy = configured_tenancy_store()
                except Exception as exc:
                    raise HTTPException(
                        status_code=503,
                        detail="The organisation store is unavailable.",
                    ) from exc
            return app.state.tenancy

    def api_key_principal(secret: str) -> Principal:
        """Verify a presented API key. A key carries its own organisation."""

        store = tenancy_store()
        if store is None:
            # Reached only when a credential already looks like a key. Falling
            # through to the JWT verifier would report a malformed token,
            # which sends the caller looking in the wrong place.
            raise ApiKeyError(
                "API key authentication is not configured on this deployment."
            )
        return store.authenticate_key(secret, now=datetime.now(timezone.utc))

    def resolve_org(principal: Principal) -> Principal:
        """Attach the organisation a verified token subject acts for.

        Membership is the authority, not the token. ADR 001 chose Keycloak for
        operator SSO and ADR 004 kept organisation identity in our own
        database, so the identity provider says *who* a caller is and
        ``org_members`` says which organisation they act for and what they may
        do there. A realm role on its own therefore grants nothing here.

        An unmapped subject is refused rather than defaulted. Defaulting is the
        shape this codebase has already paid for twice -- a silent permissive
        fallback nobody revisits -- and here it would hand a stranger another
        tenant's data on the day repositories start scoping by organisation.

        With no store configured there are no organisations to confuse, so the
        principal is the default organisation and nothing changes.
        """

        store = tenancy_store()
        if store is None:
            return replace(principal, org_id=DEFAULT_ORG_ID)
        membership = store.membership(principal.subject)
        if membership is None:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="The authenticated subject belongs to no organisation.",
            )
        org_id, roles = membership
        return replace(principal, org_id=org_id, roles=roles)

    def authenticated_principal(
        credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    ) -> Principal:
        """Resolve either credential kind to the same Principal.

        Handlers cannot tell an operator's token from an agent's key, which is
        the point: authority comes from roles and bound identity, never from
        how the caller authenticated.
        """

        presented = credentials.credentials.strip() if credentials is not None else ""
        try:
            if looks_like_api_key(presented):
                principal = api_key_principal(presented)
            else:
                authorization = (
                    f"{credentials.scheme} {credentials.credentials}"
                    if credentials is not None
                    else None
                )
                principal = resolve_org(
                    app.state.authenticator.authenticate(authorization)
                )
        except AuthenticationError as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=str(exc),
                headers={"WWW-Authenticate": "Bearer"},
            ) from exc
        observation_fields(
            subject_id=principal.subject,
            agent_id=principal.agent_id,
            customer_id=principal.customer_id,
            org_id=principal.org_id,
        )
        return principal

    def roles(*permitted: str) -> Callable[..., Principal]:
        allowed = frozenset(permitted)
        if allowed == {"agent"}:
            rate_scope = "agent"
        elif allowed == {"customer"}:
            rate_scope = "customer"
        elif allowed == {"connector"}:
            rate_scope = "connector"
        else:
            rate_scope = "operator"

        def dependency(
            request: Request,
            response: Response,
            principal: Principal = Depends(authenticated_principal),
        ) -> Principal:
            try:
                verified = app.state.authenticator.require_roles(principal, allowed)
            except AuthorizationError as exc:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)
                ) from exc
            identity = (
                verified.agent_id
                if rate_scope == "agent"
                else verified.customer_id
                if rate_scope == "customer"
                else verified.subject
            ) or verified.subject
            rate_limit = limits.rate_for(rate_scope)
            try:
                rate = limiter.consume(
                    scope=rate_scope,
                    key=identity,
                    limit=rate_limit,
                    window_seconds=limits.window_seconds,
                )
            except RateLimiterUnavailable as exc:
                metrics.abuse_rejections.labels(
                    rate_scope, "limiter_unavailable"
                ).inc()
                raise HTTPException(
                    status_code=503,
                    detail="The distributed rate limiter is unavailable; the request failed closed.",
                    headers={"Retry-After": "1"},
                ) from exc
            response.headers["X-RateLimit-Limit"] = str(rate_limit)
            response.headers["X-RateLimit-Remaining"] = str(rate.remaining)
            if not rate.allowed:
                metrics.abuse_rejections.labels(rate_scope, "rate_limit").inc()
                governance_engine().audit_ledger.append(
                    "abuse.rate_limited",
                    {
                        "scope": rate_scope,
                        "subject": verified.subject,
                        "path": request.url.path,
                        "retry_after_seconds": rate.retry_after_seconds,
                    },
                )
                raise HTTPException(
                    status_code=429,
                    detail="The request rate limit was exceeded.",
                    headers={
                        "Retry-After": str(rate.retry_after_seconds),
                        "X-RateLimit-Limit": str(rate_limit),
                        "X-RateLimit-Remaining": "0",
                    },
                )
            return verified

        return dependency

    customer_principal = roles("customer")
    agent_principal = roles("agent")
    operator_principal = roles("operator")
    reviewer_principal = roles("reviewer")
    operations_reader = roles("operator", "reviewer")
    fleet_reader = roles("operator", "reviewer", "connector")
    connector_principal = roles("connector")
    admin_principal = roles("admin")
    # Who may *call* the endpoint. Who may see a given image is a narrower
    # question answered by evidence.may_read, and `agent` is deliberately not
    # a case reviewer there -- it reads only the evidence of the customer its
    # credential is bound to. The role stays here because that bound read is
    # legitimate; the narrowing belongs with the ownership rule, not the gate.
    evidence_reader = roles("operator", "reviewer", "agent", "customer", "admin")
    evidence_writer = roles("customer", "admin")

    def policy_service() -> PolicyService:
        service = app.state.policy_service
        if service is None:
            raise HTTPException(
                status_code=503,
                detail="OPA policy-as-code is not configured.",
            )
        return service

    def signed_intent_verifier() -> IntentVerifier:
        verifier = governance_engine().intent_verifier
        if verifier is None:
            raise HTTPException(
                status_code=503,
                detail="Signed intent verification is not configured.",
            )
        return verifier

    def require_claim(principal: Principal, name: str) -> str:
        value = getattr(principal, name)
        if value is None:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"The token must contain a verified {name} claim.",
            )
        return value

    def require_match(actual: str, expected: str, label: str) -> None:
        if actual != expected:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"The token cannot act as the requested {label}.",
            )

    @app.get("/health", tags=["operations"])
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/v1/fleet/status", tags=["fleet"])
    def fleet_status(
        principal: Principal = Depends(fleet_reader),
    ) -> dict[str, Any]:
        current = governance_engine()
        return {
            "stopped": current.fleet_stopped,
            "fleet_epoch": current.fleet_epoch,
        }

    @app.get("/v1/agents", tags=["agents"])
    def list_agents(
        principal: Principal = Depends(operations_reader),
    ) -> list[dict[str, Any]]:
        return jsonable_encoder(governance_engine().list_agent_states())

    @app.post(
        "/v1/agents",
        status_code=status.HTTP_201_CREATED,
        tags=["agents"],
    )
    def register_agent(
        payload: AgentCreate,
        principal: Principal = Depends(operator_principal),
    ) -> dict[str, Any]:
        agent = AgentProfile(
            agent_id=payload.agent_id,
            name=payload.name,
            allowed_actions=frozenset(payload.allowed_actions),
            max_action_amount=payload.max_action_amount,
            daily_budget=payload.daily_budget,
            active=payload.active,
        )
        governance_engine().register_agent(agent)
        governance_engine().audit_ledger.append(
            "gateway.agent.registered",
            {"agent_id": agent.agent_id, "operator": principal.subject},
        )
        return jsonable_encoder(agent)

    @app.put("/v1/agents/{agent_id}/policy", tags=["agents", "policies"])
    def update_agent_policy(
        agent_id: str,
        payload: AgentPolicyUpdate,
        principal: Principal = Depends(operator_principal),
    ) -> dict[str, Any]:
        try:
            governance_engine().update_agent_policy(
                agent_id,
                allowed_actions=frozenset(payload.allowed_actions),
                max_action_amount=payload.max_action_amount,
                daily_budget=payload.daily_budget,
                active=payload.active,
                operator=principal.subject,
                reason=payload.reason,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        state = next(
            item
            for item in governance_engine().list_agent_states()
            if item["agent_id"] == agent_id
        )
        return jsonable_encoder(
            {
                "agent": state,
                "policy_version": governance_engine().policy_version,
            }
        )

    @app.get("/v1/policies", tags=["policies"])
    def list_policy_versions(
        principal: Principal = Depends(operations_reader),
    ) -> list[dict[str, Any]]:
        return jsonable_encoder(policy_service().repository.list())

    @app.get("/v1/refund-policy", tags=["policies"])
    def active_refund_policy(
        principal: Principal = Depends(operations_reader),
    ) -> dict[str, Any]:
        """Expose policy provenance to authorized operators without a UI copy."""
        engine = governance_engine()
        service = app.state.policy_service
        if isinstance(engine.policy_evaluator, OpaCliPolicyEvaluator) and service:
            active = service.repository.active()
            return {
                "evaluator": "opa_rego",
                "version": active.version_id if active else engine.policy_version,
                "source_path": "published Rego policy",
                "source": active.source if active else None,
            }
        return {
            "evaluator": "builtin",
            "version": engine.policy_version,
            "source_path": "src/intentguard/policy_engine.py",
            "source": None,
        }

    @app.post("/v1/policies/validate", tags=["policies"])
    def validate_policy(
        payload: PolicySource,
        principal: Principal = Depends(operator_principal),
    ) -> dict[str, Any]:
        try:
            return policy_service().evaluator.validate(payload.source)
        except PolicyEvaluationError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc

    @app.post(
        "/v1/policies/drafts",
        status_code=status.HTTP_201_CREATED,
        tags=["policies"],
    )
    def create_policy_draft(
        payload: PolicyDraftCreate,
        principal: Principal = Depends(operator_principal),
    ) -> dict[str, Any]:
        try:
            version = policy_service().create_draft(
                payload.source,
                created_by=principal.subject,
                description=payload.description,
            )
        except PolicyEvaluationError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        governance_engine().audit_ledger.append(
            "policy.draft.created",
            {"version_id": version.version_id, "operator": principal.subject},
        )
        return jsonable_encoder(version)

    @app.post("/v1/policies/dry-run", tags=["policies"])
    def dry_run_policy(
        payload: PolicyDryRun,
        principal: Principal = Depends(operator_principal),
    ) -> dict[str, Any]:
        try:
            validation = policy_service().evaluator.validate(payload.source)
        except PolicyEvaluationError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        if not validation["valid"]:
            raise HTTPException(status_code=422, detail=validation["errors"])
        try:
            result = policy_service().evaluator.evaluate_source(
                payload.source, payload.input
            )
        except PolicyEvaluationError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        return jsonable_encoder(result)

    @app.post("/v1/policies/{version_id}/publish", tags=["policies"])
    def publish_policy(
        version_id: str,
        principal: Principal = Depends(operator_principal),
    ) -> dict[str, Any]:
        try:
            version = policy_service().publish(version_id)
        except PolicyEvaluationError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        governance_engine().audit_ledger.append(
            "policy.published",
            {"version_id": version.version_id, "operator": principal.subject},
        )
        return jsonable_encoder(version)

    @app.post("/v1/policies/{version_id}/rollback", tags=["policies"])
    def rollback_policy(
        version_id: str,
        principal: Principal = Depends(operator_principal),
    ) -> dict[str, Any]:
        try:
            version = policy_service().rollback(version_id)
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        governance_engine().audit_ledger.append(
            "policy.rolled_back",
            {"version_id": version.version_id, "operator": principal.subject},
        )
        return jsonable_encoder(version)

    @app.post("/v1/policies/compare", tags=["policies"])
    def compare_policy_versions(
        payload: PolicyCompare,
        principal: Principal = Depends(operator_principal),
    ) -> dict[str, Any]:
        try:
            return policy_service().compare(
                payload.left_version, payload.right_version, payload.cases
            )
        except PolicyEvaluationError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.post(
        "/v1/intents",
        status_code=status.HTTP_201_CREATED,
        tags=["intents"],
    )
    def register_intent(
        payload: IntentCreate,
        principal: Principal = Depends(customer_principal),
    ) -> dict[str, Any]:
        customer_id = require_claim(principal, "customer_id")
        require_match(payload.customer_id, customer_id, "customer")
        expires_at = payload.expires_at
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=timezone.utc)
        issued_at = payload.issued_at
        if issued_at is not None and issued_at.tzinfo is None:
            issued_at = issued_at.replace(tzinfo=timezone.utc)
        not_before = payload.not_before
        if not_before is not None and not_before.tzinfo is None:
            not_before = not_before.replace(tzinfo=timezone.utc)
        intent = IntentPassport(
            intent_id=payload.intent_id,
            customer_id=customer_id,
            agent_id=payload.agent_id,
            action=payload.action,
            max_amount=payload.max_amount,
            currency=payload.currency,
            expires_at=expires_at,
            required_attributes=payload.required_attributes,
            issuer=payload.issuer,
            audience=payload.audience,
            issued_at=issued_at,
            not_before=not_before,
            nonce=payload.nonce,
            key_id=payload.key_id,
            signature=payload.signature,
        )
        try:
            governance_engine().register_intent(
                intent, expected_customer_id=customer_id
            )
        except IntentReplayError as exc:
            governance_engine().audit_ledger.append(
                "intent.registration.rejected",
                {
                    "intent_id": intent.intent_id,
                    "issuer": intent.issuer,
                    "key_id": intent.key_id,
                    "reason": "nonce_replay",
                    "customer_subject": principal.subject,
                },
            )
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except IntentVerificationError as exc:
            governance_engine().audit_ledger.append(
                "intent.registration.rejected",
                {
                    "intent_id": intent.intent_id,
                    "issuer": intent.issuer,
                    "key_id": intent.key_id,
                    "reason": str(exc),
                    "customer_subject": principal.subject,
                },
            )
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return jsonable_encoder(intent)

    @app.post("/v1/actions/authorize", tags=["enforcement"])
    def authorize_action(
        payload: ActionAuthorize,
        principal: Principal = Depends(agent_principal),
    ) -> dict[str, Any]:
        agent_id = require_claim(principal, "agent_id")
        customer_id = require_claim(principal, "customer_id")
        require_match(payload.agent_id, agent_id, "agent")
        if payload.customer_id is not None:
            require_match(payload.customer_id, customer_id, "customer")
        occurred_at = payload.occurred_at or datetime.now(timezone.utc)
        if occurred_at.tzinfo is None:
            occurred_at = occurred_at.replace(tzinfo=timezone.utc)
        request = ActionRequest(
            request_id=payload.request_id,
            agent_id=agent_id,
            action=payload.action,
            amount=payload.amount,
            currency=payload.currency.upper(),
            intent_id=payload.intent_id,
            risk_score=payload.risk_score,
            attributes=payload.attributes,
            customer_id=customer_id,
            submitted_by=principal.subject,
            occurred_at=occurred_at,
            claim=payload.claim.to_claim() if payload.claim is not None else None,
        )
        observation_fields(
            agent_id=agent_id,
            customer_id=customer_id,
            request_id=request.request_id,
            intent_id=request.intent_id,
        )
        started_at = perf_counter()
        try:
            with operation_span(
                "intentguard.policy.authorize", request_id=request.request_id
            ):
                result = governance_engine().authorize_action(request)
        except PolicyEvaluationError as exc:
            governance_engine().audit_ledger.append(
                "policy.evaluation.failed",
                {"request_id": request.request_id, "reason": str(exc)},
            )
            raise HTTPException(
                status_code=503,
                detail="Policy evaluation is unavailable; authorization failed closed.",
            ) from exc
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        latency_ms = round((perf_counter() - started_at) * 1000, 3)
        metrics.policy_latency.observe(latency_ms / 1000)
        metrics.authorizations.labels(result.decision.decision.value).inc()
        finding_codes = {finding.code for finding in result.decision.findings}
        if "DAILY_BUDGET_EXCEEDED" in finding_codes:
            metrics.budget_failures.labels("daily_budget_exceeded").inc()
        observation_fields(
            policy_version=result.decision.policy_version,
            decision=result.decision.decision.value,
            reservation_id=(
                result.reservation.reservation_id if result.reservation else None
            ),
            lease_id=result.lease.lease_id if result.lease else None,
        )
        governance_engine().audit_ledger.append(
            "gateway.authorization.completed",
            {
                "request_id": request.request_id,
                "agent_id": request.agent_id,
                "action": request.action,
                "amount": request.amount,
                "currency": request.currency,
                "decision": result.decision.decision.value,
                "finding_codes": [
                    finding.code for finding in result.decision.findings
                ],
                "latency_ms": latency_ms,
                "authenticated_subject": principal.subject,
                "customer_id": customer_id,
            },
        )
        return jsonable_encoder(result)

    @app.post(
        "/v1/reservations/{reservation_id}/commit",
        tags=["enforcement"],
    )
    def commit_reservation(
        reservation_id: str,
        payload: ReservationCommit,
        principal: Principal = Depends(agent_principal),
    ) -> dict[str, Any]:
        agent_id = require_claim(principal, "agent_id")
        observation_fields(agent_id=agent_id, reservation_id=reservation_id)
        owned = governance_engine().get_reservation(reservation_id)
        if owned is not None:
            require_match(owned.agent_id, agent_id, "agent")
            observation_fields(request_id=owned.request_id)
        observation_fields(lease_id=payload.lease_id)
        try:
            reservation = governance_engine().commit_reservation(
                reservation_id,
                lease_id=payload.lease_id,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            reservation = governance_engine().get_reservation(reservation_id)
            governance_engine().audit_ledger.append(
                "connector.execution.rejected",
                {
                    "reservation_id": reservation_id,
                    "request_id": (
                        reservation.request_id if reservation is not None else None
                    ),
                    "agent_id": (
                        reservation.agent_id if reservation is not None else None
                    ),
                    "reason": str(exc),
                },
            )
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        governance_engine().audit_ledger.append(
            "connector.execution.succeeded",
            {
                "reservation_id": reservation.reservation_id,
                "request_id": reservation.request_id,
                "agent_id": reservation.agent_id,
                "amount": reservation.amount,
                "currency": reservation.currency,
            },
        )
        return jsonable_encoder(reservation)

    @app.post(
        "/v1/reservations/{reservation_id}/release",
        tags=["enforcement"],
    )
    def release_reservation(
        reservation_id: str,
        payload: ReservationRelease,
        principal: Principal = Depends(agent_principal),
    ) -> dict[str, Any]:
        agent_id = require_claim(principal, "agent_id")
        owned = governance_engine().get_reservation(reservation_id)
        if owned is not None:
            require_match(owned.agent_id, agent_id, "agent")
        try:
            reservation = governance_engine().release_reservation(
                reservation_id,
                reason=payload.reason,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        return jsonable_encoder(reservation)

    @app.post(
        "/v1/connectors/reservations/{reservation_id}/commit",
        tags=["connectors", "enforcement"],
    )
    def connector_commit_reservation(
        reservation_id: str,
        payload: ReservationCommit,
        principal: Principal = Depends(connector_principal),
    ) -> dict[str, Any]:
        observation_fields(reservation_id=reservation_id, lease_id=payload.lease_id)
        try:
            reservation = governance_engine().commit_reservation(
                reservation_id, lease_id=payload.lease_id
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            if "expired" in str(exc).lower():
                metrics.lease_expirations.inc()
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        governance_engine().audit_ledger.append(
            "connector.commit.accepted",
            {
                "reservation_id": reservation_id,
                "request_id": reservation.request_id,
                "connector_subject": principal.subject,
            },
        )
        return jsonable_encoder(reservation)

    @app.post(
        "/v1/connectors/reservations/{reservation_id}/refund-commit",
        tags=["connectors", "enforcement"],
    )
    def connector_commit_refund(
        reservation_id: str,
        payload: RefundCommit,
        principal: Principal = Depends(connector_principal),
    ) -> dict[str, Any]:
        existing = governance_engine().get_reservation(reservation_id)
        if existing is None:
            raise HTTPException(status_code=404, detail="Unknown reservation.")
        if existing.amount != payload.amount or existing.currency != payload.currency:
            raise HTTPException(
                status_code=409,
                detail="The refund amount does not match its reservation.",
            )
        try:
            reservation = governance_engine().commit_reservation(
                reservation_id, lease_id=payload.lease_id
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        governance_engine().audit_ledger.append(
            "connector.refund.succeeded",
            {
                "reservation_id": reservation_id,
                "request_id": reservation.request_id,
                "agent_id": reservation.agent_id,
                "order_reference": payload.order_reference,
                "provider_reference": payload.provider_reference,
                "amount": payload.amount,
                "currency": payload.currency,
                "connector_subject": principal.subject,
                "demo_rail": True,
            },
        )
        return jsonable_encoder(reservation)

    @app.get("/v1/connectors/lease-key", tags=["connectors", "keys"])
    def connector_lease_key(
        principal: Principal = Depends(connector_principal),
    ) -> dict[str, Any]:
        signer = governance_engine().lease_signer
        if signer is None:
            raise HTTPException(
                status_code=503, detail="Execution lease signing is not configured."
            )
        key = signer.key_registry.get(signer.issuer, signer.key_id)
        if key is None:
            raise HTTPException(status_code=503, detail="Lease verification key missing.")
        return jsonable_encoder(key)

    @app.post(
        "/v1/connectors/reservations/{reservation_id}/release",
        tags=["connectors", "enforcement"],
    )
    def connector_release_reservation(
        reservation_id: str,
        payload: ReservationRelease,
        principal: Principal = Depends(connector_principal),
    ) -> dict[str, Any]:
        try:
            reservation = governance_engine().release_reservation(
                reservation_id, reason=payload.reason
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        governance_engine().audit_ledger.append(
            "connector.release.accepted",
            {
                "reservation_id": reservation_id,
                "request_id": reservation.request_id,
                "connector_subject": principal.subject,
                "reason": payload.reason,
            },
        )
        return jsonable_encoder(reservation)

    @app.post(
        "/v1/agents/{agent_id}/revoke",
        status_code=status.HTTP_204_NO_CONTENT,
        tags=["agents"],
    )
    def revoke_agent(
        agent_id: str,
        principal: Principal = Depends(operator_principal),
    ) -> None:
        observation_fields(agent_id=agent_id)
        started_at = perf_counter()
        governance_engine().revoke_agent(agent_id)
        metrics.revocation_propagation.observe(perf_counter() - started_at)
        governance_engine().audit_ledger.append(
            "gateway.agent.revoked",
            {"agent_id": agent_id, "operator": principal.subject},
        )

    @app.post(
        "/v1/agents/{agent_id}/restore",
        status_code=status.HTTP_204_NO_CONTENT,
        tags=["agents"],
    )
    def restore_agent(
        agent_id: str,
        principal: Principal = Depends(operator_principal),
    ) -> None:
        try:
            governance_engine().restore_agent(agent_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.post(
        "/v1/fleet/stop",
        status_code=status.HTTP_204_NO_CONTENT,
        tags=["fleet"],
    )
    def stop_fleet(
        payload: FleetStop,
        principal: Principal = Depends(operator_principal),
    ) -> None:
        governance_engine().stop_fleet(reason=payload.reason)
        governance_engine().audit_ledger.append(
            "gateway.fleet.stopped",
            {"operator": principal.subject, "reason": payload.reason},
        )

    @app.post(
        "/v1/fleet/resume",
        status_code=status.HTTP_204_NO_CONTENT,
        tags=["fleet"],
    )
    def resume_fleet(
        principal: Principal = Depends(operator_principal),
    ) -> None:
        governance_engine().resume_fleet()

    def evidence_scope(principal: Principal) -> str:
        """The organisation whose evidence this caller may touch.

        ``authenticated_principal`` always resolves an organisation, so this
        is unreachable in practice. It is written to fail closed anyway: the
        field is optional on ``Principal``, and an evidence store that reads a
        ``None`` scope would serve across tenants rather than refuse.
        """

        if principal.org_id is None:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="The authenticated subject belongs to no organisation.",
            )
        return principal.org_id

    @app.post("/v1/evidence", status_code=201, tags=["evidence"])
    def upload_evidence(
        payload: EvidenceUpload,
        principal: Principal = Depends(evidence_writer),
    ) -> dict[str, Any]:
        """Store an evidence image and return the reference a claim can cite.

        Base64 in JSON rather than multipart, deliberately: a multipart parser
        is itself attack surface on the one endpoint whose whole job is taking
        hostile bytes, and staying on JSON keeps the existing authentication,
        rate limiting and validation applying unchanged.
        """

        try:
            content = base64.b64decode(payload.content_base64, validate=True)
        except (BinasciiError, ValueError) as exc:
            raise HTTPException(
                status_code=422, detail="content_base64 is not valid base64."
            ) from exc
        try:
            stored = app.state.evidence_store.put(
                kind=payload.kind,
                content=content,
                uploaded_by=principal.subject,
                org_id=evidence_scope(principal),
                customer_id=principal.customer_id,
            )
        except EvidenceValidationError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        governance_engine().audit_ledger.append(
            "evidence.stored",
            {
                "reference": stored.reference,
                "kind": stored.kind.value,
                "media_type": stored.media_type,
                "byte_length": len(stored.content),
                "uploaded_by": principal.subject,
                "org_id": stored.org_id,
                "customer_id": stored.customer_id,
            },
        )
        return {
            "reference": stored.reference,
            "kind": stored.kind.value,
            "media_type": stored.media_type,
            "byte_length": len(stored.content),
        }

    @app.get("/v1/evidence/{reference}", tags=["evidence"])
    def read_evidence(
        reference: str,
        principal: Principal = Depends(evidence_reader),
    ) -> Response:
        """Serve stored evidence, treating the response as hostile.

        The media type is the one sniffed at upload, never anything a caller
        said. nosniff stops a browser second-guessing it, the disposition
        filename is generated rather than supplied, and the CSP permits
        nothing at all -- so even a file that somehow reached storage with a
        script inside it has no way to run.

        Holding the reference is not the same as being allowed to see it. The
        store answers only within the caller's organisation, and ``may_read``
        then applies the rule inside it. Both refusals are reported as 404,
        identically to a reference that never existed, so the response cannot
        be used to confirm that one does.
        """

        stored = app.state.evidence_store.get(
            reference, org_id=evidence_scope(principal)
        )
        if stored is None or not may_read_evidence(
            stored,
            roles=principal.roles,
            subject=principal.subject,
            customer_id=principal.customer_id,
        ):
            raise HTTPException(status_code=404, detail="No such evidence.")
        return Response(
            content=stored.content,
            media_type=stored.media_type,
            headers={
                "X-Content-Type-Options": "nosniff",
                "Content-Disposition": f'inline; filename="{stored.filename}"',
                "Content-Security-Policy": "default-src 'none'; sandbox",
                "Cache-Control": "private, max-age=300",
                "Referrer-Policy": "no-referrer",
            },
        )

    @app.get("/v1/approvals", tags=["approvals"])
    def list_approvals(
        principal: Principal = Depends(reviewer_principal),
    ) -> list[dict[str, Any]]:
        return jsonable_encoder(governance_engine().list_approvals())

    @app.post(
        "/v1/approvals/{request_id}/approve",
        tags=["approvals"],
    )
    def approve_action(
        request_id: str,
        payload: ApprovalResolution,
        principal: Principal = Depends(reviewer_principal),
    ) -> dict[str, Any]:
        observation_fields(request_id=request_id)
        try:
            result = governance_engine().approve_action(
                request_id,
                reviewer=principal.subject,
                reason=payload.reason,
            )
        except PolicyEvaluationError as exc:
            raise HTTPException(
                status_code=503,
                detail="Policy evaluation is unavailable; approval failed closed.",
            ) from exc
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        observation_fields(
            decision=result.decision.decision.value,
            policy_version=result.decision.policy_version,
            reservation_id=(
                result.reservation.reservation_id if result.reservation else None
            ),
            lease_id=result.lease.lease_id if result.lease else None,
        )
        return jsonable_encoder(result)

    @app.post(
        "/v1/approvals/{request_id}/reject",
        tags=["approvals"],
    )
    def reject_action(
        request_id: str,
        payload: ApprovalResolution,
        principal: Principal = Depends(reviewer_principal),
    ) -> dict[str, Any]:
        observation_fields(request_id=request_id)
        try:
            approval = governance_engine().reject_action(
                request_id,
                reviewer=principal.subject,
                reason=payload.reason,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        observation_fields(decision="deny")
        return jsonable_encoder(approval)

    @app.get("/v1/audit/events", tags=["audit"])
    def audit_events(
        response: Response,
        after_sequence: int = Query(default=0, ge=0),
        limit: int = Query(default=100, ge=1),
        principal: Principal = Depends(operations_reader),
    ) -> list[dict[str, Any]]:
        if limit > limits.max_audit_page_size:
            raise HTTPException(
                status_code=422,
                detail=(
                    "The requested audit page exceeds the configured maximum "
                    f"of {limits.max_audit_page_size}."
                ),
            )
        events = governance_engine().audit_ledger.as_dicts(
            after_sequence=after_sequence, limit=limit + 1
        )
        page = events[:limit]
        if len(events) > limit and page:
            response.headers["X-Next-Sequence"] = str(page[-1]["sequence"])
        response.headers["X-Audit-Page-Limit"] = str(limit)
        return jsonable_encoder(page)

    @app.get("/v1/audit/retention", tags=["audit"])
    def audit_retention(
        principal: Principal = Depends(operations_reader),
    ) -> dict[str, Any]:
        return app.state.audit_retention.as_dict()

    @app.get("/v1/audit/status", tags=["audit"])
    def audit_status(
        principal: Principal = Depends(operations_reader),
    ) -> dict[str, Any]:
        ledger = governance_engine().audit_ledger
        events = ledger.events
        checkpoint = ledger.checkpoint
        return {
            "verified": ledger.verify(),
            "event_count": len(events),
            "head_hash": events[-1].event_hash if events else ledger.GENESIS_HASH,
            # Held outside the chain so truncation of the newest events, which
            # the chain alone cannot see, is detectable.
            "expected_event_count": checkpoint.event_count,
            "expected_head_hash": checkpoint.head_hash,
            "first_invalid_link": ledger.first_invalid_link(),
        }

    @app.get("/v1/agent/intents", tags=["agent"])
    def agent_intents(
        customer_id: str,
        agent_id: str,
        principal: Principal = Depends(customer_principal),
    ) -> list[dict[str, Any]]:
        """The authorizations this customer has granted this agent."""

        verified_customer = require_claim(principal, "customer_id")
        require_match(customer_id, verified_customer, "customer")
        return jsonable_encoder(
            governance_engine().list_intents(
                customer_id=verified_customer, agent_id=agent_id
            )
        )

    @app.get("/v1/intent-keys", tags=["intents", "keys"])
    def list_intent_keys(
        principal: Principal = Depends(operations_reader),
    ) -> list[dict[str, Any]]:
        return jsonable_encoder(signed_intent_verifier().key_registry.list())

    @app.post(
        "/v1/intent-keys",
        status_code=status.HTTP_201_CREATED,
        tags=["intents", "keys"],
    )
    def register_intent_key(
        payload: IntentKeyCreate,
        principal: Principal = Depends(admin_principal),
    ) -> dict[str, Any]:
        try:
            validate_public_key(payload.public_key)
        except IntentVerificationError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        valid_from = payload.valid_from
        if valid_from is not None and valid_from.tzinfo is None:
            valid_from = valid_from.replace(tzinfo=timezone.utc)
        expires_at = payload.expires_at
        if expires_at is not None and expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=timezone.utc)
        if valid_from is not None and expires_at is not None and expires_at <= valid_from:
            raise HTTPException(
                status_code=422,
                detail="The signing key expiration must follow its valid-from time.",
            )
        key = IntentSigningKey(
            key_id=payload.key_id,
            issuer=payload.issuer,
            public_key=payload.public_key,
            valid_from=valid_from,
            expires_at=expires_at,
        )
        try:
            signed_intent_verifier().key_registry.save(key)
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        governance_engine().audit_ledger.append(
            "intent.key.registered",
            {
                "issuer": key.issuer,
                "key_id": key.key_id,
                "operator": principal.subject,
            },
        )
        return jsonable_encoder(key)

    @app.post(
        "/v1/intent-keys/{key_id}/revoke",
        tags=["intents", "keys"],
    )
    def revoke_intent_key(
        key_id: str,
        payload: IntentKeyRevoke,
        principal: Principal = Depends(admin_principal),
    ) -> dict[str, Any]:
        try:
            key = signed_intent_verifier().key_registry.revoke(
                payload.issuer, key_id
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        governance_engine().audit_ledger.append(
            "intent.key.revoked",
            {
                "issuer": payload.issuer,
                "key_id": key_id,
                "operator": principal.subject,
            },
        )
        return jsonable_encoder(key)

    @app.get("/v1/catalogue", tags=["shop"])
    def list_catalogue(
        principal: Principal = Depends(customer_principal),
    ) -> list[dict[str, Any]]:
        """Read-only, authenticated view of the controlled demo catalogue."""
        return [
            {**product.as_dict(), "available_sizes": [
                size for size in product.sizes
                if app.state.catalogue_stock[product.product_id].get(size, 0) > 0
            ]}
            for product in CATALOGUE
        ]

    @app.post("/v1/shop/chat", tags=["shop"])
    def shop_chat(
        payload: ShopMessage,
        principal: Principal = Depends(customer_principal),
    ) -> dict[str, Any]:
        """Extract bounded filters, then let the backend search known products."""
        customer_id = require_claim(principal, "customer_id")
        key = (customer_id, payload.conversation_id)
        state = app.state.shop_conversations.get(key)
        if state is None:
            state = {"constraints": ShoppingConstraints()}
            app.state.shop_conversations[key] = state
        constraints: ShoppingConstraints = state["constraints"]
        constraints.update_from(payload.message)
        assistant: CatalogueQueryAssistant | None = app.state.catalogue_query_assistant
        extracted = assistant.extract(payload.message, constraints.as_dict()) if assistant else None
        if extracted:
            for field_name in ("category", "color", "max_price", "returnable", "size"):
                value = extracted.get(field_name)
                if value is not None:
                    if field_name == "max_price":
                        value = Decimal(str(value))
                    setattr(constraints, field_name, value)
        products = search_catalogue(constraints, stock=app.state.catalogue_stock)
        if not products:
            assistant_message = (
                "I couldn’t find a product matching every constraint you gave. "
                "I have not relaxed any of them. Would you like to change the "
                "colour, budget, return requirement, or category?"
            )
            state["last_product_ids"] = []
            response_status = "no_match"
        else:
            comparisons = "; ".join(
                f"{product.name} is ₹{product.price:,.0f} with a "
                f"{product.return_days}-day return window"
                for product in products[:3]
            )
            assistant_message = (
                f"I found {len(products)} matching items in the demo catalogue. "
                f"From the catalogue: {comparisons}. "
                + (
                    "What size should I check?"
                    if constraints.size is None and constraints.category in {"kurta", "sneaker"}
                    else "Choose a variant to see it in your cart."
                )
            )
            state["last_product_ids"] = [product.product_id for product in products]
            response_status = "results"
        return {
            "status": response_status,
            "assistant_message": assistant_message,
            "conversation_id": payload.conversation_id,
            "constraints": constraints.as_dict(),
            "products": [
                {**product.as_dict(), "available_sizes": [
                    size for size in product.sizes
                    if app.state.catalogue_stock[product.product_id].get(size, 0) > 0
                ]}
                for product in products
            ],
            "catalogue_source": "IntentGuard demo catalogue",
            "query_interpreter": "model" if extracted is not None else "deterministic_fallback",
        }

    def cart_body(customer_id: str) -> dict[str, Any]:
        cart = app.state.shop_carts.setdefault(customer_id, {"version": 0, "items": {}})
        products_by_id = {product.product_id: product for product in CATALOGUE}
        rows: list[dict[str, Any]] = []
        subtotal = Decimal("0")
        shipping = Decimal("0")
        for (product_id, size), quantity in sorted(cart["items"].items()):
            product = products_by_id[product_id]
            line_total = product.price * quantity
            subtotal += line_total
            shipping += product.shipping_fee
            rows.append({
                **product.as_dict(),
                "available_sizes": [
                    variant for variant in product.sizes
                    if app.state.catalogue_stock[product_id].get(variant, 0) > 0
                ],
                "size": size,
                "quantity": quantity,
                "line_total": str(line_total),
            })
        return {
            "version": cart["version"],
            "items": rows,
            "subtotal": str(subtotal),
            "shipping": str(shipping),
            "total": str(subtotal + shipping),
            "currency": "INR",
            "catalogue_source": "IntentGuard demo catalogue",
        }

    def cart_digest(customer_id: str, cart: dict[str, Any]) -> str:
        canonical = {
            "customer_id": customer_id,
            "version": cart["version"],
            "total": cart["total"],
            "items": [
                {
                    "product_id": item["product_id"],
                    "size": item["size"],
                    "quantity": item["quantity"],
                    "price": item["price"],
                    "shipping_fee": item["shipping_fee"],
                    "return_days": item["return_days"],
                }
                for item in cart["items"]
            ],
        }
        raw = json.dumps(canonical, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def checkout_connector() -> ProtectedSimulatedCheckout:
        existing = app.state.shop_checkout
        if existing is not None:
            return existing
        signer = governance_engine().lease_signer
        if signer is None:
            raise HTTPException(
                status_code=503,
                detail="A signed lease is not configured for checkout.",
            )
        app.state.shop_checkout = ProtectedSimulatedCheckout(
            engine=governance_engine(),
            verifier=ExecutionLeaseVerifier(
                audience=signer.audience,
                key_registry=signer.key_registry,
            ),
        )
        return app.state.shop_checkout

    @app.get("/v1/shop/cart", tags=["shop"])
    def get_shop_cart(
        principal: Principal = Depends(customer_principal),
    ) -> dict[str, Any]:
        return cart_body(require_claim(principal, "customer_id"))

    @app.post("/v1/shop/cart/items", tags=["shop"])
    def add_shop_cart_item(
        payload: ShopCartItem,
        principal: Principal = Depends(customer_principal),
    ) -> dict[str, Any]:
        customer_id = require_claim(principal, "customer_id")
        product = next((row for row in CATALOGUE if row.product_id == payload.product_id), None)
        if product is None:
            raise HTTPException(status_code=404, detail="No such catalogue product.")
        size = payload.size.upper()
        available = app.state.catalogue_stock[product.product_id].get(size, 0)
        if available <= 0:
            raise HTTPException(status_code=409, detail="That variant is unavailable.")
        cart = app.state.shop_carts.setdefault(customer_id, {"version": 0, "items": {}})
        line_key = (product.product_id, size)
        next_quantity = cart["items"].get(line_key, 0) + payload.quantity
        if next_quantity > min(available, 10):
            raise HTTPException(status_code=409, detail="The requested quantity exceeds current demo stock.")
        cart["items"][line_key] = next_quantity
        cart["version"] += 1
        return cart_body(customer_id)

    @app.delete("/v1/shop/cart/items/{product_id}/{size}", tags=["shop"])
    def remove_shop_cart_item(
        product_id: str,
        size: str,
        principal: Principal = Depends(customer_principal),
    ) -> dict[str, Any]:
        customer_id = require_claim(principal, "customer_id")
        cart = app.state.shop_carts.setdefault(customer_id, {"version": 0, "items": {}})
        key = (product_id, size.upper())
        if key not in cart["items"]:
            raise HTTPException(status_code=404, detail="No such cart line.")
        del cart["items"][key]
        cart["version"] += 1
        return cart_body(customer_id)

    @app.post("/v1/shop/approval", tags=["shop"])
    def approve_shop_cart(
        payload: ShopApprovalRequest,
        principal: Principal = Depends(customer_principal),
    ) -> dict[str, Any]:
        with app.state.shop_approval_lock:
            return approve_shop_cart_locked(payload, principal)

    def approve_shop_cart_locked(
        payload: ShopApprovalRequest,
        principal: Principal,
    ) -> dict[str, Any]:
        """Record an explicit authenticated-session approval for one cart snapshot."""
        customer_id = require_claim(principal, "customer_id")
        submission_key = (customer_id, payload.submission_id)
        cached = app.state.shop_approval_submissions.get(submission_key)
        if cached is not None:
            return cached

        cart = cart_body(customer_id)
        if not cart["items"]:
            raise HTTPException(status_code=409, detail="Add an item before approving a cart.")
        if payload.cart_version != cart["version"] or payload.expected_total != Decimal(cart["total"]):
            raise HTTPException(status_code=409, detail="The cart changed. Review the latest total before approving it.")
        if payload.spending_ceiling < Decimal(cart["total"]):
            raise HTTPException(status_code=422, detail="The approved spending ceiling must cover the exact cart total.")
        # The demo shopper agent has a company-set per-action limit. A customer
        # cannot raise that limit through a larger consent amount.
        shopper_max = Decimal("20000")
        if payload.spending_ceiling > shopper_max:
            raise HTTPException(status_code=422, detail=f"This demo checkout is capped at {shopper_max} INR per purchase.")
        if payload.require_returnable and any(int(item["return_days"]) <= 0 for item in cart["items"]):
            raise HTTPException(status_code=409, detail="This cart includes a final-sale item, so it does not meet your return requirement.")

        engine = governance_engine()
        if not any(item["agent_id"] == "agt_shop_01" for item in engine.list_agent_states()):
            engine.register_agent(AgentProfile(
                agent_id="agt_shop_01",
                name="IntentGuard Shop",
                allowed_actions=frozenset({"pay_external_merchant"}),
                max_action_amount=shopper_max,
                daily_budget=Decimal("50000"),
            ))
        digest = cart_digest(customer_id, cart)
        approval_id = f"shop_approval_{uuid4().hex}"
        intent = IntentPassport(
            intent_id=f"intent_{approval_id}",
            customer_id=customer_id,
            agent_id="agt_shop_01",
            action="pay_external_merchant",
            max_amount=payload.spending_ceiling,
            currency=cart["currency"],
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=10),
            required_attributes={
                "cart_digest": digest,
                "merchant": "intentguard-demo-store",
            },
            issuer="authenticated-shopper-session",
        )
        # This is a server-side intent created after an authenticated explicit
        # approval; it is not described as a customer cryptographic signature.
        engine.register_intent(intent, verify=False)
        state = {
            "approval_id": approval_id,
            "customer_id": customer_id,
            "intent_id": intent.intent_id,
            "cart_version": cart["version"],
            "digest": digest,
            "expected_total": Decimal(cart["total"]),
            "ceiling": payload.spending_ceiling,
            "require_returnable": payload.require_returnable,
            "expires_at": intent.expires_at,
            "status": "awaiting_confirmation",
            "response": None,
        }
        app.state.shop_approvals[approval_id] = state
        engine.audit_ledger.append("shop.customer_approval.recorded", {
            "approval_id": approval_id,
            "customer_id": customer_id,
            "cart_version": cart["version"],
            "cart_digest": digest,
            "expected_total": cart["total"],
            "spending_ceiling": payload.spending_ceiling,
            "require_returnable": payload.require_returnable,
            "expires_at": intent.expires_at,
            "approval_method": "authenticated_session_confirmation",
        })
        result = {
            "approval_id": approval_id,
            "status": "awaiting_confirmation",
            "cart_version": cart["version"],
            "expected_total": cart["total"],
            "spending_ceiling": str(payload.spending_ceiling),
            "require_returnable": payload.require_returnable,
            "expires_at": intent.expires_at,
            "message": "Approval recorded for this cart version and ceiling. Review the exact total and confirm the simulated purchase to continue.",
            "cryptographic_customer_signature": False,
        }
        app.state.shop_approval_submissions[submission_key] = result
        return jsonable_encoder(result)

    @app.post("/v1/shop/checkout", tags=["shop"])
    def checkout_shop_cart(
        payload: ShopCheckoutRequest,
        principal: Principal = Depends(customer_principal),
    ) -> dict[str, Any]:
        with app.state.shop_checkout_lock:
            return checkout_shop_cart_locked(payload, principal)

    def checkout_shop_cart_locked(
        payload: ShopCheckoutRequest,
        principal: Principal,
    ) -> dict[str, Any]:
        customer_id = require_claim(principal, "customer_id")
        approval = app.state.shop_approvals.get(payload.approval_id)
        if approval is None or approval["customer_id"] != customer_id:
            raise HTTPException(status_code=404, detail="No such cart approval.")
        if approval["response"] is not None:
            if (
                payload.cart_version != approval["cart_version"]
                or payload.expected_total != approval["expected_total"]
            ):
                raise HTTPException(status_code=409, detail="This approval was already used for a different confirmation.")
            return approval["response"]
        if datetime.now(timezone.utc) >= approval["expires_at"]:
            raise HTTPException(status_code=409, detail="The cart approval expired. Review and approve the cart again.")

        cart = cart_body(customer_id)
        digest = cart_digest(customer_id, cart)
        if (
            not cart["items"]
            or cart["version"] != approval["cart_version"]
            or cart["version"] != payload.cart_version
            or Decimal(cart["total"]) != approval["expected_total"]
            or Decimal(cart["total"]) != payload.expected_total
            or digest != approval["digest"]
        ):
            raise HTTPException(status_code=409, detail="Price, stock, or cart contents changed. Review the updated cart and approve it again.")
        for item in cart["items"]:
            product = next(row for row in CATALOGUE if row.product_id == item["product_id"])
            if app.state.catalogue_stock[product.product_id].get(item["size"], 0) < item["quantity"]:
                raise HTTPException(status_code=409, detail="A selected variant is no longer available. Update the cart and confirm again.")
            if approval["require_returnable"] and product.return_days <= 0:
                raise HTTPException(status_code=409, detail="A selected item no longer meets the approved return requirement.")

        request_id = f"shop_{digest[:20]}_{approval['approval_id'][-12:]}"
        action = ActionRequest(
            request_id=request_id,
            agent_id="agt_shop_01",
            customer_id=customer_id,
            action="pay_external_merchant",
            amount=Decimal(cart["total"]),
            currency=cart["currency"],
            intent_id=approval["intent_id"],
            risk_score=0,
            attributes={"cart_digest": digest, "merchant": "intentguard-demo-store"},
            submitted_by=principal.subject,
        )
        result = governance_engine().authorize_action(action)
        decision = result.decision.decision.value
        if decision != "allow" or result.lease is None or result.reservation is None:
            status_value = "pending_review" if decision == "review" else "denied"
            body = {
                "status": status_value,
                "payment_status": "not_started",
                "order": None,
                "decision": jsonable_encoder(result.decision),
                "message": "A human must review this cart before any simulated payment." if decision == "review" else "IntentGuard denied this cart. No payment was attempted.",
            }
            approval["status"] = status_value
            approval["response"] = jsonable_encoder(body)
            return approval["response"]

        try:
            payment = checkout_connector().execute(
                request_id=request_id,
                reservation_id=result.reservation.reservation_id,
                lease_token=result.lease.token,
                amount=Decimal(cart["total"]),
                currency=cart["currency"],
                cart_digest=digest,
                approval_id=approval["approval_id"],
            )
        except Exception as exc:
            try:
                governance_engine().release_reservation(
                    result.reservation.reservation_id,
                    reason="simulated_checkout_rejected",
                )
            except (KeyError, ValueError):
                pass
            governance_engine().audit_ledger.append("connector.shop_payment.rejected", {
                "request_id": request_id,
                "reservation_id": result.reservation.reservation_id,
                "reason_type": type(exc).__name__,
            })
            raise HTTPException(status_code=409, detail="The simulated checkout could not verify the lease. No order was created.") from exc

        if payment["status"] != "payment_succeeded":
            body = {
                "status": "payment_failed",
                "payment_status": "failed",
                "order": None,
                "payment_rail": "simulated",
                "message": "The simulated payment failed. No order was created and the held budget was released.",
            }
            approval["status"] = "payment_failed"
            approval["response"] = jsonable_encoder(body)
            return approval["response"]

        order_id = f"SHOP-{uuid4().hex[:12].upper()}"
        order = {
            "order_id": order_id,
            "customer_id": customer_id,
            "status": "created",
            "payment_status": "succeeded",
            "payment_rail": "simulated",
            "payment_reference": payment["payment_reference"],
            "total": cart["total"],
            "currency": cart["currency"],
            "cart_version": cart["version"],
            "created_at": datetime.now(timezone.utc),
            "items": cart["items"],
            "catalogue_source": "IntentGuard demo catalogue",
        }
        order["request_id"] = request_id
        encoded_order = jsonable_encoder(order)
        order_repository: ShopOrderRepository | None = app.state.shop_order_repository
        if order_repository is not None:
            quantities = {
                (item["product_id"], item["size"]): item["quantity"]
                for item in cart["items"]
            }
            order_repository.save(
                encoded_order,
                request_id=request_id,
                stock_quantities=quantities,
            )
            app.state.catalogue_stock = order_repository.inventory()
        else:
            app.state.shop_orders.setdefault(customer_id, []).append(encoded_order)
            for item in cart["items"]:
                app.state.catalogue_stock[item["product_id"]][item["size"]] -= item["quantity"]
        governance_engine().audit_ledger.append("shop.order.created", {
            "order_id": order_id,
            "customer_id": customer_id,
            "request_id": request_id,
            "amount": cart["total"],
            "currency": cart["currency"],
            "payment_rail": "simulated",
            "item_count": len(cart["items"]),
        })
        cart_state = app.state.shop_carts[customer_id]
        cart_state["items"].clear()
        cart_state["version"] += 1
        approval["status"] = "order_created"
        body = {
            "status": "order_created",
            "payment_status": "succeeded",
            "payment_rail": "simulated",
            "order": encoded_order,
            "decision": jsonable_encoder(result.decision),
            "message": "Simulated payment succeeded and the demo order was created. No real money moved.",
            "idempotent_replay": payment["idempotent_replay"],
        }
        approval["response"] = jsonable_encoder(body)
        return approval["response"]

    @app.get("/v1/shop/orders", tags=["shop"])
    def list_shop_orders(
        principal: Principal = Depends(customer_principal),
    ) -> list[dict[str, Any]]:
        customer_id = require_claim(principal, "customer_id")
        repository: ShopOrderRepository | None = app.state.shop_order_repository
        if repository is not None:
            return repository.list_for_customer(customer_id)
        return jsonable_encoder(app.state.shop_orders.get(customer_id, []))

    @app.post("/v1/agent/message", tags=["agent"])
    def agent_message(
        payload: AgentMessage,
        principal: Principal = Depends(customer_principal),
    ) -> dict[str, Any]:
        """Send one customer message to the governed agent.

        The agent proposes; the policy engine decides. Identity is taken from
        the request rather than from anything the model returns.
        """

        customer_id = require_claim(principal, "customer_id")
        require_match(payload.customer_id, customer_id, "customer")
        cache_key = (
            customer_id,
            payload.agent_id,
            payload.submission_id,
        ) if payload.submission_id else None
        if cache_key and cache_key in app.state.refund_submissions:
            return app.state.refund_submissions[cache_key]
        observation_fields(
            customer_id=customer_id,
            agent_id=payload.agent_id,
        )
        conversation: GovernedAgent = app.state.agent

        session_key = (customer_id, payload.agent_id)
        sessions = app.state.refund_conversations
        state = sessions.get(session_key)
        order_match = re.search(r"\b(?:ORD|SHOP)-[A-Za-z0-9-]+\b", payload.message, re.I)
        order_reference = (
            order_match.group(0).upper()
            if order_match
            else (state.get("order_reference") if state else None)
        )
        if not order_reference:
            result = {
                "reply": "Please share the order ID first (for example, ORD-8819). I’ll check the order record before asking for claim details.",
                "planner": conversation.planner.name,
                "decision": None,
                "blocked_reasons": [],
                "proposal": None,
                "authorization": None,
                "trace": None,
                "status": "awaiting_information",
                "order_source": None,
            }
            if cache_key:
                app.state.refund_submissions[cache_key] = result
            return result

        order = app.state.demo_orders.get(order_reference)
        order_source = "demo_fixture"
        if order is None:
            purchased = next(
                (item for item in (
                    app.state.shop_order_repository.list_for_customer(customer_id)
                    if app.state.shop_order_repository is not None
                    else app.state.shop_orders.get(customer_id, [])
                )
                 if item["order_id"] == order_reference),
                None,
            )
            if purchased is not None:
                order = {
                    "customer_id": customer_id,
                    "amount": Decimal(purchased["total"]),
                    "currency": purchased["currency"],
                    "days_since_delivery": 0,
                }
                order_source = "shop_order"
        # Unknown and another customer's order intentionally look identical.
        if order is None or order["customer_id"] != customer_id:
            result = {
                "reply": "I couldn’t find an order available to your account. Check the ID or contact support; no refund was proposed.",
                "planner": conversation.planner.name,
                "decision": None,
                "blocked_reasons": [],
                "proposal": None,
                "authorization": None,
                "trace": None,
                "status": "awaiting_information",
                "order_source": None,
            }
            if cache_key:
                app.state.refund_submissions[cache_key] = result
            return result

        if state is None or state.get("order_reference") != order_reference:
            state = {
                "order_reference": order_reference,
                "reason": None,
                "evidence": {},
                "submissions": set(),
            }
            sessions[session_key] = state

        # References are accepted only when the authenticated customer can
        # read the stored artifact and its stored kind matches the citation.
        for artifact in payload.evidence:
            stored = app.state.evidence_store.get(
                artifact.reference, org_id=evidence_scope(principal)
            )
            if (
                stored is None
                or stored.kind is not artifact.kind
                or not may_read_evidence(
                    stored,
                    roles=principal.roles,
                    subject=principal.subject,
                    customer_id=principal.customer_id,
                )
            ):
                raise HTTPException(status_code=404, detail="No such evidence.")
            state["evidence"][artifact.reference] = artifact.kind

        lower_message = payload.message.lower()
        reason_patterns = (
            (ClaimReason.DEFECT, r"\b(damag(ed|e)?|broken|defect(ive)?)\b"),
            (ClaimReason.NOT_DELIVERED, r"\b(not delivered|never arrived|missing parcel)\b"),
            (ClaimReason.LATE, r"\b(late|delayed|arrived after)\b"),
            (ClaimReason.CHANGED_MIND, r"\b(changed my mind|change of mind|no longer want)\b"),
        )
        for candidate, pattern in reason_patterns:
            if re.search(pattern, lower_message):
                state["reason"] = candidate
                break

        source_copy = (
            f"I found {order_reference} in your simulated order history: "
            if order_source == "shop_order"
            else f"I found {order_reference} in the IntentGuard demo order fixtures: "
        )
        prefix = (
            source_copy
            + f"{order['amount']} {order['currency']}, recorded {order['days_since_delivery']} days since delivery. "
            + ("This is a simulated order record. " if order_source == "shop_order" else "These are demo records, not a live merchant lookup. ")
        )
        if state["reason"] is None:
            result = {
                "reply": prefix + "What went wrong? Choose one: arrived damaged/defective, not delivered, arrived late, or changed your mind. I won’t guess the reason.",
                "planner": conversation.planner.name,
                "decision": None,
                "blocked_reasons": [],
                "proposal": None,
                "authorization": None,
                "trace": None,
                "status": "awaiting_information",
                "order_source": order_source,
            }
            if cache_key:
                app.state.refund_submissions[cache_key] = result
            return result

        evidence_items = tuple(
            EvidenceArtifact(kind=kind, reference=reference)
            for reference, kind in sorted(state["evidence"].items())
        )
        evidence_kinds = {item.kind.value for item in evidence_items}
        if state["reason"] is ClaimReason.DEFECT and "photo" not in evidence_kinds:
            evidence_note = (
                " No product photo is attached. A photo can be reviewed by a person, "
                "but it cannot by itself prove damage or authenticity."
            )
        else:
            evidence_note = (
                " Evidence references are stored customer uploads; their contents are untrusted "
                "and have not been automatically verified."
                if evidence_items else " No evidence has been uploaded."
            )
        trusted_claim = RefundClaim(
            reason=state["reason"],
            order_value=order["amount"],
            days_since_delivery=order["days_since_delivery"],
            evidence=frozenset(evidence_kinds),
            order_reference=order_reference,
            artifacts=evidence_items,
            complaint=None,
        )
        planner_message = (
            f"Please issue a refund of INR {order['amount']} for order {order_reference}. "
            f"Verified order value: {order['amount']} {order['currency']}. "
            f"Verified days since delivery: {order['days_since_delivery']}. "
            f"Customer-selected policy reason: {state['reason'].value}. "
            f"Available evidence kinds: {', '.join(sorted(evidence_kinds)) or 'none'}. "
            "Propose one action only, using this order value and exact reason. "
            "Do not infer facts from files or invent evidence references. "
            + evidence_note
        )
        agent_started_at = perf_counter()
        with operation_span("intentguard.agent.turn", agent_id=payload.agent_id):
            turn = conversation.send(
                planner_message,
                customer_id=customer_id,
                agent_id=payload.agent_id,
                submitted_by=principal.subject,
                trusted_claim=trusted_claim,
            )
        if turn.trace is not None:
            observation_fields(conversation_trace_id=turn.trace.trace_id)
            metrics.llm_latency.labels(
                turn.trace.provider, turn.trace.model, turn.trace.status
            ).observe(turn.trace.latency_ms / 1000)
            metrics.llm_tokens.labels(
                turn.trace.provider, turn.trace.model, "input"
            ).inc(turn.trace.input_tokens)
            metrics.llm_tokens.labels(
                turn.trace.provider, turn.trace.model, "output"
            ).inc(turn.trace.output_tokens)
        if turn.result is not None:
            metrics.authorizations.labels(turn.result.decision.decision.value).inc()
            planner_seconds = (
                turn.trace.latency_ms / 1000 if turn.trace is not None else 0.0
            )
            metrics.policy_latency.observe(
                max(0.0, perf_counter() - agent_started_at - planner_seconds)
            )
            observation_fields(
                request_id=turn.result.decision.request_id,
                intent_id=turn.proposal.intent_id if turn.proposal else None,
                policy_version=turn.result.decision.policy_version,
                decision=turn.result.decision.decision.value,
                reservation_id=(
                    turn.result.reservation.reservation_id
                    if turn.result.reservation else None
                ),
                lease_id=turn.result.lease.lease_id if turn.result.lease else None,
            )
        decision_status = (
            "pending_review" if turn.decision is not None and turn.decision.value == "review"
            else "denied" if turn.decision is not None and turn.decision.value == "deny"
            else "authorized" if turn.decision is not None and turn.decision.value == "allow"
            else "proposal_failed" if turn.error or (turn.trace and turn.trace.status in {"error", "rejected"})
            else "awaiting_information"
        )
        reply = turn.reply
        if decision_status == "authorized":
            reply = f"Authorized for {turn.proposal.amount} {turn.proposal.currency}. No refund has been executed or paid yet; an authorized operator or connector must complete execution."
        elif decision_status == "pending_review":
            reply = "This request is pending human review. No execution lease was issued, and no payment has been made. A photo is only supporting material; a reviewer must assess the case."
        response_body = jsonable_encoder(
            {
                "reply": prefix + reply,
                "planner": conversation.planner.name,
                "decision": (
                    turn.decision.value if turn.decision is not None else None
                ),
                "blocked_reasons": list(turn.blocked_reasons),
                "proposal": turn.proposal,
                "authorization": turn.result,
                # Trace diagnostics stay in the audit/observability path. The
                # browser receives operational metadata, never provider error
                # bodies or schema diagnostics that may echo hostile input.
                "trace": replace(turn.trace, error=None) if turn.trace else None,
                "status": decision_status,
                "order_source": order_source,
            }
        )
        if cache_key:
            app.state.refund_submissions[cache_key] = response_body
            while len(app.state.refund_submissions) > 1000:
                app.state.refund_submissions.pop(next(iter(app.state.refund_submissions)))
        return response_body

    @app.post("/v1/public-demo/refund-consent", tags=["demo"])
    def public_demo_refund_consent(
        principal: Principal = Depends(customer_principal),
    ) -> dict[str, Any]:
        """Record the narrow refund-agent consent for one public demo session.

        This endpoint is disabled outside the explicitly configured public
        demo. The session identity comes from the verified JWT; callers cannot
        choose another customer, agent, action, or limit. The consent is
        bounded to INR 500, matching the demo agent's server-side per-action
        cap, and still cannot issue or execute a refund by itself.
        """

        if os.getenv("INTENTGUARD_PUBLIC_DEMO", "").strip() != "1":
            raise HTTPException(status_code=404, detail="No such endpoint.")
        customer_id = require_claim(principal, "customer_id")
        engine = governance_engine()
        agent = next(
            (item for item in engine.list_agent_states() if item["agent_id"] == "agt_refund_01"),
            None,
        )
        if agent is None or not agent["active"]:
            raise HTTPException(status_code=503, detail="The demo refund helper is unavailable.")
        consented_at = datetime.now(timezone.utc)
        intent_id = "public_demo_refund_" + hashlib.sha256(
            customer_id.encode("utf-8")
        ).hexdigest()[:24]
        engine.register_intent(
            IntentPassport(
                intent_id=intent_id,
                customer_id=customer_id,
                agent_id="agt_refund_01",
                action="refund_order",
                max_amount=Decimal("500"),
                currency="INR",
                expires_at=consented_at + timedelta(hours=8),
                issuer="intentguard-public-demo-consent",
            ),
            expected_customer_id=customer_id,
            verify=False,
        )
        return {
            "status": "consent_recorded",
            "intent_id": intent_id,
            "agent_id": "agt_refund_01",
            "action": "refund_order",
            "max_amount": "500",
            "currency": "INR",
            "expires_at": consented_at + timedelta(hours=8),
            "message": "The demo agent may propose a refund up to INR 500. Policy still decides, and no payment is executed.",
        }

    @app.post("/v1/demo/bootstrap", tags=["demo"])
    def bootstrap_demo(
        principal: Principal = Depends(admin_principal),
    ) -> dict[str, Any]:
        if not app.state.demo_bootstrapped:
            seed_demo_engine(governance_engine())
            app.state.demo_bootstrapped = True
        return {
            "agents": jsonable_encoder(governance_engine().list_agent_states()),
            "fleet": {
                "stopped": governance_engine().fleet_stopped,
                "fleet_epoch": governance_engine().fleet_epoch,
            },
            "approvals": jsonable_encoder(governance_engine().list_approvals()),
            "audit_verified": governance_engine().audit_ledger.verify(),
        }

    @app.post("/v1/demo/reset", tags=["demo"])
    def reset_demo(
        principal: Principal = Depends(admin_principal),
    ) -> dict[str, Any]:
        current = governance_engine()
        if current.state_repository is not None:
            raise HTTPException(
                status_code=409,
                detail="Demo reset is disabled while durable state is configured.",
            )
        app.state.engine = PolicyEngine(
            intent_verifier=current.intent_verifier,
            lease_signer=current.lease_signer,
            policy_evaluator=current.policy_evaluator,
        )
        app.state.demo_bootstrapped = False
        app.state.refund_conversations.clear()
        app.state.refund_submissions.clear()
        app.state.shop_conversations.clear()
        app.state.shop_carts.clear()
        app.state.shop_approvals.clear()
        app.state.shop_approval_submissions.clear()
        app.state.shop_orders.clear()
        app.state.catalogue_stock = {
            product.product_id: dict(product.stock) for product in CATALOGUE
        }
        if app.state.shop_order_repository is not None:
            app.state.shop_order_repository.clear()
            app.state.shop_order_repository.reset_inventory({
                product.product_id: dict(product.stock) for product in CATALOGUE
            })
        app.state.shop_checkout = None
        app.state.agent = GovernedAgent(
            app.state.engine, planner=build_planner()
        )
        return bootstrap_demo(principal)

    @app.get("/v1/demo/benchmark", tags=["demo", "operations"])
    def demo_benchmark(
        principal: Principal = Depends(admin_principal),
    ) -> dict[str, Any]:
        return jsonable_encoder(run_benchmark())

    @app.post(
        "/v1/demo/benchmark/authorize-probe",
        tags=["demo", "operations"],
    )
    def demo_authorization_probe(
        payload: BenchmarkProbe,
        principal: Principal = Depends(admin_principal),
    ) -> dict[str, Any]:
        """Exercise the full FastAPI authorization path using isolated state."""

        started_at = perf_counter()
        result = app.state.benchmark_probe_engine.authorize_action(
            api_probe_request(payload.request_id)
        )
        server_processing_ms = round((perf_counter() - started_at) * 1000, 4)
        if result.reservation is not None:
            app.state.benchmark_probe_engine.release_reservation(
                result.reservation.reservation_id,
                reason="benchmark_probe_cleanup",
            )
        return {
            "decision": result.decision.decision.value,
            "server_processing_ms": server_processing_ms,
        }

    return app


app = create_app()


def run() -> None:
    """Run the development API via the installed console script."""

    import uvicorn

    # Entry points opt into .env; importing the library never touches the disk.
    loaded = load_env_file()
    if loaded:
        print(f"Loaded {', '.join(sorted(loaded))} from .env")

    uvicorn.run("intentguard.api:app", host="127.0.0.1", port=8000, reload=True)
