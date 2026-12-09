export type ApiDecision = "allow" | "deny" | "review";

/** The values the engine itself compared. Absent for boolean checks. */
export type ApiFindingContext = {
  /** The ceiling policy set, in the request's currency. */
  limit: string | number | null;
  /** The value that breached `limit`. Engine-side, never echoed request text. */
  actual: string | number | null;
  /** Actions this agent's policy permits. Unordered -- sort before display. */
  permitted: string[] | null;
};

export type ApiFinding = {
  code: string;
  message: string;
  blocking: boolean;
  context: ApiFindingContext | null;
};

export type ApiRiskAssessment = {
  /** Self-reported by the agent. Untrusted: it can only raise the effective score. */
  declared: number;
  /** Computed by the gateway from state the agent cannot forge. */
  derived: number;
  signals: string[];
};

export type ApiAuthorization = {
  decision: {
    request_id: string;
    decision: ApiDecision;
    findings: ApiFinding[];
    remaining_daily_budget: string;
    policy_version: string;
    risk: ApiRiskAssessment | null;
    remedy: ApiRemedy | null;
  };
  reservation: {
    reservation_id: string;
    status: "held" | "committed" | "released" | "expired";
  } | null;
  lease: {
    lease_id: string;
    expires_at: string;
    fleet_epoch: number;
    action: string;
    amount: string;
    currency: string;
    issuer: string;
    audience: string;
    key_id: string;
    token: string;
  } | null;
};

export type ApiRefundResult = {
  status: "refunded" | "duplicate" | "reconciliation_required";
  request_id: string;
  order_reference: string;
  provider_reference: string;
  amount: string;
  currency: string;
  message: string;
  idempotent_replay: boolean;
};

export type ApiAgent = {
  agent_id: string;
  name: string;
  active: boolean;
  revoked: boolean;
  allowed_actions: string[];
  max_action_amount: string;
  daily_budget: string;
  spent_today: string;
  reserved_today: string;
  remaining_budget: string;
};

export type ApiApproval = {
  request_id: string;
  agent_id: string;
  action: string;
  amount: string;
  currency: string;
  risk_score: number;
  created_at: string;
  status: "pending" | "approved" | "rejected";
  reviewer: string | null;
  reason: string | null;
  resolved_at: string | null;
};

export type ApiAuditEvent = {
  sequence: number;
  occurred_at: string;
  event_type: string;
  payload: Record<string, unknown>;
  previous_hash: string;
  event_hash: string;
};

export type ApiAuditStatus = {
  verified: boolean;
  event_count: number;
  head_hash: string;
  /** Tracked outside the chain, so truncation of the newest events is visible. */
  expected_event_count: number;
  expected_head_hash: string;
  /** 1-based position of the first broken link, or null when the chain is intact. */
  first_invalid_link: number | null;
};

export type ApiBenchmark = {
  iterations: number;
  acceptance: {
    total: number;
    passed: number;
    failed: number;
    category_count: number;
    categories: string[];
    failures: Array<Record<string, unknown>>;
    results: Array<Record<string, unknown>>;
  };
  engine_latency_ms: {
    scope: "in_process_policy_engine";
    p50: number;
    p95: number;
    p99: number;
  };
  concurrency: {
    requests: number;
    allowed: number;
    budget: string;
    reserved_total: string;
    overspend_violations: number;
  };
  audit_chain_verified: boolean;
};

export type ApiRoundTripBenchmark = {
  scope: "browser_to_fastapi_authorization";
  iterations: number;
  p50: number;
  p95: number;
  p99: number;
};

export type ApiPolicyVersion = {
  version_id: string;
  source: string;
  status: "draft" | "published" | "retired";
  created_at: string;
  created_by: string;
  description: string;
  based_on: string | null;
};

export type ApiRefundPolicy = {
  evaluator: "opa_rego" | "builtin";
  version: string;
  source_path: string;
  source: string | null;
};

export type ApiProduct = {
  product_id: string;
  name: string;
  category: string;
  color: string;
  price: string;
  currency: string;
  sizes: string[];
  available_sizes: string[];
  return_days: number;
  shipping_fee: string;
  material: string;
  description: string;
  image: string;
  catalogue_source: string;
};

export type ApiShopCart = {
  version: number;
  items: (ApiProduct & { size: string; quantity: number; line_total: string })[];
  subtotal: string;
  shipping: string;
  total: string;
  currency: string;
};

export type ApiShopApproval = {
  approval_id: string;
  status: "awaiting_confirmation";
  cart_version: number;
  expected_total: string;
  spending_ceiling: string;
  require_returnable: boolean;
  expires_at: string;
  message: string;
  cryptographic_customer_signature: false;
};

export type ApiShopOrder = {
  order_id: string;
  status: "created";
  payment_status: "succeeded";
  payment_rail: "simulated";
  payment_reference: string;
  total: string;
  currency: string;
  created_at: string;
  items: ApiShopCart["items"];
  catalogue_source: string;
};

export type ApiShopCheckout = {
  status: "order_created" | "pending_review" | "denied" | "payment_failed";
  payment_status: "succeeded" | "not_started" | "failed";
  payment_rail?: "simulated";
  order: ApiShopOrder | null;
  message: string;
};

export type ApiShopSearch = {
  status: "results" | "no_match";
  assistant_message: string;
  conversation_id: string;
  constraints: {
    category: string | null;
    color: string | null;
    max_price: string | null;
    returnable: boolean | null;
    size: string | null;
    preferences: string[];
  };
  products: ApiProduct[];
  catalogue_source: string;
};

/** One turn of the governed conversation. The agent proposes; it never decides. */
export type ApiAgentTurn = {
  reply: string;
  /** Which planner produced the proposal: "scripted", or "<provider>:<model>". */
  planner: string;
  decision: ApiDecision | null;
  status: "awaiting_information" | "denied" | "pending_review" | "authorized" | "proposal_failed";
  order_source: "demo_fixture" | null;
  blocked_reasons: string[];
  proposal: {
    intent_id: string;
    action: string;
    amount: string;
    currency: string;
    rationale: string;
    risk_score: number;
    claim: ApiClaim | null;
  } | null;
  authorization: ApiAuthorization | null;
};

export type ApiEvidenceKind = "photo" | "receipt" | "courier_scan";

/** A citation into the merchant's systems, never bytes the gateway serves. */
export type ApiEvidenceArtifact = {
  kind: ApiEvidenceKind;
  reference: string;
};

export type ApiClaimReason =
  | "defect"
  | "not_delivered"
  | "late"
  | "changed_mind";

export type ApiClaim = {
  reason: ApiClaimReason;
  order_value: string;
  days_since_delivery: number;
  order_reference: string | null;
  artifacts: ApiEvidenceArtifact[];
  /** The customer's own words. Untrusted: render as a quotation, never as
   *  chrome, and never with dangerouslySetInnerHTML. */
  complaint: string | null;
};

/** What policy will honour -- an envelope, not an instruction. */
export type ApiRemedy = {
  kind: "refund_to_source" | "store_credit" | "shipping_refund" | "reschedule" | "none";
  cap: string | number;
};

export type ActionPayload = {
  request_id: string;
  agent_id: string;
  action: string;
  amount: string;
  currency: string;
  intent_id: string;
  risk_score: number;
  attributes: Record<string, unknown>;
  claim?: {
    reason: ApiClaimReason;
    order_value: string;
    days_since_delivery: number;
    order_reference?: string;
    artifacts?: ApiEvidenceArtifact[];
    complaint?: string;
  };
};

/** The seeded demo customer. The gateway takes the real one from the token
 *  and rejects a mismatch, so this is a convenience, not an identity claim. */
export const DEMO_CUSTOMER_ID = "demo-customer";

const API_BASE_URL =
  process.env.NEXT_PUBLIC_PUBLIC_DEMO === "true"
    ? "/api/public-demo/backend"
    : process.env.NEXT_PUBLIC_INTENTGUARD_API_URL ?? "http://127.0.0.1:8000";
const ACCESS_TOKEN = process.env.NEXT_PUBLIC_INTENTGUARD_ACCESS_TOKEN;
const AGENT_ACCESS_TOKEN =
  process.env.NEXT_PUBLIC_INTENTGUARD_AGENT_ACCESS_TOKEN ?? ACCESS_TOKEN;
const OPERATOR_ACCESS_TOKEN =
  process.env.NEXT_PUBLIC_INTENTGUARD_OPERATOR_ACCESS_TOKEN ?? ACCESS_TOKEN;
const REVIEWER_ACCESS_TOKEN =
  process.env.NEXT_PUBLIC_INTENTGUARD_REVIEWER_ACCESS_TOKEN ?? ACCESS_TOKEN;
const CUSTOMER_ACCESS_TOKEN =
  process.env.NEXT_PUBLIC_INTENTGUARD_CUSTOMER_ACCESS_TOKEN ?? ACCESS_TOKEN;

/**
 * A bearer token names the single agent it may act for, so driving several
 * agents needs one token each. Keyed by agent id; falls back to the single
 * agent token when the map is absent.
 */
const AGENT_TOKENS: Record<string, string> = (() => {
  const raw = process.env.NEXT_PUBLIC_INTENTGUARD_AGENT_TOKENS;
  if (!raw) return {};
  try {
    return JSON.parse(raw) as Record<string, string>;
  } catch {
    return {};
  }
})();

function tokenForAgent(agentId: string) {
  return AGENT_TOKENS[agentId] ?? AGENT_ACCESS_TOKEN;
}

/** An API error that keeps its HTTP status, so 401 can be told from a
 *  network failure. Both used to surface as "Backend offline". */
export class ApiError extends Error {
  readonly status: number;

  constructor(message: string, status: number) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

async function apiRequest<T>(
  path: string,
  init?: RequestInit,
  accessToken = ACCESS_TOKEN,
): Promise<T> {
  const publicDemo = process.env.NEXT_PUBLIC_PUBLIC_DEMO === "true";
  const response = await fetch(`${API_BASE_URL}${path}`, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      ...(!publicDemo && accessToken ? { Authorization: `Bearer ${accessToken}` } : {}),
      ...init?.headers,
    },
    credentials: publicDemo ? "same-origin" : init?.credentials,
  });

  if (!response.ok) {
    const body = (await response.json().catch(() => null)) as
      | { detail?: string }
      | null;
    throw new ApiError(
      body?.detail ?? `IntentGuard API returned ${response.status}.`,
      response.status,
    );
  }

  if (response.status === 204) {
    return undefined as T;
  }
  return (await response.json()) as T;
}

export type ApiStoredEvidence = {
  reference: string;
  kind: ApiEvidenceKind;
  media_type: string;
  byte_length: number;
};

/** Upload one evidence image and get back the reference a claim can cite.
 *
 *  Base64 rather than multipart, matching the gateway: see upload_evidence.
 *  The file is read in the browser, so nothing is sent until the customer
 *  actually submits. */
export async function uploadEvidence(
  file: File,
  kind: ApiEvidenceKind,
): Promise<ApiStoredEvidence> {
  const bytes = new Uint8Array(await file.arrayBuffer());
  let binary = "";
  // Chunked: String.fromCharCode(...bytes) blows the argument limit on
  // anything larger than a small thumbnail.
  const chunk = 0x8000;
  for (let index = 0; index < bytes.length; index += chunk) {
    binary += String.fromCharCode(...bytes.subarray(index, index + chunk));
  }
  return apiRequest<ApiStoredEvidence>(
    "/v1/evidence",
    {
      method: "POST",
      body: JSON.stringify({ kind, content_base64: btoa(binary) }),
    },
    CUSTOMER_ACCESS_TOKEN ?? ACCESS_TOKEN,
  );
}

/** Fetch stored evidence as an object URL.
 *
 *  An <img src> cannot carry an Authorization header, and the endpoint
 *  requires one -- so the bytes are fetched with the token and handed to the
 *  browser as a blob. Callers must revoke the URL when the image unmounts,
 *  or the blob is retained for the life of the document. */
export async function fetchEvidenceObjectUrl(reference: string): Promise<string> {
  const response = await fetch(`${API_BASE_URL}/v1/evidence/${reference}`, {
    headers:
      process.env.NEXT_PUBLIC_PUBLIC_DEMO !== "true" && ACCESS_TOKEN
        ? { Authorization: `Bearer ${ACCESS_TOKEN}` }
        : {},
    credentials:
      process.env.NEXT_PUBLIC_PUBLIC_DEMO === "true" ? "same-origin" : undefined,
  });
  if (!response.ok) {
    throw new ApiError(`Evidence ${reference} is unavailable.`, response.status);
  }
  return URL.createObjectURL(await response.blob());
}

export function bootstrapDemo() {
  return apiRequest("/v1/demo/bootstrap", { method: "POST" });
}

export function resetDemo() {
  return apiRequest("/v1/demo/reset", { method: "POST" });
}

export function getAgents() {
  return apiRequest<ApiAgent[]>("/v1/agents");
}

export function getFleetStatus() {
  return apiRequest<{ stopped: boolean; fleet_epoch: number }>("/v1/fleet/status");
}

export function getApprovals() {
  return apiRequest<ApiApproval[]>("/v1/approvals");
}

export function getAuditEvents() {
  return apiRequest<ApiAuditEvent[]>("/v1/audit/events");
}

export function getAuditStatus() {
  return apiRequest<ApiAuditStatus>("/v1/audit/status");
}

export function getBenchmark() {
  return apiRequest<ApiBenchmark>("/v1/demo/benchmark");
}

function percentile(values: number[], percentileValue: number) {
  const ordered = [...values].sort((left, right) => left - right);
  const index = Math.max(
    0,
    Math.min(
      ordered.length - 1,
      Math.round((ordered.length - 1) * percentileValue),
    ),
  );
  return ordered[index];
}

export async function runApiRoundTripBenchmark(
  iterations = 25,
): Promise<ApiRoundTripBenchmark> {
  if (!Number.isInteger(iterations) || iterations < 1) {
    throw new Error("API benchmark iterations must be a positive integer.");
  }

  const runId = `${Date.now()}-${Math.random().toString(36).slice(2, 9)}`;
  const probe = (index: number, phase: string) =>
    apiRequest<{ decision: ApiDecision; server_processing_ms: number }>(
      "/v1/demo/benchmark/authorize-probe",
      {
        method: "POST",
        body: JSON.stringify({
          request_id: `probe-${runId}-${phase}-${index}`,
        }),
      },
    );

  for (let index = 0; index < 3; index += 1) {
    await probe(index, "warmup");
  }

  const samples: number[] = [];
  for (let index = 0; index < iterations; index += 1) {
    const startedAt = performance.now();
    const response = await probe(index, "measured");
    if (response.decision !== "allow") {
      throw new Error("The API authorization probe did not receive an allow decision.");
    }
    samples.push(performance.now() - startedAt);
  }

  return {
    scope: "browser_to_fastapi_authorization",
    iterations,
    p50: Number(percentile(samples, 0.5).toFixed(3)),
    p95: Number(percentile(samples, 0.95).toFixed(3)),
    p99: Number(percentile(samples, 0.99).toFixed(3)),
  };
}

export function authorizeAction(payload: ActionPayload) {
  return apiRequest<ApiAuthorization>(
    "/v1/actions/authorize",
    {
      method: "POST",
      body: JSON.stringify(payload),
    },
    tokenForAgent(payload.agent_id),
  );
}

export function releaseAuthorization(authorization: ApiAuthorization) {
  if (!authorization.reservation) return Promise.resolve();
  return apiRequest(
    `/v1/reservations/${authorization.reservation.reservation_id}/release`,
    { method: "POST", body: JSON.stringify({ reason: "refund_case_not_executable" }) },
    AGENT_ACCESS_TOKEN,
  );
}

export async function executeRefund(
  authorization: ApiAuthorization,
  input: {
    agentId: string;
    customerId: string;
    action: string;
    orderReference: string;
  },
): Promise<ApiRefundResult> {
  if (!authorization.reservation || !authorization.lease) {
    throw new Error("The authorization did not include a refund lease.");
  }
  const baseUrl = (
    process.env.NEXT_PUBLIC_INTENTGUARD_CONNECTOR_URL ?? "http://127.0.0.1:8100"
  ).replace(/\/$/, "");
  const response = await fetch(`${baseUrl}/v1/refunds`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      request_id: authorization.decision.request_id,
      reservation_id: authorization.reservation.reservation_id,
      agent_id: input.agentId,
      customer_id: input.customerId,
      action: input.action,
      order_reference: input.orderReference,
      amount: authorization.lease.amount,
      currency: authorization.lease.currency,
      lease_token: authorization.lease.token,
    }),
  });
  if (!response.ok) {
    const body = (await response.json().catch(() => null)) as
      | { detail?: string }
      | null;
    throw new ApiError(
      body?.detail ?? "The protected refund connector refused the request.",
      response.status,
    );
  }
  return (await response.json()) as ApiRefundResult;
}

export function setAgentRevocation(agentId: string, revoked: boolean) {
  return apiRequest(
    `/v1/agents/${agentId}/${revoked ? "revoke" : "restore"}`,
    { method: "POST" },
    OPERATOR_ACCESS_TOKEN,
  );
}

export function updateAgentPolicy(
  agentId: string,
  policy: {
    allowed_actions: string[];
    max_action_amount: string;
    daily_budget: string;
    active: boolean;
  },
) {
  return apiRequest<{ agent: ApiAgent; policy_version: string }>(
    `/v1/agents/${agentId}/policy`,
    {
      method: "PUT",
      body: JSON.stringify({
        ...policy,
        reason: "Policy published from the IntentGuard operator console",
      }),
    },
    OPERATOR_ACCESS_TOKEN,
  );
}

export function setFleetStop(stopped: boolean) {
  return apiRequest(
    `/v1/fleet/${stopped ? "stop" : "resume"}`,
    {
      method: "POST",
      body: stopped
        ? JSON.stringify({ reason: "Emergency stop activated by the operator console" })
        : undefined,
    },
    OPERATOR_ACCESS_TOKEN,
  );
}

export function resolveApproval(requestId: string, approved: boolean) {
  return apiRequest<ApiAuthorization | ApiApproval>(
    `/v1/approvals/${requestId}/${approved ? "approve" : "reject"}`,
    {
      method: "POST",
      body: JSON.stringify({
        reason: approved
          ? "Card-member intent and transaction context verified"
          : "Risk could not be resolved by the operator",
      }),
    },
    REVIEWER_ACCESS_TOKEN,
  );
}

/** Send one customer message to the governed agent. */
export function sendAgentMessage(
  agentId: string,
  message: string,
  evidence: ApiEvidenceArtifact[] = [],
  submissionId = crypto.randomUUID(),
) {
  return apiRequest<ApiAgentTurn>(
    "/v1/agent/message",
    {
      method: "POST",
      body: JSON.stringify({
        customer_id: DEMO_CUSTOMER_ID,
        agent_id: agentId,
        message,
        evidence,
        submission_id: submissionId,
      }),
    },
    CUSTOMER_ACCESS_TOKEN,
  );
}

export function getPolicyVersions() {
  return apiRequest<ApiPolicyVersion[]>("/v1/policies", undefined, OPERATOR_ACCESS_TOKEN);
}

export function getRefundPolicy() {
  return apiRequest<ApiRefundPolicy>("/v1/refund-policy", undefined, OPERATOR_ACCESS_TOKEN);
}

export function getCatalogue() {
  return apiRequest<ApiProduct[]>("/v1/catalogue");
}

export function searchShop(message: string, conversationId: string) {
  return apiRequest<ApiShopSearch>("/v1/shop/chat", {
    method: "POST",
    body: JSON.stringify({ message, conversation_id: conversationId }),
  });
}

export function getShopCart() {
  return apiRequest<ApiShopCart>("/v1/shop/cart");
}

export function addShopCartItem(productId: string, size: string, quantity = 1) {
  return apiRequest<ApiShopCart>("/v1/shop/cart/items", {
    method: "POST",
    body: JSON.stringify({ product_id: productId, size, quantity }),
  });
}

export function removeShopCartItem(productId: string, size: string) {
  return apiRequest<ApiShopCart>(
    `/v1/shop/cart/items/${encodeURIComponent(productId)}/${encodeURIComponent(size)}`,
    { method: "DELETE" },
  );
}

export function approveShopCart(args: {
  cart_version: number;
  expected_total: string;
  spending_ceiling: string;
  require_returnable: boolean;
}) {
  return apiRequest<ApiShopApproval>("/v1/shop/approval", {
    method: "POST",
    body: JSON.stringify({ ...args, submission_id: crypto.randomUUID() }),
  });
}

export function confirmShopCheckout(approvalId: string, cartVersion: number, expectedTotal: string) {
  return apiRequest<ApiShopCheckout>("/v1/shop/checkout", {
    method: "POST",
    body: JSON.stringify({ approval_id: approvalId, cart_version: cartVersion, expected_total: expectedTotal }),
  });
}

export function getShopOrders() {
  return apiRequest<ApiShopOrder[]>("/v1/shop/orders");
}
