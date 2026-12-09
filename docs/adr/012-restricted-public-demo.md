# ADR 012: Restricted public demo sessions on Render

- Status: Accepted and implemented for the public demo deployment
- Date: 2026-12-09
- Scope: Render demo only; this is not a production customer identity system

## Context

The local console receives administrator, reviewer, operator, agent, and
customer JWTs from a loopback-only development issuer. Publishing those tokens
in a public frontend would expose governance controls. Reusing one public
customer token would also mix customers' orders, evidence, and conversations.

## Decision

1. Render serves a customer-only public demo surface. The operator workspace
   stays available only in the local development build.
2. The browser receives a random, `HttpOnly`, `Secure`-in-production,
   `SameSite=Lax` session cookie. The Next.js server signs a short-lived RS256
   token for one customer ID derived from that cookie. The access token and
   signing key remain server-side; the API gets only the public JWKS.
3. A same-origin backend proxy exposes an explicit allowlist of customer shop,
   order, evidence, and refund-chat endpoints. Operator and administration
   routes are not proxied. The API's existing role checks remain in force.
4. Starting a session records a customer-scoped refund intent only after the
   customer accepts it. It is restricted to `agt_refund_01`, `refund_order`,
   INR 500, and eight hours. The agent can propose; the policy engine decides;
   the public demo has no path to the operator refund executor.
5. The Render service runs with the Rego evaluator. The simulated checkout
   rail moves no real money. No real merchant/payment connection is configured.

## Consequences and limits

- Carts, orders, conversations, and uploaded evidence are scoped by the random
  customer ID. The catalogue stock, demo agent budget, and audit history are
  shared demonstration state. Public users can therefore affect the shared
  demo experience, but cannot access another session's customer records.
- API governance state, evidence, and conversations are process-local in this
  configuration. Render restarts or free-instance suspension can clear them.
- The demo signer is generated in the frontend server process at startup and
  exposes only its public JWK. One Render instance is required so an API
  request can be verified against that instance's current key.
- This does not provide account recovery, durable identity, production tenant
  separation, or real payment execution. Production deployment requires a
  real identity provider and durable per-tenant stores.

## Verification

The API tests verify that the consent endpoint is disabled by default, seeds
only the explicitly enabled public demo, gives a customer only its own bounded
intent, and does not grant operator access. The frontend is typechecked and
built separately; Render's blueprint validator checks both service definitions.
