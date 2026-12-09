# ADR 009: Build a governed commerce journey on the existing stack

- Status: Accepted; implementation proceeds in verified slices
- Date: 2026-12-09
- Supersedes no earlier decision; extends ADRs 001–008

## Context

IntentGuard currently demonstrates authorization, budgets, short-lived leases,
human review, an append-only audit chain, evidence access controls, and a
simulated refund connector. The customer UI is still a governance demo rather
than a shopping journey. Replacing the stack would discard the existing policy
boundary and delay a reviewable product.

## Decisions

1. Keep Python/FastAPI for the gateway and TypeScript/React for the customer
   UI. Add commerce in slices and preserve the existing engine, policy, lease,
   audit, and evidence interfaces.
2. Start with a controlled backend catalogue. Product identity, price,
   variant availability, shipping, and return terms come only from catalog
   records. Descriptions and uploads remain untrusted data; they never grant
   permission or modify a cart.
   When a model provider is configured, the shopping assistant uses a strict,
   allowlisted query-extraction tool. The backend validates those filters and
   performs the catalogue search; it builds customer-facing comparisons only
   from returned catalogue records. Provider or schema failures fall back to
   the bounded deterministic parser. With no configured provider, the same
   deterministic path is used.
3. Browsing and assistant follow-up do not reserve budget or request an
   execution lease. Purchase permission must identify the customer, selected
   items and variants, quantities, merchant, currency, spending ceiling, and
   current cart version/total. Material cart or price changes require fresh
   confirmation.
4. Checkout is a clearly labelled simulated rail. A policy ALLOW means an
   action was authorized; it does not mean payment or order creation succeeded.
   Only a confirmed connector result may produce a paid order state.
5. A normal button click is recorded as approval received through the
   authenticated session, not represented as a cryptographic customer
   signature. Any deployment requiring non-repudiation needs a separately
   specified signing or step-up authentication mechanism.
6. Customer navigation is Shop, Cart, Orders, and Help. Governance controls,
   policy source, approval queue, and ledger remain in an operator view behind
   existing role checks.
7. Order facts used by a refund come from an authenticated merchant lookup or
   explicitly labelled demo fixtures. Claim facts and evidence references are
   reconstructed from those records and the authorized evidence store; model
   output cannot supply them.

## Consequences

- Product search can be useful without purchase authority.
- Local orders and inventory persist in SQLite (ADR 011). Conversations,
  carts, approvals, and duplicate-submission caches remain process-local;
  multi-worker or production checkout requires durable, tenant-bound versions
  of those stores and shared idempotency before release.
- Payment credentials and the simulated rail are outside the model boundary.
- No real merchant automation, real-money payment, or unverified product fact
  is implied by the demo.

## Verification

Each implementation slice records its tested routes and remaining limits in
the project workflow and release notes. A UI build alone does not verify the
shopping journey; browser exercise and backend authorization tests are
required before calling checkout complete.
