# ADR 010: Collect verified refund context before policy evaluation

- Status: Implemented for the local demo conversation; durable state remains open
- Date: 2026-12-09
- Extends ADR 003 and ADR 008

## Context

The chat planner treated an order-only request as an action request. A live
Groq response proposed amount `0`; Pydantic rejected it, but the customer was
told the provider could not be reached. Separately, ADR 008 correctly denied a
claim-less settlement, but the chat offered no way to supply the missing facts.

## Decisions

1. Ask for an order ID before planning. In the local demo, retrieve only from
   labelled fixtures; an unknown ID and another customer's ID receive the same
   response. Production must substitute an authenticated merchant lookup.
2. Ask for a policy reason when absent. Order value and delivery age are taken
   from the order record. They are never inferred from customer wording or
   model output.
3. Attachments reuse `/v1/evidence`. The message endpoint rechecks organisation,
   customer read access, and stored evidence kind before accepting a reference.
   The model cannot invent claim fields or citations; the gateway rebuilds the
   claim from the collected facts and stored references.
4. Incomplete turns return `awaiting_information` without invoking the model,
   policy engine, budget ledger, or lease signer. No funds are held while a
   customer replies.
5. A photo is unverified supporting material. Since the demo cannot establish
   damage or authenticity from pixels, a damage claim with a photo is sent to
   the existing human-approval path (risk score is raised; policy still has
   the final say). No success or payment is reported before connector
   confirmation.
6. Planner failures are classified into connectivity, provider response, and
   invalid output. Safe messages go to the customer; sanitized diagnostics
   (field locations/types, not raw inputs) stay in the audit/operations path.
7. The local conversation and evidence stores remain process-local, matching
   the demo architecture. Durable multi-process conversation/evidence state is
   not claimed.

## Verification

`tests/test_agent.py` reproduces and pins the zero-amount schema failure and
the customer-safe failure copy. `tests/test_api.py` covers order-first follow
up, missing reason, unknown/other-customer IDs, a multi-turn claim, stored photo
and pending human review, denial by policy, and duplicate submission replay.
