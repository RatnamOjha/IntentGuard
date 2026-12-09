# IntentGuard refund desk — 90-second demo

IntentGuard checks an agent's proposed refund against customer intent, the
agent's limits, evidence requirements, current budget, risk, and emergency
controls. A separate connector records an allowed result in a **simulated rail**.
No external refund or payment is made.

## Start

From the project root, run:

```bash
./scripts/start-demo.sh
```

Open the local URL printed by the script. The launcher starts the governance
API, local demo identity provider, protected action connector, and console. It
uses in-memory state unless a database URL is configured. Select **Reset demo**
before recording.

## Walkthrough

### 0–15 seconds — state the promise

“The agent proposes what to do. IntentGuard decides whether it is allowed. An
allowed refund still needs a signed, order-bound lease before the separate
connector records it.”

Point to the case queue, the proposal, and the evidence citations. Evidence and
customer statements are marked as claims; the demo does not verify them against
merchant systems.

### 15–35 seconds — record a routine refund

Open the **₹380 damaged mug** case and run it through IntentGuard. Show the
policy decision, the order-bound lease, the simulated connector response, and
the audit event. Explain that a retry is idempotent and a second request ID for
the same order is blocked from recording another refund. The response is a
demo record, not a payment.

### 35–50 seconds — refuse an oversized proposal

Open the **₹4,200 damaged dinner set** case. The tier-one agent's limit is
₹500, so the policy refuses the proposal before the connector runs. Point to
the stable finding and unchanged spend.

“The model's proposed amount does not change the customer's authorization or
the agent's limit.”

### 50–65 seconds — review a high-risk case

Open the **₹4,800 goodwill credit** case. It enters human review. Approve it and
show the fresh lease, demo connector result, and decision record. Rejecting it
creates no refund execution.

### 65–78 seconds — stop the fleet

Activate **Emergency stop**, then retry an otherwise valid case. The connector
rejects the stale fleet epoch. Resume the fleet; the old lease remains invalid.

### 78–90 seconds — show the record

Open the audit feed and show the policy decision and `connector.refund.succeeded`
event. The feed records the order reference and simulated provider reference;
the immutable audit omits the customer's free-text complaint.

## Product boundary

- Refund cases and uploaded evidence in this demo are local prototype data.
- Cited evidence is not checked against a merchant order system.
- The refund rail returns deterministic demo references and moves no money.
- Real payment-provider integration requires provider idempotency and outcome
  reconciliation before it can be treated as executable payment handling.

## Recording checklist

1. Show the case, claim, and evidence citations.
2. Show one allowed demo refund and its connector audit event.
3. Show the oversized proposal refused before connector execution.
4. Show a high-risk case waiting for a human.
5. Show emergency stop invalidating an outstanding lease.

Do not show access tokens, `.env` files, local passwords, or raw customer
prompts.
