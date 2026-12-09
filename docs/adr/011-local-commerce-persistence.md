# ADR 011: Persist Local Commerce State in SQLite

**Status:** Accepted
**Date:** 2026-12-09

## Context

The governed commerce demo created simulated orders and decremented catalogue stock, but process memory was the source of truth. Restarting the local API lost Orders history and restored stock, so the Orders → refund journey was not durable.

## Decision

The local demo uses a small SQLite repository for simulated shop orders and demo inventory. The launcher stores it at `.runtime/shop-orders.sqlite3` inside the project; `.runtime/` is ignored by Git. The repository creates fixture inventory only for missing rows, preserving consumed quantities across restarts. A successful simulated purchase writes its customer-scoped order and decrements the selected variants in one SQLite transaction. The Orders API and refund lookup query the repository by authenticated customer ID.

`reset_demo` clears local orders and restores the labelled demo inventory. The repository remains injectable in tests. Deployments that need shared inventory, multi-process reservations, or merchant synchronization must replace this demo repository with an appropriate transactional commerce adapter; local SQLite is not presented as a production stock service.

## Consequences

- Orders survive a local API restart and remain scoped to the authenticated customer.
- Duplicate persistence writes do not decrement stock twice.
- Insufficient inventory rolls back the order write and decrement together.
- The demo database stays in the project and out of source control.
- Authorization, short-lived execution leases, simulated payment, evidence access, and audit controls remain separate and unchanged.

## Verification

API tests cover restart reads, customer isolation, duplicate writes, stock decrement, and rollback on insufficient inventory.
