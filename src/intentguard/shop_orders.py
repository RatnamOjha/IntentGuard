"""SQLite persistence for the local simulated shop's customer orders."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from threading import RLock
from typing import Any


class ShopOrderRepository:
    """Persist simulated orders with customer-scoped reads and idempotent writes."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = RLock()
        with self._connect() as connection:
            connection.execute("""
                CREATE TABLE IF NOT EXISTS shop_orders (
                    order_id TEXT PRIMARY KEY,
                    request_id TEXT NOT NULL UNIQUE,
                    customer_id TEXT NOT NULL,
                    order_json TEXT NOT NULL
                )
            """)
            connection.execute(
                "CREATE INDEX IF NOT EXISTS shop_orders_customer ON shop_orders(customer_id)"
            )
            connection.execute("""
                CREATE TABLE IF NOT EXISTS shop_inventory (
                    product_id TEXT NOT NULL,
                    size TEXT NOT NULL,
                    quantity INTEGER NOT NULL CHECK(quantity >= 0),
                    PRIMARY KEY(product_id, size)
                )
            """)

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=10)
        connection.row_factory = sqlite3.Row
        return connection

    def ensure_inventory(self, inventory: dict[str, dict[str, int]]) -> None:
        with self._lock, self._connect() as connection:
            connection.executemany(
                "INSERT OR IGNORE INTO shop_inventory(product_id, size, quantity) VALUES (?, ?, ?)",
                [
                    (product_id, size, quantity)
                    for product_id, sizes in inventory.items()
                    for size, quantity in sizes.items()
                ],
            )

    def inventory(self) -> dict[str, dict[str, int]]:
        with self._lock, self._connect() as connection:
            rows = connection.execute(
                "SELECT product_id, size, quantity FROM shop_inventory"
            ).fetchall()
        result: dict[str, dict[str, int]] = {}
        for row in rows:
            result.setdefault(row["product_id"], {})[row["size"]] = row["quantity"]
        return result

    def reset_inventory(self, inventory: dict[str, dict[str, int]]) -> None:
        with self._lock, self._connect() as connection:
            connection.execute("DELETE FROM shop_inventory")
            connection.executemany(
                "INSERT INTO shop_inventory(product_id, size, quantity) VALUES (?, ?, ?)",
                [
                    (product_id, size, quantity)
                    for product_id, sizes in inventory.items()
                    for size, quantity in sizes.items()
                ],
            )

    def save(
        self,
        order: dict[str, Any],
        *,
        request_id: str,
        stock_quantities: dict[tuple[str, str], int] | None = None,
    ) -> None:
        encoded = json.dumps(order, sort_keys=True, separators=(",", ":"))
        with self._lock, self._connect() as connection:
            inserted = connection.execute(
                "INSERT OR IGNORE INTO shop_orders(order_id, request_id, customer_id, order_json) VALUES (?, ?, ?, ?)",
                (order["order_id"], request_id, order["customer_id"], encoded),
            )
            if inserted.rowcount == 0:
                return
            for (product_id, size), quantity in (stock_quantities or {}).items():
                changed = connection.execute(
                    "UPDATE shop_inventory SET quantity = quantity - ? "
                    "WHERE product_id = ? AND size = ? AND quantity >= ?",
                    (quantity, product_id, size, quantity),
                )
                if changed.rowcount != 1:
                    raise ValueError("Selected catalogue inventory is no longer available")

    def list_for_customer(self, customer_id: str) -> list[dict[str, Any]]:
        with self._lock, self._connect() as connection:
            rows = connection.execute(
                "SELECT order_json FROM shop_orders WHERE customer_id = ? ORDER BY rowid",
                (customer_id,),
            ).fetchall()
        return [json.loads(row["order_json"]) for row in rows]

    def clear(self) -> None:
        with self._lock, self._connect() as connection:
            connection.execute("DELETE FROM shop_orders")
