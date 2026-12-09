"use client";

import { useEffect, useRef, useState } from "react";
import {
  addShopCartItem,
  approveShopCart,
  confirmShopCheckout,
  getCatalogue,
  getShopCart,
  getShopOrders,
  removeShopCartItem,
  searchShop,
  type ApiProduct,
  type ApiShopApproval,
  type ApiShopCart,
  type ApiShopCheckout,
  type ApiShopOrder,
} from "@/lib/intentguard-api";
import styles from "./ShopWorkspace.module.css";

export type ShopperTab = "shop" | "cart" | "orders";

function money(value: string) {
  return new Intl.NumberFormat("en-IN", {
    style: "currency", currency: "INR", maximumFractionDigits: 0,
  }).format(Number(value));
}

export function ShopWorkspace({ tab, onRefund }: { tab: ShopperTab; onRefund?: (orderId: string) => void }) {
  const [catalogue, setCatalogue] = useState<ApiProduct[]>([]);
  const [products, setProducts] = useState<ApiProduct[]>([]);
  const [cart, setCart] = useState<ApiShopCart | null>(null);
  const [query, setQuery] = useState("");
  const [answer, setAnswer] = useState("");
  const [selectedSizes, setSelectedSizes] = useState<Record<string, string>>({});
  const [loading, setLoading] = useState(true);
  const [searching, setSearching] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [spendingCeiling, setSpendingCeiling] = useState("");
  const [requireReturnable, setRequireReturnable] = useState(true);
  const [approval, setApproval] = useState<ApiShopApproval | null>(null);
  const [checkout, setCheckout] = useState<ApiShopCheckout | null>(null);
  const [orders, setOrders] = useState<ApiShopOrder[]>([]);
  const [checkoutBusy, setCheckoutBusy] = useState(false);
  const conversationId = useRef("");

  useEffect(() => {
    conversationId.current = crypto.randomUUID();
    void Promise.all([getCatalogue(), getShopCart()])
      .then(([items, currentCart]) => {
        setCatalogue(items);
        setProducts(items);
        setCart(currentCart);
      })
      .catch((cause) => setError(cause instanceof Error ? cause.message : "The catalogue could not load."))
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => {
    if (cart && !spendingCeiling) setSpendingCeiling(cart.total);
  }, [cart, spendingCeiling]);

  useEffect(() => {
    if (tab !== "orders") return;
    void getShopOrders().then(setOrders).catch((cause) => {
      setError(cause instanceof Error ? cause.message : "Orders could not load.");
    });
  }, [tab]);

  async function ask(message: string) {
    const text = message.trim();
    if (!text || searching) return;
    setQuery(text);
    setSearching(true);
    setError("");
    setNotice("");
    try {
      const result = await searchShop(text, conversationId.current);
      setProducts(result.products);
      setAnswer(result.assistant_message);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "I couldn’t search the catalogue.");
    } finally {
      setSearching(false);
    }
  }

  async function add(product: ApiProduct) {
    const size = selectedSizes[product.product_id] ?? product.available_sizes[0];
    if (!size) return;
    setError("");
    setNotice("");
    try {
      const updated = await addShopCartItem(product.product_id, size);
      setCart(updated);
      setNotice(`${product.name}, size ${size}, added to your bag.`);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "That variant could not be added.");
    }
  }

  async function remove(productId: string, size: string) {
    if (!cart) return;
    try {
      setCart(await removeShopCartItem(productId, size));
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "That item could not be removed.");
    }
  }

  async function approveCart() {
    if (!cart || !cart.items.length) return;
    setCheckoutBusy(true);
    setError("");
    setNotice("");
    setCheckout(null);
    try {
      setApproval(await approveShopCart({
        cart_version: cart.version,
        expected_total: cart.total,
        spending_ceiling: spendingCeiling,
        require_returnable: requireReturnable,
      }));
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Cart approval could not be recorded.");
    } finally {
      setCheckoutBusy(false);
    }
  }

  async function confirmPurchase() {
    if (!approval || !cart) return;
    setCheckoutBusy(true);
    setError("");
    try {
      const result = await confirmShopCheckout(approval.approval_id, cart.version, cart.total);
      setCheckout(result);
      if (result.status === "order_created") {
        setCart(await getShopCart());
        setApproval(null);
        setNotice("Simulated checkout finished. Your order is now in Orders; no real money moved.");
      }
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Checkout could not be confirmed.");
      setApproval(null);
    } finally {
      setCheckoutBusy(false);
    }
  }

  if (tab === "cart") {
    return (
      <main className={styles.page}>
        <div className={styles.sectionHead}>
          <div><span className={styles.eyebrow}>YOUR BAG</span><h1>A good choice, so far.</h1></div>
          <span className={styles.sourceTag}>DEMO CART · NO STOCK HELD</span>
        </div>
        {error ? <p className={styles.error} role="alert">{error}</p> : null}
        {cart?.items.length ? (
          <div className={styles.cartLayout}>
            <div className={styles.cartLines}>
              {cart.items.map((item) => (
                <article className={styles.cartLine} key={`${item.product_id}-${item.size}`}>
                  <img src={item.image} alt={`Illustrative image of ${item.name}`} />
                  <div className={styles.cartInfo}>
                    <h2>{item.name}</h2>
                    <p>Size {item.size} · Qty {item.quantity}</p>
                    <button onClick={() => void remove(item.product_id, item.size)} type="button">Remove</button>
                  </div>
                  <strong>{money(item.line_total)}</strong>
                </article>
              ))}
            </div>
            <aside className={styles.summary}>
              <h2>Order estimate</h2>
              <p><span>Items</span><span>{money(cart.subtotal)}</span></p>
              <p><span>Shipping</span><span>{money(cart.shipping)}</span></p>
              <p className={styles.total}><span>Estimated total</span><span>{money(cart.total)}</span></p>
              <label className={styles.ceilingLabel} htmlFor="spending-ceiling">Your maximum checkout total</label>
              <div className={styles.ceilingInput}><span>₹</span><input id="spending-ceiling" inputMode="decimal" min={cart.total} onChange={(event) => setSpendingCeiling(event.target.value)} type="number" value={spendingCeiling} /></div>
              <label className={styles.returnCheck}><input checked={requireReturnable} onChange={(event) => setRequireReturnable(event.target.checked)} type="checkbox" /> Only items with a return window</label>
              {!approval ? (
                <button className={styles.primary} disabled={checkoutBusy || Number(spendingCeiling) < Number(cart.total)} onClick={() => void approveCart()} type="button">Approve this cart</button>
              ) : (
                <div className={styles.approvalBox}>
                  <strong>Approval recorded for this cart</strong>
                  <small>Version {approval.cart_version} · total {money(approval.expected_total)} · ceiling {money(approval.spending_ceiling)}</small>
                  <small>Expires {new Date(approval.expires_at).toLocaleTimeString()} · authenticated session approval, not a cryptographic signature.</small>
                  <button className={styles.primary} disabled={checkoutBusy} onClick={() => void confirmPurchase()} type="button">{checkoutBusy ? "Processing simulated payment…" : "Confirm simulated purchase"}</button>
                </div>
              )}
              {checkout ? <p className={checkout.status === "order_created" ? styles.success : styles.error} role="status">{checkout.message}</p> : null}
              {notice ? <p className={styles.success} role="status">{notice}</p> : null}
              {error ? <p className={styles.error} role="alert">{error}</p> : null}
              <small>Browsing and bag edits hold no stock or budget. The simulated rail never moves real money.</small>
            </aside>
          </div>
        ) : (
          <div className={styles.empty}><span>◌</span><h2>Your bag is still open.</h2><p>Add a size from the shop and it will appear here.</p></div>
        )}
      </main>
    );
  }

  if (tab === "orders") {
    return (
      <main className={styles.page}>
        <div className={styles.sectionHead}><div><span className={styles.eyebrow}>ORDERS</span><h1>Your purchases, in one place.</h1></div></div>
        {orders.length ? <div className={styles.orderList}>{orders.map((order) => (
          <article className={styles.order} key={order.order_id}>
            <div><span className={styles.eyebrow}>{order.order_id} · {new Date(order.created_at).toLocaleDateString()}</span><h2>{order.items.map((item) => `${item.name} · ${item.size} × ${item.quantity}`).join(", ")}</h2><p>Order created · simulated payment succeeded · no real money moved</p><button className={styles.refundLink} onClick={() => onRefund?.(order.order_id)} type="button">Ask about a refund</button></div>
            <strong>{money(order.total)}</strong>
          </article>
        ))}</div> : <div className={styles.empty}><span>◌</span><h2>No demo orders yet.</h2><p>Once a simulated checkout is confirmed, order status and refund help will show here.</p></div>}
      </main>
    );
  }

  return (
    <main className={styles.page}>
      <section className={styles.hero}>
        <div className={styles.heroCopy}>
          <span className={styles.eyebrow}>A MORE THOUGHTFUL WAY TO SHOP</span>
          <h1>Find the thing<br />that feels like you.</h1>
          <p>Tell IntentGuard what matters. It searches this demo catalogue, shows the trade-offs, and leaves every purchase in your hands.</p>
          <span className={styles.sourceTag}>CONTROLLED DEMO CATALOGUE · NO PURCHASES YET</span>
        </div>
        <div className={styles.heroImage}>
          <img src="/products/indigo-kurta-editorial.jpg" alt="Illustrative editorial photograph of a navy printed kurta" />
          <span>Illustrative demo photography</span>
        </div>
      </section>

      <section className={styles.assistant} aria-label="Shop with the assistant">
        <div className={styles.assistantIntro}>
          <span className={styles.mosaic} aria-hidden="true"><i /><i /><i /><i /></span>
          <div><strong>Ask IntentGuard</strong><p>We’ll look only at products in the catalogue.</p></div>
        </div>
        <form onSubmit={(event) => { event.preventDefault(); void ask(query); }}>
          <input
            aria-label="Describe what you want to shop for"
            onChange={(event) => setQuery(event.target.value)}
            placeholder="A navy kurta under ₹2,000 that I can return…"
            value={query}
          />
          <button className={styles.searchButton} disabled={searching || !query.trim()} type="submit">
            {searching ? "Searching…" : "Find pieces"}
          </button>
        </form>
        <div className={styles.promptRow}>
          {[
            "Navy kurta under ₹2,000 that I can return",
            "Show me size M",
            "White sneakers under ₹2,000",
          ].map((prompt) => (
            <button key={prompt} onClick={() => void ask(prompt)} type="button">{prompt}</button>
          ))}
        </div>
        {answer ? <p className={styles.answer} aria-live="polite">{answer}</p> : null}
        {notice ? <p className={styles.notice} role="status">{notice}</p> : null}
        {error ? <p className={styles.error} role="alert">{error}</p> : null}
      </section>

      <section className={styles.collection} aria-labelledby="collection-title">
        <div className={styles.collectionHead}>
          <div><span className={styles.eyebrow}>{answer ? "MATCHED TO YOUR REQUEST" : "THE EDIT"}</span><h2 id="collection-title">{answer ? "Your considered matches" : "Good things, chosen carefully."}</h2></div>
          <span>{loading ? "Loading catalogue…" : `${products.length} pieces · catalogue facts only`}</span>
        </div>
        {loading ? <div className={styles.loading}>Finding what’s in stock…</div> : products.length ? (
          <div className={styles.productGrid}>
            {products.map((product) => {
              const size = selectedSizes[product.product_id] ?? product.available_sizes[0] ?? "";
              return (
                <article className={styles.product} key={product.product_id}>
                  <div className={styles.productImage}>
                    <img src={product.image} alt={`Illustrative image of ${product.name}`} loading="lazy" />
                    <span>{product.return_days ? `Returns within ${product.return_days} days` : "Final sale"}</span>
                  </div>
                  <div className={styles.productBody}>
                    <div className={styles.productTitle}><h3>{product.name}</h3><strong>{money(product.price)}</strong></div>
                    <p>{product.color} · {product.material}</p>
                    <p className={styles.description}>{product.description}</p>
                    <div className={styles.buyRow}>
                      <label>
                        <span className={styles.srOnly}>Choose size for {product.name}</span>
                        <select
                          aria-label={`Choose size for ${product.name}`}
                          onChange={(event) => setSelectedSizes((current) => ({ ...current, [product.product_id]: event.target.value }))}
                          value={size}
                        >
                          {product.available_sizes.length ? product.available_sizes.map((option) => <option key={option} value={option}>{option}</option>) : <option value="">Sold out</option>}
                        </select>
                      </label>
                      <button disabled={!size} onClick={() => void add(product)} type="button">Add to bag</button>
                    </div>
                    <small>{product.available_sizes.length ? `${product.available_sizes.length} sizes in stock` : "Currently unavailable"} · shipping {Number(product.shipping_fee) === 0 ? "included" : money(product.shipping_fee)}</small>
                  </div>
                </article>
              );
            })}
          </div>
        ) : (
          <div className={styles.empty}><span>◌</span><h2>No pieces match yet.</h2><p>Want to change a constraint? IntentGuard will ask before relaxing one.</p></div>
        )}
        <p className={styles.demoNote}>These product photos are illustrative. Product facts, stock, price, and return windows come from the labelled demo catalogue.</p>
      </section>
    </main>
  );
}
