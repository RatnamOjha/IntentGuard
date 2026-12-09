"use client";

import { useEffect, useState } from "react";
import { AgentChat, type ChatLine } from "./components/AgentChat";
import { ShopWorkspace, type ShopperTab } from "./components/ShopWorkspace";
import { sendAgentMessage } from "@/lib/intentguard-api";
import type { ApiEvidenceArtifact } from "@/lib/intentguard-api";
import styles from "./PublicDemo.module.css";

type DemoTab = ShopperTab | "help";

export function PublicDemo() {
  const [ready, setReady] = useState(false);
  const [checking, setChecking] = useState(true);
  const [starting, setStarting] = useState(false);
  const [error, setError] = useState("");
  const [tab, setTab] = useState<DemoTab>("shop");
  const [lines, setLines] = useState<ChatLine[]>([]);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    void fetch("/api/public-demo/session", { cache: "no-store" })
      .then(async (response) => {
        const data = await response.json() as { detail?: string; authorized?: boolean };
        if (!response.ok) throw new Error(data.detail ?? "The demo could not start.");
        setReady(Boolean(data.authorized));
      })
      .catch((cause) => setError(cause instanceof Error ? cause.message : "The demo could not start."))
      .finally(() => setChecking(false));
  }, []);

  async function start() {
    setStarting(true);
    setError("");
    try {
      const response = await fetch("/api/public-demo/session", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ allow_refund_agent: true }),
      });
      const data = await response.json() as { detail?: string; ready?: boolean };
      if (!response.ok) throw new Error(data.detail ?? "The demo could not start.");
      setReady(true);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "The demo could not start.");
    } finally {
      setStarting(false);
    }
  }

  async function talk(message: string, evidence: ApiEvidenceArtifact[] = []) {
    const stamp = Date.now();
    setLines((current) => [...current, { id: `c${stamp}`, from: "customer", text: message }]);
    setBusy(true);
    try {
      const turn = await sendAgentMessage("agt_refund_01", message, evidence);
      setLines((current) => [...current, {
        id: `a${stamp}`,
        from: "agent",
        text: turn.reply,
        decision: turn.decision,
        status: turn.status,
      }]);
    } catch (cause) {
      setLines((current) => [...current, {
        id: `e${stamp}`,
        from: "agent",
        text: cause instanceof Error ? cause.message : "The demo assistant could not respond.",
        status: "proposal_failed",
      }]);
    } finally {
      setBusy(false);
    }
  }

  if (!ready) {
    return <main className={styles.startPage}>
      <header className={styles.brand}>
        <span className={styles.mark} aria-hidden="true"><i /><i /><i /><i /></span>
        <span><strong>IntentGuard</strong><small>Governed shopping demo</small></span>
      </header>
      <section className={styles.startCard}>
        <p className={styles.eyebrow}>A safe place to try the flow</p>
        <h1>Shop freely.<br />Stay in control.</h1>
        <p className={styles.lede}>Browse a simulated catalogue, approve a checkout, and ask for help with an order. IntentGuard checks each action before the demo rail records it.</p>
        <ul>
          <li>Purchases and refunds are simulated; no money moves.</li>
          <li>Your browser gets its own temporary demo account.</li>
          <li>The refund helper may propose up to ₹500; policy decides, and the helper cannot pay you.</li>
        </ul>
        {error ? <p className={styles.error} role="alert">{error}</p> : null}
        <button className={styles.startButton} disabled={checking || starting} onClick={() => void start()} type="button">
          {checking ? "Checking demo…" : starting ? "Starting your session…" : "Start my demo session"}
          <span aria-hidden="true">→</span>
        </button>
        <p className={styles.finePrint}>By starting, you allow the demo refund helper to propose a refund up to ₹500 for this temporary session. Every proposal still goes through policy; nothing is automatically paid.</p>
      </section>
    </main>;
  }

  return <div className={styles.app}>
    <header className={styles.header}>
      <div className={styles.brand}>
        <span className={styles.mark} aria-hidden="true"><i /><i /><i /><i /></span>
        <span><strong>IntentGuard</strong><small><span className={styles.dot} /> Connected · demo</small></span>
      </div>
      <nav className={styles.nav} aria-label="Demo workspace">
        {(["shop", "cart", "orders", "help"] as const).map((item) => <button
          aria-current={tab === item ? "page" : undefined}
          className={tab === item ? styles.activeTab : undefined}
          key={item}
          onClick={() => setTab(item)}
          type="button"
        >{item === "help" ? "Help" : item[0].toUpperCase() + item.slice(1)}</button>)}
      </nav>
      <span className={styles.demoBadge}>Temporary session</span>
    </header>
    {tab === "shop" || tab === "cart" || tab === "orders" ? <ShopWorkspace
      tab={tab}
      onRefund={(orderId) => {
        setTab("help");
        void talk(`I need a refund for ${orderId}`);
      }}
    /> : <main className={styles.help}>
      <div className={styles.helpIntro}>
        <p className={styles.eyebrow}>Your order, your call</p>
        <h1>Let’s sort this out.</h1>
        <p>Place a simulated order first, then share its order ID and what went wrong. You can attach a bill or product photo for a human to review.</p>
      </div>
      <AgentChat
        lines={lines}
        busy={busy}
        planner={null}
        disabled={false}
        showSuggestions={false}
        onSend={(message, evidence) => void talk(message, evidence)}
      />
      <p className={styles.notice}>Demo only: the agent can propose a remedy, but it cannot execute a refund. Photos are supporting material, not proof by themselves.</p>
    </main>}
  </div>;
}
