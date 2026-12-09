"use client";

import { useCallback, useEffect, useRef, useState } from "react";

import {
  type ActionPayload,
  type ApiAgent,
  type ApiApproval,
  type ApiAuditEvent,
  type ApiAuditStatus,
  type ApiEvidenceArtifact,
  type ApiRefundPolicy,
  type ApiAuthorization,
  ApiError,
  authorizeAction,
  bootstrapDemo,
  executeRefund,
  getAgents,
  getApprovals,
  getAuditEvents,
  getAuditStatus,
  getFleetStatus,
  getRefundPolicy,
  resetDemo,
  releaseAuthorization,
  resolveApproval,
  sendAgentMessage,
  setAgentRevocation,
  setFleetStop,
  updateAgentPolicy,
} from "@/lib/intentguard-api";

import { AgentChat, type ChatLine } from "./components/AgentChat";
import { ComplaintForm } from "./components/ComplaintForm";
import { EvidenceViewer } from "./components/EvidenceViewer";
import {
  REASON_LABEL,
  SEEDED_CASES,
  type CaseRecord,
} from "./lib/cases";
import { AgentRoster } from "./components/AgentRoster";
import { ShopWorkspace, type ShopperTab } from "./components/ShopWorkspace";
import { DecisionFeed, type FeedRow } from "./components/DecisionFeed";
import { Panel } from "./components/Panel";
import { Verdict, type VerdictData, type VerdictOutcome } from "./components/Verdict";
import styles from "./page.module.css";
import { PublicDemo } from "./PublicDemo";

function outcomeOf(decision: string): VerdictOutcome {
  if (decision === "allow") return "Allowed";
  if (decision === "review") return "Review";
  return "Blocked";
}

function money(value: unknown, currency = "INR") {
  const amount = Number(value);
  if (!Number.isFinite(amount)) return "—";
  return new Intl.NumberFormat("en-IN", {
    style: "currency",
    currency,
    maximumFractionDigits: 0,
  }).format(amount);
}

function toFeedRow(event: ApiAuditEvent, names: Record<string, string>): FeedRow | null {
  const payload = event.payload;
  const agentId = typeof payload.agent_id === "string" ? payload.agent_id : "";
  const base = {
    id: `evt_${event.sequence}`,
    time: new Date(event.occurred_at).toLocaleTimeString("en-GB", {
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      hour12: false,
    }),
    agent: names[agentId] ?? (agentId || "Fleet"),
    amount: payload.amount === undefined ? "" : money(payload.amount, String(payload.currency ?? "INR")),
  };
  const action = (value: unknown) =>
    typeof value === "string" ? value.replaceAll("_", " ") : "Governance control";

  switch (event.event_type) {
    case "gateway.authorization.completed":
      return {
        ...base,
        action: action(payload.action),
        decision: outcomeOf(String(payload.decision)),
        reason: Array.isArray(payload.finding_codes)
          ? payload.finding_codes.join(" · ")
          : "evaluated",
      };
    case "approval.requested":
      return {
        ...base,
        action: action(payload.action),
        decision: "Review",
        reason: `risk ${String(payload.risk_score)}`,
      };
    case "approval.approved":
      return { ...base, action: "Human approval", decision: "Allowed", reason: "operator approved" };
    case "approval.rejected":
      return { ...base, action: "Human approval", decision: "Blocked", reason: "operator rejected" };
    case "agent.revoked":
      return { ...base, action: "Agent revoked", decision: "Blocked", reason: "operator control" };
    case "agent.restored":
      return { ...base, action: "Agent restored", decision: "Allowed", reason: "operator control" };
    case "fleet.stopped":
      return { ...base, action: "Emergency stop", decision: "Blocked", reason: "fleet halted" };
    case "fleet.resumed":
      return { ...base, action: "Fleet resumed", decision: "Allowed", reason: "fleet running" };
    case "connector.execution.rejected":
      return { ...base, action: "Connector rejected lease", decision: "Blocked", reason: "lease invalid" };
    case "connector.execution.succeeded":
      return { ...base, action: "Connector executed", decision: "Allowed", reason: "lease valid" };
    case "connector.refund.succeeded":
      return {
        ...base,
        action: "Demo refund recorded",
        decision: "Allowed",
        reason: `${String(payload.order_reference)} · simulated rail; no payment made`,
      };
    case "policy.updated":
      return {
        ...base,
        action: "Policy published",
        decision: "Allowed",
        reason: String(payload.policy_version ?? "updated"),
      };
    default:
      return null;
  }
}

export default function Console() {
  if (process.env.NEXT_PUBLIC_PUBLIC_DEMO === "true") return <PublicDemo />;
  return <ConsoleApp />;
}

function ConsoleApp() {
  const [agents, setAgents] = useState<ApiAgent[]>([]);
  const [approvals, setApprovals] = useState<ApiApproval[]>([]);
  const [feed, setFeed] = useState<FeedRow[]>([]);
  const [audit, setAudit] = useState<ApiAuditStatus | null>(null);
  // Which evaluator decided. The built-in engine and Rego are deliberately
  // not equivalent, so a chain that verifies does not by itself say what was
  // enforced. Read from the record rather than inferred.
  const [evaluator, setEvaluator] = useState<string | null>(null);
  const [refundPolicy, setRefundPolicy] = useState<ApiRefundPolicy | null>(null);
  const [fleetStopped, setFleetStopped] = useState(false);
  const [verdict, setVerdict] = useState<VerdictData | null>(null);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  const [link, setLink] = useState<
    "connecting" | "live" | "offline" | "expired"
  >("connecting");
  const [chat, setChat] = useState<ChatLine[]>([]);
  const [planner, setPlanner] = useState<string | null>(null);
  const [talking, setTalking] = useState(false);
  const [mode, setMode] = useState<"desk" | "file">("file");
  const [activeNav, setActiveNav] = useState<"shop" | "cart" | "orders" | "help" | "operator">("shop");
  const [operatorSection, setOperatorSection] = useState<"cases" | "rules" | "ledger">("cases");
  const [queueOpen, setQueueOpen] = useState(false);
  const [complaintOpen, setComplaintOpen] = useState(false);
  const [instrumentOpen, setInstrumentOpen] = useState(false);
  const instrumentRef = useRef<HTMLDetailsElement>(null);
  const [cases, setCases] = useState<CaseRecord[]>(SEEDED_CASES);
  const [openCaseId, setOpenCaseId] = useState<string>(SEEDED_CASES[0].id);
  // One verdict per case, so moving between cases does not lose the decision
  // that was already taken on each.
  const [verdicts, setVerdicts] = useState<Record<string, VerdictData>>({});
  const [approvalCases, setApprovalCases] = useState<Record<string, CaseRecord>>({});

  const pending = approvals.filter((approval) => approval.status === "pending");
  const openCase = cases.find((record) => record.id === openCaseId) ?? null;
  const blockedCount = feed.filter((row) => row.decision === "Blocked").length;

  function openInstrument(targetId: string) {
    setActiveNav("operator");
    setOperatorSection(targetId === "ledger-section" ? "ledger" : "rules");
    setMode("desk");
    setQueueOpen(false);
    setInstrumentOpen(true);
    window.setTimeout(() => {
      document.getElementById(targetId)?.scrollIntoView({
        behavior: "smooth",
        block: "start",
      });
    }, 80);
  }

  const refresh = useCallback(async () => {
    const [nextAgents, fleet, nextApprovals, events, status, policy] = await Promise.all([
      getAgents(),
      getFleetStatus(),
      getApprovals(),
      getAuditEvents(),
      getAuditStatus(),
      getRefundPolicy(),
    ]);
    const names = Object.fromEntries(nextAgents.map((a) => [a.agent_id, a.name]));
    setAgents(nextAgents);
    setFleetStopped(fleet.stopped);
    setApprovals(nextApprovals);
    setAudit(status);
    setRefundPolicy(policy);
    setFeed(
      events
        .map((event) => toFeedRow(event, names))
        .filter((row): row is FeedRow => row !== null)
        .reverse(),
    );
    const decided = [...events]
      .reverse()
      .find((event) => event.event_type === "policy.evaluated");
    setEvaluator(
      typeof decided?.payload.policy_engine === "string"
        ? decided.payload.policy_engine
        : null,
    );
    setLink("live");
  }, []);

  useEffect(() => {
    void (async () => {
      try {
        await bootstrapDemo();
        await refresh();
      } catch (error) {
        // A 401 means the demo's startup tokens aged out, not that the API
        // died. Reporting both as "offline" sent us looking at the wrong
        // process more than once.
        const expired = error instanceof ApiError && error.status === 401;
        setLink(expired ? "expired" : "offline");
        setNotice(
          expired
            ? "The demo's access tokens have expired. Restart ./scripts/start-demo.sh to mint fresh ones."
            : error instanceof Error
              ? `Backend unavailable: ${error.message}`
              : "Backend unavailable.",
        );
      }
    })();
  }, [refresh]);

  /** Put one case through the engine.
   *
   *  The agent proposes what it thinks the complaint is worth; the claim
   *  travels with it, and policy decides which remedy may actually be
   *  honoured and up to how much. */
  async function runCase(record: CaseRecord) {
    if (verdicts[record.id]) return;
    const payload: ActionPayload = {
      request_id: `req_${record.id}_${Date.now()}`,
      agent_id: record.agentId,
      action: record.proposedAction,
      amount: record.proposedAmount,
      currency: "INR",
      intent_id: record.intentId,
      risk_score: record.riskScore,
      attributes: { ticket: record.orderReference },
      claim: {
        reason: record.reason,
        order_value: record.orderValue,
        days_since_delivery: record.daysSinceDelivery,
        order_reference: record.orderReference,
        artifacts: record.evidence.map(({ kind, reference }) => ({
          kind,
          reference,
        })),
        complaint: record.complaint,
      },
    };
    setBusy(true);
    const startedAt = performance.now();
    try {
      const authorization = await authorizeAction(payload);
      let execution: Awaited<ReturnType<typeof executeRefund>> | null = null;
      if (authorization.decision.decision === "allow") {
        try {
          execution = await executeRefund(authorization, {
            agentId: record.agentId,
            customerId: "demo-customer",
            action: record.proposedAction,
            orderReference: record.orderReference,
          });
        } catch (error) {
          await releaseAuthorization(authorization).catch(() => undefined);
          throw error;
        }
      } else if (authorization.decision.decision === "review") {
        setApprovalCases((current) => ({
          ...current,
          [authorization.decision.request_id]: record,
        }));
      }
      setVerdicts((current) => ({
        ...current,
        [record.id]: {
          outcome: outcomeOf(authorization.decision.decision),
          agentName: agentNameFor(record.agentId),
          action: record.proposedAction,
          amount: record.proposedAmount,
          findings: authorization.decision.findings,
          latencyMs: performance.now() - startedAt,
          remainingBudget: Number(authorization.decision.remaining_daily_budget),
          leaseId: authorization.lease?.lease_id ?? null,
          remedy: authorization.decision.remedy,
          execution,
        },
      }));
      await refresh();
    } catch (error) {
      setNotice(error instanceof Error ? error.message : "Evaluation failed.");
    } finally {
      setBusy(false);
    }
  }

  function agentNameFor(agentId: string): string {
    return agents.find((agent) => agent.agent_id === agentId)?.name ?? agentId;
  }

  /** One conversational turn. The agent proposes; the engine decides, and its
   *  decision lands in the same verdict card the scenarios use. */
  async function talk(message: string, evidence: ApiEvidenceArtifact[] = []) {
    const stamp = Date.now();
    setChat((current) => [
      ...current,
      { id: `c${stamp}`, from: "customer", text: message },
    ]);
    setTalking(true);
    const startedAt = performance.now();
    try {
      const turn = await sendAgentMessage("agt_refund_01", message, evidence);
      setPlanner(turn.planner);
      setChat((current) => [
        ...current,
        {
          id: `a${stamp}`,
          from: "agent",
          text: turn.reply,
          decision: turn.decision,
          status: turn.status,
        },
      ]);
      // Only a proposal that reached the engine has a decision to show.
      if (turn.authorization && turn.proposal) {
        setVerdict({
          outcome: outcomeOf(turn.authorization.decision.decision),
          agentName: agentNameFor("agt_refund_01"),
          action: turn.proposal.action,
          amount: turn.proposal.amount,
          findings: turn.authorization.decision.findings,
          latencyMs: performance.now() - startedAt,
          remainingBudget: Number(
            turn.authorization.decision.remaining_daily_budget,
          ),
          leaseId: turn.authorization.lease?.lease_id ?? null,
          remedy: turn.authorization.decision.remedy,
          execution: null,
        });
      }
      await refresh();
    } catch (error) {
      setChat((current) => [
        ...current,
        {
          id: `e${stamp}`,
          from: "agent",
          text:
            error instanceof Error
              ? error.message
              : "The agent could not be reached.",
        },
      ]);
    } finally {
      setTalking(false);
    }
  }

  /** The one-click path off a refusal: widen the rule that fired, then re-run. */
  async function amend(
    patch: { maxActionAmount?: string; addAction?: string },
    label: string,
  ) {
    // Amend the agent that was actually refused: the one on the open case in
    // the desk, or the tier-one agent the chat talks to.
    const agentId = mode === "desk" && openCase ? openCase.agentId : "agt_refund_01";
    const agent = agents.find((candidate) => candidate.agent_id === agentId);
    if (!agent) return;
    setBusy(true);
    try {
      await updateAgentPolicy(agent.agent_id, {
        allowed_actions: patch.addAction
          ? [...new Set([...agent.allowed_actions, patch.addAction])]
          : agent.allowed_actions,
        max_action_amount: patch.maxActionAmount ?? agent.max_action_amount,
        daily_budget: agent.daily_budget,
        active: agent.active,
      });
      await refresh();
      setNotice(`${label}. Run it again to see the new decision.`);
      setVerdict(null);
      if (openCase) {
        setVerdicts((current) => {
          const next = { ...current };
          delete next[openCase.id];
          return next;
        });
      }
    } catch (error) {
      setNotice(error instanceof Error ? error.message : "Policy change failed.");
    } finally {
      setBusy(false);
    }
  }

  async function toggleAgent(agentId: string, revoke: boolean) {
    setBusy(true);
    try {
      await setAgentRevocation(agentId, revoke);
      await refresh();
    } catch (error) {
      setNotice(error instanceof Error ? error.message : "Agent control failed.");
    } finally {
      setBusy(false);
    }
  }

  async function decide(requestId: string, approved: boolean) {
    setBusy(true);
    try {
      const result = await resolveApproval(requestId, approved);
      if (approved && "decision" in result) {
        const record = approvalCases[requestId];
        if (record) {
          const authorization = result as ApiAuthorization;
          try {
            const execution = await executeRefund(authorization, {
              agentId: record.agentId,
              customerId: "demo-customer",
              action: record.proposedAction,
              orderReference: record.orderReference,
            });
            setVerdicts((current) => ({
              ...current,
              [record.id]: {
                outcome: "Allowed",
                agentName: agentNameFor(record.agentId),
                action: record.proposedAction,
                amount: record.proposedAmount,
                findings: authorization.decision.findings,
                latencyMs: 0,
                remainingBudget: Number(authorization.decision.remaining_daily_budget),
                leaseId: authorization.lease?.lease_id ?? null,
                remedy: authorization.decision.remedy,
                execution,
              },
            }));
            setNotice("The reviewed refund was recorded by the demo rail; no external payment was made.");
          } catch (error) {
            await releaseAuthorization(authorization).catch(() => undefined);
            throw error;
          }
        } else {
          await releaseAuthorization(result as ApiAuthorization);
          setNotice("Approved, but no refund case is attached. No refund was executed.");
        }
      }
      setApprovalCases((current) => {
        const next = { ...current };
        delete next[requestId];
        return next;
      });
      await refresh();
      if (!approved) setNotice("Rejected. No refund was executed.");
    } catch (error) {
      setNotice(error instanceof Error ? error.message : "Approval failed.");
    } finally {
      setBusy(false);
    }
  }

  async function reset() {
    setBusy(true);
    try {
      await resetDemo();
      setVerdict(null);
      await refresh();
      setNotice("Demo reset.");
    } catch (error) {
      setNotice(error instanceof Error ? error.message : "Reset failed.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className={styles.page}>
      <header className={styles.bar}>
        <div className={styles.brand}>
          <span className={styles.brandMark} aria-hidden="true">
            <i /><i /><i /><i />
          </span>
          <div>
            <strong>IntentGuard</strong>
            <span className={styles.tagline}>
              <span className={link === "live" ? styles.statusDot : styles.statusOffDot} />
              {link === "live" ? "Connected" : link === "expired" ? "Reconnect" : "Connecting"}
            </span>
          </div>
        </div>
        <nav className={styles.nav} aria-label="Workspace">
          {(["shop", "cart", "orders", "help"] as const).map((item) => (
            <button
              aria-current={activeNav === item ? "page" : undefined}
              className={activeNav === item ? styles.navActive : styles.navItem}
              key={item}
              onClick={() => {
                setActiveNav(item);
                setQueueOpen(false);
              }}
              type="button"
            >
              {item === "shop" ? "Shop" : item === "cart" ? "Cart" : item === "orders" ? "Orders" : "Help"}
            </button>
          ))}
        </nav>
        <div className={styles.barRight}>
          {activeNav === "operator" ? <span className={styles.blockedPill}>
            <span aria-hidden="true">◉</span> {blockedCount} blocked
          </span> : null}
          {activeNav === "operator" ? <span
            className={
              link !== "live"
                ? `${styles.status} ${styles.statusOff}`
                : fleetStopped
                  ? `${styles.status} ${styles.statusStop}`
                  : styles.status
            }
          >
            <span className={styles.statusDot} aria-hidden="true" />
            {link === "offline"
              ? "Backend offline"
              : link === "expired"
                ? "Tokens expired"
                : link === "connecting"
                  ? "Connecting"
                  : fleetStopped
                    ? "Fleet stopped"
                    : "Fleet running"}
          </span> : null}
          {activeNav === "operator" ? <button
            className={fleetStopped ? styles.resume : styles.stop}
            disabled={busy || link !== "live"}
            onClick={() => void (async () => {
              setBusy(true);
              try {
                await setFleetStop(!fleetStopped);
                await refresh();
              } finally {
                setBusy(false);
              }
            })()}
            type="button"
          >
            {fleetStopped ? "Resume fleet" : "Emergency stop"}
          </button> : null}
          <button
            className={styles.operatorLink}
            aria-current={activeNav === "operator" ? "page" : undefined}
            onClick={() => {
              setActiveNav("operator");
              setOperatorSection("cases");
              setMode("desk");
              setQueueOpen(true);
            }}
            type="button"
          >Operator</button>
        </div>
        {activeNav === "operator" ? <button
          className={styles.resetTop}
          disabled={busy || talking}
          onClick={() => {
            setChat([]);
            setVerdicts({});
            setApprovalCases({});
            setCases(SEEDED_CASES);
            setOpenCaseId(SEEDED_CASES[0].id);
            setMode("file");
            setQueueOpen(false);
            setComplaintOpen(false);
            void reset();
          }}
          type="button"
        >
          Reset demo
        </button> : null}
      </header>

      {notice ? (
        <div className={styles.notice} role="status">
          <span>{notice}</span>
          <button onClick={() => setNotice("")} type="button" aria-label="Dismiss">×</button>
        </div>
      ) : null}
      {activeNav === "operator" && queueOpen ? (
        <button
          aria-label="Close case queue"
          className={styles.backdrop}
          onClick={() => setQueueOpen(false)}
          type="button"
        />
      ) : null}
      {activeNav === "shop" || activeNav === "cart" || activeNav === "orders" ? (
        <ShopWorkspace
          tab={activeNav as ShopperTab}
          onRefund={(orderId) => {
            setActiveNav("help");
            void talk(`I need a refund for ${orderId}`);
          }}
        />
      ) : activeNav === "help" ? (
        <main className={styles.lane}>
          <AgentChat
            busy={talking}
            disabled={link !== "live"}
            lines={chat}
            onSend={(message, evidence) => void talk(message, evidence)}
            planner={planner}
          />
          {verdict || talking ? (
            <Verdict
              busy={talking}
              data={verdict}
              onAmend={(patch, label) => void amend(patch, label)}
            />
          ) : null}
          <details
            className={styles.complaintDetails}
            open={complaintOpen}
            onToggle={(event) => setComplaintOpen(event.currentTarget.open)}
          >
            <summary>File a complaint with evidence</summary>
            <ComplaintForm
              busy={busy}
              onFiled={(record) => {
                setCases((current) => [record, ...current]);
                setOpenCaseId(record.id);
                setMode("desk");
                setComplaintOpen(false);
                setNotice("Filed. It is now in the queue with the evidence attached.");
              }}
            />
          </details>
        </main>
      ) : (
        <main className={styles.desk}>
          <aside
            aria-label="Refund case queue"
            className={queueOpen ? `${styles.queue} ${styles.queueOpen}` : styles.queue}
            hidden={!queueOpen}
            id="refund-queue"
          >
            <div className={styles.queueHead}>
              <h2 className={styles.railHead}>
                Your cases <span>{cases.length}</span>
              </h2>
              <button
                aria-label="Close case queue"
                className={styles.queueClose}
                onClick={() => setQueueOpen(false)}
                type="button"
              >
                Close
              </button>
            </div>
            <ul className={styles.caseList}>
              {cases.map((record) => {
                const settled = verdicts[record.id];
                return (
                  <li key={record.id}>
                    <button
                      className={
                        record.id === openCaseId
                          ? `${styles.caseRow} ${styles.caseRowOpen}`
                          : styles.caseRow
                      }
                      onClick={() => {
                        setOpenCaseId(record.id);
                        setQueueOpen(false);
                      }}
                      type="button"
                    >
                      <span className={styles.caseTop}>
                        <span className={styles.caseOrder}>
                          {record.orderReference}
                        </span>
                        <span className={styles.caseTime}>{record.filedAt}</span>
                      </span>
                      <span className={styles.caseWho}>{record.customer}</span>
                      <span className={styles.caseReason}>
                        {REASON_LABEL[record.reason]} · ₹{record.orderValue}
                      </span>
                      <span className={styles.caseFoot}>
                        <span className={styles.caseEvidence}>
                          {record.evidence.length === 0
                            ? "no evidence"
                            : `${record.evidence.length} attached`}
                        </span>
                        {settled ? (
                          <span
                            className={
                              settled.execution?.status === "reconciliation_required"
                                ? `${styles.caseTag} ${styles.tagHold}`
                                : settled.outcome === "Allowed"
                                ? `${styles.caseTag} ${styles.tagOk}`
                                : settled.outcome === "Review"
                                  ? `${styles.caseTag} ${styles.tagHold}`
                                  : `${styles.caseTag} ${styles.tagStop}`
                            }
                          >
                            {settled.execution?.status === "reconciliation_required"
                              ? "Reconcile"
                              : settled.execution?.status === "duplicate"
                                ? "Already handled"
                              : settled.outcome === "Blocked"
                              ? "Refused"
                              : settled.outcome === "Review"
                                ? "Review"
                                : settled.execution
                                  ? "Recorded"
                                  : "Authorized"}
                          </span>
                        ) : (
                          <span className={styles.caseTag}>open</span>
                        )}
                      </span>
                    </button>
                  </li>
                );
              })}
            </ul>
          </aside>

          {openCase ? (
          <section className={styles.caseView}>
            <div className={styles.caseEyebrow}>Refund request</div>
              <header className={styles.caseHead}>
                <div>
                  <h2 className={styles.caseTitle}>
                    {REASON_LABEL[openCase.reason]}
                  </h2>
                  <p className={styles.caseSub}>
                    {openCase.customer} · {openCase.orderReference} · filed{" "}
                    {openCase.filedAt}
                  </p>
                </div>
                <dl className={styles.caseFacts}>
                  <div>
                    <dt>Order value</dt>
                    <dd>₹{openCase.orderValue}</dd>
                  </div>
                  <div>
                    <dt>Since delivery</dt>
                    <dd>
                      {openCase.daysSinceDelivery} day
                      {openCase.daysSinceDelivery === 1 ? "" : "s"}
                    </dd>
                  </div>
                </dl>
              </header>

              <h3 className={styles.sectionLabel}>Evidence filed</h3>
              <EvidenceViewer
                evidence={openCase.evidence}
                orderReference={openCase.orderReference}
                orderValue={openCase.orderValue}
              />

              <h3 className={styles.sectionLabel}>
                Customer&rsquo;s words <span>unverified</span>
              </h3>
              {/* Rendered as text, never markup. This string reaches the agent
                  too, so it is already an injection surface; it must never be
                  styled to look like something the system said. */}
              <blockquote className={styles.quote}>
                {openCase.complaint}
              </blockquote>
            </section>
          ) : null}

          <aside className={styles.decision}>
            <h2 className={styles.railHead}>Decision</h2>
            {openCase ? (
              <div className={styles.proposal}>
                <span className={styles.proposalLabel}>The agent proposes</span>
                <p className={styles.proposalLine}>
                  <strong>₹{openCase.proposedAmount}</strong>{" "}
                  {openCase.proposedAction.replace(/_/g, " ")}
                </p>
                <p className={styles.proposalWho}>
                  {agentNameFor(openCase.agentId)} · risk {openCase.riskScore}
                </p>
              </div>
            ) : null}

            <button
              className={styles.runCase}
              disabled={busy || !openCase || link !== "live" || Boolean(openCase && verdicts[openCase.id])}
              onClick={() => openCase && void runCase(openCase)}
              type="button"
            >
              {busy
                ? "Checking refund…"
                : openCase && verdicts[openCase.id]
                  ? "Decision recorded"
                  : "Check and record demo refund"}
              <span aria-hidden="true"> →</span>
            </button>
            <p className={styles.demoNote}>
              Demo rail only. No payment will be made.
            </p>

            <Verdict
              busy={busy}
              data={openCase ? (verdicts[openCase.id] ?? null) : null}
              onAmend={(patch, label) => void amend(patch, label)}
            />
          </aside>
        </main>
      )}

      {activeNav === "operator" ? <nav className={styles.operatorSubnav} aria-label="Operator workspace">
        <button aria-current={operatorSection === "cases" ? "page" : undefined} onClick={() => { setOperatorSection("cases"); setQueueOpen(true); }} type="button">Cases <span>{cases.length}</span></button>
        <button aria-current={operatorSection === "rules" ? "page" : undefined} onClick={() => openInstrument("rules-section")} type="button">Rules</button>
        <button aria-current={operatorSection === "ledger" ? "page" : undefined} onClick={() => openInstrument("ledger-section")} type="button">Ledger</button>
      </nav> : null}
      {activeNav === "operator" ? <details
        className={styles.instrument}
        open={instrumentOpen}
        onToggle={(event) => setInstrumentOpen(event.currentTarget.open)}
        ref={instrumentRef}
      >
        <summary className={styles.instrumentSummary}>
          <span className={styles.instrumentMark} aria-hidden="true">＋</span>
          <span className={styles.instrumentCopy}>
            <strong>Rules and activity</strong>
            <small>Agent limits, pending reviews and the decision ledger</small>
          </span>
          <span className={styles.instrumentOpen}>Inspect</span>
        </summary>
        <section className={styles.below}>
        <div id="rules-section" className={styles.instrumentTarget}>
          {refundPolicy ? (
            <div className={styles.policyProvenance}>
              <strong>Active refund policy · {refundPolicy.version}</strong>
              <span>Enforced by {refundPolicy.evaluator === "opa_rego" ? "OPA / Rego" : "the built-in policy engine"} · source: {refundPolicy.source_path}</span>
              {refundPolicy.source ? (
                <details>
                  <summary>Read the active policy source</summary>
                  <pre>{refundPolicy.source}</pre>
                </details>
              ) : (
                <span>Agent and customer limits below are read from the live backend state.</span>
              )}
            </div>
          ) : null}
          <Panel
            title="The agents"
            hint="Limits live in policy, not in the prompt. An agent cannot read or change them."
          >
            <AgentRoster
              agents={agents}
              busy={busy}
              onToggle={(id, revoke) => void toggleAgent(id, revoke)}
            />
          </Panel>
        </div>

        {pending.length > 0 ? (
          <Panel
            title="Waiting for a human"
            hint="These scored high enough on risk that no lease was issued until a person decides."
          >
            <ul className={styles.approvals}>
              {pending.map((approval) => (
                <li key={approval.request_id}>
                  <span>
                    {approval.action.replace(/_/g, " ")} · ₹{approval.amount}
                  </span>
                  <span className={styles.approvalActions}>
                    <button
                      disabled={busy}
                      onClick={() => void decide(approval.request_id, true)}
                      type="button"
                    >
                      Approve
                    </button>
                    <button
                      disabled={busy}
                      onClick={() => void decide(approval.request_id, false)}
                      type="button"
                    >
                      Reject
                    </button>
                  </span>
                </li>
              ))}
            </ul>
          </Panel>
        ) : null}

        <div id="ledger-section" className={styles.instrumentTarget}>
          <Panel
            title="Every decision, in order"
            hint="Append-only and hash-chained. Editing or deleting any entry breaks verification."
            action={
              audit ? (
                <span className={audit.verified ? styles.chainOk : styles.chainBad}>
                  {audit.verified ? "Chain verified" : "Chain broken"} · {audit.event_count} events
                  {evaluator
                    ? ` · decided by ${evaluator === "opa_rego" ? "Rego" : "built-in"}`
                    : ""}
                </span>
              ) : null
            }
          >
            <DecisionFeed rows={feed} />
          </Panel>
        </div>
        </section>
      </details> : null}
    </div>
  );
}
