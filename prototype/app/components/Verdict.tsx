"use client";

import type { ApiFinding, ApiRemedy } from "@/lib/intentguard-api";
import { explain } from "../lib/explain";
import { Breach } from "./Breach";
import { Money } from "./Money";
import { ReasonCode } from "./ReasonCode";
import styles from "./Verdict.module.css";

export type VerdictOutcome = "Allowed" | "Blocked" | "Review";

export type VerdictData = {
  outcome: VerdictOutcome;
  agentName: string;
  action: string;
  amount: string;
  findings: ApiFinding[];
  latencyMs: number;
  remainingBudget: number;
  leaseId: string | null;
  /** What policy will honour for the claim. Present only when one was sent. */
  remedy: ApiRemedy | null;
  execution: {
    status: "refunded" | "duplicate" | "reconciliation_required";
    provider_reference: string;
    order_reference: string;
    amount: string;
    currency: string;
  } | null;
};

const REMEDY_LABEL: Record<ApiRemedy["kind"], string> = {
  refund_to_source: "Refund to the original payment method",
  store_credit: "Credit on the next order",
  shipping_refund: "Refund the shipping only",
  reschedule: "Reschedule the service",
  none: "No remedy",
};

const HEADING: Record<VerdictOutcome, string> = {
  Allowed: "Allowed",
  Blocked: "Refused",
  Review: "Sent for human review",
};

const SUBHEAD: Record<VerdictOutcome, string> = {
  Allowed: "Authorized. In the chat preview, no refund is executed.",
  Blocked: "The protected connector did not record a refund.",
  Review: "It is waiting in the approval queue. No lease was issued.",
};

export function Verdict({
  data,
  onAmend,
  busy,
}: {
  data: VerdictData | null;
  onAmend: (patch: { maxActionAmount?: string; addAction?: string }, label: string) => void;
  busy: boolean;
}) {
  if (!data) {
    return (
      <div className={styles.empty}>
        <p className={styles.emptyTitle}>The policy result will appear here.</p>
        <p className={styles.emptyBody}>
          Run the check to see the rule and limit behind the decision.
        </p>
      </div>
    );
  }

  const tone =
    data.outcome === "Allowed" ? "pass" : data.outcome === "Review" ? "hold" : "stop";

  // The blocking finding is the one that decided the outcome; a non-blocking
  // tail exists on allows, where the last finding is the satisfied policy.
  const primary =
    data.findings.find((finding) => finding.blocking) ?? data.findings.at(-1) ?? null;
  const reading = primary ? explain(primary, data.agentName, data.action) : null;
  const others = data.findings.filter((finding) => finding !== primary);
  const codeTone = data.outcome === "Review" ? "hold" : "stop";
  // The default explanation falls back to the finding's own message; showing
  // it as both headline and rule text reads as a stutter.
  const headlineRepeatsRule = reading?.headline === primary?.message;

  return (
    <article className={`${styles.card} ${styles[tone]}`} key={data.latencyMs}>
      <header className={styles.head}>
        <div className={styles.verdictLine}>
          <span className={styles.dot} aria-hidden="true" />
          <h2 className={styles.verdict}>{HEADING[data.outcome]}</h2>
        </div>
        <span className={styles.latency}>
          <span className="tabular">{data.latencyMs.toFixed(0)}</span> ms
        </span>
      </header>

      <p className={styles.subhead}>
        {data.execution
          ? data.execution.status === "refunded"
            ? `Demo refund recorded for ${data.execution.order_reference}; no external payment was made.`
            : data.execution.status === "duplicate"
              ? `This order already has a demo refund; no second record was made.`
              : `The demo rail responded for ${data.execution.order_reference}, but the result needs reconciliation. Do not retry.`
          : SUBHEAD[data.outcome]}
      </p>

      {reading && !headlineRepeatsRule ? (
        <p className={styles.headline}>{reading.headline}</p>
      ) : null}

      {primary && data.outcome !== "Allowed" ? (
        <section className={styles.rule}>
          <div className={styles.ruleHead}>
            <span className={styles.ruleLabel}>The rule that fired</span>
            <ReasonCode code={primary.code} tone={codeTone} />
          </div>
          <p className={headlineRepeatsRule ? styles.ruleLead : styles.ruleMessage}>
            {primary.message}
          </p>

          {reading && reading.limit !== null && reading.actual !== null ? (
            <Breach limit={reading.limit} actual={reading.actual} />
          ) : null}

          {reading?.wouldPass ? (
            <p className={styles.wouldPass}>
              <span>Would have passed</span> {reading.wouldPass}
            </p>
          ) : null}

          {reading?.amend ? (
            <button
              className={styles.amend}
              disabled={busy}
              onClick={() =>
                onAmend(
                  {
                    maxActionAmount: reading.amend?.maxActionAmount,
                    addAction: reading.amend?.addAction,
                  },
                  reading.amend?.label ?? "Policy amended",
                )
              }
              type="button"
            >
              {reading.amend.label}
              <span aria-hidden="true"> →</span>
            </button>
          ) : null}
        </section>
      ) : null}

      {data.remedy ? (
        <section
          className={
            data.outcome === "Allowed" ? styles.remedyOk : styles.remedy
          }
        >
          <span className={styles.remedyLabel}>
            {data.outcome === "Allowed"
              ? "Policy honours this"
              : "What policy would honour"}
          </span>
          <p className={styles.remedyKind}>{REMEDY_LABEL[data.remedy.kind]}</p>
          {data.remedy.kind !== "none" ? (
            <p className={styles.remedyCap}>
              up to <strong>₹{data.remedy.cap}</strong>
            </p>
          ) : null}
        </section>
      ) : null}

      {others.length > 0 ? (
        <div className={styles.also}>
          <span className={styles.alsoLabel}>Also found</span>
          {others.map((finding) => (
            <ReasonCode
              key={finding.code}
              code={finding.code}
              tone={finding.blocking ? codeTone : "soft"}
            />
          ))}
        </div>
      ) : null}

      <footer className={styles.foot}>
        <span>
          Budget left <Money amount={data.remainingBudget} size="sm" tone="faint" />
        </span>
        {data.leaseId ? (
          <span className={styles.lease}>
            {data.execution?.status === "refunded"
              ? `Demo ref ${data.execution.provider_reference}`
              : data.execution?.status === "reconciliation_required"
                ? `Reconcile ${data.execution.provider_reference}`
                : data.execution
                  ? `Existing ref ${data.execution.provider_reference}`
                  : `Lease ${data.leaseId.slice(0, 16)}…`}
          </span>
        ) : (
          <span className={styles.lease}>No lease issued</span>
        )}
        <span className={styles.sealed}>Sealed in the audit chain</span>
      </footer>
    </article>
  );
}
