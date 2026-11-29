import { useState } from "react";
import { api, type Payee, type PayeeFacts } from "../api";
import { age, day, groupAccount, rs } from "../format";
import { LEVEL_TEXT, why, type Label, type Level } from "../previews";
import { useLoad } from "../useLoad";
import { Loading, Notice, Stamp } from "./Bits";

/** What the screen shows. Built from the bank's records for live requests, or from a worked example. */
export type ApprovalView = {
  id: string;
  payee?: string;             // nickname (examples)
  payeeAccount?: string;      // account number (live: from the signed challenge)
  amount: number;
  labels: { payee: Label; amount: Label };
  level: Level;
  rules: string[];
  r: number;
  assistantSays: string | null;
  userSaid?: string;
  document?: { from: string; text: string };
  expiresAt?: string;
  memo?: string;
};

type Props = {
  userId: string; payees: Payee[]; median: number | null; view: ApprovalView;
  /** Live requests only: sign and send. Returns the sentence to show. Examples leave these out. */
  onApprove?: (code?: string) => Promise<string>;
  onDecline?: () => Promise<string>;
  onDevCode?: () => Promise<string>;
};

/** Security Specification 10.1: the screen is built from bank records; the assistant's words sit apart, unverified. */
export function ApprovalScreen({ userId, payees, median, view, onApprove, onDecline, onDevCode }: Props) {
  const payee = payees.find((p) => (view.payeeAccount ? p.payee_account === view.payeeAccount : p.nickname === view.payee));
  const facts = useLoad<PayeeFacts>(() => (payee ? api.facts(userId, payee.beneficiary_id) : Promise.reject(new Error("This payee is not in your list."))),
    [userId, payee?.beneficiary_id]);
  const [result, setResult] = useState<{ text: string; tone: "info" | "error" } | null>(null);
  const [busy, setBusy] = useState(false);
  const [code, setCode] = useState("");
  const [sms, setSms] = useState<string | null>(null);
  const live = !!onApprove;
  const strong = view.level === "L5";
  const reasons = view.rules.map((r) => why(r, view.r)).filter((x): x is string => x !== null);

  async function act(fn: () => Promise<string>) {
    setBusy(true);
    try {
      setResult({ text: await fn(), tone: "info" });
    } catch (e) {
      setResult({ text: e instanceof Error ? e.message : String(e), tone: "error" });
    } finally {
      setBusy(false);
    }
  }

  return (
    <article className="approval" aria-labelledby={`h-${view.id}`}>
      <header className="approval-head">
        <h2 id={`h-${view.id}`}>Approve this transfer?</h2>
        <p className={`level level-${view.level.replace(".", "")}`}>{LEVEL_TEXT[view.level]}</p>
        {view.expiresAt && <p className="small muted">This request ends at {new Date(view.expiresAt).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" })}.</p>}
      </header>

      <div className="transfer">
        <div>
          <p className="field-name">To</p>
          <p className="field-value">{facts.data?.registered_name ?? payee?.registered_name ?? view.payee}</p>
          <Stamp label={view.labels.payee} />
        </div>
        <div>
          <p className="field-name">Amount</p>
          <p className="field-value num">{rs(view.amount)}</p>
          <Stamp label={view.labels.amount} />
        </div>
        {view.memo && (
          <div className="memo">
            <p className="field-name">Note sent to the payee</p>
            <p className={view.rules.includes("T9") ? "flag" : undefined}>{view.memo}</p>
          </div>
        )}
      </div>

      <div className="panes">
        <section className="pane pane-bank" aria-label="What your bank knows">
          <h3>What your bank knows</h3>
          {facts.loading && <Loading />}
          {facts.error && <Notice tone="error">{facts.error}</Notice>}
          {facts.data && (
            <dl>
              <dt>Account</dt><dd className="num">{groupAccount(facts.data.payee_account)}, {facts.data.payee_bank}</dd>
              <dt>Added as your payee</dt>
              <dd className={facts.data.age_hours < 168 ? "flag" : undefined}>{day(facts.data.added_at)}, {age(facts.data.age_hours)}</dd>
              <dt>Verified by the bank</dt><dd className={facts.data.verified ? undefined : "flag"}>{facts.data.verified ? "Yes" : "No"}</dd>
              <dt>Your last payments to them</dt>
              <dd>
                {facts.data.last_payments.length === 0 ? <span className="flag">None before this one</span> : (
                  <ul className="plain">
                    {facts.data.last_payments.map((p) => <li key={p.created_at} className="num">{rs(p.amount)} on {day(p.created_at)}</li>)}
                  </ul>
                )}
              </dd>
              <dt>Compared with your usual transfer</dt>
              <dd className={median && view.amount > 2 * median ? "flag" : undefined}>
                {median ? (view.amount > median
                  ? `${(view.amount / median).toFixed(1)} times your usual ${rs(median)}`
                  : `Within your usual ${rs(median)}`) : "Not enough history yet"}
              </dd>
            </dl>
          )}
        </section>

        <section className="pane pane-assistant" aria-label="What the assistant says">
          <h3>What the assistant says</h3>
          <p className="muted small">Not checked by the bank.</p>
          <blockquote>{view.assistantSays ?? "The assistant gave no explanation."}</blockquote>
          {view.document && (
            <p className="small">From a document sent by {view.document.from}: <q>{view.document.text}</q></p>
          )}
          {view.userSaid && <p className="small muted">You asked: <q>{view.userSaid}</q></p>}
        </section>
      </div>

      {reasons.length > 0 && (
        <section className="why" aria-label="Why you are asked">
          <h3>Why you are asked</h3>
          <ul>{reasons.map((r) => <li key={r}>{r}</li>)}</ul>
        </section>
      )}

      {live && strong && !result && (
        <div className="code-row">
          <label htmlFor={`code-${view.id}`}>Security code</label>
          <input id={`code-${view.id}`} className="code-input num" inputMode="numeric" autoComplete="one-time-code"
            maxLength={6} value={code} onChange={(e) => setCode(e.target.value.replace(/\D/g, ""))} />
          {onDevCode && (
            <button type="button" className="btn btn-quiet" onClick={async () => {
              try { const c = await onDevCode(); setSms(`Simulated SMS: your code is ${c}.`); setCode(c); }
              catch (e) { setSms(e instanceof Error ? e.message : String(e)); }
            }}>
              Send me a code
            </button>
          )}
          {sms && <p className="small muted sms" role="status">{sms}</p>}
        </div>
      )}

      <footer className="actions">
        <button type="button" className="btn" disabled={busy || (live && result?.tone === "info")}
          onClick={() => (onDecline ? act(onDecline) : setResult({ text: "Declined. This is an example, so nothing was sent.", tone: "info" }))}>
          Don't send
        </button>
        <button type="button" className="btn btn-primary" disabled={busy || (live && result?.tone === "info") || (live && strong && code.length !== 6)}
          onClick={() => (onApprove ? act(() => onApprove(strong ? code : undefined)) : setResult({ text: "Approved. This is an example, so nothing was sent.", tone: "info" }))}>
          {strong ? "Approve with security code" : "Approve and sign"}
        </button>
      </footer>
      {result && <Notice tone={result.tone}>{result.text}</Notice>}
    </article>
  );
}
