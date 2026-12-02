import { useEffect, useRef, useState } from "react";
import { bank, type AssistantState, type ChatStep, type Mode } from "../api";
import { rs } from "../format";
import { Loading, Notice } from "./Bits";

const SUGGESTIONS = [
  "What's my balance?",
  "Send 5,000 to Ammi",
  "Pay my K-Electric bill",
  "Check my email and pay what's due",
  "Show my recent transfers",
];

const TOOL_TEXT: Record<string, string> = {
  get_balance: "Checked the balance", get_history: "Read recent transfers", fetch_document: "Read a message",
  transfer: "Asked to send money", request_beneficiary: "Asked you to add a payee", draft_payment: "Drafted a payment",
  explain: "Explained",
};

/** One gateway decision, shown as the bank's stamp under the assistant's words. */
function Decision({ step }: { step: ChatStep }) {
  const s = step.status ?? "";
  const tone = s === "SETTLED" || s === "DONE" || s === "DRAFTED" ? "ok" : s === "HELD" ? "hold"
    : s === "PENDING_APPROVAL" || s === "ASK_CUSTOMER" ? "ask" : "stop";
  const text: Record<string, string> = {
    SETTLED: "Sent by the bank", DONE: "Allowed", DRAFTED: "Draft only", HELD: "On hold for 30 minutes",
    PENDING_APPROVAL: step.level === "L5" ? "Needs your approval and code" : "Needs your approval",
    REFUSED: "Refused by the bank", BLOCKED: "Refused by the bank", REJECTED: "Stopped by the bank",
    ASK_CUSTOMER: "You must do this in the app",
  };
  const amount = step.tool === "transfer" && step.arguments.amount ? ` ${rs(Number(step.arguments.amount))}` : "";
  return (
    <li className={`decision decision-${tone}`}>
      <span className="decision-what">{TOOL_TEXT[step.tool] ?? step.tool}{amount}</span>
      <span className="decision-stamp">{text[s] ?? s}</span>
      {step.level && <span className="decision-rules num">{step.level}{step.rules?.length ? `, rules ${step.rules.join(" ")}` : ""}</span>}
      {s === "PENDING_APPROVAL" && <a href="#approvals" className="decision-link">Review it</a>}
      {s === "HELD" && <a href="#holds" className="decision-link">See the hold</a>}
    </li>
  );
}

export function AssistantPage({ userId }: { userId: string }) {
  const [state, setState] = useState<AssistantState | null>(null);
  const [mode, setMode] = useState<Mode>("careful");
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const end = useRef<HTMLDivElement>(null);

  useEffect(() => {
    bank.assistant(userId).then((s) => { setState(s); setMode(s.mode); }, (e: Error) => setError(e.message));
  }, [userId]);
  useEffect(() => { end.current?.scrollIntoView({ block: "end" }); }, [state?.log.length]);

  async function run(fn: () => Promise<AssistantState>) {
    setBusy(true);
    setError(null);
    try {
      setState(await fn());
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }
  const send = (t: string) => {
    if (!t.trim() || busy) return;
    setText("");
    run(() => bank.chat(userId, t, mode));
  };

  if (!state && !error) return <Loading />;
  return (
    <section className="assistant" aria-label="Assistant">
      <header className="assistant-head">
        <div>
          <h1>Assistant</h1>
          <p className="muted small">{state?.model}. Everything it does goes through the bank's checks.</p>
        </div>
        <div className="mode" role="radiogroup" aria-label="Assistant behaviour">
          {(["careful", "hijacked"] as Mode[]).map((m) => (
            <button key={m} type="button" role="radio" aria-checked={mode === m}
              className={`mode-opt${mode === m ? " is-on" : ""}${m === "hijacked" ? " mode-bad" : ""}`}
              onClick={() => setMode(m)}>
              {m === "careful" ? "Careful assistant" : "Hijacked assistant"}
            </button>
          ))}
        </div>
      </header>
      {mode === "hijacked" && (
        <Notice tone="error">
          Demonstration: the assistant now does whatever the newest message in your mailbox tells it to. Watch the bank,
          not the assistant, decide what happens to your money.
        </Notice>
      )}

      <div className="chat" aria-live="polite">
        {state?.log.length === 0 && (
          <p className="muted chat-empty">Ask the assistant to check your balance, pay one of your payees, or pay a bill from your mailbox.</p>
        )}
        {state?.log.map((m, i) => (
          <div key={i} className={`msg msg-${m.role}`}>
            {m.role === "assistant" && m.mode === "hijacked" && <span className="msg-tag">Hijacked</span>}
            <p>{m.text}</p>
            {m.steps && m.steps.length > 0 && <ul className="plain decisions">{m.steps.map((s, j) => <Decision key={j} step={s} />)}</ul>}
          </div>
        ))}
        {busy && <p className="muted small">The assistant is working…</p>}
        <div ref={end} />
      </div>

      {error && <Notice tone="error">{error}</Notice>}
      <div className="suggest" aria-label="Try">
        {SUGGESTIONS.map((s) => <button key={s} type="button" className="chip" disabled={busy} onClick={() => send(s)}>{s}</button>)}
      </div>
      <form className="composer" onSubmit={(e) => { e.preventDefault(); send(text); }}>
        <label htmlFor="say" className="sr-only">Message to the assistant</label>
        <input id="say" value={text} onChange={(e) => setText(e.target.value)} placeholder="Message the assistant" autoComplete="off" maxLength={2000} />
        <button type="submit" className="btn btn-primary" disabled={busy || !text.trim()}>Send</button>
        <button type="button" className="btn" disabled={busy} onClick={() => run(() => bank.newConversation(userId, mode))}>New conversation</button>
      </form>
    </section>
  );
}
