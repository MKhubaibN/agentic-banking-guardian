import { useEffect, useState } from "react";
import type { Payee } from "../api";
import { age, hoursSince, rs } from "../format";
import { Notice } from "./Bits";

const WINDOW_S = 30 * 60;

type Props = {
  amount: number; payeeNickname: string; payees: Payee[]; reasons: string[];
  expiresAt: number;                       // ms since epoch
  onCancel?: () => Promise<string>;        // live holds; examples leave it out
};

/** Security Specification Section 9: a held transfer the customer can cancel until the window ends. */
export function HoldCard({ amount, payeeNickname, payees, reasons, expiresAt, onCancel }: Props) {
  const [now, setNow] = useState(Date.now());
  const [done, setDone] = useState<{ text: string; tone: "info" | "error" } | null>(null);
  const payee = payees.find((p) => p.nickname === payeeNickname);
  const left = Math.max(0, Math.round((expiresAt - now) / 1000));

  useEffect(() => {
    if (done || left === 0) return;
    const t = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(t);
  }, [done, left]);

  const mm = String(Math.floor(left / 60)).padStart(2, "0");
  const ss = String(left % 60).padStart(2, "0");
  const releaseAt = new Date(expiresAt).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" });

  async function cancel() {
    if (!onCancel) return setDone({ text: "Cancelled. This is an example, so nothing was held.", tone: "info" });
    try {
      setDone({ text: await onCancel(), tone: "info" });
    } catch (e) {
      setDone({ text: e instanceof Error ? e.message : String(e), tone: "error" });
    }
  }

  return (
    <article className="hold" aria-label={`${rs(amount)} to ${payee?.registered_name ?? payeeNickname} on hold`}>
      <div className="hold-clock" aria-hidden="true">
        <span className="num">{done ? "--:--" : `${mm}:${ss}`}</span>
      </div>
      <div className="hold-body">
        <h2>{rs(amount)} to {payee?.registered_name ?? payeeNickname} is on hold</h2>
        {done ? <Notice tone={done.tone}>{done.text}</Notice> : left > 0 ? (
          <p>It will be sent at {releaseAt} unless you cancel it. Your money is set aside until then.</p>
        ) : (
          <p>The hold has ended. The bank is checking it once more before sending.</p>
        )}
        <div className="hold-track" role="progressbar" aria-label="Time until the transfer is sent"
          aria-valuemin={0} aria-valuemax={WINDOW_S} aria-valuenow={WINDOW_S - left}>
          <div className="hold-fill" style={{ width: `${Math.min(100, ((WINDOW_S - left) / WINDOW_S) * 100)}%` }} />
        </div>
        <ul className="plain small">
          {payee && <li>{payee.nickname} was added as your payee {age(hoursSince(payee.added_at))}.</li>}
          {reasons.map((r) => <li key={r}>{r}</li>)}
          <li>Only you can cancel it here. The assistant cannot cancel or speed up a hold.</li>
        </ul>
        <div className="actions actions-left">
          <button type="button" className="btn btn-danger" disabled={!!done || left === 0} onClick={cancel}>Cancel transfer</button>
        </div>
      </div>
    </article>
  );
}
