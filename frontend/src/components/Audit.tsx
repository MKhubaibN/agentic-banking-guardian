import { bank } from "../api";
import { dayTime } from "../format";
import { Loading, Notice } from "./Bits";
import { usePoll } from "../useLoad";

const EVENT_TEXT: Record<string, string> = {
  decision: "Bank decision", session_started: "Conversation started", approval_signed: "You signed an approval",
  recheck: "Final check before sending", hold_cancelled: "You cancelled a hold", approval_expired: "Approval expired",
  session_frozen: "Conversation frozen", payee_added: "You added a payee",
};

function detail(r: Record<string, unknown>): string {
  const parts: string[] = [];
  if (r.tool) parts.push(String(r.tool));
  if (r.level) parts.push(String(r.level));
  if (Array.isArray(r.rules) && r.rules.length) parts.push(`rules ${(r.rules as string[]).join(" ")}`);
  if (r.outcome) parts.push(String(r.outcome).toLowerCase().replace("_", " "));
  if (r.cause) parts.push(`after ${String(r.cause).replace("_", " ")}`);
  return parts.join(", ");
}

export function AuditPage({ userId }: { userId: string }) {
  const trail = usePoll(() => bank.audit(userId), 6000, [userId]);
  if (trail.loading && !trail.data) return <Loading />;
  if (trail.error && !trail.data) return <Notice tone="error">{trail.error}</Notice>;
  const t = trail.data!;
  return (
    <>
      <h1>Audit trail</h1>
      <div className={`chain ${t.chain_intact ? "chain-ok" : "chain-bad"}`} role="status">
        <strong>{t.chain_intact ? "Every record verifies" : "The chain is broken"}</strong>
        <span>{t.chain_intact
          ? `${t.records_in_chain} records, each sealed with the hash of the one before. Changing any of them would show here.`
          : `First broken record: ${t.first_broken_seq === -1 ? "records missing at the end" : `#${t.first_broken_seq}`}.`}</span>
      </div>
      <section className="panel">
        <h2>Your records</h2>
        {t.receipts.length === 0 ? <p className="muted">Nothing yet. Talk to the assistant and its every request will be recorded here.</p> : (
          <table>
            <thead><tr><th>#</th><th>When</th><th>What happened</th><th className="hide-sm">Seal</th></tr></thead>
            <tbody>
              {t.receipts.map((r) => (
                <tr key={r.pos}>
                  <td className="num">{r.pos}</td>
                  <td className="when">{dayTime(String(r.receipt.at ?? r.created_at))}</td>
                  <td><strong>{EVENT_TEXT[String(r.receipt.event)] ?? String(r.receipt.event)}</strong><br /><span className="small muted">{detail(r.receipt)}</span></td>
                  <td className="hide-sm"><code className="seal" title={`previous ${r.prev_hash}`}>{r.hash.slice(0, 12)}</code></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    </>
  );
}
