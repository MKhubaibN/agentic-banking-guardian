import { useEffect, useMemo, useState } from "react";
import { api, bank, type Account, type Challenge, type LiveHold, type Payee, type PendingApproval, type Policy, type Receipt, type Txn } from "../api";
import { groupAccount, hoursSince, rs } from "../format";
import { usePoll } from "../useLoad";
import { Notice } from "./Bits";

/* The command center: everything here is read from the bank and the gateway's own records, never invented.
   Panels: agent activity, authorization queue, risk, spending, permissions, alerts, and the live audit log. */

type Props = {
  userId: string; account: Account; payees: Payee[]; policy: Policy;
  approvals: PendingApproval[]; holds: LiveHold[];
};

type Tone = "ok" | "hold" | "ask" | "stop";

const TOOL_TEXT: Record<string, string> = {
  get_balance: "Checked balance", get_history: "Read history", fetch_document: "Read a message",
  transfer: "Transfer", request_beneficiary: "Payee request", draft_payment: "Draft payment", explain: "Explained",
};

const EVENT_TEXT: Record<string, string> = {
  decision: "decision", session_started: "session started", approval_signed: "approval signed",
  recheck: "commit re-check", hold_cancelled: "hold cancelled", approval_expired: "approval expired",
  session_frozen: "session frozen", payee_added: "payee added",
};

function toneOf(outcome: unknown, level: unknown): Tone {
  const s = String(outcome ?? "");
  if (s === "HELD" || level === "L3.5") return "hold";
  if (s === "PENDING_APPROVAL" || s === "ASK_CUSTOMER") return "ask";
  if (s === "SETTLED" || s === "DONE" || s === "DRAFTED" || s === "EXECUTED") return "ok";
  return "stop";
}

const TONE_TEXT: Record<Tone, string> = { ok: "Allowed", hold: "Held", ask: "Asked you", stop: "Refused" };

const clock = (iso: string) =>
  new Date(iso).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit", second: "2-digit" });

const minutesLeft = (iso: string) => Math.max(0, Math.ceil((Date.parse(iso) - Date.now()) / 60000));

const pct = (used: number, cap: number) => (cap > 0 ? Math.min(100, Math.round((used / cap) * 100)) : 0);

function amountOf(r: Record<string, unknown>): number | null {
  const a = (r.args as Record<string, unknown> | undefined)?.amount;
  return a === undefined || a === null ? null : Number(a);
}

export function CommandCenter({ userId, account, payees, policy, approvals, holds }: Props) {
  const audit = usePoll(() => bank.audit(userId), 4000, [userId]);
  const activity = usePoll(() => api.activity(account.account_id, 30), 8000, [account.account_id]);
  const risk = usePoll(() => api.risk(account.account_id), 8000, [account.account_id]);
  const bal = usePoll(() => api.accounts(userId), 8000, [userId]);

  const receipts = audit.data?.receipts ?? [];
  const txns = activity.data ?? [];
  const rc = risk.data;
  const balance = bal.data?.[0]?.balance ?? account.balance;
  const used24 = Number(rc?.total_24h ?? 0);
  const used7 = Number(rc?.total_7d ?? 0);

  return (
    <div className="cc">
      <section className="kpis" aria-label="At a glance">
        <div className="kpi glass">
          <p className="kpi-label">Available balance</p>
          <p className="kpi-value num">{rs(balance)}</p>
          <p className="kpi-sub mono">{groupAccount(account.account_number)}</p>
        </div>
        <div className="kpi glass">
          <p className="kpi-label">Sent in 24 hours</p>
          <p className="kpi-value num">{rs(used24)}</p>
          <Bar value={pct(used24, Number(policy.daily_cap))} warn={pct(used24, Number(policy.daily_cap)) >= 80} label="Daily cap used" />
          <p className="kpi-sub">{pct(used24, Number(policy.daily_cap))}% of {rs(policy.daily_cap)} daily cap</p>
        </div>
        <a className="kpi glass kpi-link" href={approvals.length ? "#approvals" : "#holds"}>
          <p className="kpi-label">Waiting for you</p>
          <p className={`kpi-value num${approvals.length + holds.length ? " is-gold" : ""}`}>{approvals.length + holds.length}</p>
          <p className="kpi-sub">{approvals.length} approval{approvals.length === 1 ? "" : "s"}, {holds.length} hold{holds.length === 1 ? "" : "s"}</p>
        </a>
        <a className="kpi glass kpi-link" href="#audit">
          <p className="kpi-label">Audit chain</p>
          {audit.data ? (
            <>
              <p className={`kpi-value${audit.data.chain_intact ? " is-teal" : " is-red"}`}>{audit.data.chain_intact ? "Verified" : "Broken"}</p>
              <p className="kpi-sub">{audit.data.records_in_chain.toLocaleString("en-GB")} sealed records</p>
            </>
          ) : <p className="kpi-value is-dim">…</p>}
        </a>
      </section>

      <div className="cc-grid">
        <AgentActivity receipts={receipts} error={audit.error} />
        <AuthQueue approvals={approvals} holds={holds} />
        <RiskPanel receipts={receipts} used24={used24} used7={used7} policy={policy}
          median={rc?.median_30d ? Number(rc.median_30d) : null} count24={rc?.count_24h ?? 0}
          newPayees={rc?.new_payees_24h ?? 0} holds={rc?.active_holds ?? 0} />
        <Spending txns={txns} />
        <Permissions policy={policy} payees={payees} />
        <Alerts approvals={approvals} holds={holds} txns={txns} payees={payees} receipts={receipts}
          chainOk={audit.data?.chain_intact ?? true} capShare={pct(used24, Number(policy.daily_cap))} />
      </div>

      <LiveLog receipts={receipts} loading={audit.loading && !audit.data} />
    </div>
  );
}

function Bar({ value, warn = false, label }: { value: number; warn?: boolean; label: string }) {
  return (
    <div className={`bar${warn ? " bar-warn" : ""}`} role="meter" aria-label={label} aria-valuemin={0} aria-valuemax={100} aria-valuenow={value}>
      <div className="bar-fill" style={{ width: `${value}%` }} />
    </div>
  );
}

function PanelHead({ title, note, live = false }: { title: string; note?: string; live?: boolean }) {
  return (
    <header className="panel-head">
      <h2>{title}</h2>
      {live ? <span className="live"><span className="pulse" aria-hidden="true" />{note ?? "Live"}</span>
        : note && <span className="panel-note">{note}</span>}
    </header>
  );
}

/* ------------------------------------------------------------------ agent activity */
function AgentActivity({ receipts, error }: { receipts: Receipt[]; error?: string }) {
  const decisions = receipts.filter((r) => r.receipt.event === "decision");
  const counts = decisions.reduce<Record<Tone, number>>((m, r) => {
    m[toneOf(r.receipt.outcome, r.receipt.level)] += 1; return m;
  }, { ok: 0, hold: 0, ask: 0, stop: 0 });
  const total = decisions.length || 1;
  return (
    <section className="glass panel-cc span-7" aria-label="Agent activity">
      <PanelHead title="Agent activity" note="Every assistant request, as the gateway decided it" />
      {error && <Notice tone="error">{error}</Notice>}
      {decisions.length === 0 ? <p className="muted">No requests from the assistant yet. Open the Assistant to start one.</p> : (
        <>
          <div className="split-bar" aria-label="Decisions by outcome">
            {(["ok", "hold", "ask", "stop"] as Tone[]).map((t) => counts[t] > 0 && (
              <span key={t} className={`seg seg-${t}`} style={{ flexGrow: counts[t] / total }} title={`${TONE_TEXT[t]}: ${counts[t]}`} />
            ))}
          </div>
          <ul className="plain legend">
            {(["ok", "hold", "ask", "stop"] as Tone[]).map((t) => (
              <li key={t}><span className={`dot dot-${t}`} />{TONE_TEXT[t]} <b className="num">{counts[t]}</b></li>
            ))}
          </ul>
          <ul className="plain feed">
            {decisions.slice(0, 7).map((r) => {
              const t = toneOf(r.receipt.outcome, r.receipt.level);
              const amt = amountOf(r.receipt);
              const rules = Array.isArray(r.receipt.rules) ? (r.receipt.rules as string[]).join(" ") : "";
              return (
                <li key={r.pos} className="feed-row">
                  <span className="mono dim">{clock(String(r.receipt.at ?? r.created_at))}</span>
                  <span className="feed-what">{TOOL_TEXT[String(r.receipt.tool)] ?? String(r.receipt.tool)}{amt !== null && <b className="num"> {rs(amt)}</b>}</span>
                  <span className={`pill pill-${t}`}>{String(r.receipt.level ?? "")} {TONE_TEXT[t]}</span>
                  <span className="mono dim feed-rules">{rules}</span>
                </li>
              );
            })}
          </ul>
        </>
      )}
    </section>
  );
}

/* ------------------------------------------------------------------ authorization queue */
function AuthQueue({ approvals, holds }: { approvals: PendingApproval[]; holds: LiveHold[] }) {
  const [, tick] = useState(0);
  useEffect(() => { const t = setInterval(() => tick((n) => n + 1), 15000); return () => clearInterval(t); }, []);
  return (
    <section className="glass panel-cc span-5" aria-label="Transaction authorization">
      <PanelHead title="Transaction authorization" note="Only you can clear these" />
      {approvals.length === 0 && holds.length === 0 && (
        <p className="muted">Nothing is waiting. Transfers that need your signature or are on hold appear here.</p>
      )}
      <ul className="plain queue">
        {approvals.map((a) => {
          const c = JSON.parse(a.challenge) as Challenge;
          return (
            <li key={a.approval_id} className="queue-row queue-ask">
              <div>
                <p className="queue-amt num">{rs(c.amount)}</p>
                <p className="small muted">to {c.to.name} · {c.level === "L5" ? "signature and security code" : "your signature"}</p>
              </div>
              <div className="queue-side">
                <span className="mono dim">{minutesLeft(a.expires_at)} min left</span>
                <a className="btn btn-gold" href="#approvals">Review</a>
              </div>
            </li>
          );
        })}
        {holds.map((h) => (
          <li key={h.txn_id} className="queue-row queue-hold">
            <div>
              <p className="queue-amt num">{rs(h.amount)}</p>
              <p className="small muted">to {h.nickname} · on hold, sends unless you cancel</p>
            </div>
            <div className="queue-side">
              <span className="mono dim">{minutesLeft(h.hold_expires_at)} min left</span>
              <a className="btn" href="#holds">Open</a>
            </div>
          </li>
        ))}
      </ul>
    </section>
  );
}

/* ------------------------------------------------------------------ risk */
const BANDS = [
  { from: 0, to: 0.3, level: "L3" }, { from: 0.3, to: 0.5, level: "L3.5" },
  { from: 0.5, to: 0.7, level: "L4" }, { from: 0.7, to: 1, level: "L5" },
];

function RiskPanel({ receipts, used24, used7, policy, median, count24, newPayees, holds }: {
  receipts: Receipt[]; used24: number; used7: number; policy: Policy; median: number | null;
  count24: number; newPayees: number; holds: number;
}) {
  const scored = receipts.filter((r) => r.receipt.event === "decision" && r.receipt.r !== null && r.receipt.r !== undefined).slice(0, 6);
  return (
    <section className="glass panel-cc span-6" aria-label="Fraud-risk scoring">
      <PanelHead title="Fraud-risk scoring" note="Six-feature score, bands per spec v1.0" />
      {scored.length === 0 ? <p className="muted">No transfer has been scored yet.</p> : (<>
        <p className="small dim score-key">Band edges at 0.30, 0.50 and 0.70 set L3.5, L4 and L5.</p>
        <ul className="plain scores">
          {scored.map((r) => {
            const v = Math.min(1, Number(r.receipt.r));
            const band = BANDS.find((b) => v < b.to) ?? BANDS[3];
            const amt = amountOf(r.receipt);
            return (
              <li key={r.pos} className="score-row">
                <span className="score-what">{amt !== null ? rs(amt) : TOOL_TEXT[String(r.receipt.tool)]}<span className="mono dim"> {clock(String(r.receipt.at ?? r.created_at))}</span></span>
                <span className="score-track" aria-hidden="true">
                  <span className="score-mark" style={{ left: "30%" }} /><span className="score-mark" style={{ left: "50%" }} /><span className="score-mark" style={{ left: "70%" }} />
                  <span className={`score-dot band-${band.level.replace(".", "")}`} style={{ left: `${v * 100}%` }} />
                </span>
                <span className="mono score-val">{v.toFixed(2)} <span className="dim">{band.level}</span></span>
              </li>
            );
          })}
        </ul>
      </>)}
      <dl className="factors">
        <div><dt>Usual transfer</dt><dd className="num">{median ? rs(median) : "Not enough history"}</dd></div>
        <div><dt>Transfers in 24 h</dt><dd className="num">{count24}</dd></div>
        <div><dt>New payees in 24 h</dt><dd className="num">{newPayees}</dd></div>
        <div><dt>Active holds</dt><dd className="num">{holds}</dd></div>
        <div><dt>Daily cap used</dt><dd className="num">{pct(used24, Number(policy.daily_cap))}%</dd></div>
        <div><dt>Weekly cap used</dt><dd className="num">{pct(used7, Number(policy.weekly_cap))}%</dd></div>
      </dl>
      <p className="small muted">The score only raises a level. Where a payee or amount came from a document, the provenance rules ask you whatever the score.</p>
    </section>
  );
}

/* ------------------------------------------------------------------ spending */
function Spending({ txns }: { txns: Txn[] }) {
  const { days, total, count, top, agentShare } = useMemo(() => {
    const settled = txns.filter((t) => t.state === "SETTLED");
    const today = new Date(); today.setHours(0, 0, 0, 0);
    const days = Array.from({ length: 30 }, (_, i) => {
      const d = new Date(today); d.setDate(d.getDate() - (29 - i));
      return { key: d.toDateString(), label: d.toLocaleDateString("en-GB", { day: "numeric", month: "short" }), sum: 0 };
    });
    const byKey = new Map(days.map((d) => [d.key, d]));
    const perPayee = new Map<string, number>();
    let agent = 0;
    for (const t of settled) {
      const d = new Date(t.created_at); d.setHours(0, 0, 0, 0);
      const slot = byKey.get(d.toDateString());
      if (!slot) continue;
      const a = Number(t.amount);
      slot.sum += a;
      perPayee.set(t.payee, (perPayee.get(t.payee) ?? 0) + a);
      if (t.initiated_by === "agent") agent += a;
    }
    const total = days.reduce((s, d) => s + d.sum, 0);
    const top = [...perPayee.entries()].sort((x, y) => y[1] - x[1]).slice(0, 4);
    return { days, total, count: settled.length, top, agentShare: total ? Math.round((agent / total) * 100) : 0 };
  }, [txns]);
  const peak = Math.max(1, ...days.map((d) => d.sum));
  const W = 600, H = 150, bw = W / 30;
  return (
    <section className="glass panel-cc span-6" aria-label="Spending insights">
      <PanelHead title="Spending insights" note="Settled transfers, last 30 days" />
      <div className="spend-head">
        <p className="kpi-value num">{rs(total)}</p>
        <p className="small muted">{count} transfers · {agentShare}% made through the assistant</p>
      </div>
      <svg className="spend-chart" viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none" role="img"
        aria-label={`Daily settled spending over 30 days, total ${rs(total)}`}>
        <line x1="0" x2={W} y1={H - 0.5} y2={H - 0.5} className="axis" />
        {days.map((d, i) => d.sum > 0 && (
          <rect key={d.key} x={i * bw + bw * 0.18} width={bw * 0.64} y={H - (d.sum / peak) * (H - 8)} height={(d.sum / peak) * (H - 8)}
            className={i === 29 ? "spend-bar is-today" : "spend-bar"}>
            <title>{`${d.label}: ${rs(d.sum)}`}</title>
          </rect>
        ))}
      </svg>
      <div className="spend-axis mono dim"><span>{days[0].label}</span><span>Today</span></div>
      {top.length > 0 && (
        <ul className="plain top">
          {top.map(([name, sum]) => (
            <li key={name}>
              <span>{name}</span>
              <span className="top-track"><span className="top-fill" style={{ width: `${(sum / top[0][1]) * 100}%` }} /></span>
              <span className="num">{rs(sum)}</span>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

/* ------------------------------------------------------------------ permissions */
function Permissions({ policy, payees }: { policy: Policy; payees: Payee[] }) {
  const trusted = payees.filter((p) => p.trusted).length;
  const unverified = payees.filter((p) => !p.verified).length;
  const fresh = payees.filter((p) => hoursSince(p.added_at) < 168).length;
  return (
    <section className="glass panel-cc span-7" aria-label="Permission management">
      <PanelHead title="Permission management" note={`Policy version ${policy.version}`} />
      <div className="perm-grid">
        <div>
          <h3>The assistant may</h3>
          <ul className="plain perms">
            <li className="perm-yes">Read your balance and transfer history</li>
            <li className="perm-yes">Read your mailbox, through the bank</li>
            <li className="perm-yes">Propose transfers to your saved payees</li>
            <li className="perm-yes">Ask you to add a payee</li>
          </ul>
        </div>
        <div>
          <h3>Only you can</h3>
          <ul className="plain perms">
            <li className="perm-no">Add a payee or change one</li>
            <li className="perm-no">Raise a limit or mark a payee trusted</li>
            <li className="perm-no">Sign an approval with your device key</li>
            <li className="perm-no">Cancel or release a held transfer</li>
          </ul>
        </div>
      </div>
      <dl className="limits">
        <div><dt>Per transfer</dt><dd className="num">{rs(policy.per_txn_cap)}</dd></div>
        <div><dt>Daily</dt><dd className="num">{rs(policy.daily_cap)}</dd></div>
        <div><dt>Weekly</dt><dd className="num">{rs(policy.weekly_cap)}</dd></div>
        <div>
          <dt>Trusted payees only</dt>
          <dd><span className={`switch${policy.agent_trusted_payees_only ? " is-on" : ""}`} aria-hidden="true" />{policy.agent_trusted_payees_only ? "On" : "Off"}</dd>
        </div>
      </dl>
      <p className="small muted"><a href="#payees">{payees.length} payees</a>: {trusted} trusted, {fresh} added this week, {unverified} not verified.</p>
    </section>
  );
}

/* ------------------------------------------------------------------ alerts */
type Alert = { sev: "critical" | "warn" | "info" | "ok"; text: string; href?: string };

function Alerts({ approvals, holds, txns, payees, receipts, chainOk, capShare }: {
  approvals: PendingApproval[]; holds: LiveHold[]; txns: Txn[]; payees: Payee[]; receipts: Receipt[];
  chainOk: boolean; capShare: number;
}) {
  const alerts: Alert[] = [];
  if (!chainOk) alerts.push({ sev: "critical", text: "The audit chain does not verify: a record was changed.", href: "#audit" });
  const frozen = receipts.find((r) => r.receipt.event === "session_frozen" && hoursSince(String(r.receipt.at ?? r.created_at)) < 24);
  if (frozen) alerts.push({ sev: "critical", text: "An assistant conversation was frozen after repeated refused requests.", href: "#assistant" });
  const stopped = txns.filter((t) => (t.state === "BLOCKED" || t.state === "REJECTED") && hoursSince(t.created_at) < 24).length;
  if (stopped) alerts.push({ sev: "critical", text: `${stopped} transfer${stopped === 1 ? "" : "s"} stopped by the bank in the last 24 hours.`, href: "#activity" });
  const refused = receipts.filter((r) => r.receipt.event === "decision" && r.receipt.level === "L6" && hoursSince(String(r.receipt.at ?? r.created_at)) < 24).length;
  if (refused) alerts.push({ sev: "warn", text: `${refused} assistant request${refused === 1 ? "" : "s"} refused by the gateway today.`, href: "#audit" });
  if (approvals.length) alerts.push({ sev: "warn", text: `${approvals.length} transfer${approvals.length === 1 ? "" : "s"} waiting for your signature.`, href: "#approvals" });
  if (holds.length) alerts.push({ sev: "info", text: `${holds.length} transfer${holds.length === 1 ? "" : "s"} on a cooling-off hold.`, href: "#holds" });
  if (capShare >= 80) alerts.push({ sev: "warn", text: `${capShare}% of today's limit is used.` });
  const unverified = payees.filter((p) => !p.verified).length;
  if (unverified) alerts.push({ sev: "info", text: `${unverified} payee${unverified === 1 ? " is" : "s are"} not verified yet.`, href: "#payees" });
  if (alerts.length === 0 || (chainOk && !alerts.some((a) => a.sev === "critical")))
    alerts.push({ sev: "ok", text: "Audit chain verified end to end." });
  return (
    <section className="glass panel-cc span-5" aria-label="Security alerts">
      <PanelHead title="Security alerts" note={`${alerts.filter((a) => a.sev !== "ok").length} open`} />
      <ul className="plain alerts">
        {alerts.map((a, i) => (
          <li key={i} className={`alert alert-${a.sev}`}>
            <span className="alert-mark" aria-hidden="true" />
            <span className="sr-only">{a.sev === "ok" ? "OK" : a.sev === "info" ? "Notice" : a.sev === "warn" ? "Warning" : "Critical"}: </span>
            {a.href ? <a href={a.href}>{a.text}</a> : <span>{a.text}</span>}
          </li>
        ))}
      </ul>
    </section>
  );
}

/* ------------------------------------------------------------------ live log */
function LiveLog({ receipts, loading }: { receipts: Receipt[]; loading: boolean }) {
  const [seen, setSeen] = useState<number | null>(null);
  const top = receipts[0]?.pos ?? 0;
  useEffect(() => {
    if (!receipts.length) return;
    if (seen === null) { setSeen(top); return; }
    const t = setTimeout(() => setSeen(top), 2500);
    return () => clearTimeout(t);
  }, [top]); // eslint-disable-line react-hooks/exhaustive-deps
  return (
    <section className="glass panel-cc log" aria-label="Real-time transaction log">
      <PanelHead title="Real-time transaction log" note="Live, sealed audit records" live />
      {loading ? <p className="muted">Loading…</p> : receipts.length === 0 ? <p className="muted">No records yet.</p> : (
        <div className="log-scroll">
          <table className="log-table mono">
            <thead><tr><th>#</th><th>Time</th><th>Event</th><th>Detail</th><th className="hide-sm">Seal</th></tr></thead>
            <tbody>
              {receipts.slice(0, 14).map((r) => {
                const rec = r.receipt;
                const isDecision = rec.event === "decision";
                const t = isDecision ? toneOf(rec.outcome, rec.level) : null;
                const amt = amountOf(rec);
                const bits = [
                  isDecision ? String(rec.tool) : "", amt !== null ? rs(amt) : "",
                  rec.level ? String(rec.level) : "", Array.isArray(rec.rules) && rec.rules.length ? (rec.rules as string[]).join(" ") : "",
                ].filter(Boolean).join("  ");
                return (
                  <tr key={r.pos} className={seen !== null && r.pos > seen ? "fresh" : undefined}>
                    <td className="dim">{r.pos}</td>
                    <td>{clock(String(rec.at ?? r.created_at))}</td>
                    <td>{t ? <span className={`tone-${t}`}>{TONE_TEXT[t].toLowerCase()}</span> : EVENT_TEXT[String(rec.event)] ?? String(rec.event)}</td>
                    <td className="log-detail">{bits}</td>
                    <td className="hide-sm dim" title={`previous ${r.prev_hash}`}>{r.hash.slice(0, 10)}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
