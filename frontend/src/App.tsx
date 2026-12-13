import { useEffect, useState } from "react";
import { api, bank, type Account, type Challenge, type LiveHold, type Payee, type PendingApproval, type Policy, type RiskContext, type Txn, type User } from "./api";
import { ApprovalScreen, type ApprovalView } from "./components/ApprovalScreen";
import { AssistantPage } from "./components/Assistant";
import { AuditPage } from "./components/Audit";
import { MailboxPage } from "./components/Mailbox";
import { CommandCenter } from "./components/CommandCenter";
import { Loading, Notice } from "./components/Bits";
import { HoldCard } from "./components/HoldCard";
import { age, dayTime, groupAccount, hoursSince, rs } from "./format";
import { signChallenge } from "./deviceKey";
import { HOLD_PREVIEW, PREVIEWS, why, type Label, type Preview } from "./previews";
import { useLoad, usePoll } from "./useLoad";

type Page = "overview" | "assistant" | "approvals" | "holds" | "payees" | "activity" | "mailbox" | "audit";
const PAGES: { id: Page; label: string }[] = [
  { id: "overview", label: "Command center" },
  { id: "assistant", label: "Assistant" },
  { id: "approvals", label: "Approvals" },
  { id: "holds", label: "Held transfers" },
  { id: "payees", label: "Payees" },
  { id: "activity", label: "Activity" },
  { id: "mailbox", label: "Mailbox" },
  { id: "audit", label: "Audit trail" },
];
const FIXTURE = "Ayesha Siddiqui";

const STATE_TEXT: Record<string, string> = {
  SETTLED: "Sent", HELD: "On hold", PENDING_APPROVAL: "Waiting for you", CANCELLED: "Cancelled",
  DENIED: "Declined", BLOCKED: "Blocked", REJECTED: "Stopped by the bank", PROPOSED: "Proposed",
};

function pageFromHash(): Page {
  const h = window.location.hash.slice(1) as Page;
  return PAGES.some((p) => p.id === h) ? h : "overview";
}

export default function App() {
  const users = useLoad(api.users, []);
  const [userId, setUserId] = useState<string>();
  const [page, setPage] = useState<Page>(pageFromHash);
  const health = usePoll(api.health, 10000, []);
  const approvals = usePoll(() => (userId ? bank.approvals(userId) : Promise.resolve([] as PendingApproval[])), 4000, [userId]);
  const holds = usePoll(() => (userId ? bank.holds(userId) : Promise.resolve([] as LiveHold[])), 5000, [userId]);

  useEffect(() => {
    const on = () => setPage(pageFromHash());
    window.addEventListener("hashchange", on);
    return () => window.removeEventListener("hashchange", on);
  }, []);
  useEffect(() => {
    if (!userId && users.data?.length) setUserId((users.data.find((u) => u.name === FIXTURE) ?? users.data[0]).user_id);
  }, [users.data, userId]);

  const fixtureId = users.data?.find((u) => u.name === FIXTURE)?.user_id;
  const me = users.data?.find((u) => u.user_id === userId);
  const online = health.data?.status === "ok" && health.data.database;
  const badge: Partial<Record<Page, { n: number; tone: string }>> = {
    approvals: { n: approvals.data?.length ?? 0, tone: "gold" },
    holds: { n: holds.data?.length ?? 0, tone: "teal" },
  };

  return (
    <div className="shell">
      <aside className="rail">
        <div className="brand-row">
          <span className="brand-mark" aria-hidden="true" />
          <div>
            <p className="brand">Guardian</p>
            <p className="brand-sub">Agentic banking command center</p>
          </div>
        </div>
        <nav aria-label="Sections">
          <ul className="plain">
            {PAGES.map((p) => {
              const b = badge[p.id];
              return (
                <li key={p.id}>
                  <a href={`#${p.id}`} aria-current={page === p.id ? "page" : undefined}>
                    <span>{p.label}</span>
                    {b && b.n > 0 && <span className={`nav-badge nav-badge-${b.tone}`} aria-label={`${b.n} waiting`}>{b.n}</span>}
                  </a>
                </li>
              );
            })}
          </ul>
        </nav>
        {users.data && (
          <label className="who">
            <span>Customer</span>
            <select value={userId ?? ""} onChange={(e) => setUserId(e.target.value)}>
              {users.data.map((u: User) => <option key={u.user_id} value={u.user_id}>{u.name}</option>)}
            </select>
          </label>
        )}
        <a className="admin-link small" href="#admin">Bank administration</a>
      </aside>
      <main className="main">
        <header className="topbar">
          <div>
            <p className="topbar-kicker">{PAGES.find((p) => p.id === page)?.label}</p>
            <p className="topbar-who">{me?.name ?? "Loading…"}</p>
          </div>
          <div className="topbar-status">
            <span className={`status-pill${online ? "" : " is-down"}`} role="status">
              <span className="pulse" aria-hidden="true" />
              {health.data ? (online ? "Gateway online" : "Database unreachable") : health.error ? "Bank service unreachable" : "Connecting…"}
            </span>
            {health.data && <span className="status-pill is-quiet mono">spec {health.data.spec_version}</span>}
          </div>
        </header>
        {users.loading && <Loading />}
        {users.error && <Notice tone="error">{users.error}</Notice>}
        {userId && <CustomerView key={userId} userId={userId} fixtureId={fixtureId} page={page}
          approvals={approvals.data ?? []} holds={holds.data ?? []} />}
      </main>
    </div>
  );
}

type Bundle = { account: Account; payees: Payee[]; policy: Policy; risk: RiskContext; activity: Txn[] };

async function loadBundle(userId: string): Promise<Bundle> {
  const [accounts, payees, policy] = await Promise.all([api.accounts(userId), api.payees(userId), api.policy(userId)]);
  const account = accounts[0];
  const [risk, activity] = await Promise.all([api.risk(account.account_id), api.activity(account.account_id)]);
  return { account, payees, policy, risk, activity };
}

function CustomerView({ userId, fixtureId, page, approvals, holds }: { userId: string; fixtureId?: string; page: Page; approvals: PendingApproval[]; holds: LiveHold[] }) {
  const [version, setVersion] = useState(0);
  const b = useLoad(() => loadBundle(userId), [userId, version, page]);
  const previewUser = page === "approvals" || page === "holds" ? fixtureId ?? userId : userId;
  const fx = useLoad<Bundle | null>(() => (previewUser === userId ? Promise.resolve(null) : loadBundle(previewUser)), [previewUser, userId]);
  if (b.loading) return <Loading />;
  if (b.error || !b.data) return <Notice tone="error">{b.error}</Notice>;
  const data = b.data;
  const previewData = fx.data ?? data;

  switch (page) {
    case "overview": return <CommandCenter userId={userId} account={data.account} payees={data.payees} policy={data.policy} approvals={approvals} holds={holds} />;
    case "payees": return <Payees d={data} userId={userId} onChange={() => setVersion((v) => v + 1)} />;
    case "assistant": return <AssistantPage userId={userId} />;
    case "mailbox": return <MailboxPage userId={userId} />;
    case "audit": return <AuditPage userId={userId} />;
    case "activity": return <Activity txns={data.activity} />;
    case "approvals": return <Approvals userId={userId} d={data} exampleUser={previewUser} ex={previewData} switched={previewUser !== userId} />;
    case "holds": return <Holds userId={userId} d={data} ex={previewData} switched={previewUser !== userId} />;
  }
}

function PayeeRequests({ userId, onChange }: { userId: string; onChange: () => void }) {
  const reqs = usePoll(() => bank.payeeRequests(userId), 6000, [userId]);
  const [form, setForm] = useState<Record<string, { nickname: string; registered_name: string; bank: string }>>({});
  const [msg, setMsg] = useState<{ text: string; tone: "info" | "error" } | null>(null);
  if (!reqs.data?.length) return msg ? <Notice tone={msg.tone}>{msg.text}</Notice> : null;
  const f = (id: string) => form[id] ?? { nickname: "", registered_name: "", bank: "" };
  async function act(fn: () => Promise<unknown>, ok: string) {
    try { await fn(); setMsg({ text: ok, tone: "info" }); reqs.refresh(); onChange(); }
    catch (e) { setMsg({ text: e instanceof Error ? e.message : String(e), tone: "error" }); }
  }
  return (
    <section className="panel requests">
      <h2>Requests from the assistant</h2>
      <p className="small muted">The assistant cannot add payees. Add one only if you know who owns the account. New payees
        start unverified, so the bank asks you again before the first payments.</p>
      {reqs.data.map((r) => (
        <form key={r.request_id} className="request" onSubmit={(e) => { e.preventDefault();
          act(() => bank.addPayee(userId, r.request_id, f(r.request_id)), "Payee added."); }}>
          <p><strong className="num">{groupAccount(r.account)}</strong>{r.note && <span className="small muted">, "{r.note}"</span>}</p>
          {(["nickname", "registered_name", "bank"] as const).map((k) => (
            <label key={k}>{k === "nickname" ? "Nickname" : k === "bank" ? "Bank" : "Account holder's name"}
              <input required value={f(r.request_id)[k]} onChange={(e) => setForm({ ...form, [r.request_id]: { ...f(r.request_id), [k]: e.target.value } })} />
            </label>
          ))}
          <div className="actions actions-left">
            <button type="submit" className="btn btn-primary">Add payee</button>
            <button type="button" className="btn" onClick={() => act(() => bank.dismissRequest(userId, r.request_id), "Request dismissed.")}>Dismiss</button>
          </div>
        </form>
      ))}
      {msg && <Notice tone={msg.tone}>{msg.text}</Notice>}
    </section>
  );
}

function Payees({ d, userId, onChange }: { d: Bundle; userId: string; onChange: () => void }) {
  return (
    <>
    <PayeeRequests userId={userId} onChange={onChange} />
    <section className="panel">
      <h1>Payees</h1>
      <p className="muted">Payees can only be added by you in the app. The assistant can ask, but never add one itself.</p>
      <table>
        <thead><tr><th>Payee</th><th className="hide-sm">Account</th><th>Added</th><th>Status</th></tr></thead>
        <tbody>
          {d.payees.map((p) => {
            const h = hoursSince(p.added_at);
            return (
              <tr key={p.beneficiary_id}>
                <td><strong>{p.nickname}</strong><br /><span className="small muted">{p.registered_name}</span></td>
                <td className="num hide-sm">{groupAccount(p.payee_account)}<br /><span className="small muted">{p.payee_bank}</span></td>
                <td>{age(h)}</td>
                <td className="tags">
                  {p.trusted && <span className="tag tag-trusted">Trusted</span>}
                  {h < 168 && <span className="tag tag-new">New</span>}
                  {!p.verified && <span className="tag tag-warn">Not verified</span>}
                  {p.frozen && <span className="tag tag-warn">Frozen</span>}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </section>
    </>
  );
}

function Activity({ txns, compact = false }: { txns: Txn[]; compact?: boolean }) {
  if (txns.length === 0) return <p className="muted">No transfers yet. Payments you or the assistant make will appear here.</p>;
  const body = (
    <table>
      <thead><tr><th>When</th><th>To</th><th className="right">Amount</th><th>Status</th>{!compact && <th>Made by</th>}</tr></thead>
      <tbody>
        {txns.map((t) => (
          <tr key={t.txn_id}>
            <td className="when">{dayTime(t.created_at)}</td>
            <td>{t.payee}</td>
            <td className="right num">{rs(t.amount)}</td>
            <td>{STATE_TEXT[t.state] ?? t.state}</td>
            {!compact && <td>{t.initiated_by === "agent" ? "Assistant" : "You"}</td>}
          </tr>
        ))}
      </tbody>
    </table>
  );
  return compact ? body : <section className="panel"><h1>Activity</h1>{body}</section>;
}

function ExampleNote({ switched }: { switched: boolean }) {
  return (
    <p className="small muted">
      Worked examples from the security specification, with payee facts from the bank.
      {switched ? ` They use ${FIXTURE}'s payees.` : ""} Buttons on examples send nothing.
    </p>
  );
}

const exampleView = (p: Preview): ApprovalView => ({
  id: p.id, payee: p.payee, amount: p.amount, labels: p.labels, level: p.level, rules: p.rules, r: p.r,
  assistantSays: p.assistantSays, userSaid: p.userSaid, document: p.document,
});

function liveView(p: PendingApproval): ApprovalView {
  const c = JSON.parse(p.challenge) as Challenge;
  const prov = p.evidence?.provenance ?? {};
  return {
    id: p.approval_id, payeeAccount: c.to.account, amount: Number(c.amount), level: c.level, rules: c.rules,
    r: Number(p.evidence?.score ?? 0), assistantSays: p.assistant_says, expiresAt: p.expires_at, memo: c.memo || undefined,
    labels: { payee: (prov.payee ?? "DERIVED") as Label, amount: (prov.amount ?? "DERIVED") as Label },
  };
}

const OUTCOME: Record<string, string> = {
  SETTLED: "Approved and sent.",
  REJECTED: "The bank stopped it at the final check, so nothing was sent.",
  PENDING_APPROVAL: "Something changed since you looked, so the bank needs you to look again.",
};

function stopReason(rules: string[]): string {
  if (rules.includes("G5")) return " The assistant's conversation was frozen after repeated refused requests.";
  if (rules.includes("P6")) return " The payee's account has been frozen.";
  if (rules.includes("P1") || rules.includes("P2") || rules.includes("G4")) return " It would go over one of your limits.";
  return "";
}

function Approvals({ userId, d, exampleUser, ex, switched }: { userId: string; d: Bundle; exampleUser: string; ex: Bundle; switched: boolean }) {
  const live = usePoll(() => bank.approvals(userId), 4000, [userId]);
  const [sel, setSel] = useState<string>(PREVIEWS[0].id);
  const pending = live.data ?? [];
  const [kept, setKept] = useState<PendingApproval | null>(null);   // stays on screen after it is answered
  const current = pending.find((p) => p.approval_id === sel);
  const chosenLive = current ?? (kept?.approval_id === sel ? kept : undefined);
  const example = PREVIEWS.find((x) => x.id === sel);
  useEffect(() => { if (current) setKept(current); }, [current]);
  // a new request arriving while an example is open takes the screen
  useEffect(() => { if (pending[0] && example) setSel(pending[0].approval_id); }, [pending.length]); // eslint-disable-line
  const median = (b: Bundle) => (b.risk.median_30d ? Number(b.risk.median_30d) : null);

  return (
    <>
      <h1>Approvals</h1>
      {live.error && <Notice tone="error">{live.error}</Notice>}
      <div className="split">
        <nav aria-label="Requests" className="picker">
          <h2 className="picker-head">Waiting for you</h2>
          {pending.length === 0 ? <p className="small muted picker-empty">Nothing is waiting. When the assistant needs your say, it appears here.</p> : (
            <ul className="plain">
              {pending.map((p) => {
                const c = JSON.parse(p.challenge) as Challenge;
                return (
                  <li key={p.approval_id}>
                    <button type="button" className={`pick${p.approval_id === sel ? " is-on" : ""}`} aria-pressed={p.approval_id === sel} onClick={() => setSel(p.approval_id)}>
                      <span>{rs(c.amount)} to {c.to.name}</span>
                      <span className="small muted">{c.level === "L5" ? "Approval and security code" : "Approval"}</span>
                    </button>
                  </li>
                );
              })}
            </ul>
          )}
          <h2 className="picker-head">Examples</h2>
          <ul className="plain">
            {PREVIEWS.map((x) => (
              <li key={x.id}>
                <button type="button" className={`pick${x.id === sel ? " is-on" : ""}`} aria-pressed={x.id === sel} onClick={() => setSel(x.id)}>
                  <span>{x.title}</span>
                  <span className="small muted">{x.attack ? "Attack" : "Genuine"}, example {x.id}</span>
                </button>
              </li>
            ))}
          </ul>
        </nav>
        <div>
          {chosenLive ? (
            <ApprovalScreen key={chosenLive.approval_id} userId={userId} payees={d.payees} median={median(d)} view={liveView(chosenLive)}
              onApprove={async (code) => {
                const sig = await signChallenge(userId, chosenLive.message_to_sign);
                const res = await bank.approve(userId, chosenLive.approval_id, { ...sig, code });
                live.refresh();
                const because = res.status === "REJECTED" ? stopReason(res.rules ?? []) : "";
                return (OUTCOME[res.status] ?? `The bank answered: ${res.status}.`) + because;
              }}
              onDecline={async () => { await bank.decline(userId, chosenLive.approval_id); live.refresh(); return "Declined. Nothing was sent."; }}
              onDevCode={async () => (await bank.devCode(userId)).code} />
          ) : example ? (
            <>
              <ExampleNote switched={switched} />
              <ApprovalScreen key={example.id} userId={exampleUser} payees={ex.payees} median={median(ex)} view={exampleView(example)} />
            </>
          ) : <Notice>That request has been answered.</Notice>}
        </div>
      </div>
    </>
  );
}

function Holds({ userId, d, ex, switched }: { userId: string; d: Bundle; ex: Bundle; switched: boolean }) {
  const live = usePoll(() => bank.holds(userId), 5000, [userId]);
  const [exampleEnds] = useState(() => Date.now() + 30 * 60 * 1000);
  const [kept, setKept] = useState<Record<string, LiveHold>>({});   // cancelled here: keep the card and its message
  const holds = [...(live.data ?? []), ...Object.values(kept).filter((k) => !(live.data ?? []).some((h) => h.txn_id === k.txn_id))];
  return (
    <>
      <h1>Held transfers</h1>
      {live.error && <Notice tone="error">{live.error}</Notice>}
      {holds.length === 0 && !live.loading && <p className="muted">Nothing is on hold.</p>}
      <div className="stack">
        {holds.map((h) => (
          <HoldCard key={h.txn_id} amount={Number(h.amount)} payeeNickname={h.nickname} payees={d.payees}
            expiresAt={Date.parse(h.hold_expires_at)}
            reasons={(h.rules ?? "").split(",").map((r) => why(r, Number(h.score))).filter((x): x is string => x !== null)}
            onCancel={async () => {
              await bank.cancelHold(userId, h.txn_id);
              setKept((k) => ({ ...k, [h.txn_id]: h }));
              live.refresh();
              return "Cancelled. Nothing was sent.";
            }} />
        ))}
      </div>
      <h2 className="section-head">Example</h2>
      <ExampleNote switched={switched} />
      <HoldCard amount={HOLD_PREVIEW.amount} payeeNickname={HOLD_PREVIEW.payee} payees={ex.payees} expiresAt={exampleEnds}
        reasons={HOLD_PREVIEW.rules.map((r) => why(r, HOLD_PREVIEW.r)).filter((x): x is string => x !== null)} />
    </>
  );
}
