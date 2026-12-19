import { useEffect, useState, type FormEvent, type ReactNode } from "react";
import {
  admin, adminSession, AdminApiError, type AgentMode, type AuditRecord, type CustomerDetail, type LoginResult, type Me,
} from "../../adminApi";
import { dayTime, groupAccount, rs } from "../../format";
import { useLoad, usePoll } from "../../useLoad";
import { Loading, Notice } from "../Bits";

// ADM-01: the bank's super administrator. Control without money movement: the admin can freeze, limit,
// cancel, revoke and switch off agent autonomy, but cannot send money or approve for a customer.

type Page = "overview" | "customers" | "payments" | "agents" | "audit" | "security";
const PAGES: { id: Page; label: string }[] = [
  { id: "overview", label: "Overview" },
  { id: "customers", label: "Customers" },
  { id: "payments", label: "Payments" },
  { id: "agents", label: "Assistants" },
  { id: "audit", label: "Audit log" },
  { id: "security", label: "Security" },
];
const DEV_HINT = "superadmin / Guardian-Admin-2026!";

function pageFromHash(): Page {
  const p = window.location.hash.replace(/^#admin\/?/, "") as Page;
  return PAGES.some((x) => x.id === p) ? p : "overview";
}
const msg = (e: unknown) => (e instanceof Error ? e.message : String(e));

// ================================================================ root: sign-in, first password, console
export function AdminConsole() {
  const [who, setWho] = useState<Pick<LoginResult, "username" | "display_name" | "must_change_password" | "mfa_enabled"> | null>(null);
  const [ended, setEnded] = useState<string>();
  const [checking, setChecking] = useState(Boolean(adminSession.token));

  useEffect(() => adminSession.onEnd((reason) => { setWho(null); setEnded(reason); }), []);
  useEffect(() => {
    if (!adminSession.token) return;
    admin.me().then((m) => setWho({ ...m, mfa_enabled: m.totp_enabled }), () => adminSession.set(null)).finally(() => setChecking(false));
  }, []);

  if (checking) return <div className="admin-center"><Loading /></div>;
  if (!who) return <LoginScreen ended={ended} onIn={(r) => { setEnded(undefined); setWho(r); }} />;
  if (who.must_change_password) return <FirstPassword username={who.username} onDone={() => setWho({ ...who, must_change_password: false })} />;
  return <Shell who={who} onMfa={() => setWho({ ...who, mfa_enabled: true })} />;
}

function LoginScreen({ ended, onIn }: { ended?: string; onIn: (r: LoginResult) => void }) {
  const [u, setU] = useState("superadmin");
  const [p, setP] = useState("");
  const [err, setErr] = useState<string>();
  const [busy, setBusy] = useState(false);
  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true); setErr(undefined);
    try { const r = await admin.login(u, p); adminSession.set(r.token); onIn(r); }
    catch (x) { setErr(msg(x)); }
    finally { setBusy(false); setP(""); }
  }
  return (
    <div className="admin-center">
      <form className="admin-card" onSubmit={submit} aria-labelledby="admin-login-title">
        <div className="brand-row">
          <span className="brand-mark" aria-hidden="true" />
          <div>
            <p className="brand">Guardian</p>
            <p className="brand-sub">Bank administration</p>
          </div>
        </div>
        <h1 id="admin-login-title" className="admin-card-title">Administrator sign-in</h1>
        {ended && <Notice>{ended}</Notice>}
        <label className="field">Username<input value={u} onChange={(e) => setU(e.target.value)} autoComplete="username" required /></label>
        <label className="field">Password<input type="password" value={p} onChange={(e) => setP(e.target.value)} autoComplete="current-password" required autoFocus /></label>
        {err && <Notice tone="error">{err}</Notice>}
        <button className="btn btn-primary btn-block" disabled={busy}>{busy ? "Signing in…" : "Sign in"}</button>
        <p className="small dim">Five wrong passwords lock the account for 15 minutes. Every attempt is written to the audit log.</p>
        <p className="small dim">First run in development: <span className="mono">{DEV_HINT}</span>, then you choose your own password.</p>
        <a className="small" href="#overview">Back to the customer app</a>
      </form>
    </div>
  );
}

const RULES: [string, (p: string, u: string) => boolean][] = [
  ["12 or more characters", (p) => p.length >= 12],
  ["Upper- and lower-case letters", (p) => /[a-z]/.test(p) && /[A-Z]/.test(p)],
  ["A digit", (p) => /[0-9]/.test(p)],
  ["A symbol", (p) => /[^A-Za-z0-9]/.test(p)],
  ["Does not contain the username", (p, u) => p.length > 0 && !p.toLowerCase().includes(u.toLowerCase())],
];

function PasswordForm({ username, submitLabel, onDone }: { username: string; submitLabel: string; onDone: () => void }) {
  const [cur, setCur] = useState("");
  const [next, setNext] = useState("");
  const [again, setAgain] = useState("");
  const [err, setErr] = useState<string>();
  const [busy, setBusy] = useState(false);
  const ok = RULES.every(([, f]) => f(next, username)) && next === again;
  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true); setErr(undefined);
    try { await admin.changePassword(cur, next); onDone(); }
    catch (x) { setErr(msg(x)); }
    finally { setBusy(false); }
  }
  return (
    <form onSubmit={submit} className="stack-sm">
      <label className="field">Current password<input type="password" value={cur} onChange={(e) => setCur(e.target.value)} autoComplete="current-password" required /></label>
      <label className="field">New password<input type="password" value={next} onChange={(e) => setNext(e.target.value)} autoComplete="new-password" required /></label>
      <ul className="plain checklist" aria-label="Password rules">
        {RULES.map(([label, f]) => <li key={label} className={f(next, username) ? "is-met" : ""}>{label}</li>)}
      </ul>
      <label className="field">Type it again<input type="password" value={again} onChange={(e) => setAgain(e.target.value)} autoComplete="new-password" required /></label>
      {again && next !== again && <p className="small is-red">The two passwords are different.</p>}
      {err && <Notice tone="error">{err}</Notice>}
      <button className="btn btn-primary" disabled={!ok || busy}>{busy ? "Saving…" : submitLabel}</button>
    </form>
  );
}

function FirstPassword({ username, onDone }: { username: string; onDone: () => void }) {
  return (
    <div className="admin-center">
      <div className="admin-card">
        <h1 className="admin-card-title">Choose your own password</h1>
        <p className="muted">You signed in with the temporary password. Nothing else is available until you replace it.</p>
        <PasswordForm username={username} submitLabel="Set password and continue" onDone={onDone} />
        <button type="button" className="btn btn-link" onClick={() => admin.logout().finally(() => { adminSession.set(null); location.reload(); })}>Sign out</button>
      </div>
    </div>
  );
}

// ================================================================ shell
function Shell({ who, onMfa }: { who: { username: string; display_name: string; mfa_enabled: boolean }; onMfa: () => void }) {
  const [page, setPage] = useState<Page>(pageFromHash);
  const ov = usePoll(() => admin.overview(true), 10000, []);
  useEffect(() => {
    const on = () => setPage(pageFromHash());
    window.addEventListener("hashchange", on);
    return () => window.removeEventListener("hashchange", on);
  }, []);
  const mode = ov.data?.agent_mode.agent_mode;
  const badge: Partial<Record<Page, number>> = { payments: (ov.data?.held ?? 0) + (ov.data?.waiting ?? 0) };
  async function signOut() {
    try { await admin.logout(); } finally { adminSession.set(null); location.reload(); }
  }
  return (
    <div className="shell admin-shell">
      <aside className="rail">
        <div className="brand-row">
          <span className="brand-mark brand-mark-admin" aria-hidden="true" />
          <div>
            <p className="brand">Guardian</p>
            <p className="brand-sub">Bank administration</p>
          </div>
        </div>
        <nav aria-label="Administration">
          <ul className="plain">
            {PAGES.map((p) => (
              <li key={p.id}>
                <a href={`#admin/${p.id}`} aria-current={page === p.id ? "page" : undefined}>
                  <span>{p.label}</span>
                  {(badge[p.id] ?? 0) > 0 && <span className="nav-badge nav-badge-gold">{badge[p.id]}</span>}
                </a>
              </li>
            ))}
          </ul>
        </nav>
        <div className="who admin-who">
          <span>Signed in as</span>
          <strong>{who.display_name}</strong>
          <span className="mono">{who.username}, super admin</span>
          <button type="button" className="btn btn-small" onClick={signOut}>Sign out</button>
          <a className="small" href="#overview">Customer app</a>
        </div>
      </aside>
      <main className="main">
        <header className="topbar">
          <div>
            <p className="topbar-kicker">Bank administration</p>
            <p className="topbar-who">{PAGES.find((p) => p.id === page)?.label}</p>
          </div>
          <div className="topbar-status">
            {mode && <span className={`status-pill mode-${mode}`} role="status"><span className="pulse" aria-hidden="true" />{MODE[mode].short}</span>}
            {ov.data && <span className={`status-pill${ov.data.chain_intact ? "" : " is-down"}`}>{ov.data.chain_intact ? "Audit chain intact" : "Audit chain broken"}</span>}
            <span className="status-pill is-quiet">Signs out after 15 min idle</span>
          </div>
        </header>
        {!who.mfa_enabled && page !== "security" && (
          <Notice>Set up your authenticator app on the <a href="#admin/security">Security page</a>. Critical actions need a code from it.</Notice>
        )}
        {page === "overview" && <OverviewPage refreshTop={ov.refresh} />}
        {page === "customers" && <CustomersPage />}
        {page === "payments" && <PaymentsPage />}
        {page === "agents" && <AgentsPage />}
        {page === "audit" && <AuditPageView />}
        {page === "security" && <SecurityPage onMfa={onMfa} />}
      </main>
    </div>
  );
}

// ================================================================ the action dialog: reason, and a code for critical actions
type Act = {
  title: string; body: ReactNode; confirm: string; tone?: "danger" | "gold"; critical?: boolean;
  run: (reason: string, code?: string) => Promise<unknown>; done: string;
};

function useAction(onDone: () => void) {
  const [act, setAct] = useState<Act | null>(null);
  const [note, setNote] = useState<{ text: string; tone: "info" | "error" } | null>(null);
  const dialog = act && (
    <ActionDialog act={act} onClose={() => setAct(null)}
      onDone={(text) => { setAct(null); setNote({ text, tone: "info" }); onDone(); }} />
  );
  return { open: (a: Act) => { setNote(null); setAct(a); }, dialog, note: note && <Notice tone={note.tone}>{note.text}</Notice> };
}

function ActionDialog({ act, onClose, onDone }: { act: Act; onClose: () => void; onDone: (text: string) => void }) {
  const [reason, setReason] = useState("");
  const [code, setCode] = useState("");
  const [critical, setCritical] = useState(Boolean(act.critical));
  const [err, setErr] = useState<string>();
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    const k = (e: KeyboardEvent) => { if (e.key === "Escape") onClose(); };
    window.addEventListener("keydown", k);
    return () => window.removeEventListener("keydown", k);
  }, [onClose]);
  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true); setErr(undefined);
    try { await act.run(reason.trim(), critical ? code.trim() : undefined); onDone(act.done); }
    catch (x) {
      if (x instanceof AdminApiError && x.stepUp && x.status === 403) setCritical(true);
      setErr(msg(x)); setCode("");
    } finally { setBusy(false); }
  }
  async function devCode() {
    try { setCode((await admin.devCode()).code); } catch (x) { setErr(msg(x)); }
  }
  return (
    <div className="modal-back" onMouseDown={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      <form className="modal" role="dialog" aria-modal="true" aria-labelledby="act-title" onSubmit={submit}>
        <h2 id="act-title">{act.title}</h2>
        <div className="muted">{act.body}</div>
        <label className="field">Reason (kept in the audit log)
          <textarea value={reason} onChange={(e) => setReason(e.target.value)} rows={2} required minLength={5} autoFocus
            placeholder="For example: customer reported a suspicious payment by phone" />
        </label>
        {critical && (
          <div className="stepup">
            <label className="field">Code from your authenticator app
              <input value={code} onChange={(e) => setCode(e.target.value.replace(/\D/g, "").slice(0, 6))} inputMode="numeric"
                autoComplete="one-time-code" className="code-input" required pattern="[0-9]{6}" />
            </label>
            <button type="button" className="btn btn-small" onClick={devCode}>Simulated authenticator (development)</button>
            <p className="small dim">This is a critical action, so the bank checks it is really you, now.</p>
          </div>
        )}
        {err && <Notice tone="error">{err}</Notice>}
        <div className="actions actions-right">
          <button type="button" className="btn" onClick={onClose}>Back</button>
          <button className={`btn ${act.tone === "danger" ? "btn-danger" : act.tone === "gold" ? "btn-gold" : "btn-primary"}`} disabled={busy || reason.trim().length < 5}>
            {busy ? "Working…" : act.confirm}
          </button>
        </div>
      </form>
    </div>
  );
}

// ================================================================ overview
const MODE: Record<AgentMode, { short: string; title: string; text: string }> = {
  normal: { short: "Agents: normal", title: "Normal", text: "The decision table alone decides. Low-risk payments the customer typed can run on their own." },
  confirm_all: { short: "Agents: confirm every payment", title: "Confirm every payment", text: "No payment runs on the assistant's word: every transfer waits for the customer's signed approval." },
  suspended: { short: "Agents: suspended", title: "Suspended", text: "Every assistant request is refused. Customers keep using the app themselves." },
};

function OverviewPage({ refreshTop }: { refreshTop: () => void }) {
  const ov = usePoll(() => admin.overview(true), 8000, []);
  const recent = usePoll(() => admin.audit("admin", 8, true), 8000, []);
  const a = useAction(() => { ov.refresh(); recent.refresh(); refreshTop(); });
  if (ov.loading) return <Loading />;
  if (ov.error || !ov.data) return <Notice tone="error">{ov.error}</Notice>;
  const d = ov.data;
  const mode = d.agent_mode.agent_mode;
  const kpis: [string, ReactNode, string, string?][] = [
    ["Customers", d.customers, `${d.customers_frozen} frozen, ${d.accounts_frozen} accounts frozen`],
    ["Payments waiting", d.held + d.waiting, `${d.held} on hold, ${d.waiting} awaiting approval`, d.held + d.waiting ? "is-gold" : ""],
    ["Live assistant sessions", d.live_sessions, `${d.agents_revoked} assistants revoked`],
    ["Settled, last 24 h", rs(d.settled_24h), `${d.stopped_24h} stopped by the bank`],
  ];
  return (
    <div className="cc">
      <section className="kpis" aria-label="Bank at a glance">
        {kpis.map(([l, v, s, tone]) => (
          <div key={l} className="glass kpi">
            <p className="kpi-label">{l}</p>
            <p className={`kpi-value ${tone ?? ""}`}>{v}</p>
            <p className="kpi-sub">{s}</p>
          </div>
        ))}
      </section>
      <section className="glass panel-cc">
        <div className="panel-head">
          <h2>Agent autonomy, bank-wide</h2>
          <span className="panel-note">Changed {dayTime(d.agent_mode.changed_at)}: {d.agent_mode.reason}</span>
        </div>
        <div className="modes" role="radiogroup" aria-label="Agent autonomy">
          {(Object.keys(MODE) as AgentMode[]).map((m) => (
            <button key={m} type="button" role="radio" aria-checked={m === mode} className={`mode-card mode-${m}${m === mode ? " is-on" : ""}`}
              onClick={() => m !== mode && a.open({
                title: `Switch to "${MODE[m].title}"?`, body: MODE[m].text, confirm: "Switch", critical: true,
                tone: m === "suspended" ? "danger" : "gold",
                run: (reason, code) => admin.agentMode(m, reason, code), done: `Agent autonomy is now "${MODE[m].title}".`,
              })}>
              <span className="mode-title">{MODE[m].title}</span>
              <span className="small muted">{MODE[m].text}</span>
            </button>
          ))}
        </div>
        <p className="small dim">The switch can only make the bank stricter than the decision table. Changing it needs a code from your authenticator app.</p>
        {a.note}
      </section>
      <div className="admin-two">
        <section className="glass panel-cc">
          <div className="panel-head"><h2>What the administrator can and cannot do</h2></div>
          <div className="perm-grid">
            <ul className="plain perms">
              {["Freeze or unfreeze customers, accounts and payees", "Lower or raise a customer's limits",
                "Cancel payments on hold or waiting for approval", "Revoke an assistant's identity",
                "Suspend or restrict agent autonomy bank-wide", "Read the whole audit log"].map((t) => <li key={t} className="perm-yes">{t}</li>)}
            </ul>
            <ul className="plain perms">
              {["Send money or create a transfer", "Change a balance", "Approve or sign for a customer",
                "Edit or delete audit records", "Read customers' security-code secrets"].map((t) => <li key={t} className="perm-no">{t}</li>)}
            </ul>
          </div>
          <p className="small dim perm-note">The right-hand column is enforced by the database role, not only by this screen.</p>
        </section>
        <section className="glass panel-cc">
          <div className="panel-head"><h2>Recent administrator actions</h2><a className="panel-note" href="#admin/audit">Audit log</a></div>
          <AuditList records={recent.data?.records ?? []} compact />
        </section>
      </div>
      {a.dialog}
    </div>
  );
}

// ================================================================ customers
function CustomersPage() {
  const [q, setQ] = useState("");
  const [sel, setSel] = useState<string>();
  const [v, setV] = useState(0);
  const list = useLoad(() => admin.customers(q), [q, v]);
  return (
    <div className="admin-split">
      <section className="glass panel-cc">
        <div className="panel-head"><h2>Customers</h2><span className="panel-note">{list.data?.length ?? 0} shown</span></div>
        <input className="search" type="search" placeholder="Search by name" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search customers" />
        {list.error && <Notice tone="error">{list.error}</Notice>}
        <div className="log-scroll">
          <table className="admin-table">
            <thead><tr><th>Customer</th><th className="right">Balance</th><th>Status</th></tr></thead>
            <tbody>
              {(list.data ?? []).map((c) => (
                <tr key={c.user_id} className={c.user_id === sel ? "is-sel" : ""}>
                  <td><button type="button" className="linkish" onClick={() => setSel(c.user_id)}>{c.name}</button>
                    <br /><span className="small dim num">{c.account_number ? groupAccount(c.account_number) : "no account"}</span></td>
                  <td className="right num">{rs(c.balance)}</td>
                  <td><div className="tags">
                    {c.status !== "active" && <span className="tag tag-warn">Frozen</span>}
                    {c.account_status && c.account_status !== "active" && <span className="tag tag-warn">Account frozen</span>}
                    {c.open_payments > 0 && <span className="tag tag-new">{c.open_payments} open</span>}
                    {c.status === "active" && c.account_status === "active" && !c.open_payments && <span className="dim small">Active</span>}
                  </div></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
      <div>{sel ? <CustomerPanel key={sel + v} id={sel} onChange={() => setV((x) => x + 1)} />
        : <p className="muted pad">Choose a customer to see their accounts, limits, payees and assistant sessions.</p>}</div>
    </div>
  );
}

function CustomerPanel({ id, onChange }: { id: string; onChange: () => void }) {
  const c = useLoad(() => admin.customer(id), [id]);
  const a = useAction(onChange);
  if (c.loading) return <Loading />;
  if (c.error || !c.data) return <Notice tone="error">{c.error}</Notice>;
  const d = c.data;
  const frozen = d.status !== "active";
  return (
    <div className="stack">
      {a.note}
      <section className="glass panel-cc">
        <div className="panel-head">
          <h2>{d.name}</h2>
          <span className={`tag ${frozen ? "tag-warn" : "tag-trusted"}`}>{frozen ? "Frozen" : "Active"}</span>
        </div>
        <p className="small muted">Customer since {dayTime(d.created_at)}. Sign-in strength: {d.session_assurance}.</p>
        <div className="actions actions-left">
          {frozen
            ? <button className="btn btn-gold" onClick={() => a.open({ title: `Unfreeze ${d.name}?`, critical: true, confirm: "Unfreeze", tone: "gold",
                body: "The customer and their assistant can act again. This restores access, so it needs your authenticator code.",
                run: (r, code) => admin.customerStatus(id, "active", r, code), done: `${d.name} is active again.` })}>Unfreeze customer</button>
            : <button className="btn btn-danger" onClick={() => a.open({ title: `Freeze ${d.name}?`, confirm: "Freeze", tone: "danger",
                body: "Every payment is stopped and the customer's live assistant sessions are frozen. Held payments will not settle.",
                run: (r) => admin.customerStatus(id, "frozen", r), done: `${d.name} is frozen.` })}>Freeze customer</button>}
        </div>
        {d.accounts.map((acc) => (
          <div key={acc.account_id} className="row-line">
            <div><span className="num">{groupAccount(acc.account_number)}</span><br /><span className="small dim">Balance {rs(acc.balance)} (read-only)</span></div>
            {acc.status === "active"
              ? <button className="btn btn-small btn-danger" onClick={() => a.open({ title: "Freeze this account?", confirm: "Freeze account", tone: "danger",
                  body: "No payment can leave this account until it is unfrozen.", run: (r) => admin.accountStatus(acc.account_id, "frozen", r), done: "Account frozen." })}>Freeze account</button>
              : <button className="btn btn-small btn-gold" onClick={() => a.open({ title: "Unfreeze this account?", confirm: "Unfreeze", tone: "gold", critical: true,
                  body: "Payments can leave this account again.", run: (r, code) => admin.accountStatus(acc.account_id, "active", r, code), done: "Account active again." })}>Unfreeze</button>}
          </div>
        ))}
      </section>
      <LimitsForm d={d} open={a.open} />
      <section className="glass panel-cc">
        <div className="panel-head"><h2>Payees</h2></div>
        <table className="admin-table">
          <tbody>
            {d.payees.map((p) => (
              <tr key={p.beneficiary_id}>
                <td><strong>{p.nickname}</strong><br /><span className="small dim">{p.registered_name}, {p.payee_bank}</span></td>
                <td className="num small hide-sm">{groupAccount(p.payee_account)}</td>
                <td><div className="tags">{p.trusted && <span className="tag tag-trusted">Trusted</span>}{!p.verified && <span className="tag tag-new">Unverified</span>}{p.frozen && <span className="tag tag-warn">Frozen</span>}</div></td>
                <td className="right">
                  {p.frozen
                    ? <button className="btn btn-small" onClick={() => a.open({ title: `Unfreeze payee ${p.nickname}?`, critical: true, confirm: "Unfreeze", tone: "gold",
                        body: "Payments to this payee become possible again.", run: (r, code) => admin.payeeFrozen(p.beneficiary_id, false, r, code), done: "Payee unfrozen." })}>Unfreeze</button>
                    : <button className="btn btn-small btn-danger" onClick={() => a.open({ title: `Freeze payee ${p.nickname}?`, confirm: "Freeze payee", tone: "danger",
                        body: "No payment can go to this account, from the customer or the assistant.", run: (r) => admin.payeeFrozen(p.beneficiary_id, true, r), done: "Payee frozen." })}>Freeze</button>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>
      <section className="glass panel-cc">
        <div className="panel-head"><h2>Recent payments</h2></div>
        {d.payments.length === 0 ? <p className="muted small">No payments yet.</p> : (
          <table className="admin-table">
            <tbody>{d.payments.map((t) => (
              <tr key={t.txn_id}><td className="small">{dayTime(t.created_at)}</td><td>{t.payee}</td><td className="right num">{rs(t.amount)}</td>
                <td><span className={`pill ${STATE_PILL[t.state] ?? "pill-ask"}`}>{t.state}</span></td><td className="small dim">{t.initiated_by === "agent" ? `assistant ${t.level ?? ""}` : "customer"}</td></tr>
            ))}</tbody>
          </table>
        )}
      </section>
      {a.dialog}
    </div>
  );
}

function LimitsForm({ d, open }: { d: CustomerDetail; open: (a: Act) => void }) {
  const p = d.policy;
  const [f, setF] = useState({ per_txn_cap: p.per_txn_cap, daily_cap: p.daily_cap, weekly_cap: p.weekly_cap, min_balance: p.min_balance, agent_trusted_payees_only: p.agent_trusted_payees_only });
  const n = (x: string) => Number(x);
  const relaxed = n(f.per_txn_cap) > n(p.per_txn_cap) || n(f.daily_cap) > n(p.daily_cap) || n(f.weekly_cap) > n(p.weekly_cap)
    || n(f.min_balance) < n(p.min_balance) || (p.agent_trusted_payees_only && !f.agent_trusted_payees_only);
  const changed = (Object.keys(f) as (keyof typeof f)[]).some((k) => String(f[k]) !== String(p[k]));
  const fields: [keyof typeof f, string][] = [["per_txn_cap", "Per payment"], ["daily_cap", "Per day"], ["weekly_cap", "Per week"], ["min_balance", "Minimum balance"]];
  return (
    <section className="glass panel-cc">
      <div className="panel-head"><h2>Limits</h2><span className="panel-note">Policy version {p.version}</span></div>
      <form className="limits-form" onSubmit={(e) => { e.preventDefault(); open({
        title: relaxed ? "Raise this customer's limits?" : "Lower this customer's limits?", critical: relaxed, confirm: "Save limits",
        tone: relaxed ? "gold" : undefined,
        body: relaxed ? "Raising a limit lets more money move, so it needs your authenticator code." : "Lowering limits only protects the customer.",
        run: (r, code) => admin.policy(d.user_id, f, r, code), done: "Limits saved as a new policy version." }); }}>
        {fields.map(([k, label]) => (
          <label key={k} className="field">{label} (Rs)
            <input inputMode="decimal" value={String(f[k])} onChange={(e) => setF({ ...f, [k]: e.target.value })} />
          </label>
        ))}
        <label className="check"><input type="checkbox" checked={f.agent_trusted_payees_only} onChange={(e) => setF({ ...f, agent_trusted_payees_only: e.target.checked })} />
          The assistant may pay trusted payees only</label>
        <div className="actions actions-left">
          <button className="btn btn-primary" disabled={!changed}>{relaxed ? "Save (needs authenticator code)" : "Save"}</button>
        </div>
      </form>
    </section>
  );
}

const STATE_PILL: Record<string, string> = {
  SETTLED: "pill-ok", HELD: "pill-hold", PENDING_APPROVAL: "pill-ask", CANCELLED: "pill-stop", DENIED: "pill-stop",
  BLOCKED: "pill-stop", REJECTED: "pill-stop",
};

// ================================================================ payments
function PaymentsPage() {
  const [tab, setTab] = useState<"open" | "stopped" | "settled">("open");
  const list = usePoll(() => admin.payments(tab, true), 6000, [tab]);
  const a = useAction(() => list.refresh());
  return (
    <section className="glass panel-cc">
      <div className="panel-head">
        <h2>Payments</h2>
        <div className="tabs" role="tablist">
          {(["open", "stopped", "settled"] as const).map((t) => (
            <button key={t} role="tab" aria-selected={tab === t} className={`tab${tab === t ? " is-on" : ""}`} onClick={() => setTab(t)}>
              {t === "open" ? "Waiting" : t === "stopped" ? "Stopped" : "Settled"}
            </button>
          ))}
        </div>
      </div>
      <p className="small dim">The administrator can stop a payment that is on hold or waiting for the customer. Nobody here can send or approve one.</p>
      {a.note}
      {list.error && <Notice tone="error">{list.error}</Notice>}
      {list.data?.length === 0 && <p className="muted">Nothing here.</p>}
      <div className="log-scroll">
        <table className="admin-table">
          <thead><tr><th>When</th><th>Customer</th><th>To</th><th className="right">Amount</th><th>State</th><th>Made by</th><th /></tr></thead>
          <tbody>
            {(list.data ?? []).map((t) => (
              <tr key={t.txn_id}>
                <td className="small">{dayTime(t.created_at)}</td>
                <td>{t.customer}</td>
                <td>{t.payee}<br /><span className="small dim num">{groupAccount(t.payee_account)}</span></td>
                <td className="right num">{rs(t.amount)}</td>
                <td><span className={`pill ${STATE_PILL[t.state] ?? "pill-ask"}`}>{t.state}</span>
                  {t.state === "HELD" && t.hold_expires_at && <><br /><span className="small dim">until {dayTime(t.hold_expires_at)}</span></>}</td>
                <td className="small">{t.initiated_by === "agent" ? `Assistant, ${t.level ?? ""}` : "Customer"}</td>
                <td className="right">{(t.state === "HELD" || t.state === "PENDING_APPROVAL") && (
                  <button className="btn btn-small btn-danger" onClick={() => a.open({ title: `Cancel ${rs(t.amount)} to ${t.payee}?`, confirm: "Cancel payment", tone: "danger",
                    body: "The payment is stopped and nothing is sent. The customer sees it as cancelled by the bank.",
                    run: (r) => admin.cancelPayment(t.txn_id, r), done: "Payment cancelled. Nothing was sent." })}>Cancel</button>
                )}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {a.dialog}
    </section>
  );
}

// ================================================================ assistants
function AgentsPage() {
  const list = usePoll(() => admin.agents(true), 8000, []);
  const a = useAction(() => list.refresh());
  return (
    <section className="glass panel-cc">
      <div className="panel-head"><h2>Assistant identities</h2><span className="panel-note">One per customer conversation</span></div>
      <p className="small dim">Revoking an assistant makes the gateway refuse its tokens at once and freezes its conversation.</p>
      {a.note}
      {list.error && <Notice tone="error">{list.error}</Notice>}
      <div className="log-scroll">
        <table className="admin-table">
          <thead><tr><th>Started</th><th>Customer</th><th className="right">Calls</th><th className="right">Refused</th><th>Status</th><th /></tr></thead>
          <tbody>
            {(list.data ?? []).map((g) => {
              const status = g.revoked_at ? "Revoked" : g.frozen_at ? "Frozen" : g.live ? "Live" : "Expired";
              return (
                <tr key={g.agent_id}>
                  <td className="small">{dayTime(g.created_at)}<br /><span className="mono dim">{g.agent_id.slice(0, 8)}</span></td>
                  <td>{g.customer}</td>
                  <td className="right num">{g.calls}</td>
                  <td className={`right num${g.refused ? " is-red" : ""}`}>{g.refused}</td>
                  <td><span className={`pill ${status === "Live" ? "pill-ok" : status === "Expired" ? "pill-hold" : "pill-stop"}`}>{status}</span>
                    {(g.revoked_reason || g.frozen_reason) && <><br /><span className="small dim">{g.revoked_reason ?? g.frozen_reason}</span></>}</td>
                  <td className="right">{!g.revoked_at && (
                    <button className="btn btn-small btn-danger" onClick={() => a.open({ title: `Revoke ${g.customer}'s assistant?`, confirm: "Revoke", tone: "danger",
                      body: "Its delegation token stops working immediately. The customer can start a new conversation.",
                      run: (r) => admin.revokeAgent(g.agent_id, r), done: "Assistant revoked." })}>Revoke</button>
                  )}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      {a.dialog}
    </section>
  );
}

// ================================================================ audit log
function describe(r: AuditRecord["receipt"]): string {
  const ev = String(r.event);
  const t = (r.target ?? {}) as Record<string, unknown>;
  const name = t.name ?? t.nickname ?? t.account_number ?? (t.txn_id ? String(t.txn_id).slice(0, 8) : undefined);
  const parts = [r.before !== undefined ? `${JSON.stringify(r.before)} to ${JSON.stringify(r.after)}` : "", name ? `on ${name}` : "",
    r.why ? `(${r.why})` : "", r.reason ? `"${r.reason}"` : ""];
  if (ev === "decision") return `${r.tool} ${r.level} ${r.outcome}${Array.isArray(r.rules) && r.rules.length ? ` [${(r.rules as string[]).join(", ")}]` : ""}`;
  return parts.filter(Boolean).join(" ");
}

function AuditList({ records, compact = false }: { records: AuditRecord[]; compact?: boolean }) {
  const [open, setOpen] = useState<number>();
  if (records.length === 0) return <p className="muted small">No records yet.</p>;
  return (
    <ul className={`plain audit-list${compact ? " is-compact" : ""}`}>
      {records.map((r) => {
        const ev = String(r.receipt.event);
        const isAdmin = ev.startsWith("admin.");
        const bad = /failed|locked/.test(ev);
        const actor = (r.receipt.actor ?? null) as { username?: string } | null;
        return (
          <li key={r.pos} className={`audit-row${bad ? " is-bad" : ""}`}>
            <button type="button" className="audit-head" aria-expanded={open === r.pos} onClick={() => setOpen(open === r.pos ? undefined : r.pos)}>
              <span className="mono dim">#{r.pos}</span>
              <span className={`mono ${isAdmin ? "is-gold" : "is-teal"}`}>{ev}</span>
              {!compact && <span className="small muted">{actor?.username ?? (isAdmin ? "system" : "gateway")}</span>}
              <span className="small audit-sum">{describe(r.receipt)}</span>
              <span className="small dim">{dayTime(r.created_at)}</span>
            </button>
            {open === r.pos && <pre className="audit-json">{JSON.stringify(r.receipt, null, 2)}{"\n"}hash {r.hash}</pre>}
          </li>
        );
      })}
    </ul>
  );
}

function AuditPageView() {
  const [scope, setScope] = useState<"admin" | "all">("admin");
  const page = usePoll(() => admin.audit(scope, 150, true), 8000, [scope]);
  return (
    <section className="glass panel-cc">
      <div className="panel-head">
        <h2>Audit log</h2>
        <button className="btn btn-quiet btn-small" onClick={async () => {
          try {
            const blob = await admin.auditCsv(scope);
            const url = URL.createObjectURL(blob);
            const a = document.createElement("a");
            a.href = url; a.download = `guardian-audit-${scope}-${new Date().toISOString().slice(0, 10)}.csv`;
            a.click(); URL.revokeObjectURL(url);
          } catch (e) { alert((e as Error).message); }
        }}>Download CSV</button>
        <div className="tabs" role="tablist">
          <button role="tab" aria-selected={scope === "admin"} className={`tab${scope === "admin" ? " is-on" : ""}`} onClick={() => setScope("admin")}>Administrator</button>
          <button role="tab" aria-selected={scope === "all"} className={`tab${scope === "all" ? " is-on" : ""}`} onClick={() => setScope("all")}>Everything</button>
        </div>
      </div>
      {page.data && (page.data.chain_intact
        ? <p className="small"><span className="is-teal">Chain verified end to end.</span> <span className="dim">Every record holds the hash of the one before, so a changed or deleted record would show here. No role, including the administrator, can edit or delete records.</span></p>
        : <Notice tone="error">The audit chain is broken at record {page.data.first_broken_seq}.</Notice>)}
      {page.error && <Notice tone="error">{page.error}</Notice>}
      <AuditList records={page.data?.records ?? []} />
    </section>
  );
}

// ================================================================ security: password, authenticator, sessions
function SecurityPage({ onMfa }: { onMfa: () => void }) {
  const [v, setV] = useState(0);
  const me = useLoad<Me>(() => admin.me(), [v]);
  const [enrol, setEnrol] = useState<{ secret_base32: string; otpauth_uri: string } | null>(null);
  const [code, setCode] = useState("");
  const [note, setNote] = useState<{ text: string; tone: "info" | "error" } | null>(null);
  const [pw, setPw] = useState(false);
  if (me.loading && !me.data) return <Loading />;
  if (me.error || !me.data) return <Notice tone="error">{me.error}</Notice>;
  const m = me.data;
  async function act(fn: () => Promise<unknown>, ok: string) {
    try { await fn(); setNote({ text: ok, tone: "info" }); setV((x) => x + 1); }
    catch (e) { setNote({ text: msg(e), tone: "error" }); }
  }
  return (
    <div className="stack">
      {note && <Notice tone={note.tone}>{note.text}</Notice>}
      <div className="admin-two">
        <section className="glass panel-cc">
          <div className="panel-head"><h2>Account</h2></div>
          <dl className="facts">
            <dt className="muted">Username</dt><dd className="mono">{m.username}</dd>
            <dt className="muted">Role</dt><dd>Super administrator (the only one)</dd>
            <dt className="muted">Last sign-in</dt><dd>{m.last_login_at ? dayTime(m.last_login_at) : "–"}</dd>
            <dt className="muted">Password changed</dt><dd>{m.password_changed_at ? dayTime(m.password_changed_at) : "never"}</dd>
          </dl>
          {pw ? <PasswordForm username={m.username} submitLabel="Change password" onDone={() => { setPw(false); setNote({ text: "Password changed. Your other sessions were signed out.", tone: "info" }); setV((x) => x + 1); }} />
            : <div className="actions actions-left"><button className="btn" onClick={() => setPw(true)}>Change password</button></div>}
        </section>
        <section className="glass panel-cc">
          <div className="panel-head"><h2>Authenticator app</h2><span className={`tag ${m.totp_enabled ? "tag-trusted" : "tag-warn"}`}>{m.totp_enabled ? "On" : "Not set up"}</span></div>
          {m.totp_enabled ? <p className="muted">Critical actions (unfreezing, raising limits, the agent switch) ask for a code from your app. Each code works once.</p> : enrol ? (
            <form className="stack-sm" onSubmit={(e) => { e.preventDefault(); act(async () => { await admin.mfaConfirm(code); onMfa(); setEnrol(null); }, "Authenticator set up."); }}>
              <p className="muted">In Google or Microsoft Authenticator, add an account by entering this key:</p>
              <p className="secret mono">{enrol.secret_base32.replace(/(.{4})/g, "$1 ").trim()}</p>
              <p className="small dim break">{enrol.otpauth_uri}</p>
              <label className="field">The 6-digit code the app shows
                <input value={code} onChange={(e) => setCode(e.target.value.replace(/\D/g, "").slice(0, 6))} inputMode="numeric" className="code-input" required pattern="[0-9]{6}" />
              </label>
              <div className="actions actions-left">
                <button className="btn btn-primary">Turn on</button>
                <button type="button" className="btn btn-small" onClick={async () => setCode((await admin.devCode()).code)}>Simulated authenticator (development)</button>
              </div>
            </form>
          ) : (
            <>
              <p className="muted">Link an authenticator app. Its codes protect the actions that could let money move or restore access.</p>
              <div className="actions actions-left"><button className="btn btn-primary" onClick={() => act(async () => setEnrol(await admin.mfaEnrol()), "Add the key to your app, then enter its code.")}>Set up authenticator</button></div>
            </>
          )}
        </section>
      </div>
      <section className="glass panel-cc">
        <div className="panel-head"><h2>Sessions</h2><span className="panel-note">15 minutes idle or 8 hours, whichever comes first</span></div>
        <table className="admin-table">
          <thead><tr><th>Signed in</th><th>Last activity</th><th>Device</th><th>Status</th><th /></tr></thead>
          <tbody>
            {m.sessions.map((s) => (
              <tr key={s.admin_session_id}>
                <td className="small">{dayTime(s.created_at)}</td>
                <td className="small">{dayTime(s.last_seen_at)}</td>
                <td className="small dim">{s.client || "–"}</td>
                <td>{s.current ? <span className="pill pill-ok">This session</span> : s.ended_at ? <span className="small dim">Ended ({s.end_reason?.replace("_", " ")})</span> : <span className="pill pill-hold">Open</span>}</td>
                <td className="right">{!s.current && !s.ended_at && <button className="btn btn-small" onClick={() => act(() => admin.endSession(s.admin_session_id), "Session ended.")}>End</button>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>
    </div>
  );
}
