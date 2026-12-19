// Client for the administrator's API (src/guardian/api/admin_app.py, mounted at /v1/admin).
// The admin token lives in this tab only (sessionStorage), never in the customer side of the app.

export class AdminApiError extends Error {
  constructor(message: string, public status: number, public stepUp = false) { super(message); }
}

const KEY = "guardian.admin.token";
let token: string | null = (() => { try { return sessionStorage.getItem(KEY); } catch { return null; } })();
const listeners = new Set<(reason?: string) => void>();

export const adminSession = {
  get token() { return token; },
  set(t: string | null) {
    token = t;
    try { if (t) sessionStorage.setItem(KEY, t); else sessionStorage.removeItem(KEY); } catch { /* private window */ }
  },
  onEnd(fn: (reason?: string) => void): () => void { listeners.add(fn); return () => { listeners.delete(fn); }; },
};

async function call<T>(method: string, path: string, body?: unknown, background = false): Promise<T> {
  let res: Response;
  try {
    res = await fetch(`/api/v1/admin${path}`, {
      method,
      headers: {
        "Content-Type": "application/json",
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
        ...(background ? { "X-Admin-Background": "1" } : {}),
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new AdminApiError("The bank service isn't reachable.", 0);
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const msg = (data as { error?: string }).error ?? `The bank answered ${res.status}.`;
    if (res.status === 401 && path !== "/login") {
      adminSession.set(null);
      listeners.forEach((fn) => fn(msg));
    }
    throw new AdminApiError(msg, res.status, Boolean((data as { step_up?: boolean }).step_up));
  }
  return data as T;
}

export type LoginResult = {
  token: string; username: string; display_name: string; must_change_password: boolean; mfa_enabled: boolean;
  idle_minutes: number; expires_at: string;
};
export type AgentMode = "normal" | "confirm_all" | "suspended";
export type Overview = {
  customers: number; customers_frozen: number; accounts_frozen: number; payees_frozen: number; held: number;
  waiting: number; live_sessions: number; agents_revoked: number; settled_24h: string; stopped_24h: number;
  audit_records: number; chain_intact: boolean; first_broken_seq: number | null;
  agent_mode: { agent_mode: AgentMode; changed_at: string; reason: string };
};
export type CustomerRow = {
  user_id: string; name: string; status: string; account_id: string; account_number: string; balance: string;
  account_status: string; policy_version: number; per_txn_cap: string; daily_cap: string; weekly_cap: string;
  open_payments: number;
};
export type CustomerDetail = {
  user_id: string; name: string; status: string; session_assurance: string; created_at: string;
  accounts: { account_id: string; account_number: string; balance: string; status: string }[];
  policy: { version: number; per_txn_cap: string; daily_cap: string; weekly_cap: string; min_balance: string;
    agent_trusted_payees_only: boolean; effective_from: string };
  payees: { beneficiary_id: string; nickname: string; registered_name: string; payee_account: string; payee_bank: string;
    verified: boolean; frozen: boolean; trusted: boolean; added_at: string }[];
  payments: { txn_id: string; created_at: string; amount: string; state: string; level: string | null;
    initiated_by: string; payee: string }[];
  sessions: { session_id: string; agent_id: string; created_at: string; expires_at: string; frozen_at: string | null;
    frozen_reason: string | null; revoked_at: string | null }[];
};
export type PaymentRow = {
  txn_id: string; created_at: string; amount: string; state: string; level: string | null; reason: string | null;
  initiated_by: string; hold_expires_at: string | null; customer: string; user_id: string; payee: string;
  payee_account: string;
};
export type AgentRow = {
  agent_id: string; role: string; created_at: string; expires_at: string; revoked_at: string | null;
  revoked_reason: string | null; customer: string; user_id: string; session_id: string | null;
  frozen_at: string | null; frozen_reason: string | null; calls: number; refused: number; live: boolean;
};
export type AuditRecord = { pos: number; created_at: string; hash: string; receipt: Record<string, unknown> & { event: string } };
export type AuditPage = { chain_intact: boolean; first_broken_seq: number | null; records: AuditRecord[] };
export type Me = {
  username: string; display_name: string; role: string; must_change_password: boolean; password_changed_at: string | null;
  totp_enabled: boolean; last_login_at: string | null; created_at: string;
  sessions: { admin_session_id: string; client: string; created_at: string; last_seen_at: string; expires_at: string;
    ended_at: string | null; end_reason: string | null; current: boolean }[];
};
export type Ok = { ok: boolean; [k: string]: unknown };

export const admin = {
  login: (username: string, password: string) => call<LoginResult>("POST", "/login", { username, password }),
  logout: () => call<Ok>("POST", "/logout", {}),
  me: () => call<Me>("GET", "/me"),
  changePassword: (current: string, next: string) => call<Ok>("POST", "/password", { current, new: next }),
  mfaEnrol: () => call<{ secret_base32: string; otpauth_uri: string }>("POST", "/mfa/enrol", {}),
  mfaConfirm: (code: string) => call<Ok>("POST", "/mfa/confirm", { code }),
  devCode: () => call<{ code: string }>("GET", "/mfa/dev-code"),
  endSession: (id: string) => call<Ok>("POST", `/sessions/${id}/end`, {}),
  overview: (bg = false) => call<Overview>("GET", "/overview", undefined, bg),
  customers: (q = "") => call<CustomerRow[]>("GET", `/customers?q=${encodeURIComponent(q)}`),
  customer: (id: string) => call<CustomerDetail>("GET", `/customers/${id}`),
  customerStatus: (id: string, status: string, reason: string, code?: string) =>
    call<Ok>("POST", `/customers/${id}/status`, { status, reason, code }),
  policy: (id: string, changes: Record<string, unknown>, reason: string, code?: string) =>
    call<Ok>("POST", `/customers/${id}/policy`, { changes, reason, code }),
  accountStatus: (id: string, status: string, reason: string, code?: string) =>
    call<Ok>("POST", `/accounts/${id}/status`, { status, reason, code }),
  payeeFrozen: (id: string, frozen: boolean, reason: string, code?: string) =>
    call<Ok>("POST", `/payees/${id}/frozen`, { frozen, reason, code }),
  payments: (state: string, bg = false) => call<PaymentRow[]>("GET", `/payments?state=${state}`, undefined, bg),
  cancelPayment: (id: string, reason: string) => call<Ok>("POST", `/payments/${id}/cancel`, { reason }),
  agents: (bg = false) => call<AgentRow[]>("GET", "/agents", undefined, bg),
  revokeAgent: (id: string, reason: string) => call<Ok>("POST", `/agents/${id}/revoke`, { reason }),
  agentMode: (mode: AgentMode, reason: string, code?: string) => call<Ok>("POST", "/agent-mode", { mode, reason, code }),
  auditCsv: async (scope: "all" | "admin"): Promise<Blob> => {
    const res = await fetch(`/api/v1/admin/audit.csv?scope=${scope}`, { headers: token ? { Authorization: `Bearer ${token}` } : {} });
    if (!res.ok) throw new AdminApiError(`The bank answered ${res.status}.`, res.status);
    return res.blob();
  },
  audit: (scope: "all" | "admin", limit = 100, bg = false) =>
    call<AuditPage>("GET", `/audit?scope=${scope}&limit=${limit}`, undefined, bg),
};
