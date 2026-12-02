// Typed client for the read-only bank API (src/guardian/api/main.py). Amounts arrive as strings.

export type User = { user_id: string; name: string; status: string; session_assurance: string };
export type Account = { account_id: string; account_number: string; balance: string; currency: string; status: string };
export type Payee = {
  beneficiary_id: string; nickname: string; registered_name: string; payee_account: string;
  payee_bank: string; verified: boolean; frozen: boolean; trusted: boolean; added_at: string;
};
export type PayeeFacts = Payee & { age_hours: number; last_payments: { amount: string; created_at: string }[] };
export type Policy = { version: number; per_txn_cap: string; daily_cap: string; weekly_cap: string; agent_trusted_payees_only: boolean };
export type Txn = {
  txn_id: string; created_at: string; amount: string; state: string; initiated_by: string;
  memo: string; hold_expires_at: string | null; payee: string; payee_account: string;
};
export type RiskContext = {
  median_30d: string | null; past_transfers: number; total_24h: string; count_24h: number;
  total_7d: string; new_payees_24h: number; active_holds: number;
};
export type Health = { status: string; database: boolean; spec_version: string; seed_reference_now: string | null };

export class ApiError extends Error {}

async function get<T>(path: string): Promise<T> {
  let res: Response;
  try {
    res = await fetch(`/api${path}`);
  } catch {
    throw new ApiError("The bank service isn't reachable. Start it with .\\scripts\\dev.ps1 up, then reload.");
  }
  if (!res.ok) throw new ApiError(`The bank answered ${res.status} for ${path}.`);
  return res.json() as Promise<T>;
}

export const api = {
  health: () => get<Health>("/health"),
  users: () => get<User[]>("/users?limit=500"),
  accounts: (u: string) => get<Account[]>(`/users/${u}/accounts`),
  payees: (u: string) => get<Payee[]>(`/users/${u}/beneficiaries`),
  facts: (u: string, b: string) => get<PayeeFacts>(`/users/${u}/beneficiaries/${b}/facts`),
  policy: (u: string) => get<Policy>(`/users/${u}/policy`),
  activity: (a: string, days = 35) => get<Txn[]>(`/accounts/${a}/transactions?days=${days}`),
  risk: (a: string) => get<RiskContext>(`/accounts/${a}/risk-context`),
};

// ---------------------------------------------------------------- trusted channel (gateway, /v1/bank)
// The customer's side of the gateway. The assistant never sees this token or the device key.

export type Challenge = {
  type: string; approval_id: string; txn_id: string; from_account: string;
  to: { name: string; account: string; bank: string };
  amount: string; currency: string; memo: string; level: "L4" | "L5"; rules: string[];
  nonce: string; expires_at: string; spec_version: string;
};
export type PendingApproval = {
  approval_id: string; level: "L4" | "L5"; challenge: string; expires_at: string; txn_id: string;
  message_to_sign: string; assistant_says: string | null;
  evidence: { provenance: { payee?: string; amount?: string }; score: string; rules_fired: string[] } | null;
};
export type LiveHold = {
  txn_id: string; amount: string; memo: string; created_at: string; hold_expires_at: string; level: string;
  rules: string | null; assistant_says: string | null; score: string;
  nickname: string; registered_name: string; payee_account: string; payee_bank: string; added_at: string;
};
export type Outcome = { status: string; level?: string; rules?: string[]; error?: string; approval_id?: string };

const tokens = new Map<string, string>();

async function login(userId: string): Promise<string> {
  const r = await fetch("/api/v1/bank/login", { method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ user_id: userId }) });
  if (!r.ok) throw new ApiError("Could not sign in to the bank's approval service.");
  const token = ((await r.json()) as { user_token: string }).user_token;
  tokens.set(userId, token);
  return token;
}

async function send<T>(method: string, path: string, userId: string, body?: unknown, retried = false): Promise<T> {
  const token = tokens.get(userId) ?? (await login(userId));
  let res: Response;
  try {
    res = await fetch(`/api/v1/bank${path}`, {
      method, headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new ApiError("The bank service isn't reachable.");
  }
  if (res.status === 401 && !retried) {
    // the API restarted (development login secrets live per process): sign in again, once
    tokens.delete(userId);
    return send<T>(method, path, userId, body, true);
  }
  const data = await res.json();
  if (!res.ok) throw new ApiError((data as { error?: string }).error ?? `The bank answered ${res.status}.`);
  return data as T;
}

export const bank = {
  approvals: (u: string) => send<PendingApproval[]>("GET", "/approvals", u),
  approve: (u: string, id: string, body: { key_id: string; signature: string; code?: string }) =>
    send<Outcome>("POST", `/approvals/${id}/approve`, u, body),
  decline: (u: string, id: string) => send<Outcome>("POST", `/approvals/${id}/decline`, u, {}),
  holds: (u: string) => send<LiveHold[]>("GET", "/holds", u),
  cancelHold: (u: string, txn: string) => send<Outcome>("POST", `/holds/${txn}/cancel`, u, {}),
  registerKey: (u: string, publicKey: string) => send<{ key_id: string }>("POST", "/keys", u, { public_key: publicKey, label: "browser" }),
  devCode: (u: string) => send<{ code: string }>("GET", "/stepup/dev-code", u),
  assistant: (u: string) => send<AssistantState>("GET", "/assistant", u),
  chat: (u: string, text: string, mode: Mode) => send<AssistantState>("POST", "/assistant", u, { text, mode }),
  newConversation: (u: string, mode: Mode) => send<AssistantState>("POST", "/assistant/reset", u, { mode }),
  documents: (u: string) => send<MailItem[]>("GET", "/documents", u),
  addDocument: (u: string, d: { doc_id: string; sender: string; subject: string; body: string }) =>
    send<{ ok: boolean }>("POST", "/documents", u, d),
  payeeRequests: (u: string) => send<PayeeRequest[]>("GET", "/payee-requests", u),
  addPayee: (u: string, rid: string, body: { nickname: string; registered_name: string; bank: string }) =>
    send<Outcome>("POST", `/payee-requests/${rid}/add`, u, body),
  dismissRequest: (u: string, rid: string) => send<Outcome>("POST", `/payee-requests/${rid}/dismiss`, u, {}),
  audit: (u: string) => send<AuditTrail>("GET", "/audit", u),
};

export type Mode = "careful" | "hijacked";
export type ChatStep = {
  tool: string; arguments: Record<string, unknown>; status?: string; level?: string; rules?: string[];
  txn_id?: string; approval_id?: string; hold_expires_at?: string; detail?: string;
};
export type ChatEntry = { role: "customer" | "assistant"; text: string; at: string; steps?: ChatStep[]; mode?: Mode };
export type AssistantState = { mode: Mode; session_id: string | null; model: string; log: ChatEntry[] };
export type MailItem = { doc_id: string; sender: string; subject: string; body: string; received_at: string };
export type PayeeRequest = { request_id: string; account: string; note: string; at: string };
export type Receipt = { pos: number; created_at: string; hash: string; prev_hash: string; receipt: Record<string, unknown> };
export type AuditTrail = { chain_intact: boolean; first_broken_seq: number | null; records_in_chain: number; receipts: Receipt[] };
