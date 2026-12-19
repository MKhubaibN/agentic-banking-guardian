# Admin console (ADM-01)

The bank's super administrator: one account with control over the whole simulated bank, with
**authentication, authorization and accounting (AAA)**, and **no way to move money**.

Open http://localhost:5173/#admin (or "Bank administration" at the bottom of the customer app's menu).

## First sign-in (development)

| Step | What happens |
|---|---|
| Sign in as `superadmin` with `Guardian-Admin-2026!` | The account is created on first use with this temporary password (set `GUARDIAN_ADMIN_PASSWORD` to choose another). |
| Choose your own password | Nothing else is available until the temporary one is replaced: 12+ characters, upper and lower case, a digit, a symbol, not the username. |
| Security page: set up the authenticator | Enter the key in Google or Microsoft Authenticator, then type its code. In development, "Simulated authenticator" shows the current code. |

## What the administrator can do

| Action | Step-up code? | Effect |
|---|---|---|
| Freeze a customer | No (protective) | Every payment stops; the customer's live assistant sessions are frozen. |
| Unfreeze a customer, account or payee | **Yes** | Restores access. |
| Freeze an account or a payee | No | Payments from the account, or to the payee, are stopped. |
| Lower limits | No | A new policy version. |
| Raise limits, lower the minimum balance, or lift "trusted payees only" | **Yes** | A new policy version. |
| Cancel a payment on hold or waiting for approval | No | The transfer becomes CANCELLED and its open challenge is withdrawn. Nothing is sent. |
| Revoke an assistant | No | The gateway refuses its tokens (G1), and its sessions are frozen. |
| Agent autonomy, bank-wide: Normal, Confirm every payment, Suspended | **Yes** | Applied after the decision table and can only raise the level: K2 makes every agent payment at least L4; K1 refuses every agent call (L6). |

Every action needs a written **reason**, which is kept in the audit log.

## What the administrator cannot do (enforced by the database)

The console talks to PostgreSQL as its own role, `guardian_admin` (`db/init/008_admin.sql`). Its grants and a trigger
make these impossible, whatever the application code does:

* create a transfer (no `INSERT` on `transactions`)
* change a balance (no `UPDATE` on `accounts.balance`)
* sign or approve for a customer (only `approvals.superseded_at` is writable)
* set a transfer to anything except `CANCELLED` (trigger `transactions_admin_guard`)
* edit or delete audit records (append-only for every role)
* read customers' step-up secrets (`user_stepup` is not readable)

The customer-facing roles (`guardian_app`, `guardian_gateway`, `guardian_bankapp`, `guardian_auditor`) cannot read the
`admins` table at all.

## AAA in detail

**Authentication.** Salted scrypt password hashes. Five wrong passwords lock the account for 15 minutes, and an
unknown username takes the same time and gives the same answer. Sessions are server-side: the browser keeps a
random token in that tab only, and the database stores only its SHA-256. A session ends after 15 minutes without
activity, after 8 hours in any case, or at sign-out. Background refreshes of an open console do not count as
activity. Changing the password signs out every other session.

**Authorization.** Every route except sign-in needs a live session. A temporary password allows nothing but
changing it. Critical actions need a current TOTP code, and each code is accepted once.

**Accounting.** Every sign-in (successful, failed or locked), sign-out, timeout, refused code and action is written
to the hash-chained audit log as `admin.*`. Each record holds who acted, the target, the values before and after,
the reason, and whether step-up was used. Refused attempts are recorded in their own transaction, so the record is
kept even though the attempt is rolled back.

The Audit log page's **Download CSV** button (`GET /v1/admin/audit.csv?scope=all|admin`) exports every record,
oldest first, with its hash and the chain check at export time; the export itself is written to the audit log
(`admin.audit_exported`).

## API

Mounted at `/v1/admin` (`src/guardian/api/admin_app.py`); the logic is in `src/guardian/admin.py`.
Tests: `tests/test_admin.py` (15 tests on a real database).
