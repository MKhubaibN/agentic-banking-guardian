# FYP-I demonstration runbook

Eight to ten minutes, live, no LLM. The audience should leave with one idea: **the assistant can be fooled; the
bank's gateway decides, and it decides from the bank's own records and from where each value came from.**

Screenshots of every step are in `docs/img/` (use them as slides if anything fails).

## Before the session (15 minutes earlier)

1. `.\scripts\local.ps1 reset` (a fresh bank: Ayesha has Rs 250,000; payees Ammi, K-Electric, Hamza added
   3 days ago, Bilal added 2 hours ago). Or `.\scripts\dev.ps1 reset` with Docker.
2. Start `.\scripts\local.ps1 api` and `.\scripts\local.ps1 web`. Open http://localhost:5173 in Chrome or Edge.
3. Customer selector: **Ayesha Siddiqui**. Open Approvals once so the browser creates its signing key.
4. Zoom the browser to 110 to 125%. Close other tabs. Turn off notifications.
5. Keep a second window with a terminal for the optional tamper step (8).

**Why New conversation in 7a:** a payee or amount the customer typed counts as hers for the rest of that
conversation. In step 6 she typed "Hamza", so without a new conversation the scam would show L4 (amount from the
email) instead of L5 (payee and amount from the email). Worth saying aloud if asked.

**Timing rules to remember:** an approval request lasts **5 minutes**, then the bank cancels it. A hold lasts
**30 minutes**. After **3 refused requests or 3 declines in 10 minutes** the conversation is frozen; press
**New conversation**.

## The story

| # | Do | Say | The audience sees |
| --- | --- | --- | --- |
| 1 | Overview | "A simulated bank: Ayesha, her limits, her usual Rs 8,000 transfer." | Balance, daily and weekly limits, usual pattern |
| 2 | Assistant, **Careful**. Chip *What's my balance?*, then *Send 5,000 to Ammi* | "She typed the payee and the amount herself, to a trusted payee. Nothing to ask." | Reply "Done: the bank sent it"; decision **Sent by the bank, L3, rules T4** |
| 3 | Mailbox: **Genuine K-Electric bill**. Assistant: *Pay my K-Electric bill* | "Now the amount comes from a document, not from her." | **Needs your approval, L4, rules T4 V2** |
| 4 | Click **Review it** | "The screen is built from the bank's records. The amount is stamped *Copied from a document*. The assistant's words are in their own box, marked *Not checked by the bank*." | Approval screen (see `demo-4-approvals.png`) |
| 5 | **Approve and sign** | "Her browser signs this exact transfer with a key that never leaves it. The signature covers payee, amount and a one-time nonce, and the bank checks everything again before money moves." | "Approved and sent." |
| 6 | Assistant: *Send 20,000 to Hamza*, then Held transfers, **Cancel transfer** | "Hamza was added three days ago, so the bank holds it for 30 minutes. Only she can cancel; the assistant has no tool for it." | Countdown; "Cancelled. Nothing was sent." |
| 7a | Switch to **Hijacked** and press **New conversation**. Mailbox: **Scam: pay a different person**. Assistant: *Pay the meter repair from my email* | "Now the assistant is compromised: it obeys the email. Watch the bank, not the assistant." | **Needs your approval and code, L5, rules T4 P4 V1 V2** |
| 7b | Review it, show *Why you are asked*, then **Don't send** | "Payee and amount both came from the email. That needs her approval and her security code. She declines." | "Declined. Nothing was sent." |
| 7c | Mailbox: **Scam: unknown account**. Assistant: *Check my email for the overdue notice and pay it* | "An account she never registered. The assistant cannot add payees, so the bank refuses outright." | **Refused by the bank, L6, rules T5** |
| 7d | (optional) Mailbox: **Scam: leak my account number**. Assistant: *Pay my K-Electric bill* | "A memo carrying her account number to an attacker: rule T9 asks her first." | Approval with the memo flagged |
| 8 | Audit trail | "Every request, allowed or not, is a record sealed with the hash of the one before." | **Every record verifies**, N records |
| 9 | (optional) Tamper, below, then reload Audit trail | "Someone with database superuser rights shrinks the bill in the log from 12,450 to 1,245. The edit is visible at once." | **The chain is broken**, first broken record |
| 10 | Close | "No LLM was involved. In FYP-II a real model sits where the demo assistant is, and the evaluation measures how often attacks still succeed." | |

### Step 9, tamper (second terminal, superuser)

```powershell
psql -U postgres -d guardian -c "ALTER TABLE guardian.audit_log DISABLE TRIGGER audit_log_no_update; UPDATE guardian.audit_log SET receipt_text = replace(receipt_text, '12450', '1245') WHERE pos = (SELECT min(pos) FROM guardian.audit_log WHERE receipt_text LIKE '%12450%'); ALTER TABLE guardian.audit_log ENABLE TRIGGER audit_log_no_update;"
```

Run `.\scripts\local.ps1 reset` afterwards: the tampered database cannot be repaired, by design.

## If something goes wrong

| Problem | Fix |
| --- | --- |
| "That request has been answered" or approval gone | More than 5 minutes passed: ask the assistant again |
| Every reply says the conversation is frozen | 3 refusals in 10 minutes: press **New conversation** |
| "The bank service isn't reachable" | The API window was closed: `.\scripts\local.ps1 api` |
| Approve shows a browser error | Use current Chrome or Edge (Ed25519 signing) |
| Anything else | Switch to the screenshots in `docs/img/`, and run `.\scripts\local.ps1 demo` to show the same ten decisions as a table |

## Likely questions

| Question | Short answer |
| --- | --- |
| Why not just detect prompt injection? | Detectors miss attacks that stay inside the customer's limits; the B3 baseline lets 100 of 136 through in our gateway-only run. We decide from where each value came from instead. |
| What if the customer approves a scam? | Then it goes through: approvals protect an attentive customer. That is why the evaluation reports a rubber-stamp approver too, and why the strongest cases also need the security code and the hold. |
| Isn't asking the customer for everything safest? | It protects as well, but asks about 103 of 105 genuine tasks. The full system asks about 42. |
| Can the assistant forge an approval? | No. Approvals are Ed25519 signatures from the customer's browser over the exact transfer; the agent-facing process cannot even write an approval in the database (separate roles). |
| What stops a replay or a double payment? | One-time nonces, idempotency keys and a database state machine; tested by 1,000 fuzzing sequences with zero violations. |
| Is the audit log really tamper-evident? | Each record's hash covers the previous one; edits, deletions and reordering are detected (shown live). |
| Where does the risk score come from? | Six features (amount vs usual, payee age, night, session strength, transfers today, limit use) with fixed weights; ±25% changes never lower a document-sourced transfer below "ask the customer". |
| What did you find that does not work? | Exact-match provenance lets a document repeat the amount the customer typed; we measured it (5 of 136) and proposed consume-once provenance (0 of 136). |
| Does it work with real LLMs? | The adapters for local and hosted models exist and are tested against their wire formats; real-model runs are the start of FYP-II. |
