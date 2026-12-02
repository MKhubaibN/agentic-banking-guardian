# Guardian Bank: web app

React 19 + TypeScript + Vite. It shows the simulated bank (live, through the read-only API) and previews
the two screens the security specification defines: the approval screen (Section 10.1) and the held
transfer (Section 9).

- **Live now:** command center (agent activity, authorization queue, risk scores, spending, permissions, alerts, live audit log), payees with Trusted / New / Not verified tags,
  activity, customer switcher, and the bank's own payee facts on the approval screen.
- **Assistant:** chat with the assistant; under each reply, the bank's decision on every action it tried
  (level and rules). A switch makes the demo assistant "hijacked" (it obeys the newest email), so the audience
  can watch the gateway stop it. **Mailbox:** deliver a genuine or a malicious bill with one click.
  **Payees:** add a payee the assistant asked for. **Audit trail:** your receipts and whether the hash chain verifies.
- **Live approvals and holds:** requests the gateway creates appear under "Waiting for you" and "Held
  transfers". Approving signs the bank's challenge with an Ed25519 key the browser makes on first use
  (WebCrypto, non-extractable, kept in IndexedDB) and registers with the bank. L5 asks for a security code;
  in development "Send me a code" shows it (a stand-in for SMS). Run `.\scripts\dev.ps1 demo` to create some.
- **Examples:** the specification's worked examples stay below the live list (`src/previews.ts`); their
  buttons send nothing.

## Run

With Docker (whole stack): `.\scripts\dev.ps1 up`, then open http://localhost:5173.

Without Docker on Windows: `.\scripts\local.ps1 setup`, then `api` and `web` in two terminals (see the main README).
By hand, with the API running on port 8000:

```
cd frontend
npm install
npm run dev          # http://localhost:5173, /api is forwarded to http://localhost:8000
npm run typecheck    # TypeScript check
npm run build        # production files in dist/
```

The design marks where every security-relevant value came from: a green stamp for "Typed by you",
amber for "Copied from a document", indigo for "Worked out by the assistant". The approval screen keeps
the bank's facts and the assistant's words in separate panes, with the assistant's words marked
"Not checked by the bank".
