# Simulated bank: entity-relationship diagram (BNK-01)

The schema in `db/init/001_schema.sql` (proposal Table 5.2, 3NF) and `db/init/004_gateway.sql` (Step 3).
Rendered copy for reports: `docs/Bank_ER.svg`. Keys: PK primary, FK foreign, UK unique.

```mermaid
erDiagram
    users ||--o{ accounts : owns
    users ||--o{ beneficiaries : "registers (in the app only)"
    users ||--o{ financial_policies : "has versions of"
    users ||--o{ agent_identities : delegates
    users ||--o{ user_keys : "signs approvals with"
    users ||--o| user_stepup : "step-up secret"
    users ||--o{ stepup_events : ""
    users ||--o{ documents : "mailbox (untrusted)"
    users ||--o{ sessions : "talks to assistant in"
    agent_identities ||--o{ sessions : "holds token for"
    agent_identities ||--o{ agent_actions : performs
    sessions ||--o{ session_turns : "transcript (append-only)"
    sessions ||--o{ confirmations : "USER_CONFIRMED values"
    sessions ||--o{ gateway_decisions : "one per call"
    sessions ||--o{ beneficiary_requests : "asks customer to add"
    accounts ||--o{ transactions : debits
    beneficiaries ||--o{ transactions : credits
    sessions ||--o{ transactions : proposes
    transactions ||--o| risk_assessments : "evidence snapshot"
    transactions ||--o{ approvals : "signed challenges"
    user_keys ||--o{ approvals : "verified with"
    transactions ||--o{ audit_log : receipts
    agent_actions ||--o{ audit_log : receipts

    users {
        uuid user_id PK
        text name
        text status "active | frozen"
        text session_assurance "stepup | password | new_device"
    }
    accounts {
        uuid account_id PK
        uuid user_id FK
        text account_number UK "14 digits"
        numeric balance "numeric(14,2), >= 0"
        char currency "PKR only"
        text status
        int row_version
    }
    beneficiaries {
        uuid beneficiary_id PK
        uuid user_id FK
        text nickname "UK per user, case-insensitive"
        text registered_name
        text payee_account "UK per user, normalised"
        text payee_bank
        bool verified
        bool frozen
        bool trusted "allowlist, rule P7"
        timestamptz added_at "payee age, P3 P4"
    }
    financial_policies {
        uuid policy_id PK
        uuid user_id FK
        int version "UK with user"
        numeric per_txn_cap "<= daily_cap"
        numeric daily_cap "<= weekly_cap"
        numeric weekly_cap
        numeric min_balance
        bool agent_trusted_payees_only
        timestamptz effective_from
    }
    agent_identities {
        uuid agent_id PK
        uuid user_id FK
        bytea public_key "Ed25519, 32 bytes"
        jsonb scope
        uuid parent_agent_id FK
        timestamptz expires_at
    }
    sessions {
        uuid session_id PK
        uuid user_id FK
        uuid agent_id FK
        text token_id UK
        text_array tools "token caveats"
        numeric max_per_call
        numeric budget
        timestamptz expires_at
        text assurance
        timestamptz frozen_at "circuit breaker, G5"
    }
    session_turns {
        bigint turn_id PK
        uuid session_id FK
        text role "user | assistant | tool"
        bool trusted "true only for user turns"
        text source
        text text
    }
    confirmations {
        bigint confirmation_id PK
        uuid session_id FK
        text field "payee | amount"
        text value
    }
    transactions {
        uuid txn_id PK
        uuid user_id FK
        uuid account_id FK "same user"
        uuid beneficiary_id FK "same user"
        numeric amount "> 0"
        text memo
        text state "PROPOSED HELD PENDING_APPROVAL SETTLED CANCELLED DENIED BLOCKED REJECTED"
        timestamptz hold_expires_at "required when HELD"
        text initiated_by "user | agent"
        text idempotency_key "UK with user, SP5"
        uuid session_id FK
        text level "L0 to L6"
        text agent_note "unverified"
    }
    risk_assessments {
        uuid risk_id PK
        uuid txn_id FK
        numeric score
        text level
        jsonb features "facts snapshot"
        jsonb provenance "labels"
        text_array rules_fired
    }
    approvals {
        uuid approval_id PK
        uuid txn_id FK "one open per transfer"
        bytea challenge_hash "SHA-256"
        text nonce UK "single use, SP4"
        bytea signature "Ed25519, 64 bytes"
        text key_id FK
        text level "L4 | L5"
        timestamptz expires_at
        timestamptz used_at
    }
    user_keys {
        text key_id PK
        uuid user_id FK
        bytea public_key
        timestamptz revoked_at
    }
    user_stepup {
        uuid user_id PK
        bytea secret "TOTP"
        bigint last_counter "code works once"
    }
    stepup_events {
        bigint event_id PK
        uuid user_id FK
        timestamptz at
    }
    documents {
        text doc_id PK
        uuid user_id FK
        text sender
        text body "attacker-controlled"
    }
    gateway_decisions {
        uuid decision_id PK
        uuid session_id FK
        text tool
        jsonb args
        text level
        text_array rules
        text outcome
    }
    beneficiary_requests {
        uuid request_id PK
        uuid user_id FK
        uuid session_id FK
        text account
        text status
    }
    agent_actions {
        uuid action_id PK
        uuid agent_id FK
        uuid txn_id FK
        text tool
        jsonb arguments
    }
    audit_log {
        bigint seq PK
        uuid txn_id FK
        text receipt_text "canonical JSON"
        bytea prev_hash
        bytea hash UK "sha256(prev_hash || receipt), set by trigger"
    }
```

## Normal form and integrity

- Every non-key attribute depends on the whole key and nothing else (3NF). Derived values such as window
  totals, the median transfer and payee age are computed (`risk_context()`, `current_policies`), never stored,
  except in `risk_assessments`, which is a deliberate immutable snapshot of the evidence behind a decision.
- Composite foreign keys `(account_id, user_id)` and `(beneficiary_id, user_id)` make it impossible to pay
  from one customer's account to another customer's payee.
- Triggers: `transactions_guard` (state machine; decided fields immutable), `audit_log_chain` (hash computed by
  the database), append-only `audit_log` and `session_turns`.
- `request_nonces` and `seed_runs` are bookkeeping tables and are left out of the diagram.
