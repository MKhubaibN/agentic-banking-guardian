# tokens

Owner: see .github/CODEOWNERS

Delegation tokens: `src/guardian/core/tokens.py`. Ed25519 keys, TOTP step-up: `src/guardian/core/crypto.py`.
Canonical JSON (RFC 8785) for everything signed or hashed: `src/guardian/core/canonical.py`.
Signed approvals and the audit chain: `Gateway._challenge`, `_approve`, `_audit` in `src/guardian/gateway.py`
and the triggers in `db/init/001_schema.sql`.
