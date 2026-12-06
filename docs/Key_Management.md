# Keys and secrets (INF-02)

Nothing secret is ever committed. Pre-commit and CI run gitleaks; `tests/test_keys.py` also fails if a key
file is tracked. The only credentials in the repository are development passwords for the local, synthetic
database (see the README).

## What exists

| Secret | Used for | Where it lives |
| --- | --- | --- |
| Issuer key (Ed25519 seed) | The bank signs delegation tokens | `KEY_DIR/issuer.key` or `GUARDIAN_ISSUER_SEED` |
| Previous issuer public keys | Accepting tokens issued before a rotation | `KEY_DIR/issuer.previous.pub` |
| Login secret | Development customer login (HMAC) | `KEY_DIR/login.key` or `GUARDIAN_LOGIN_SECRET` |
| Customer device keys (Ed25519) | Signing approvals | Private half in the customer's browser (non-extractable); public half in `user_keys` |
| Agent key (Ed25519) | Proof of possession on every call | In the agent process only (`AgentClient`) |
| Step-up secret (TOTP) | L5 security codes | `user_stepup` (simulated bank; a real bank would use its own OTP service) |
| LLM API keys | FYP-II model calls | `.env` (gitignored); names in `.env.example` |

## KEY_DIR convention

- `KEY_DIR` is a folder **outside** the repository, default `~/.guardian-keys`. `python -m guardian.keys init`
  refuses to create keys inside any git working tree.
- Files are created with mode 600 in a folder with mode 700.
- Precedence: environment variable, then `KEY_DIR`, then a fresh random key for the process (development only:
  tokens and logins then stop working when the process restarts).
- Docker Compose: the one-shot `keys` service creates the keys in the `keys` volume on first start. The
  customer-facing `api` mounts it read-only. The agent-facing `agent-gateway` mounts only `keys-public`,
  which holds `issuer.pub` (and `issuer.previous.pub` during a rotation): it can verify tokens, never issue
  them. Rotate in Docker with `docker compose run --rm keys python -m guardian.keys rotate`, then
  `docker compose up -d --force-recreate keys api agent-gateway`.

```
python -m guardian.keys init     # first time
python -m guardian.keys show     # key ids only; never prints a secret
```

## Rotating the issuer key

1. `python -m guardian.keys rotate`: a new issuer key is written; the old public key is appended to
   `issuer.previous.pub`.
2. Restart the API. New tokens are signed with the new key; tokens already issued still verify against the
   previous key, so live conversations are not cut off.
3. Wait at least the longest token lifetime (2 hours by default), then `python -m guardian.keys prune` and
   restart. Old tokens are now rejected (G1).

If the issuer key is **leaked**, skip the wait: rotate, prune and restart at once (every live token is
invalidated), then look at `gateway_decisions` and the audit log for calls made with tokens from the old key.

## Rotating the login secret

Replace `login.key` (`python -c "import secrets; print(secrets.token_hex(32))"`) and restart; every customer
is signed out. Device keys are not affected.

## A customer's device key

A lost or replaced device: set `revoked_at` on its row in `user_keys`. The next approval from that browser
fails, and the browser makes and registers a new key the next time the customer approves (with the bank's
own sign-in in a real deployment).
