-- FYP-I: the customer adds, in the bank's app, a payee the assistant asked for (rule T6).
-- Only the customer-facing role may do this; the agent-facing gateway still cannot (006).
SET search_path = guardian, public;
GRANT INSERT ON beneficiaries TO guardian_bankapp;
