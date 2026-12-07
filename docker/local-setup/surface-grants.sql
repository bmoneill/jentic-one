-- Table access for the two processes of a split deployment: the policy service
-- (`policy_user`) and the broker (`broker_user`). Run it after the migrations
-- have created the tables, as the owner of the database or as a superuser.
-- `make start-fixtures` and the test templates do; for any other target, apply
-- the same statements with your own role names.
--
-- The point is what each role cannot do:
--   * policy_user reads no credential material. Every table that holds a secret
--     (stored keys, passwords, tokens, client secrets, connect-flow secrets) is
--     out of its reach, so a compromised policy service yields no secret.
--   * broker_user reads no policy: no agent permission rules, no rule sets, no
--     agent bindings, no token tables. A compromised broker cannot rewrite what
--     an agent may do, or work out who else may call.
-- Nothing here is a migration: roles and grants are deployment config. The file
-- is idempotent, and only adds: a statement removed from it stays granted until
-- the role is recreated, so REVOKE explicitly when narrowing.

-- ── policy_user ─────────────────────────────────────────────────────────────

-- Who the caller is and what they hold: token validation and actor status.
GRANT SELECT ON
    admin.access_tokens,
    admin.actor_permission_grants,
    admin.agent_credentials,
    admin.agents,
    admin.oauth_client_grants,
    admin.oauth_clients,
    admin.refresh_tokens,
    admin.user_permission_grants,
    admin.users
TO policy_user;

-- The agent's bindings. A call through one spends a use and restarts its idle
-- clock: those columns, and no others, are writable.
GRANT SELECT ON admin.agent_credential_bindings TO policy_user;
GRANT UPDATE (quota_remaining, last_used_at, idle_warned_at)
    ON admin.agent_credential_bindings TO policy_user;

-- Hold filing: a held call is a job, a pending approval and an event. The
-- policy service reads jobs only to check that a queued call's job is running.
GRANT SELECT, INSERT ON admin.held_executions, admin.jobs TO policy_user;
GRANT INSERT ON admin.events TO policy_user;

-- Credential metadata and the rules, never the secrets. `connect_sessions`
-- keeps its PKCE verifier and poll token to itself.
GRANT SELECT ON
    control.credentials,
    control.agent_permission_rules,
    control.permission_rule_sets,
    control.permission_rule_set_rules,
    control.oauth_app_registrations
TO policy_user;
GRANT SELECT (
    id, agent_id, api_name, api_version, vendor, vendor_key, credential_id,
    initiator_actor_id, intent, state, target_kind, dedupe_key, created_at,
    created_by, updated_at
) ON control.connect_sessions TO policy_user;

GRANT SELECT ON ALL TABLES IN SCHEMA registry TO policy_user;

-- ── broker_user ─────────────────────────────────────────────────────────────

-- Delivery reads the one credential it was told to release, with its material,
-- and refreshes OAuth tokens in place.
GRANT SELECT ON
    control.credentials,
    control.customer_api_keys,
    control.basic_credentials,
    control.oauth_tokens,
    control.oauth_client_credentials,
    control.device_authorization_credentials,
    control.sigv4_credentials,
    control.token_value_credentials,
    control.oauth_app_registrations,
    control.authorization_code_app_registration_details,
    control.device_authorization_app_registration_details
TO broker_user;
GRANT UPDATE ON control.oauth_tokens TO broker_user;

-- Its own records, and the queue the worker drains.
GRANT SELECT, INSERT, UPDATE ON admin.jobs, admin.job_results TO broker_user;
GRANT INSERT ON admin.events TO broker_user;
GRANT SELECT, INSERT, UPDATE ON admin.execution_records TO broker_user;
GRANT SELECT ON admin.held_executions TO broker_user;

GRANT SELECT ON ALL TABLES IN SCHEMA registry TO broker_user;
