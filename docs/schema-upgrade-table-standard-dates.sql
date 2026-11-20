-- Upgrade for hosts that created the qbit's tables from an earlier docs/schema.sql and docs/schema-sync.sql:
-- adds the standard create_date and modify_date columns to the tables that lack them. PostgreSQL syntax.
-- Run it BEFORE deploying the release that declares the fields. Replace authentik_ with the configured table
-- prefix when applicable. Every statement is repeatable (IF NOT EXISTS) and safe while the previous release
-- is still running against the same database: the columns have a default, so the previous release's inserts
-- (which name neither column) keep working, and adding a column with a default that is not volatile
-- (a constant, or now(), which is evaluated once) does not rewrite the table on PostgreSQL 11 or later.
--
-- authentik_admin_action, authentik_approval_request and authentik_policy already have both columns: nothing to do.
--
-- QQQ-written tables use the column types their other date columns use: TIMESTAMP WITH TIME ZONE for the
-- authentik_token_scope table, timezone-free TIMESTAMP holding UTC for the three mirror tables (the same
-- convention as their refreshed_at). The JDBC-written tables (inbox, sync state, session binding, invitation
-- assignment) use TIMESTAMP WITH TIME ZONE, like their other clocks.
-- Existing rows get their own creation time where the table has one (the UPDATE statements touch only small,
-- pruned or per-token tables) and otherwise the time of this migration.
-- The names are the snake_case of the field names (createDate, modifyDate); a host that does not derive
-- snake_case column names must use its own spelling.

ALTER TABLE authentik_token_scope ADD COLUMN IF NOT EXISTS create_date TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now();
ALTER TABLE authentik_token_scope ADD COLUMN IF NOT EXISTS modify_date TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now();
UPDATE authentik_token_scope SET create_date = created_at WHERE created_at IS NOT NULL;
UPDATE authentik_token_scope SET modify_date = COALESCE(rotated_at, created_at) WHERE COALESCE(rotated_at, created_at) IS NOT NULL;

ALTER TABLE authentik_user_mirror ADD COLUMN IF NOT EXISTS create_date TIMESTAMP NOT NULL DEFAULT (now() AT TIME ZONE 'UTC');
ALTER TABLE authentik_user_mirror ADD COLUMN IF NOT EXISTS modify_date TIMESTAMP NOT NULL DEFAULT (now() AT TIME ZONE 'UTC');

ALTER TABLE authentik_group_mirror ADD COLUMN IF NOT EXISTS create_date TIMESTAMP NOT NULL DEFAULT (now() AT TIME ZONE 'UTC');
ALTER TABLE authentik_group_mirror ADD COLUMN IF NOT EXISTS modify_date TIMESTAMP NOT NULL DEFAULT (now() AT TIME ZONE 'UTC');

ALTER TABLE authentik_membership_mirror ADD COLUMN IF NOT EXISTS create_date TIMESTAMP NOT NULL DEFAULT (now() AT TIME ZONE 'UTC');
ALTER TABLE authentik_membership_mirror ADD COLUMN IF NOT EXISTS modify_date TIMESTAMP NOT NULL DEFAULT (now() AT TIME ZONE 'UTC');

ALTER TABLE authentik_webhook_inbox ADD COLUMN IF NOT EXISTS create_date TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now();
ALTER TABLE authentik_webhook_inbox ADD COLUMN IF NOT EXISTS modify_date TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now();
UPDATE authentik_webhook_inbox SET create_date = received_at, modify_date = COALESCE(processed_at, received_at);

ALTER TABLE authentik_sync_state ADD COLUMN IF NOT EXISTS create_date TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now();
ALTER TABLE authentik_sync_state ADD COLUMN IF NOT EXISTS modify_date TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now();

ALTER TABLE authentik_session_binding ADD COLUMN IF NOT EXISTS create_date TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now();
ALTER TABLE authentik_session_binding ADD COLUMN IF NOT EXISTS modify_date TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now();

ALTER TABLE authentik_invitation_assignment ADD COLUMN IF NOT EXISTS create_date TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now();
ALTER TABLE authentik_invitation_assignment ADD COLUMN IF NOT EXISTS modify_date TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now();
UPDATE authentik_invitation_assignment SET create_date = created_at, modify_date = created_at;
