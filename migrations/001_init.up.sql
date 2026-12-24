CREATE SEQUENCE resource_seq START 9001;
CREATE TABLE users (id text PRIMARY KEY, data jsonb NOT NULL, revoked boolean NOT NULL DEFAULT false);
CREATE TABLE resources (type text NOT NULL, id text NOT NULL, data jsonb NOT NULL, PRIMARY KEY (type, id));

-- The API connects as app_user (not the owner), so RLS applies to it.
CREATE ROLE app_user NOLOGIN;
GRANT SELECT, UPDATE (revoked) ON users TO app_user;
GRANT SELECT, INSERT, UPDATE, DELETE ON resources TO app_user;
GRANT USAGE ON SEQUENCE resource_seq TO app_user;

ALTER TABLE users ENABLE ROW LEVEL SECURITY;
ALTER TABLE resources ENABLE ROW LEVEL SECURITY;

CREATE POLICY users_read ON users FOR SELECT TO app_user USING (true);
CREATE POLICY users_admin ON users FOR UPDATE TO app_user USING (current_setting('app.role', true) = 'ADMIN');

-- Second line of defence behind the Host: partner and warehouse isolation.
CREATE POLICY resources_scope ON resources TO app_user USING (
  coalesce(current_setting('app.role', true), '') <> ''
  AND (current_setting('app.org_type', true) <> 'external'
       OR data->>'partnerOrg' = current_setting('app.org', true))
  AND (current_setting('app.scope', true) <> 'site' OR data->>'warehouseId' IS NULL
       OR data->>'warehouseId' = ANY (string_to_array(current_setting('app.warehouses', true), ',')))
);
