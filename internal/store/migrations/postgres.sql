CREATE TABLE IF NOT EXISTS nativesso_schema (version integer PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS system_state (id smallint PRIMARY KEY CHECK (id = 1), initialized boolean NOT NULL DEFAULT false);
INSERT INTO system_state(id, initialized) VALUES (1, false) ON CONFLICT (id) DO NOTHING;
CREATE TABLE IF NOT EXISTS users (
    id text PRIMARY KEY, username text NOT NULL UNIQUE, email text NOT NULL DEFAULT '',
    display_name text NOT NULL DEFAULT '', password_hash text NOT NULL,
    is_admin boolean NOT NULL DEFAULT false, active boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS groups (
    id text PRIMARY KEY, name text NOT NULL UNIQUE, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS group_memberships (
    user_id text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    group_id text NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, group_id)
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash bytea PRIMARY KEY, user_id text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf_token text NOT NULL, expires_at timestamptz NOT NULL, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS sessions_expires_at_idx ON sessions(expires_at);
CREATE TABLE IF NOT EXISTS audit_events (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, occurred_at timestamptz NOT NULL DEFAULT now(),
    actor_id text REFERENCES users(id) ON DELETE SET NULL, event_type text NOT NULL,
    remote_address inet, payload jsonb NOT NULL DEFAULT '{}'::jsonb
);
UPDATE system_state SET initialized = EXISTS (SELECT 1 FROM users) WHERE id = 1 AND initialized = false;
INSERT INTO nativesso_schema(version) VALUES (1) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS oidc_clients (
    id text PRIMARY KEY, name text NOT NULL, secret_hash bytea,
    redirect_uris jsonb NOT NULL, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS oidc_authorization_codes (
    code_hash bytea PRIMARY KEY, user_id text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    client_id text NOT NULL REFERENCES oidc_clients(id) ON DELETE CASCADE,
    redirect_uri text NOT NULL, scope text NOT NULL, nonce text NOT NULL DEFAULT '',
    code_challenge text NOT NULL, expires_at timestamptz NOT NULL, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS oidc_access_tokens (
    token_hash bytea PRIMARY KEY, user_id text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    client_id text NOT NULL REFERENCES oidc_clients(id) ON DELETE CASCADE,
    scope text NOT NULL, expires_at timestamptz NOT NULL, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS oidc_refresh_tokens (
    token_hash bytea PRIMARY KEY, user_id text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    client_id text NOT NULL REFERENCES oidc_clients(id) ON DELETE CASCADE,
    scope text NOT NULL, expires_at timestamptz NOT NULL, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS oidc_signing_keys (
    kid text PRIMARY KEY, private_key_pem text NOT NULL, active boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS oidc_codes_expiry_idx ON oidc_authorization_codes(expires_at);
CREATE INDEX IF NOT EXISTS oidc_access_expiry_idx ON oidc_access_tokens(expires_at);
CREATE INDEX IF NOT EXISTS oidc_refresh_expiry_idx ON oidc_refresh_tokens(expires_at);
INSERT INTO nativesso_schema(version) VALUES (2) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS group_profiles (
    group_id text PRIMARY KEY REFERENCES groups(id) ON DELETE CASCADE,
    description text NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS group_parents (
    parent_group_id text NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    child_group_id text NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    CHECK (parent_group_id <> child_group_id),
    PRIMARY KEY (parent_group_id, child_group_id)
);
CREATE TABLE IF NOT EXISTS roles (
    id text PRIMARY KEY, name text NOT NULL UNIQUE,
    description text NOT NULL DEFAULT '', created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS role_permissions (
    role_id text NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    permission text NOT NULL, PRIMARY KEY (role_id, permission)
);
CREATE TABLE IF NOT EXISTS user_roles (
    user_id text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role_id text NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, role_id)
);
CREATE TABLE IF NOT EXISTS group_roles (
    group_id text NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    role_id text NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    PRIMARY KEY (group_id, role_id)
);
CREATE TABLE IF NOT EXISTS service_accounts (
    id text PRIMARY KEY, name text NOT NULL UNIQUE,
    token_hash bytea NOT NULL UNIQUE, active boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS service_account_roles (
    service_account_id text NOT NULL REFERENCES service_accounts(id) ON DELETE CASCADE,
    role_id text NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    PRIMARY KEY (service_account_id, role_id)
);
INSERT INTO nativesso_schema(version) VALUES (3) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS ldap_settings (
    id smallint PRIMARY KEY CHECK (id = 1), listen_address text NOT NULL,
    base_dn text NOT NULL, allow_anonymous boolean NOT NULL DEFAULT false,
    tls_cert_file text NOT NULL DEFAULT '', tls_key_file text NOT NULL DEFAULT '',
    search_limit integer NOT NULL DEFAULT 1000 CHECK (search_limit BETWEEN 1 AND 10000),
    updated_at timestamptz NOT NULL DEFAULT now()
);
INSERT INTO nativesso_schema(version) VALUES (4) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS radius_settings (
    id smallint PRIMARY KEY CHECK (id = 1), listen_address text NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS radius_clients (
    id text PRIMARY KEY, name text NOT NULL UNIQUE, network text NOT NULL UNIQUE,
    shared_secret text NOT NULL, allow_pap boolean NOT NULL DEFAULT true,
    allow_accounting boolean NOT NULL DEFAULT true, active boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT now()
);
INSERT INTO nativesso_schema(version) VALUES (5) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS ldap_sources (
    id text PRIMARY KEY, name text NOT NULL UNIQUE, url text NOT NULL,
    start_tls boolean NOT NULL DEFAULT false, base_dn text NOT NULL,
    user_base_dn text NOT NULL, group_base_dn text NOT NULL,
    user_filter text NOT NULL, group_filter text NOT NULL,
    username_attr text NOT NULL, email_attr text NOT NULL,
    display_name_attr text NOT NULL, group_name_attr text NOT NULL,
    group_member_attr text NOT NULL, bind_dn text NOT NULL DEFAULT '',
    bind_password text NOT NULL DEFAULT '', ca_pem text NOT NULL DEFAULT '',
    active boolean NOT NULL DEFAULT true, last_status text NOT NULL DEFAULT '',
    last_user_count integer NOT NULL DEFAULT 0, last_group_count integer NOT NULL DEFAULT 0,
    last_checked_at timestamptz, created_at timestamptz NOT NULL DEFAULT now()
);
INSERT INTO nativesso_schema(version) VALUES (6) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS external_ldap_users (
    source_id text NOT NULL REFERENCES ldap_sources(id) ON DELETE CASCADE,
    external_dn text NOT NULL, user_id text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    PRIMARY KEY (source_id, external_dn), UNIQUE (source_id, user_id)
);
CREATE TABLE IF NOT EXISTS external_ldap_groups (
    source_id text NOT NULL REFERENCES ldap_sources(id) ON DELETE CASCADE,
    external_dn text NOT NULL, group_id text NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    PRIMARY KEY (source_id, external_dn), UNIQUE (source_id, group_id)
);
INSERT INTO nativesso_schema(version) VALUES (7) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS radius_sources (
    id text PRIMARY KEY, name text NOT NULL UNIQUE, server_address text NOT NULL,
    shared_secret text NOT NULL, timeout_seconds integer NOT NULL DEFAULT 5 CHECK (timeout_seconds BETWEEN 1 AND 30),
    jit_provision boolean NOT NULL DEFAULT false, active boolean NOT NULL DEFAULT true,
    last_status text NOT NULL DEFAULT '', last_checked_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS external_radius_users (
    source_id text NOT NULL REFERENCES radius_sources(id) ON DELETE CASCADE,
    user_id text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    PRIMARY KEY (source_id, user_id), UNIQUE (user_id)
);
INSERT INTO nativesso_schema(version) VALUES (8) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS ldap_source_schedules (
    source_id text PRIMARY KEY REFERENCES ldap_sources(id) ON DELETE CASCADE,
    interval_minutes integer NOT NULL DEFAULT 0 CHECK (interval_minutes = 0 OR interval_minutes BETWEEN 5 AND 10080),
    next_sync_at timestamptz, last_sync_at timestamptz,
    lease_owner text NOT NULL DEFAULT '', lease_until timestamptz,
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ldap_source_schedule_due_idx ON ldap_source_schedules(next_sync_at);
INSERT INTO nativesso_schema(version) VALUES (9) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS user_mfa (
    user_id text PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    totp_ciphertext bytea, totp_nonce bytea,
    pending_ciphertext bytea, pending_nonce bytea,
    enabled boolean NOT NULL DEFAULT false, last_counter bigint NOT NULL DEFAULT -1,
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS mfa_recovery_codes (
    user_id text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash bytea NOT NULL, used_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY(user_id,code_hash)
);
CREATE TABLE IF NOT EXISTS mfa_login_challenges (
    token_hash bytea PRIMARY KEY, user_id text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    next_path text NOT NULL DEFAULT '', expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS mfa_challenge_expiry_idx ON mfa_login_challenges(expires_at);
INSERT INTO nativesso_schema(version) VALUES (10) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS ldap_transport_settings (
    id smallint PRIMARY KEY CHECK (id = 1), tls_mode text NOT NULL DEFAULT 'plain'
        CHECK (tls_mode IN ('plain','starttls','ldaps')),
    updated_at timestamptz NOT NULL DEFAULT now()
);
INSERT INTO nativesso_schema(version) VALUES (11) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS passkey_credentials (
    id text PRIMARY KEY, user_id text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name text NOT NULL, public_key bytea NOT NULL, algorithm bigint NOT NULL,
    sign_count bigint NOT NULL DEFAULT 0, transports text NOT NULL DEFAULT '',
    aaguid text NOT NULL DEFAULT '', created_at timestamptz NOT NULL DEFAULT now(),
    last_used_at timestamptz
);
CREATE INDEX IF NOT EXISTS passkey_credentials_user_idx ON passkey_credentials(user_id);
CREATE TABLE IF NOT EXISTS passkey_challenges (
    challenge_hash bytea PRIMARY KEY, user_id text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    ceremony text NOT NULL CHECK (ceremony IN ('registration','authentication')),
    next_path text NOT NULL DEFAULT '', expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS passkey_challenge_expiry_idx ON passkey_challenges(expires_at);
INSERT INTO nativesso_schema(version) VALUES (12) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS session_assurance (
    session_hash bytea PRIMARY KEY REFERENCES sessions(token_hash) ON DELETE CASCADE,
    auth_method text NOT NULL DEFAULT 'password',
    authenticated_at timestamptz NOT NULL DEFAULT now(),
    mfa_at timestamptz
);
CREATE TABLE IF NOT EXISTS authentication_policies (
    id text PRIMARY KEY, name text NOT NULL,
    priority integer NOT NULL DEFAULT 100 CHECK (priority BETWEEN 1 AND 10000),
    active boolean NOT NULL DEFAULT true,
    context text NOT NULL CHECK (context IN ('login','oidc','admin')),
    subject_kind text NOT NULL CHECK (subject_kind IN ('all','administrator','permission')),
    subject_value text NOT NULL DEFAULT '',
    requirement text NOT NULL DEFAULT 'mfa' CHECK (requirement = 'mfa'),
    max_age_minutes integer NOT NULL DEFAULT 15 CHECK (max_age_minutes BETWEEN 1 AND 1440),
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS authentication_policy_name_idx ON authentication_policies(lower(name));
CREATE INDEX IF NOT EXISTS authentication_policy_eval_idx ON authentication_policies(active,context,priority);
INSERT INTO nativesso_schema(version) VALUES (13) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS oidc_claim_mappings (
    client_id text NOT NULL REFERENCES oidc_clients(id) ON DELETE CASCADE,
    claim text NOT NULL, source text NOT NULL, value text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (client_id, claim)
);
INSERT INTO nativesso_schema(version) VALUES (14) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS role_permission_scopes (
    role_id text NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    permission text NOT NULL, resource_kind text NOT NULL, resource_id text NOT NULL,
    PRIMARY KEY (role_id, permission, resource_kind, resource_id)
);
CREATE INDEX IF NOT EXISTS role_permission_scopes_lookup_idx ON role_permission_scopes(permission,resource_kind,resource_id);
INSERT INTO nativesso_schema(version) VALUES (15) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS oidc_code_auth_time (
    code_hash bytea PRIMARY KEY REFERENCES oidc_authorization_codes(code_hash) ON DELETE CASCADE,
    auth_time timestamptz NOT NULL
);
INSERT INTO nativesso_schema(version) VALUES (16) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS email_outbox (
    id text PRIMARY KEY, to_address text NOT NULL, subject text NOT NULL, body text NOT NULL,
    status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','sent','failed')),
    attempts integer NOT NULL DEFAULT 0, next_attempt_at timestamptz NOT NULL DEFAULT now(),
    lease_owner text NOT NULL DEFAULT '', lease_until timestamptz, last_error text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now(), sent_at timestamptz
);
CREATE INDEX IF NOT EXISTS email_outbox_due_idx ON email_outbox(status,next_attempt_at);
INSERT INTO nativesso_schema(version) VALUES (17) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS password_reset_tokens (
    token_hash bytea PRIMARY KEY, user_id text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at timestamptz NOT NULL, used_at timestamptz, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS password_reset_user_idx ON password_reset_tokens(user_id,created_at);
INSERT INTO nativesso_schema(version) VALUES (18) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS scheduled_tasks (
    name text PRIMARY KEY, description text NOT NULL, interval_minutes integer NOT NULL CHECK (interval_minutes BETWEEN 1 AND 525600),
    enabled boolean NOT NULL DEFAULT true, param integer NOT NULL DEFAULT 0, next_run_at timestamptz NOT NULL DEFAULT now(),
    lease_owner text NOT NULL DEFAULT '', lease_until timestamptz, last_run_at timestamptz, last_status text NOT NULL DEFAULT '',
    last_duration_ms integer NOT NULL DEFAULT 0
);
INSERT INTO scheduled_tasks(name,description,interval_minutes,enabled,param) VALUES ('cleanup','Delete expired sessions, codes, tokens and delivered messages',60,true,30) ON CONFLICT (name) DO NOTHING;
INSERT INTO scheduled_tasks(name,description,interval_minutes,enabled,param) VALUES ('audit-retention','Delete audit events older than the retention period in days',1440,false,365) ON CONFLICT (name) DO NOTHING;
CREATE TABLE IF NOT EXISTS notification_rules (
    id text PRIMARY KEY, name text NOT NULL UNIQUE, event_pattern text NOT NULL,
    channel text NOT NULL CHECK (channel IN ('email','webhook')), target text NOT NULL, secret text NOT NULL DEFAULT '',
    active boolean NOT NULL DEFAULT true, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS webhook_outbox (
    id text PRIMARY KEY, url text NOT NULL, body text NOT NULL, secret text NOT NULL DEFAULT '',
    status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','sent','failed')),
    attempts integer NOT NULL DEFAULT 0, next_attempt_at timestamptz NOT NULL DEFAULT now(),
    lease_owner text NOT NULL DEFAULT '', lease_until timestamptz, last_error text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now(), sent_at timestamptz
);
CREATE INDEX IF NOT EXISTS webhook_outbox_due_idx ON webhook_outbox(status,next_attempt_at);
INSERT INTO nativesso_schema(version) VALUES (19) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS saml_service_providers (
    id text PRIMARY KEY, entity_id text NOT NULL UNIQUE, name text NOT NULL, acs_url text NOT NULL,
    name_id_format text NOT NULL DEFAULT 'email' CHECK (name_id_format IN ('email','persistent')),
    active boolean NOT NULL DEFAULT true, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS saml_idp_keys (
    id integer PRIMARY KEY CHECK (id = 1), private_key_pem text NOT NULL, certificate_pem text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
INSERT INTO nativesso_schema(version) VALUES (20) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS scim_provisioned (
    kind text NOT NULL CHECK (kind IN ('user','group')), resource_id text NOT NULL, external_id text NOT NULL DEFAULT '',
    PRIMARY KEY (kind, resource_id)
);
CREATE TABLE IF NOT EXISTS scim_sources (
    id text PRIMARY KEY, name text NOT NULL UNIQUE, base_url text NOT NULL, token text NOT NULL,
    active boolean NOT NULL DEFAULT true, last_status text NOT NULL DEFAULT '', last_checked_at timestamptz,
    last_user_count integer NOT NULL DEFAULT 0, last_group_count integer NOT NULL DEFAULT 0,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS external_scim_users (
    source_id text NOT NULL REFERENCES scim_sources(id) ON DELETE CASCADE, external_id text NOT NULL,
    user_id text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    PRIMARY KEY (source_id, external_id), UNIQUE (source_id, user_id)
);
CREATE TABLE IF NOT EXISTS external_scim_groups (
    source_id text NOT NULL REFERENCES scim_sources(id) ON DELETE CASCADE, external_id text NOT NULL,
    group_id text NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    PRIMARY KEY (source_id, external_id), UNIQUE (source_id, group_id)
);
INSERT INTO scheduled_tasks(name,description,interval_minutes,enabled,param) VALUES ('scim-sync','Synchronize users and groups from active SCIM sources (retention is unused)',60,true,1) ON CONFLICT (name) DO NOTHING;
INSERT INTO nativesso_schema(version) VALUES (21) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS social_sources (
    id text PRIMARY KEY, name text NOT NULL UNIQUE, issuer text NOT NULL, client_id text NOT NULL,
    client_secret text NOT NULL DEFAULT '', scopes text NOT NULL DEFAULT 'openid email profile',
    allow_create boolean NOT NULL DEFAULT false, allowed_domains text NOT NULL DEFAULT '', active boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS social_identities (
    source_id text NOT NULL REFERENCES social_sources(id) ON DELETE CASCADE, subject text NOT NULL,
    user_id text NOT NULL REFERENCES users(id) ON DELETE CASCADE, email text NOT NULL DEFAULT '',
    provisioned boolean NOT NULL DEFAULT false, linked_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (source_id, subject), UNIQUE (source_id, user_id)
);
CREATE TABLE IF NOT EXISTS social_login_states (
    state_hash bytea PRIMARY KEY, source_id text NOT NULL REFERENCES social_sources(id) ON DELETE CASCADE,
    nonce text NOT NULL, code_verifier text NOT NULL, link_user_id text NOT NULL DEFAULT '', next text NOT NULL DEFAULT '',
    expires_at timestamptz NOT NULL
);
INSERT INTO nativesso_schema(version) VALUES (22) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS proxy_apps (
    id text PRIMARY KEY, name text NOT NULL UNIQUE, external_url text NOT NULL, host text NOT NULL UNIQUE,
    mode text NOT NULL CHECK (mode IN ('forward','proxy')), upstream_url text NOT NULL DEFAULT '',
    required_group_id text NOT NULL DEFAULT '', session_hours integer NOT NULL DEFAULT 8 CHECK (session_hours BETWEEN 1 AND 720),
    active boolean NOT NULL DEFAULT true, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS proxy_sessions (
    token_hash bytea PRIMARY KEY, app_id text NOT NULL REFERENCES proxy_apps(id) ON DELETE CASCADE,
    user_id text NOT NULL REFERENCES users(id) ON DELETE CASCADE, expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS proxy_sessions_user_idx ON proxy_sessions(user_id);
CREATE TABLE IF NOT EXISTS proxy_logins (
    state_hash bytea PRIMARY KEY, app_id text NOT NULL REFERENCES proxy_apps(id) ON DELETE CASCADE,
    return_path text NOT NULL, code_hash bytea, user_id text, expires_at timestamptz NOT NULL
);
INSERT INTO nativesso_schema(version) VALUES (23) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS ldap_compat_settings (id integer PRIMARY KEY CHECK (id = 1), mode text NOT NULL DEFAULT 'standard' CHECK (mode IN ('standard','ad')));
INSERT INTO nativesso_schema(version) VALUES (24) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS radius_reply_attributes (
    id text PRIMARY KEY, client_id text NOT NULL DEFAULT '', group_id text NOT NULL DEFAULT '',
    name text NOT NULL, value text NOT NULL, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS radius_client_policies (
    client_id text PRIMARY KEY REFERENCES radius_clients(id) ON DELETE CASCADE, required_group_id text NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS radius_challenges (
    state_hash bytea PRIMARY KEY, user_id text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    client text NOT NULL, expires_at timestamptz NOT NULL
);
CREATE TABLE IF NOT EXISTS radius_sessions (
    client text NOT NULL, session_id text NOT NULL, username text NOT NULL, nas_ip text NOT NULL DEFAULT '', framed_ip text NOT NULL DEFAULT '',
    status text NOT NULL CHECK (status IN ('active','stopped')), started_at timestamptz NOT NULL, last_update timestamptz NOT NULL, stopped_at timestamptz,
    input_octets bigint NOT NULL DEFAULT 0, output_octets bigint NOT NULL DEFAULT 0, session_time bigint NOT NULL DEFAULT 0, terminate_cause text NOT NULL DEFAULT '',
    PRIMARY KEY (client, session_id)
);
CREATE INDEX IF NOT EXISTS radius_sessions_status_idx ON radius_sessions(status,last_update);
INSERT INTO nativesso_schema(version) VALUES (25) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS saml_sp_security (
    sp_id text PRIMARY KEY REFERENCES saml_service_providers(id) ON DELETE CASCADE,
    slo_url text NOT NULL DEFAULT '', signing_cert_pem text NOT NULL DEFAULT ''
);
INSERT INTO nativesso_schema(version) VALUES (26) ON CONFLICT (version) DO NOTHING;
INSERT INTO scheduled_tasks(name,description,interval_minutes,enabled,param) VALUES ('key-rotation','Rotate the OIDC signing key when the newest one is older than the given number of days (retired keys stay published for 24 hours)',1440,false,90) ON CONFLICT (name) DO NOTHING;
INSERT INTO nativesso_schema(version) VALUES (27) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS brand_profiles (
    id text PRIMARY KEY, host text NOT NULL UNIQUE, product_name text NOT NULL,
    accent_color text NOT NULL DEFAULT '#776cff', tagline text NOT NULL DEFAULT '', footer text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now()
);
INSERT INTO nativesso_schema(version) VALUES (28) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS login_attempts (
    id bigserial PRIMARY KEY, username text NOT NULL, user_id text NOT NULL DEFAULT '', ip text NOT NULL,
    success boolean NOT NULL, occurred_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS login_attempts_user_idx ON login_attempts(username,occurred_at);
CREATE INDEX IF NOT EXISTS login_attempts_ip_idx ON login_attempts(ip,occurred_at);
INSERT INTO nativesso_schema(version) VALUES (29) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS pki_cas (
    id text PRIMARY KEY, name text NOT NULL UNIQUE, parent_id text NOT NULL DEFAULT '', subject text NOT NULL,
    cert_pem text NOT NULL, key_backend text NOT NULL CHECK (key_backend IN ('software','file')), key_data text NOT NULL,
    crl_number integer NOT NULL DEFAULT 0, status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','retired')),
    not_after timestamptz NOT NULL, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS pki_oid_defs (
    id text PRIMARY KEY, oid text NOT NULL UNIQUE, name text NOT NULL UNIQUE, description text NOT NULL DEFAULT '',
    value_type text NOT NULL, default_value text NOT NULL DEFAULT '', critical boolean NOT NULL DEFAULT false
);
CREATE TABLE IF NOT EXISTS pki_profiles (
    id text PRIMARY KEY, name text NOT NULL UNIQUE, definition text NOT NULL, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS pki_profile_extensions (
    profile_id text NOT NULL REFERENCES pki_profiles(id) ON DELETE CASCADE, oid_def_id text NOT NULL REFERENCES pki_oid_defs(id) ON DELETE RESTRICT,
    value text NOT NULL DEFAULT '', critical boolean NOT NULL DEFAULT false, PRIMARY KEY (profile_id, oid_def_id)
);
CREATE TABLE IF NOT EXISTS pki_requests (
    id text PRIMARY KEY, ca_id text NOT NULL REFERENCES pki_cas(id), profile_id text NOT NULL REFERENCES pki_profiles(id),
    requester_id text NOT NULL REFERENCES users(id), csr_pem text NOT NULL, subject text NOT NULL,
    status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','issued','rejected')), requested_days integer NOT NULL DEFAULT 0,
    decided_by text NOT NULL DEFAULT '', decided_at timestamptz, reason text NOT NULL DEFAULT '', certificate_id text NOT NULL DEFAULT '',
    renews_id text NOT NULL DEFAULT '', created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS pki_certificates (
    id text PRIMARY KEY, ca_id text NOT NULL REFERENCES pki_cas(id), serial text NOT NULL, subject text NOT NULL, sans text NOT NULL DEFAULT '',
    profile_name text NOT NULL, not_before timestamptz NOT NULL, not_after timestamptz NOT NULL, cert_pem text NOT NULL,
    status text NOT NULL DEFAULT 'valid' CHECK (status IN ('valid','revoked')), revoked_at timestamptz, revocation_reason integer NOT NULL DEFAULT 0,
    requester_id text NOT NULL DEFAULT '', approver_id text NOT NULL DEFAULT '', request_id text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now(), UNIQUE (ca_id, serial)
);
CREATE INDEX IF NOT EXISTS pki_certificates_status_idx ON pki_certificates(ca_id,status);
INSERT INTO nativesso_schema(version) VALUES (30) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS pki_expiry_notices (certificate_id text PRIMARY KEY, notified_at timestamptz NOT NULL DEFAULT now());
INSERT INTO scheduled_tasks(name,description,interval_minutes,enabled,param) VALUES ('pki-expiry','Record an audit event (which notification rules can mail) for certificates and CAs expiring within the given number of days',1440,true,30) ON CONFLICT (name) DO NOTHING;
INSERT INTO nativesso_schema(version) VALUES (31) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS pki_ca_external (ca_id text PRIMARY KEY REFERENCES pki_cas(id) ON DELETE CASCADE, url text NOT NULL, token_sealed text NOT NULL);
INSERT INTO nativesso_schema(version) VALUES (32) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS saml_idp_staged (
    id integer PRIMARY KEY CHECK (id = 1), private_key_pem text NOT NULL, certificate_pem text NOT NULL, staged_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS saml_idp_retired (certificate_pem text PRIMARY KEY, retired_at timestamptz NOT NULL DEFAULT now());
INSERT INTO nativesso_schema(version) VALUES (33) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS saml_sources (
    id text PRIMARY KEY, name text NOT NULL UNIQUE, idp_entity_id text NOT NULL, sso_url text NOT NULL, idp_cert_pem text NOT NULL,
    username_attr text NOT NULL DEFAULT 'uid', email_attr text NOT NULL DEFAULT 'email', display_attr text NOT NULL DEFAULT 'displayName',
    allow_create boolean NOT NULL DEFAULT false, allowed_domains text NOT NULL DEFAULT '', active boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS saml_identities (
    source_id text NOT NULL REFERENCES saml_sources(id) ON DELETE CASCADE, name_id text NOT NULL,
    user_id text NOT NULL REFERENCES users(id) ON DELETE CASCADE, email text NOT NULL DEFAULT '',
    provisioned boolean NOT NULL DEFAULT false, linked_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (source_id, name_id), UNIQUE (source_id, user_id)
);
CREATE TABLE IF NOT EXISTS saml_login_states (
    state_hash bytea PRIMARY KEY, source_id text NOT NULL REFERENCES saml_sources(id) ON DELETE CASCADE,
    request_id text NOT NULL, link_user_id text NOT NULL DEFAULT '', next text NOT NULL DEFAULT '', expires_at timestamptz NOT NULL
);
INSERT INTO nativesso_schema(version) VALUES (34) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS oidc_refresh_auth_time (token_hash bytea PRIMARY KEY REFERENCES oidc_refresh_tokens(token_hash) ON DELETE CASCADE, auth_time timestamptz NOT NULL);
INSERT INTO nativesso_schema(version) VALUES (35) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS ldap_access_policy (id integer PRIMARY KEY CHECK (id = 1), bind_group_id text NOT NULL DEFAULT '', anon_attributes text NOT NULL DEFAULT '');
INSERT INTO nativesso_schema(version) VALUES (36) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS radius_source_challenges (
    token_hash bytea PRIMARY KEY, source_id text NOT NULL REFERENCES radius_sources(id) ON DELETE CASCADE,
    username text NOT NULL, user_id text NOT NULL DEFAULT '', state text NOT NULL, message text NOT NULL DEFAULT '',
    rounds integer NOT NULL DEFAULT 1, expires_at timestamptz NOT NULL
);
INSERT INTO nativesso_schema(version) VALUES (37) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS admin_groups (
    group_id text PRIMARY KEY REFERENCES groups(id) ON DELETE CASCADE, granted_by text NOT NULL DEFAULT '', granted_at timestamptz NOT NULL DEFAULT now()
);
INSERT INTO nativesso_schema(version) VALUES (38) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS ldap_source_writeback (
    source_id text PRIMARY KEY REFERENCES ldap_sources(id) ON DELETE CASCADE,
    profile boolean NOT NULL DEFAULT false, password_mode text NOT NULL DEFAULT ''
);
INSERT INTO nativesso_schema(version) VALUES (39) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS app_access_settings (
    app_kind text NOT NULL, app_id text NOT NULL, restricted boolean NOT NULL DEFAULT false,
    auth_requirement text NOT NULL DEFAULT '', PRIMARY KEY (app_kind, app_id)
);
CREATE TABLE IF NOT EXISTS app_access_assignments (
    app_kind text NOT NULL, app_id text NOT NULL,
    user_id text REFERENCES users(id) ON DELETE CASCADE, group_id text REFERENCES groups(id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CHECK ((user_id IS NULL AND group_id IS NOT NULL) OR (user_id IS NOT NULL AND group_id IS NULL))
);
CREATE UNIQUE INDEX IF NOT EXISTS app_access_user_idx ON app_access_assignments(app_kind, app_id, user_id) WHERE user_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS app_access_group_idx ON app_access_assignments(app_kind, app_id, group_id) WHERE group_id IS NOT NULL;
INSERT INTO app_access_settings(app_kind,app_id,restricted) SELECT 'proxy',id,true FROM proxy_apps WHERE required_group_id<>'' AND NOT EXISTS (SELECT 1 FROM nativesso_schema WHERE version=40) ON CONFLICT DO NOTHING;
INSERT INTO app_access_assignments(app_kind,app_id,group_id) SELECT 'proxy',p.id,p.required_group_id FROM proxy_apps p JOIN groups g ON g.id=p.required_group_id WHERE NOT EXISTS (SELECT 1 FROM nativesso_schema WHERE version=40);
UPDATE proxy_apps SET required_group_id='' WHERE NOT EXISTS (SELECT 1 FROM nativesso_schema WHERE version=40);
INSERT INTO nativesso_schema(version) VALUES (40) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS smtp_settings (
    id INTEGER PRIMARY KEY CHECK (id = 1), host text NOT NULL DEFAULT '', port text NOT NULL DEFAULT '587',
    username text NOT NULL DEFAULT '', password text NOT NULL DEFAULT '', from_address text NOT NULL DEFAULT '',
    tls_mode text NOT NULL DEFAULT 'starttls', updated_at timestamptz
);
INSERT INTO nativesso_schema(version) VALUES (41) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS user_security_preferences (
    user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE, mfa_always BOOLEAN NOT NULL DEFAULT false,
    updated_at timestamptz
);
INSERT INTO nativesso_schema(version) VALUES (42) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS oidc_client_options (
    client_id TEXT PRIMARY KEY REFERENCES oidc_clients(id) ON DELETE CASCADE, pkce_optional BOOLEAN NOT NULL DEFAULT false
);
INSERT INTO nativesso_schema(version) VALUES (43) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS ldap_source_provisioning (
    source_id TEXT PRIMARY KEY REFERENCES ldap_sources(id) ON DELETE CASCADE,
    write_groups BOOLEAN NOT NULL DEFAULT false, create_users BOOLEAN NOT NULL DEFAULT false, create_groups BOOLEAN NOT NULL DEFAULT false,
    user_classes TEXT NOT NULL DEFAULT '', user_rdn_attr TEXT NOT NULL DEFAULT '', user_extra_attrs TEXT NOT NULL DEFAULT '',
    group_kind TEXT NOT NULL DEFAULT '', group_extra_classes TEXT NOT NULL DEFAULT '', group_extra_attrs TEXT NOT NULL DEFAULT '',
    home_template TEXT NOT NULL DEFAULT '', login_shell TEXT NOT NULL DEFAULT '',
    default_gid INTEGER NOT NULL DEFAULT 0, first_id INTEGER NOT NULL DEFAULT 0
);
INSERT INTO nativesso_schema(version) VALUES (44) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS passkey_discoverable_challenges (
    challenge_hash bytea PRIMARY KEY, next_path text NOT NULL DEFAULT '', expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS passkey_discoverable_expiry_idx ON passkey_discoverable_challenges(expires_at);
INSERT INTO nativesso_schema(version) VALUES (45) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS user_api_tokens (
    id text PRIMARY KEY, user_id text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash bytea NOT NULL UNIQUE, name text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now(), expires_at timestamptz NOT NULL, last_used_at timestamptz
);
CREATE INDEX IF NOT EXISTS user_api_tokens_user_idx ON user_api_tokens(user_id);
INSERT INTO nativesso_schema(version) VALUES (46) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS ldap_source_sync_options (
    source_id text PRIMARY KEY REFERENCES ldap_sources(id) ON DELETE CASCADE,
    deactivate_missing boolean NOT NULL DEFAULT true, guard_percent integer NOT NULL DEFAULT 50,
    guard_note text NOT NULL DEFAULT '', guard_at timestamptz
);
CREATE TABLE IF NOT EXISTS ldap_user_states (
    source_id text NOT NULL REFERENCES ldap_sources(id) ON DELETE CASCADE,
    user_id text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    external_dn text NOT NULL, username text NOT NULL, display_name text NOT NULL DEFAULT '', email text NOT NULL DEFAULT '',
    missing_since timestamptz, disabled_by_sync boolean NOT NULL DEFAULT false, dismissed boolean NOT NULL DEFAULT false,
    reason text NOT NULL DEFAULT '',
    PRIMARY KEY (source_id, user_id)
);
INSERT INTO nativesso_schema(version) VALUES (47) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS session_settings (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    session_lifetime_minutes INTEGER NOT NULL DEFAULT 720 CHECK (session_lifetime_minutes BETWEEN 5 AND 44640),
    idle_timeout_minutes INTEGER NOT NULL DEFAULT 0 CHECK (idle_timeout_minutes = 0 OR idle_timeout_minutes BETWEEN 1 AND 10080),
    updated_at timestamptz NOT NULL DEFAULT NOW()
);
INSERT INTO session_settings(id,idle_timeout_minutes) VALUES (1,30) ON CONFLICT (id) DO NOTHING;
CREATE TABLE IF NOT EXISTS session_idle (
    session_hash bytea PRIMARY KEY REFERENCES sessions(token_hash) ON DELETE CASCADE,
    idle_reset_at timestamptz NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS oidc_client_consent (
    client_id TEXT PRIMARY KEY REFERENCES oidc_clients(id) ON DELETE CASCADE,
    skip_consent BOOLEAN NOT NULL DEFAULT false
);
INSERT INTO nativesso_schema(version) VALUES (48) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS session_sources (
    session_hash bytea PRIMARY KEY REFERENCES sessions(token_hash) ON DELETE CASCADE, source TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS mfa_challenge_sources (
    token_hash bytea PRIMARY KEY REFERENCES mfa_login_challenges(token_hash) ON DELETE CASCADE, source TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS app_signin_methods (
    app_kind TEXT NOT NULL, app_id TEXT NOT NULL, method TEXT NOT NULL, PRIMARY KEY (app_kind, app_id, method)
);
CREATE TABLE IF NOT EXISTS saml_sp_acs_urls (
    sp_id TEXT NOT NULL REFERENCES saml_service_providers(id) ON DELETE CASCADE, url TEXT NOT NULL,
    position INTEGER NOT NULL, PRIMARY KEY (sp_id, url)
);
CREATE TABLE IF NOT EXISTS saml_attribute_mappings (
    sp_id TEXT NOT NULL REFERENCES saml_service_providers(id) ON DELETE CASCADE, attribute TEXT NOT NULL,
    source TEXT NOT NULL, value TEXT NOT NULL DEFAULT '', PRIMARY KEY (sp_id, attribute)
);
INSERT INTO nativesso_schema(version) VALUES (49) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS saml_debug_settings (
    id INTEGER PRIMARY KEY CHECK (id = 1), record_until timestamptz
);
CREATE TABLE IF NOT EXISTS saml_debug_messages (
    id TEXT PRIMARY KEY, created_at timestamptz NOT NULL, direction TEXT NOT NULL, party TEXT NOT NULL DEFAULT '',
    message_type TEXT NOT NULL DEFAULT '', binding TEXT NOT NULL DEFAULT '', endpoint TEXT NOT NULL DEFAULT '',
    relay_state TEXT NOT NULL DEFAULT '', outcome TEXT NOT NULL DEFAULT '', xml TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS saml_debug_messages_created_idx ON saml_debug_messages(created_at);
INSERT INTO nativesso_schema(version) VALUES (50) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS gpg_settings (
    id INTEGER PRIMARY KEY CHECK (id = 1), enabled boolean NOT NULL DEFAULT false, upload_policy TEXT NOT NULL DEFAULT 'off'
);
CREATE TABLE IF NOT EXISTS gpg_keys (
    fingerprint TEXT PRIMARY KEY, key_id TEXT NOT NULL, algo TEXT NOT NULL, bits INTEGER NOT NULL DEFAULT 0,
    uids TEXT NOT NULL DEFAULT '', created_at timestamptz NOT NULL, expires_at timestamptz, revoked boolean NOT NULL DEFAULT false,
    subkey_count INTEGER NOT NULL DEFAULT 0, sig_count INTEGER NOT NULL DEFAULT 0, armor TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT 'imported', added_by TEXT NOT NULL DEFAULT '', added_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS gpg_keys_key_id_idx ON gpg_keys(key_id);
CREATE TABLE IF NOT EXISTS gpg_upstreams (
    id TEXT PRIMARY KEY, position INTEGER NOT NULL, match_pattern TEXT NOT NULL DEFAULT '*', url TEXT NOT NULL, mode TEXT NOT NULL DEFAULT 'proxy'
);
INSERT INTO nativesso_schema(version) VALUES (51) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS brand_settings (
    brand_id TEXT PRIMARY KEY REFERENCES brand_profiles(id) ON DELETE CASCADE, scheme TEXT NOT NULL DEFAULT '',
    colors TEXT NOT NULL DEFAULT '', logo TEXT NOT NULL DEFAULT '', favicon TEXT NOT NULL DEFAULT '',
    version TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS brand_assets (
    brand_id TEXT NOT NULL REFERENCES brand_profiles(id) ON DELETE CASCADE, kind TEXT NOT NULL, content_type TEXT NOT NULL,
    data bytea NOT NULL, PRIMARY KEY (brand_id, kind)
);
INSERT INTO nativesso_schema(version) VALUES (52) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS ldap_source_attributes (
    source_id text PRIMARY KEY REFERENCES ldap_sources(id) ON DELETE CASCADE, attributes text NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS user_directory_attributes (
    user_id text NOT NULL REFERENCES users(id) ON DELETE CASCADE, name text NOT NULL, position INTEGER NOT NULL, value text NOT NULL,
    PRIMARY KEY (user_id, name, position)
);
INSERT INTO nativesso_schema(version) VALUES (53) ON CONFLICT (version) DO NOTHING;

CREATE TABLE IF NOT EXISTS encryption_state (
    id INTEGER PRIMARY KEY CHECK (id=1), key_check TEXT NOT NULL
);
INSERT INTO nativesso_schema(version) VALUES (54) ON CONFLICT (version) DO NOTHING;

CREATE TABLE IF NOT EXISTS service_token_lifetime (
 account_id TEXT PRIMARY KEY REFERENCES service_accounts(id) ON DELETE CASCADE,
 issued_at timestamptz NOT NULL, expires_at timestamptz NOT NULL, last_used_at timestamptz
);
INSERT INTO nativesso_schema(version) VALUES (55) ON CONFLICT (version) DO NOTHING;
INSERT INTO nativesso_schema(version) VALUES (56) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS proxy_login_origin (
    state_hash bytea PRIMARY KEY, idp_session_hash bytea NOT NULL
);
CREATE TABLE IF NOT EXISTS proxy_session_origin (
    token_hash bytea PRIMARY KEY REFERENCES proxy_sessions(token_hash) ON DELETE CASCADE, idp_session_hash bytea NOT NULL
);
CREATE INDEX IF NOT EXISTS proxy_session_origin_idp_idx ON proxy_session_origin(idp_session_hash);
INSERT INTO nativesso_schema(version) VALUES (57) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS oidc_used_codes (
    code_hash bytea PRIMARY KEY, user_id TEXT NOT NULL, client_id TEXT NOT NULL, expires_at timestamptz NOT NULL
);
INSERT INTO nativesso_schema(version) VALUES (58) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS security_markers (
    name TEXT PRIMARY KEY, done_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP
);
INSERT INTO nativesso_schema(version) VALUES (59) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS saml_source_options (
    source_id TEXT PRIMARY KEY REFERENCES saml_sources(id) ON DELETE CASCADE, email_trusted BOOLEAN NOT NULL DEFAULT false
);
INSERT INTO saml_source_options(source_id,email_trusted) SELECT id,true FROM saml_sources WHERE NOT EXISTS (SELECT 1 FROM nativesso_schema WHERE version=60) ON CONFLICT DO NOTHING;
INSERT INTO nativesso_schema(version) VALUES (60) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS oidc_client_scopes (
    client_id TEXT PRIMARY KEY REFERENCES oidc_clients(id) ON DELETE CASCADE, scopes TEXT NOT NULL
);
INSERT INTO nativesso_schema(version) VALUES (61) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS app_scim_targets (
    app_kind TEXT NOT NULL, app_id TEXT NOT NULL, base_url TEXT NOT NULL, token TEXT NOT NULL DEFAULT '',
    enabled BOOLEAN NOT NULL DEFAULT false, remove_action TEXT NOT NULL DEFAULT 'deactivate',
    last_sync_at timestamptz, last_status TEXT NOT NULL DEFAULT '', updated_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (app_kind, app_id)
);
CREATE TABLE IF NOT EXISTS app_scim_links (
    app_kind TEXT NOT NULL, app_id TEXT NOT NULL, resource TEXT NOT NULL, local_id TEXT NOT NULL,
    remote_id TEXT NOT NULL DEFAULT '', name TEXT NOT NULL DEFAULT '', fingerprint TEXT NOT NULL DEFAULT '',
    state TEXT NOT NULL DEFAULT 'active', attempts INTEGER NOT NULL DEFAULT 0, last_error TEXT NOT NULL DEFAULT '',
    next_attempt_at timestamptz, PRIMARY KEY (app_kind, app_id, resource, local_id)
);
INSERT INTO scheduled_tasks(name,description,interval_minutes,enabled,param) VALUES ('app-provisioning','Provision users and groups into applications through SCIM (retention is unused)',5,true,1) ON CONFLICT (name) DO NOTHING;
INSERT INTO nativesso_schema(version) VALUES (62) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS user_verified_emails (
    user_id text PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE, email text NOT NULL,
    verified_by text NOT NULL DEFAULT '', verified_at timestamptz NOT NULL DEFAULT now()
);
INSERT INTO nativesso_schema(version) VALUES (63) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS user_email_denials (
    user_id text PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE, email text NOT NULL,
    denied_by text NOT NULL DEFAULT '', denied_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS email_verification_tokens (
    token_hash bytea PRIMARY KEY, user_id text NOT NULL REFERENCES users(id) ON DELETE CASCADE, email text NOT NULL,
    requested_by text NOT NULL DEFAULT '', expires_at timestamptz NOT NULL, used_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS email_verification_user_idx ON email_verification_tokens(user_id,created_at);
INSERT INTO nativesso_schema(version) VALUES (64) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS oidc_code_assurance (
    code_hash bytea PRIMARY KEY REFERENCES oidc_authorization_codes(code_hash) ON DELETE CASCADE,
    auth_method TEXT NOT NULL DEFAULT '', source TEXT NOT NULL DEFAULT '', mfa_at timestamptz
);
CREATE TABLE IF NOT EXISTS oidc_refresh_assurance (
    token_hash bytea PRIMARY KEY REFERENCES oidc_refresh_tokens(token_hash) ON DELETE CASCADE,
    auth_method TEXT NOT NULL DEFAULT '', source TEXT NOT NULL DEFAULT '', mfa_at timestamptz
);
INSERT INTO nativesso_schema(version) VALUES (65) ON CONFLICT (version) DO NOTHING;
INSERT INTO nativesso_schema(version) VALUES (66) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS sync_group_approvals (
    source_id TEXT NOT NULL, group_id TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    rights_digest TEXT NOT NULL, approved_by TEXT NOT NULL DEFAULT '', approved_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (source_id, group_id)
);
INSERT INTO nativesso_schema(version) VALUES (67) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS saml_sp_email_policy (
    sp_id TEXT PRIMARY KEY REFERENCES saml_service_providers(id) ON DELETE CASCADE,
    verified_only BOOLEAN NOT NULL DEFAULT false
);
INSERT INTO nativesso_schema(version) VALUES (68) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS app_endpoint_protection (
    kind TEXT NOT NULL, app_id TEXT NOT NULL,
    level TEXT NOT NULL CHECK (level IN ('audit','stepup','rights')),
    PRIMARY KEY (kind, app_id)
);
INSERT INTO nativesso_schema(version) VALUES (69) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS debug_settings (
    category TEXT NOT NULL, subject TEXT NOT NULL DEFAULT '', record_until timestamptz NOT NULL,
    PRIMARY KEY (category, subject)
);
CREATE TABLE IF NOT EXISTS debug_events (
    id TEXT PRIMARY KEY, created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    category TEXT NOT NULL, subject TEXT NOT NULL DEFAULT '', event TEXT NOT NULL DEFAULT '',
    outcome TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS debug_events_lookup_idx ON debug_events(category, subject, created_at);
INSERT INTO nativesso_schema(version) VALUES (70) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS ldap_source_identity (
    source_id TEXT PRIMARY KEY REFERENCES ldap_sources(id) ON DELETE CASCADE,
    mode TEXT NOT NULL DEFAULT 'dn' CHECK (mode IN ('dn','uuid','login')), attr TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS ldap_user_keys (
    source_id TEXT NOT NULL REFERENCES ldap_sources(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    external_key TEXT NOT NULL,
    PRIMARY KEY (source_id, user_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS ldap_user_keys_key_idx ON ldap_user_keys(source_id, external_key);
INSERT INTO nativesso_schema(version) VALUES (71) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS ldap_source_protection (
    source_id TEXT PRIMARY KEY REFERENCES ldap_sources(id) ON DELETE CASCADE,
    protected_dns TEXT NOT NULL DEFAULT '', protected_groups TEXT NOT NULL DEFAULT ''
);
INSERT INTO nativesso_schema(version) VALUES (72) ON CONFLICT (version) DO NOTHING;

CREATE TABLE IF NOT EXISTS saml_source_verified_trust (
    source_id TEXT PRIMARY KEY REFERENCES saml_sources(id) ON DELETE CASCADE, email_verified_trusted BOOLEAN NOT NULL DEFAULT false
);
INSERT INTO nativesso_schema(version) VALUES (73) ON CONFLICT (version) DO NOTHING;

CREATE TABLE IF NOT EXISTS oidc_client_popup (
    client_id TEXT PRIMARY KEY REFERENCES oidc_clients(id) ON DELETE CASCADE, allow_popup BOOLEAN NOT NULL DEFAULT false
);
INSERT INTO nativesso_schema(version) VALUES (74) ON CONFLICT (version) DO NOTHING;
