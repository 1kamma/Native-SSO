CREATE TABLE IF NOT EXISTS nativesso_schema (version INTEGER PRIMARY KEY, applied_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS system_state (id INTEGER PRIMARY KEY CHECK (id = 1), initialized INTEGER NOT NULL DEFAULT 0);
INSERT INTO system_state(id, initialized) VALUES (1, 0) ON CONFLICT (id) DO NOTHING;
CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY, username TEXT NOT NULL UNIQUE COLLATE NOCASE, email TEXT NOT NULL DEFAULT '',
    display_name TEXT NOT NULL DEFAULT '', password_hash TEXT NOT NULL,
    is_admin INTEGER NOT NULL DEFAULT 0, active INTEGER NOT NULL DEFAULT 1,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS groups (
    id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS group_memberships (
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    group_id TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, group_id)
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash BLOB PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf_token TEXT NOT NULL, expires_at TIMESTAMP NOT NULL, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS sessions_expires_at_idx ON sessions(expires_at);
CREATE TABLE IF NOT EXISTS audit_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT, occurred_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    actor_id TEXT REFERENCES users(id) ON DELETE SET NULL, event_type TEXT NOT NULL,
    remote_address TEXT, payload TEXT NOT NULL DEFAULT '{}'
);
UPDATE system_state SET initialized = EXISTS (SELECT 1 FROM users) WHERE id = 1 AND initialized = 0;
INSERT INTO nativesso_schema(version) VALUES (1) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS oidc_clients (
    id TEXT PRIMARY KEY, name TEXT NOT NULL, secret_hash BLOB,
    redirect_uris TEXT NOT NULL, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS oidc_authorization_codes (
    code_hash BLOB PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    client_id TEXT NOT NULL REFERENCES oidc_clients(id) ON DELETE CASCADE,
    redirect_uri TEXT NOT NULL, scope TEXT NOT NULL, nonce TEXT NOT NULL DEFAULT '',
    code_challenge TEXT NOT NULL, expires_at TIMESTAMP NOT NULL, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS oidc_access_tokens (
    token_hash BLOB PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    client_id TEXT NOT NULL REFERENCES oidc_clients(id) ON DELETE CASCADE,
    scope TEXT NOT NULL, expires_at TIMESTAMP NOT NULL, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS oidc_refresh_tokens (
    token_hash BLOB PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    client_id TEXT NOT NULL REFERENCES oidc_clients(id) ON DELETE CASCADE,
    scope TEXT NOT NULL, expires_at TIMESTAMP NOT NULL, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS oidc_signing_keys (
    kid TEXT PRIMARY KEY, private_key_pem TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS oidc_codes_expiry_idx ON oidc_authorization_codes(expires_at);
CREATE INDEX IF NOT EXISTS oidc_access_expiry_idx ON oidc_access_tokens(expires_at);
CREATE INDEX IF NOT EXISTS oidc_refresh_expiry_idx ON oidc_refresh_tokens(expires_at);
INSERT INTO nativesso_schema(version) VALUES (2) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS group_profiles (
    group_id TEXT PRIMARY KEY REFERENCES groups(id) ON DELETE CASCADE,
    description TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS group_parents (
    parent_group_id TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    child_group_id TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    CHECK (parent_group_id <> child_group_id),
    PRIMARY KEY (parent_group_id, child_group_id)
);
CREATE TABLE IF NOT EXISTS roles (
    id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE,
    description TEXT NOT NULL DEFAULT '', created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS role_permissions (
    role_id TEXT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    permission TEXT NOT NULL, PRIMARY KEY (role_id, permission)
);
CREATE TABLE IF NOT EXISTS user_roles (
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role_id TEXT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, role_id)
);
CREATE TABLE IF NOT EXISTS group_roles (
    group_id TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    role_id TEXT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    PRIMARY KEY (group_id, role_id)
);
CREATE TABLE IF NOT EXISTS service_accounts (
    id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE,
    token_hash BLOB NOT NULL UNIQUE, active INTEGER NOT NULL DEFAULT 1,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS service_account_roles (
    service_account_id TEXT NOT NULL REFERENCES service_accounts(id) ON DELETE CASCADE,
    role_id TEXT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    PRIMARY KEY (service_account_id, role_id)
);
INSERT INTO nativesso_schema(version) VALUES (3) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS ldap_settings (
    id INTEGER PRIMARY KEY CHECK (id = 1), listen_address TEXT NOT NULL,
    base_dn TEXT NOT NULL, allow_anonymous INTEGER NOT NULL DEFAULT 0,
    tls_cert_file TEXT NOT NULL DEFAULT '', tls_key_file TEXT NOT NULL DEFAULT '',
    search_limit INTEGER NOT NULL DEFAULT 1000 CHECK (search_limit BETWEEN 1 AND 10000),
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
INSERT INTO nativesso_schema(version) VALUES (4) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS radius_settings (
    id INTEGER PRIMARY KEY CHECK (id = 1), listen_address TEXT NOT NULL,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS radius_clients (
    id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, network TEXT NOT NULL UNIQUE,
    shared_secret TEXT NOT NULL, allow_pap INTEGER NOT NULL DEFAULT 1,
    allow_accounting INTEGER NOT NULL DEFAULT 1, active INTEGER NOT NULL DEFAULT 1,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
INSERT INTO nativesso_schema(version) VALUES (5) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS ldap_sources (
    id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, url TEXT NOT NULL,
    start_tls INTEGER NOT NULL DEFAULT 0, base_dn TEXT NOT NULL,
    user_base_dn TEXT NOT NULL, group_base_dn TEXT NOT NULL,
    user_filter TEXT NOT NULL, group_filter TEXT NOT NULL,
    username_attr TEXT NOT NULL, email_attr TEXT NOT NULL,
    display_name_attr TEXT NOT NULL, group_name_attr TEXT NOT NULL,
    group_member_attr TEXT NOT NULL, bind_dn TEXT NOT NULL DEFAULT '',
    bind_password TEXT NOT NULL DEFAULT '', ca_pem TEXT NOT NULL DEFAULT '',
    active INTEGER NOT NULL DEFAULT 1, last_status TEXT NOT NULL DEFAULT '',
    last_user_count INTEGER NOT NULL DEFAULT 0, last_group_count INTEGER NOT NULL DEFAULT 0,
    last_checked_at TIMESTAMP, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
INSERT INTO nativesso_schema(version) VALUES (6) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS external_ldap_users (
    source_id TEXT NOT NULL REFERENCES ldap_sources(id) ON DELETE CASCADE,
    external_dn TEXT NOT NULL, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    PRIMARY KEY (source_id, external_dn), UNIQUE (source_id, user_id)
);
CREATE TABLE IF NOT EXISTS external_ldap_groups (
    source_id TEXT NOT NULL REFERENCES ldap_sources(id) ON DELETE CASCADE,
    external_dn TEXT NOT NULL, group_id TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    PRIMARY KEY (source_id, external_dn), UNIQUE (source_id, group_id)
);
INSERT INTO nativesso_schema(version) VALUES (7) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS radius_sources (
    id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, server_address TEXT NOT NULL,
    shared_secret TEXT NOT NULL, timeout_seconds INTEGER NOT NULL DEFAULT 5 CHECK (timeout_seconds BETWEEN 1 AND 30),
    jit_provision INTEGER NOT NULL DEFAULT 0, active INTEGER NOT NULL DEFAULT 1,
    last_status TEXT NOT NULL DEFAULT '', last_checked_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS external_radius_users (
    source_id TEXT NOT NULL REFERENCES radius_sources(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    PRIMARY KEY (source_id, user_id), UNIQUE (user_id)
);
INSERT INTO nativesso_schema(version) VALUES (8) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS ldap_source_schedules (
    source_id TEXT PRIMARY KEY REFERENCES ldap_sources(id) ON DELETE CASCADE,
    interval_minutes INTEGER NOT NULL DEFAULT 0 CHECK (interval_minutes = 0 OR interval_minutes BETWEEN 5 AND 10080),
    next_sync_at TIMESTAMP, last_sync_at TIMESTAMP,
    lease_owner TEXT NOT NULL DEFAULT '', lease_until TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS ldap_source_schedule_due_idx ON ldap_source_schedules(next_sync_at);
INSERT INTO nativesso_schema(version) VALUES (9) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS user_mfa (
    user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    totp_ciphertext BLOB, totp_nonce BLOB,
    pending_ciphertext BLOB, pending_nonce BLOB,
    enabled INTEGER NOT NULL DEFAULT 0, last_counter INTEGER NOT NULL DEFAULT -1,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS mfa_recovery_codes (
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash BLOB NOT NULL, used_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY(user_id,code_hash)
);
CREATE TABLE IF NOT EXISTS mfa_login_challenges (
    token_hash BLOB PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    next_path TEXT NOT NULL DEFAULT '', expires_at TIMESTAMP NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS mfa_challenge_expiry_idx ON mfa_login_challenges(expires_at);
INSERT INTO nativesso_schema(version) VALUES (10) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS ldap_transport_settings (
    id INTEGER PRIMARY KEY CHECK (id = 1), tls_mode TEXT NOT NULL DEFAULT 'plain'
        CHECK (tls_mode IN ('plain','starttls','ldaps')),
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
INSERT INTO nativesso_schema(version) VALUES (11) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS passkey_credentials (
    id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name TEXT NOT NULL, public_key BLOB NOT NULL, algorithm INTEGER NOT NULL,
    sign_count INTEGER NOT NULL DEFAULT 0, transports TEXT NOT NULL DEFAULT '',
    aaguid TEXT NOT NULL DEFAULT '', created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_used_at TIMESTAMP
);
CREATE INDEX IF NOT EXISTS passkey_credentials_user_idx ON passkey_credentials(user_id);
CREATE TABLE IF NOT EXISTS passkey_challenges (
    challenge_hash BLOB PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    ceremony TEXT NOT NULL CHECK (ceremony IN ('registration','authentication')),
    next_path TEXT NOT NULL DEFAULT '', expires_at TIMESTAMP NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS passkey_challenge_expiry_idx ON passkey_challenges(expires_at);
INSERT INTO nativesso_schema(version) VALUES (12) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS session_assurance (
    session_hash BLOB PRIMARY KEY REFERENCES sessions(token_hash) ON DELETE CASCADE,
    auth_method TEXT NOT NULL DEFAULT 'password',
    authenticated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    mfa_at TIMESTAMP
);
CREATE TABLE IF NOT EXISTS authentication_policies (
    id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE,
    priority INTEGER NOT NULL DEFAULT 100 CHECK (priority BETWEEN 1 AND 10000),
    active INTEGER NOT NULL DEFAULT 1,
    context TEXT NOT NULL CHECK (context IN ('login','oidc','admin')),
    subject_kind TEXT NOT NULL CHECK (subject_kind IN ('all','administrator','permission')),
    subject_value TEXT NOT NULL DEFAULT '',
    requirement TEXT NOT NULL DEFAULT 'mfa' CHECK (requirement = 'mfa'),
    max_age_minutes INTEGER NOT NULL DEFAULT 15 CHECK (max_age_minutes BETWEEN 1 AND 1440),
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS authentication_policy_eval_idx ON authentication_policies(active,context,priority);
INSERT INTO nativesso_schema(version) VALUES (13) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS oidc_claim_mappings (
    client_id TEXT NOT NULL REFERENCES oidc_clients(id) ON DELETE CASCADE,
    claim TEXT NOT NULL, source TEXT NOT NULL, value TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (client_id, claim)
);
INSERT INTO nativesso_schema(version) VALUES (14) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS role_permission_scopes (
    role_id TEXT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    permission TEXT NOT NULL, resource_kind TEXT NOT NULL, resource_id TEXT NOT NULL,
    PRIMARY KEY (role_id, permission, resource_kind, resource_id)
);
CREATE INDEX IF NOT EXISTS role_permission_scopes_lookup_idx ON role_permission_scopes(permission,resource_kind,resource_id);
INSERT INTO nativesso_schema(version) VALUES (15) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS oidc_code_auth_time (
    code_hash BLOB PRIMARY KEY REFERENCES oidc_authorization_codes(code_hash) ON DELETE CASCADE,
    auth_time TIMESTAMP NOT NULL
);
INSERT INTO nativesso_schema(version) VALUES (16) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS email_outbox (
    id TEXT PRIMARY KEY, to_address TEXT NOT NULL, subject TEXT NOT NULL, body TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','sent','failed')),
    attempts INTEGER NOT NULL DEFAULT 0, next_attempt_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    lease_owner TEXT NOT NULL DEFAULT '', lease_until TIMESTAMP, last_error TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, sent_at TIMESTAMP
);
CREATE INDEX IF NOT EXISTS email_outbox_due_idx ON email_outbox(status,next_attempt_at);
INSERT INTO nativesso_schema(version) VALUES (17) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS password_reset_tokens (
    token_hash BLOB PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at TIMESTAMP NOT NULL, used_at TIMESTAMP, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS password_reset_user_idx ON password_reset_tokens(user_id,created_at);
INSERT INTO nativesso_schema(version) VALUES (18) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS scheduled_tasks (
    name TEXT PRIMARY KEY, description TEXT NOT NULL, interval_minutes INTEGER NOT NULL CHECK (interval_minutes BETWEEN 1 AND 525600),
    enabled INTEGER NOT NULL DEFAULT 1, param INTEGER NOT NULL DEFAULT 0, next_run_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    lease_owner TEXT NOT NULL DEFAULT '', lease_until TIMESTAMP, last_run_at TIMESTAMP, last_status TEXT NOT NULL DEFAULT '',
    last_duration_ms INTEGER NOT NULL DEFAULT 0
);
INSERT INTO scheduled_tasks(name,description,interval_minutes,enabled,param) VALUES ('cleanup','Delete expired sessions, codes, tokens and delivered messages',60,1,30) ON CONFLICT (name) DO NOTHING;
INSERT INTO scheduled_tasks(name,description,interval_minutes,enabled,param) VALUES ('audit-retention','Delete audit events older than the retention period in days',1440,0,365) ON CONFLICT (name) DO NOTHING;
CREATE TABLE IF NOT EXISTS notification_rules (
    id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, event_pattern TEXT NOT NULL,
    channel TEXT NOT NULL CHECK (channel IN ('email','webhook')), target TEXT NOT NULL, secret TEXT NOT NULL DEFAULT '',
    active INTEGER NOT NULL DEFAULT 1, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS webhook_outbox (
    id TEXT PRIMARY KEY, url TEXT NOT NULL, body TEXT NOT NULL, secret TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','sent','failed')),
    attempts INTEGER NOT NULL DEFAULT 0, next_attempt_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    lease_owner TEXT NOT NULL DEFAULT '', lease_until TIMESTAMP, last_error TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, sent_at TIMESTAMP
);
CREATE INDEX IF NOT EXISTS webhook_outbox_due_idx ON webhook_outbox(status,next_attempt_at);
INSERT INTO nativesso_schema(version) VALUES (19) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS saml_service_providers (
    id TEXT PRIMARY KEY, entity_id TEXT NOT NULL UNIQUE, name TEXT NOT NULL, acs_url TEXT NOT NULL,
    name_id_format TEXT NOT NULL DEFAULT 'email' CHECK (name_id_format IN ('email','persistent')),
    active INTEGER NOT NULL DEFAULT 1, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS saml_idp_keys (
    id INTEGER PRIMARY KEY CHECK (id = 1), private_key_pem TEXT NOT NULL, certificate_pem TEXT NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
INSERT INTO nativesso_schema(version) VALUES (20) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS scim_provisioned (
    kind TEXT NOT NULL CHECK (kind IN ('user','group')), resource_id TEXT NOT NULL, external_id TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (kind, resource_id)
);
CREATE TABLE IF NOT EXISTS scim_sources (
    id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, base_url TEXT NOT NULL, token TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1, last_status TEXT NOT NULL DEFAULT '', last_checked_at TIMESTAMP,
    last_user_count INTEGER NOT NULL DEFAULT 0, last_group_count INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS external_scim_users (
    source_id TEXT NOT NULL REFERENCES scim_sources(id) ON DELETE CASCADE, external_id TEXT NOT NULL,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    PRIMARY KEY (source_id, external_id), UNIQUE (source_id, user_id)
);
CREATE TABLE IF NOT EXISTS external_scim_groups (
    source_id TEXT NOT NULL REFERENCES scim_sources(id) ON DELETE CASCADE, external_id TEXT NOT NULL,
    group_id TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    PRIMARY KEY (source_id, external_id), UNIQUE (source_id, group_id)
);
INSERT INTO scheduled_tasks(name,description,interval_minutes,enabled,param) VALUES ('scim-sync','Synchronize users and groups from active SCIM sources (retention is unused)',60,1,1) ON CONFLICT (name) DO NOTHING;
INSERT INTO nativesso_schema(version) VALUES (21) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS social_sources (
    id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, issuer TEXT NOT NULL, client_id TEXT NOT NULL,
    client_secret TEXT NOT NULL DEFAULT '', scopes TEXT NOT NULL DEFAULT 'openid email profile',
    allow_create INTEGER NOT NULL DEFAULT 0, allowed_domains TEXT NOT NULL DEFAULT '', active INTEGER NOT NULL DEFAULT 1,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS social_identities (
    source_id TEXT NOT NULL REFERENCES social_sources(id) ON DELETE CASCADE, subject TEXT NOT NULL,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, email TEXT NOT NULL DEFAULT '',
    provisioned INTEGER NOT NULL DEFAULT 0, linked_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (source_id, subject), UNIQUE (source_id, user_id)
);
CREATE TABLE IF NOT EXISTS social_login_states (
    state_hash BLOB PRIMARY KEY, source_id TEXT NOT NULL REFERENCES social_sources(id) ON DELETE CASCADE,
    nonce TEXT NOT NULL, code_verifier TEXT NOT NULL, link_user_id TEXT NOT NULL DEFAULT '', next TEXT NOT NULL DEFAULT '',
    expires_at TIMESTAMP NOT NULL
);
INSERT INTO nativesso_schema(version) VALUES (22) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS proxy_apps (
    id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, external_url TEXT NOT NULL, host TEXT NOT NULL UNIQUE COLLATE NOCASE,
    mode TEXT NOT NULL CHECK (mode IN ('forward','proxy')), upstream_url TEXT NOT NULL DEFAULT '',
    required_group_id TEXT NOT NULL DEFAULT '', session_hours INTEGER NOT NULL DEFAULT 8 CHECK (session_hours BETWEEN 1 AND 720),
    active INTEGER NOT NULL DEFAULT 1, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS proxy_sessions (
    token_hash BLOB PRIMARY KEY, app_id TEXT NOT NULL REFERENCES proxy_apps(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, expires_at TIMESTAMP NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS proxy_sessions_user_idx ON proxy_sessions(user_id);
CREATE TABLE IF NOT EXISTS proxy_logins (
    state_hash BLOB PRIMARY KEY, app_id TEXT NOT NULL REFERENCES proxy_apps(id) ON DELETE CASCADE,
    return_path TEXT NOT NULL, code_hash BLOB, user_id TEXT, expires_at TIMESTAMP NOT NULL
);
INSERT INTO nativesso_schema(version) VALUES (23) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS ldap_compat_settings (id INTEGER PRIMARY KEY CHECK (id = 1), mode TEXT NOT NULL DEFAULT 'standard' CHECK (mode IN ('standard','ad')));
INSERT INTO nativesso_schema(version) VALUES (24) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS radius_reply_attributes (
    id TEXT PRIMARY KEY, client_id TEXT NOT NULL DEFAULT '', group_id TEXT NOT NULL DEFAULT '',
    name TEXT NOT NULL, value TEXT NOT NULL, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS radius_client_policies (
    client_id TEXT PRIMARY KEY REFERENCES radius_clients(id) ON DELETE CASCADE, required_group_id TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS radius_challenges (
    state_hash BLOB PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    client TEXT NOT NULL, expires_at TIMESTAMP NOT NULL
);
CREATE TABLE IF NOT EXISTS radius_sessions (
    client TEXT NOT NULL, session_id TEXT NOT NULL, username TEXT NOT NULL, nas_ip TEXT NOT NULL DEFAULT '', framed_ip TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL CHECK (status IN ('active','stopped')), started_at TIMESTAMP NOT NULL, last_update TIMESTAMP NOT NULL, stopped_at TIMESTAMP,
    input_octets INTEGER NOT NULL DEFAULT 0, output_octets INTEGER NOT NULL DEFAULT 0, session_time INTEGER NOT NULL DEFAULT 0, terminate_cause TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (client, session_id)
);
CREATE INDEX IF NOT EXISTS radius_sessions_status_idx ON radius_sessions(status,last_update);
INSERT INTO nativesso_schema(version) VALUES (25) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS saml_sp_security (
    sp_id TEXT PRIMARY KEY REFERENCES saml_service_providers(id) ON DELETE CASCADE,
    slo_url TEXT NOT NULL DEFAULT '', signing_cert_pem TEXT NOT NULL DEFAULT ''
);
INSERT INTO nativesso_schema(version) VALUES (26) ON CONFLICT (version) DO NOTHING;
INSERT INTO scheduled_tasks(name,description,interval_minutes,enabled,param) VALUES ('key-rotation','Rotate the OIDC signing key when the newest one is older than the given number of days (retired keys stay published for 24 hours)',1440,0,90) ON CONFLICT (name) DO NOTHING;
INSERT INTO nativesso_schema(version) VALUES (27) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS brand_profiles (
    id TEXT PRIMARY KEY, host TEXT NOT NULL UNIQUE COLLATE NOCASE, product_name TEXT NOT NULL,
    accent_color TEXT NOT NULL DEFAULT '#776cff', tagline TEXT NOT NULL DEFAULT '', footer TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
INSERT INTO nativesso_schema(version) VALUES (28) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS login_attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL, user_id TEXT NOT NULL DEFAULT '', ip TEXT NOT NULL,
    success INTEGER NOT NULL, occurred_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS login_attempts_user_idx ON login_attempts(username,occurred_at);
CREATE INDEX IF NOT EXISTS login_attempts_ip_idx ON login_attempts(ip,occurred_at);
INSERT INTO nativesso_schema(version) VALUES (29) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS pki_cas (
    id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, parent_id TEXT NOT NULL DEFAULT '', subject TEXT NOT NULL,
    cert_pem TEXT NOT NULL, key_backend TEXT NOT NULL CHECK (key_backend IN ('software','file')), key_data TEXT NOT NULL,
    crl_number INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','retired')),
    not_after TIMESTAMP NOT NULL, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS pki_oid_defs (
    id TEXT PRIMARY KEY, oid TEXT NOT NULL UNIQUE, name TEXT NOT NULL UNIQUE COLLATE NOCASE, description TEXT NOT NULL DEFAULT '',
    value_type TEXT NOT NULL, default_value TEXT NOT NULL DEFAULT '', critical INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS pki_profiles (
    id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, definition TEXT NOT NULL, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS pki_profile_extensions (
    profile_id TEXT NOT NULL REFERENCES pki_profiles(id) ON DELETE CASCADE, oid_def_id TEXT NOT NULL REFERENCES pki_oid_defs(id) ON DELETE RESTRICT,
    value TEXT NOT NULL DEFAULT '', critical INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (profile_id, oid_def_id)
);
CREATE TABLE IF NOT EXISTS pki_requests (
    id TEXT PRIMARY KEY, ca_id TEXT NOT NULL REFERENCES pki_cas(id), profile_id TEXT NOT NULL REFERENCES pki_profiles(id),
    requester_id TEXT NOT NULL REFERENCES users(id), csr_pem TEXT NOT NULL, subject TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','issued','rejected')), requested_days INTEGER NOT NULL DEFAULT 0,
    decided_by TEXT NOT NULL DEFAULT '', decided_at TIMESTAMP, reason TEXT NOT NULL DEFAULT '', certificate_id TEXT NOT NULL DEFAULT '',
    renews_id TEXT NOT NULL DEFAULT '', created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS pki_certificates (
    id TEXT PRIMARY KEY, ca_id TEXT NOT NULL REFERENCES pki_cas(id), serial TEXT NOT NULL, subject TEXT NOT NULL, sans TEXT NOT NULL DEFAULT '',
    profile_name TEXT NOT NULL, not_before TIMESTAMP NOT NULL, not_after TIMESTAMP NOT NULL, cert_pem TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'valid' CHECK (status IN ('valid','revoked')), revoked_at TIMESTAMP, revocation_reason INTEGER NOT NULL DEFAULT 0,
    requester_id TEXT NOT NULL DEFAULT '', approver_id TEXT NOT NULL DEFAULT '', request_id TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, UNIQUE (ca_id, serial)
);
CREATE INDEX IF NOT EXISTS pki_certificates_status_idx ON pki_certificates(ca_id,status);
INSERT INTO nativesso_schema(version) VALUES (30) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS pki_expiry_notices (certificate_id TEXT PRIMARY KEY, notified_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP);
INSERT INTO scheduled_tasks(name,description,interval_minutes,enabled,param) VALUES ('pki-expiry','Record an audit event (which notification rules can mail) for certificates and CAs expiring within the given number of days',1440,1,30) ON CONFLICT (name) DO NOTHING;
INSERT INTO nativesso_schema(version) VALUES (31) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS pki_ca_external (ca_id TEXT PRIMARY KEY REFERENCES pki_cas(id) ON DELETE CASCADE, url TEXT NOT NULL, token_sealed TEXT NOT NULL);
INSERT INTO nativesso_schema(version) VALUES (32) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS saml_idp_staged (
    id INTEGER PRIMARY KEY CHECK (id = 1), private_key_pem TEXT NOT NULL, certificate_pem TEXT NOT NULL, staged_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS saml_idp_retired (certificate_pem TEXT PRIMARY KEY, retired_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP);
INSERT INTO nativesso_schema(version) VALUES (33) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS saml_sources (
    id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, idp_entity_id TEXT NOT NULL, sso_url TEXT NOT NULL, idp_cert_pem TEXT NOT NULL,
    username_attr TEXT NOT NULL DEFAULT 'uid', email_attr TEXT NOT NULL DEFAULT 'email', display_attr TEXT NOT NULL DEFAULT 'displayName',
    allow_create INTEGER NOT NULL DEFAULT 0, allowed_domains TEXT NOT NULL DEFAULT '', active INTEGER NOT NULL DEFAULT 1,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS saml_identities (
    source_id TEXT NOT NULL REFERENCES saml_sources(id) ON DELETE CASCADE, name_id TEXT NOT NULL,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, email TEXT NOT NULL DEFAULT '',
    provisioned INTEGER NOT NULL DEFAULT 0, linked_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (source_id, name_id), UNIQUE (source_id, user_id)
);
CREATE TABLE IF NOT EXISTS saml_login_states (
    state_hash BLOB PRIMARY KEY, source_id TEXT NOT NULL REFERENCES saml_sources(id) ON DELETE CASCADE,
    request_id TEXT NOT NULL, link_user_id TEXT NOT NULL DEFAULT '', next TEXT NOT NULL DEFAULT '', expires_at TIMESTAMP NOT NULL
);
INSERT INTO nativesso_schema(version) VALUES (34) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS oidc_refresh_auth_time (token_hash BLOB PRIMARY KEY REFERENCES oidc_refresh_tokens(token_hash) ON DELETE CASCADE, auth_time TIMESTAMP NOT NULL);
INSERT INTO nativesso_schema(version) VALUES (35) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS ldap_access_policy (id INTEGER PRIMARY KEY CHECK (id = 1), bind_group_id TEXT NOT NULL DEFAULT '', anon_attributes TEXT NOT NULL DEFAULT '');
INSERT INTO nativesso_schema(version) VALUES (36) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS radius_source_challenges (
    token_hash BLOB PRIMARY KEY, source_id TEXT NOT NULL REFERENCES radius_sources(id) ON DELETE CASCADE,
    username TEXT NOT NULL, user_id TEXT NOT NULL DEFAULT '', state TEXT NOT NULL, message TEXT NOT NULL DEFAULT '',
    rounds INTEGER NOT NULL DEFAULT 1, expires_at TIMESTAMP NOT NULL
);
INSERT INTO nativesso_schema(version) VALUES (37) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS admin_groups (
    group_id TEXT PRIMARY KEY REFERENCES groups(id) ON DELETE CASCADE, granted_by TEXT NOT NULL DEFAULT '', granted_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
INSERT INTO nativesso_schema(version) VALUES (38) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS ldap_source_writeback (
    source_id TEXT PRIMARY KEY REFERENCES ldap_sources(id) ON DELETE CASCADE,
    profile INTEGER NOT NULL DEFAULT 0, password_mode TEXT NOT NULL DEFAULT ''
);
INSERT INTO nativesso_schema(version) VALUES (39) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS app_access_settings (
    app_kind TEXT NOT NULL, app_id TEXT NOT NULL, restricted INTEGER NOT NULL DEFAULT 0,
    auth_requirement TEXT NOT NULL DEFAULT '', PRIMARY KEY (app_kind, app_id)
);
CREATE TABLE IF NOT EXISTS app_access_assignments (
    app_kind TEXT NOT NULL, app_id TEXT NOT NULL,
    user_id TEXT REFERENCES users(id) ON DELETE CASCADE, group_id TEXT REFERENCES groups(id) ON DELETE CASCADE,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CHECK ((user_id IS NULL AND group_id IS NOT NULL) OR (user_id IS NOT NULL AND group_id IS NULL))
);
CREATE UNIQUE INDEX IF NOT EXISTS app_access_user_idx ON app_access_assignments(app_kind, app_id, user_id) WHERE user_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS app_access_group_idx ON app_access_assignments(app_kind, app_id, group_id) WHERE group_id IS NOT NULL;
INSERT INTO app_access_settings(app_kind,app_id,restricted) SELECT 'proxy',id,true FROM proxy_apps WHERE required_group_id<>'' AND NOT EXISTS (SELECT 1 FROM nativesso_schema WHERE version=40) ON CONFLICT DO NOTHING;
INSERT INTO app_access_assignments(app_kind,app_id,group_id) SELECT 'proxy',p.id,p.required_group_id FROM proxy_apps p JOIN groups g ON g.id=p.required_group_id WHERE NOT EXISTS (SELECT 1 FROM nativesso_schema WHERE version=40);
UPDATE proxy_apps SET required_group_id='' WHERE NOT EXISTS (SELECT 1 FROM nativesso_schema WHERE version=40);
INSERT INTO nativesso_schema(version) VALUES (40) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS smtp_settings (
    id INTEGER PRIMARY KEY CHECK (id = 1), host TEXT NOT NULL DEFAULT '', port TEXT NOT NULL DEFAULT '587',
    username TEXT NOT NULL DEFAULT '', password TEXT NOT NULL DEFAULT '', from_address TEXT NOT NULL DEFAULT '',
    tls_mode TEXT NOT NULL DEFAULT 'starttls', updated_at TIMESTAMP
);
INSERT INTO nativesso_schema(version) VALUES (41) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS user_security_preferences (
    user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE, mfa_always INTEGER NOT NULL DEFAULT 0,
    updated_at TIMESTAMP
);
INSERT INTO nativesso_schema(version) VALUES (42) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS oidc_client_options (
    client_id TEXT PRIMARY KEY REFERENCES oidc_clients(id) ON DELETE CASCADE, pkce_optional INTEGER NOT NULL DEFAULT 0
);
INSERT INTO nativesso_schema(version) VALUES (43) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS ldap_source_provisioning (
    source_id TEXT PRIMARY KEY REFERENCES ldap_sources(id) ON DELETE CASCADE,
    write_groups INTEGER NOT NULL DEFAULT 0, create_users INTEGER NOT NULL DEFAULT 0, create_groups INTEGER NOT NULL DEFAULT 0,
    user_classes TEXT NOT NULL DEFAULT '', user_rdn_attr TEXT NOT NULL DEFAULT '', user_extra_attrs TEXT NOT NULL DEFAULT '',
    group_kind TEXT NOT NULL DEFAULT '', group_extra_classes TEXT NOT NULL DEFAULT '', group_extra_attrs TEXT NOT NULL DEFAULT '',
    home_template TEXT NOT NULL DEFAULT '', login_shell TEXT NOT NULL DEFAULT '',
    default_gid INTEGER NOT NULL DEFAULT 0, first_id INTEGER NOT NULL DEFAULT 0
);
INSERT INTO nativesso_schema(version) VALUES (44) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS passkey_discoverable_challenges (
    challenge_hash BLOB PRIMARY KEY, next_path TEXT NOT NULL DEFAULT '', expires_at TIMESTAMP NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS passkey_discoverable_expiry_idx ON passkey_discoverable_challenges(expires_at);
INSERT INTO nativesso_schema(version) VALUES (45) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS user_api_tokens (
    id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash BLOB NOT NULL UNIQUE, name TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, expires_at TIMESTAMP NOT NULL, last_used_at TIMESTAMP
);
CREATE INDEX IF NOT EXISTS user_api_tokens_user_idx ON user_api_tokens(user_id);
INSERT INTO nativesso_schema(version) VALUES (46) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS ldap_source_sync_options (
    source_id TEXT PRIMARY KEY REFERENCES ldap_sources(id) ON DELETE CASCADE,
    deactivate_missing INTEGER NOT NULL DEFAULT 1, guard_percent INTEGER NOT NULL DEFAULT 50,
    guard_note TEXT NOT NULL DEFAULT '', guard_at TIMESTAMP
);
CREATE TABLE IF NOT EXISTS ldap_user_states (
    source_id TEXT NOT NULL REFERENCES ldap_sources(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    external_dn TEXT NOT NULL, username TEXT NOT NULL, display_name TEXT NOT NULL DEFAULT '', email TEXT NOT NULL DEFAULT '',
    missing_since TIMESTAMP, disabled_by_sync INTEGER NOT NULL DEFAULT 0, dismissed INTEGER NOT NULL DEFAULT 0,
    reason TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (source_id, user_id)
);
INSERT INTO nativesso_schema(version) VALUES (47) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS session_settings (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    session_lifetime_minutes INTEGER NOT NULL DEFAULT 720 CHECK (session_lifetime_minutes BETWEEN 5 AND 44640),
    idle_timeout_minutes INTEGER NOT NULL DEFAULT 0 CHECK (idle_timeout_minutes = 0 OR idle_timeout_minutes BETWEEN 1 AND 10080),
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
INSERT INTO session_settings(id,idle_timeout_minutes) VALUES (1,30) ON CONFLICT (id) DO NOTHING;
CREATE TABLE IF NOT EXISTS session_idle (
    session_hash BLOB PRIMARY KEY REFERENCES sessions(token_hash) ON DELETE CASCADE,
    idle_reset_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS oidc_client_consent (
    client_id TEXT PRIMARY KEY REFERENCES oidc_clients(id) ON DELETE CASCADE,
    skip_consent INTEGER NOT NULL DEFAULT 0
);
INSERT INTO nativesso_schema(version) VALUES (48) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS session_sources (
    session_hash BLOB PRIMARY KEY REFERENCES sessions(token_hash) ON DELETE CASCADE, source TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS mfa_challenge_sources (
    token_hash BLOB PRIMARY KEY REFERENCES mfa_login_challenges(token_hash) ON DELETE CASCADE, source TEXT NOT NULL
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
    id INTEGER PRIMARY KEY CHECK (id = 1), record_until TIMESTAMP
);
CREATE TABLE IF NOT EXISTS saml_debug_messages (
    id TEXT PRIMARY KEY, created_at TIMESTAMP NOT NULL, direction TEXT NOT NULL, party TEXT NOT NULL DEFAULT '',
    message_type TEXT NOT NULL DEFAULT '', binding TEXT NOT NULL DEFAULT '', endpoint TEXT NOT NULL DEFAULT '',
    relay_state TEXT NOT NULL DEFAULT '', outcome TEXT NOT NULL DEFAULT '', xml TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS saml_debug_messages_created_idx ON saml_debug_messages(created_at);
INSERT INTO nativesso_schema(version) VALUES (50) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS gpg_settings (
    id INTEGER PRIMARY KEY CHECK (id = 1), enabled INTEGER NOT NULL DEFAULT 0, upload_policy TEXT NOT NULL DEFAULT 'off'
);
CREATE TABLE IF NOT EXISTS gpg_keys (
    fingerprint TEXT PRIMARY KEY, key_id TEXT NOT NULL, algo TEXT NOT NULL, bits INTEGER NOT NULL DEFAULT 0,
    uids TEXT NOT NULL DEFAULT '', created_at TIMESTAMP NOT NULL, expires_at TIMESTAMP, revoked INTEGER NOT NULL DEFAULT 0,
    subkey_count INTEGER NOT NULL DEFAULT 0, sig_count INTEGER NOT NULL DEFAULT 0, armor TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT 'imported', added_by TEXT NOT NULL DEFAULT '', added_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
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
    data BLOB NOT NULL, PRIMARY KEY (brand_id, kind)
);
INSERT INTO nativesso_schema(version) VALUES (52) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS ldap_source_attributes (
    source_id TEXT PRIMARY KEY REFERENCES ldap_sources(id) ON DELETE CASCADE, attributes TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS user_directory_attributes (
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, name TEXT NOT NULL, position INTEGER NOT NULL, value TEXT NOT NULL,
    PRIMARY KEY (user_id, name, position)
);
INSERT INTO nativesso_schema(version) VALUES (53) ON CONFLICT (version) DO NOTHING;

CREATE TABLE IF NOT EXISTS encryption_state (
    id INTEGER PRIMARY KEY CHECK (id=1), key_check TEXT NOT NULL
);
INSERT INTO nativesso_schema(version) VALUES (54) ON CONFLICT (version) DO NOTHING;

CREATE TABLE IF NOT EXISTS service_token_lifetime (
 account_id TEXT PRIMARY KEY REFERENCES service_accounts(id) ON DELETE CASCADE,
 issued_at TIMESTAMP NOT NULL, expires_at TIMESTAMP NOT NULL, last_used_at TIMESTAMP
);
INSERT INTO nativesso_schema(version) VALUES (55) ON CONFLICT (version) DO NOTHING;
INSERT INTO nativesso_schema(version) VALUES (56) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS proxy_login_origin (
    state_hash BLOB PRIMARY KEY, idp_session_hash BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS proxy_session_origin (
    token_hash BLOB PRIMARY KEY REFERENCES proxy_sessions(token_hash) ON DELETE CASCADE, idp_session_hash BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS proxy_session_origin_idp_idx ON proxy_session_origin(idp_session_hash);
INSERT INTO nativesso_schema(version) VALUES (57) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS oidc_used_codes (
    code_hash BLOB PRIMARY KEY, user_id TEXT NOT NULL, client_id TEXT NOT NULL, expires_at TIMESTAMP NOT NULL
);
INSERT INTO nativesso_schema(version) VALUES (58) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS security_markers (
    name TEXT PRIMARY KEY, done_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
INSERT INTO nativesso_schema(version) VALUES (59) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS saml_source_options (
    source_id TEXT PRIMARY KEY REFERENCES saml_sources(id) ON DELETE CASCADE, email_trusted INTEGER NOT NULL DEFAULT 0
);
INSERT INTO saml_source_options(source_id,email_trusted) SELECT id,true FROM saml_sources WHERE NOT EXISTS (SELECT 1 FROM nativesso_schema WHERE version=60) ON CONFLICT DO NOTHING;
INSERT INTO nativesso_schema(version) VALUES (60) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS oidc_client_scopes (
    client_id TEXT PRIMARY KEY REFERENCES oidc_clients(id) ON DELETE CASCADE, scopes TEXT NOT NULL
);
INSERT INTO nativesso_schema(version) VALUES (61) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS app_scim_targets (
    app_kind TEXT NOT NULL, app_id TEXT NOT NULL, base_url TEXT NOT NULL, token TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 0, remove_action TEXT NOT NULL DEFAULT 'deactivate',
    last_sync_at TIMESTAMP, last_status TEXT NOT NULL DEFAULT '', updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (app_kind, app_id)
);
CREATE TABLE IF NOT EXISTS app_scim_links (
    app_kind TEXT NOT NULL, app_id TEXT NOT NULL, resource TEXT NOT NULL, local_id TEXT NOT NULL,
    remote_id TEXT NOT NULL DEFAULT '', name TEXT NOT NULL DEFAULT '', fingerprint TEXT NOT NULL DEFAULT '',
    state TEXT NOT NULL DEFAULT 'active', attempts INTEGER NOT NULL DEFAULT 0, last_error TEXT NOT NULL DEFAULT '',
    next_attempt_at TIMESTAMP, PRIMARY KEY (app_kind, app_id, resource, local_id)
);
INSERT INTO scheduled_tasks(name,description,interval_minutes,enabled,param) VALUES ('app-provisioning','Provision users and groups into applications through SCIM (retention is unused)',5,1,1) ON CONFLICT (name) DO NOTHING;
INSERT INTO nativesso_schema(version) VALUES (62) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS user_verified_emails (
    user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE, email TEXT NOT NULL,
    verified_by TEXT NOT NULL DEFAULT '', verified_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
INSERT INTO nativesso_schema(version) VALUES (63) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS user_email_denials (
    user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE, email TEXT NOT NULL,
    denied_by TEXT NOT NULL DEFAULT '', denied_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS email_verification_tokens (
    token_hash BLOB PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, email TEXT NOT NULL,
    requested_by TEXT NOT NULL DEFAULT '', expires_at TIMESTAMP NOT NULL, used_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS email_verification_user_idx ON email_verification_tokens(user_id,created_at);
INSERT INTO nativesso_schema(version) VALUES (64) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS oidc_code_assurance (
    code_hash BLOB PRIMARY KEY REFERENCES oidc_authorization_codes(code_hash) ON DELETE CASCADE,
    auth_method TEXT NOT NULL DEFAULT '', source TEXT NOT NULL DEFAULT '', mfa_at TIMESTAMP
);
CREATE TABLE IF NOT EXISTS oidc_refresh_assurance (
    token_hash BLOB PRIMARY KEY REFERENCES oidc_refresh_tokens(token_hash) ON DELETE CASCADE,
    auth_method TEXT NOT NULL DEFAULT '', source TEXT NOT NULL DEFAULT '', mfa_at TIMESTAMP
);
INSERT INTO nativesso_schema(version) VALUES (65) ON CONFLICT (version) DO NOTHING;
INSERT INTO nativesso_schema(version) VALUES (66) ON CONFLICT (version) DO NOTHING;
CREATE TABLE IF NOT EXISTS sync_group_approvals (
    source_id TEXT NOT NULL, group_id TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    rights_digest TEXT NOT NULL, approved_by TEXT NOT NULL DEFAULT '', approved_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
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
    category TEXT NOT NULL, subject TEXT NOT NULL DEFAULT '', record_until TIMESTAMP NOT NULL,
    PRIMARY KEY (category, subject)
);
CREATE TABLE IF NOT EXISTS debug_events (
    id TEXT PRIMARY KEY, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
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
    source_id TEXT PRIMARY KEY REFERENCES saml_sources(id) ON DELETE CASCADE, email_verified_trusted INTEGER NOT NULL DEFAULT 0
);
INSERT INTO nativesso_schema(version) VALUES (73) ON CONFLICT (version) DO NOTHING;

CREATE TABLE IF NOT EXISTS oidc_client_popup (
    client_id TEXT PRIMARY KEY REFERENCES oidc_clients(id) ON DELETE CASCADE, allow_popup INTEGER NOT NULL DEFAULT 0
);
INSERT INTO nativesso_schema(version) VALUES (74) ON CONFLICT (version) DO NOTHING;
