package storage

// 声明 2.0 逻辑结构契约：表、列可空性、唯一键与外键。
// 契约是 VerifyStructure 的比对基准，不比较原始 SQL 文本与列类型；基线脚本与契约的一致性由双引擎测试证明。
// CHECK 约束与列类型由迁移脚本保证，此处只核对结构性不变量，用于发现遗漏唯一索引、增删列等实际结构漂移。

type columnSpec struct {
	Name    string
	NotNull bool
}

type foreignKeySpec struct {
	Columns         []string
	ReferencedTable string
}

type tableSpec struct {
	Name        string
	Columns     []columnSpec
	UniqueKeys  [][]string
	ForeignKeys []foreignKeySpec
}

var logicalContract = []tableSpec{
	{Name: "historical_recoveries", Columns: []columnSpec{{"user_id", true}, {"security_version", true}, {"approved_by", true}, {"approved_at", true}, {"expires_at", true}, {"completed_at", false}}, UniqueKeys: [][]string{{"user_id"}}, ForeignKeys: []foreignKeySpec{{Columns: []string{"user_id"}, ReferencedTable: "users"}}},
	{Name: "closures", Columns: []columnSpec{{"user_id", true}, {"ticket", true}, {"started", true}, {"due_at", true}, {"rule", true}}, UniqueKeys: [][]string{{"user_id"}, {"ticket"}}},
	{Name: "privacy_events", Columns: []columnSpec{{"event_id", true}, {"user_id", true}, {"kind", true}, {"outcome", true}, {"created_at", true}}, UniqueKeys: [][]string{{"event_id"}}},
	{Name: "privacy_outbox", Columns: []columnSpec{{"event_id", true}, {"user_id", true}, {"kind", true}, {"available_at", true}, {"attempts", true}, {"expires_at", true}}, UniqueKeys: [][]string{{"event_id"}}},
	{Name: "offline_guards", Columns: []columnSpec{{"purpose", true}, {"detail", true}}, UniqueKeys: [][]string{{"purpose"}}},

	{Name: "portal_apps", Columns: []columnSpec{{"app_id", true}, {"owner_id", true}, {"revision", true}, {"title", true}, {"domain", true}, {"reserved_domain", false}, {"privacy_uri", true}, {"redirect_uri", true}, {"logout_uri", true}, {"offline", true}, {"introspect", true}, {"stage", true}, {"proof", true}, {"deadline", true}, {"reason", true}}, UniqueKeys: [][]string{{"app_id"}, {"reserved_domain"}}, ForeignKeys: []foreignKeySpec{{Columns: []string{"owner_id"}, ReferencedTable: "users"}}},
	{Name: "site_owned_apps", Columns: []columnSpec{{"app_id", true}}, UniqueKeys: [][]string{{"app_id"}}, ForeignKeys: []foreignKeySpec{{Columns: []string{"app_id"}, ReferencedTable: "portal_apps"}}},
	{Name: "management_events", Columns: []columnSpec{{"event_id", true}, {"actor_id", true}, {"target", true}, {"operation", true}, {"reason", true}, {"happened_at", true}}, UniqueKeys: [][]string{{"event_id"}}, ForeignKeys: []foreignKeySpec{}},

	{Name: "op_clients", Columns: []columnSpec{{"client_id", true}, {"redirect_uri", true}, {"logout_uri", true}, {"introspection", true}, {"offline", true}, {"notice_revision", true}, {"email_recipient", true}, {"email_contact", true}, {"email_purpose", true}}, UniqueKeys: [][]string{{"client_id"}}, ForeignKeys: []foreignKeySpec{{Columns: []string{"client_id"}, ReferencedTable: "clients"}}},
	{Name: "op_consents", Columns: []columnSpec{{"consent_key", true}, {"user_id", true}, {"client_id", true}, {"session_key", true}, {"scope", true}, {"policy_version", true}, {"notice_digest", true}, {"security_version", true}, {"accepted_at", true}, {"expires_at", true}, {"authorization_revision", true}, {"notice_revision", true}}, UniqueKeys: [][]string{{"consent_key"}}, ForeignKeys: []foreignKeySpec{{Columns: []string{"client_id"}, ReferencedTable: "op_clients"}, {Columns: []string{"user_id"}, ReferencedTable: "users"}}},
	{Name: "op_grants", Columns: []columnSpec{{"grant_hash", true}, {"client_id", true}, {"user_id", true}, {"security_version", true}, {"browser_hash", true}, {"session_hash", true}, {"redirect_uri", true}, {"scope", true}, {"nonce", true}, {"rp_state", true}, {"challenge", true}, {"auth_time", true}, {"phase", true}, {"code_hash", false}, {"consent_at", false}, {"expires_at", true}, {"authorization_revision", true}, {"notice_revision", true}}, UniqueKeys: [][]string{{"grant_hash"}, {"code_hash"}}, ForeignKeys: []foreignKeySpec{{Columns: []string{"client_id"}, ReferencedTable: "op_clients"}, {Columns: []string{"user_id"}, ReferencedTable: "users"}}},
	{Name: "op_tokens", Columns: []columnSpec{{"token_hash", true}, {"grant_hash", true}, {"kind", true}, {"expires_at", true}, {"used_at", false}}, UniqueKeys: [][]string{{"token_hash"}}, ForeignKeys: []foreignKeySpec{{Columns: []string{"grant_hash"}, ReferencedTable: "op_grants"}}},

	{Name: "admin_transfers", Columns: []columnSpec{{"action_hash", true}, {"request_hash", true}, {"source_subject", true}, {"target_subject", true}, {"completed_at", true}}, UniqueKeys: [][]string{{"action_hash"}}},
	{Name: "security_notices", Columns: []columnSpec{{"event_id", true}, {"kind", true}, {"address", true}, {"available_at", true}, {"expires_at", true}, {"attempts", true}}, UniqueKeys: [][]string{{"event_id"}}},
	{
		Name: "admin_recoveries",
		Columns: []columnSpec{{"permit_hash", true}, {"user_id", true}, {"security_version", true}, {"issued_at", true}, {"expires_at", true},
			{"cancelled_at", false}, {"verified_at", false}, {"proof_hash", false}, {"completed_at", false}},
		UniqueKeys:  [][]string{{"permit_hash"}},
		ForeignKeys: []foreignKeySpec{{Columns: []string{"user_id"}, ReferencedTable: "users"}},
	},
	{
		Name:        "signup_agreements",
		Columns:     []columnSpec{{"user_id", true}, {"terms_version", true}, {"privacy_version", true}, {"accepted_at", true}},
		UniqueKeys:  [][]string{{"user_id"}},
		ForeignKeys: []foreignKeySpec{{Columns: []string{"user_id"}, ReferencedTable: "users"}},
	},
	{
		Name:        "unlink_notices",
		Columns:     []columnSpec{{"event_id", true}, {"binding_id", true}, {"provider", true}, {"available_at", true}, {"attempts", true}},
		UniqueKeys:  [][]string{{"event_id"}},
		ForeignKeys: []foreignKeySpec{{Columns: []string{"binding_id"}, ReferencedTable: "user_emails"}},
	},
	{
		Name:        "external_links",
		Columns:     []columnSpec{{"provider", true}, {"upstream_id", true}, {"user_id", true}, {"bound_at", true}},
		UniqueKeys:  [][]string{{"provider", "upstream_id"}, {"user_id", "provider"}},
		ForeignKeys: []foreignKeySpec{{Columns: []string{"user_id"}, ReferencedTable: "users"}},
	},
	{
		Name: "external_flows",
		Columns: []columnSpec{
			{"scope_hash", true}, {"browser_hash", true}, {"handle_hash", true}, {"stage", true},
			{"user_id", true}, {"security_version", true}, {"upstream_id", true}, {"expires_at", true}, {"email_hash", false}, {"mail_revision", true},
		},
		UniqueKeys: [][]string{{"scope_hash"}},
	},
	{
		Name: "login_passkeys",
		Columns: []columnSpec{
			{"key_hash", true}, {"user_id", true}, {"credential", true}, {"created_at", true}, {"frozen_at", false},
		},
		UniqueKeys:  [][]string{{"key_hash"}},
		ForeignKeys: []foreignKeySpec{{Columns: []string{"user_id"}, ReferencedTable: "users"}},
	},
	{
		Name: "passkey_challenges",
		Columns: []columnSpec{
			{"scope_hash", true}, {"challenge_hash", true}, {"session_data", true}, {"expires_at", true},
		},
		UniqueKeys: [][]string{{"scope_hash"}},
	},
	{
		Name: "login_totp",
		Columns: []columnSpec{
			{"user_id", true}, {"sealed_secret", true}, {"last_step", true},
			{"failures", true}, {"retry_at", true}, {"recovery_hash", false},
		},
		UniqueKeys:  [][]string{{"user_id"}},
		ForeignKeys: []foreignKeySpec{{Columns: []string{"user_id"}, ReferencedTable: "users"}},
	},
	{
		Name:        "login_recovery_codes",
		Columns:     []columnSpec{{"user_id", true}, {"code_hash", true}},
		UniqueKeys:  [][]string{{"user_id", "code_hash"}},
		ForeignKeys: []foreignKeySpec{{Columns: []string{"user_id"}, ReferencedTable: "login_totp"}},
	},
	{
		Name: "login_credentials",
		Columns: []columnSpec{
			{"token_hash", true}, {"browser_hash", true}, {"user_id", true},
			{"security_version", true}, {"purpose", true}, {"issued_at", true}, {"expires_at", true}, {"auth_method", true},
		},
		UniqueKeys:  [][]string{{"token_hash"}},
		ForeignKeys: []foreignKeySpec{{Columns: []string{"user_id"}, ReferencedTable: "users"}},
	},
	{
		Name: "schema_migrations",
		Columns: []columnSpec{
			{"version", true}, {"engine", true}, {"name", true}, {"checksum", true},
			{"baseline", true}, {"status", true}, {"started_at", true}, {"finished_at", false},
		},
		UniqueKeys: [][]string{{"version"}},
	},
	{
		Name: "instance_meta",
		Columns: []columnSpec{
			{"id", true}, {"instance_id", true}, {"issuer", true}, {"created_at", true}, {"authorization_revision", true},
		},
		UniqueKeys: [][]string{{"id"}},
	},
	{
		Name: "users",
		Columns: []columnSpec{
			{"id", true}, {"subject", true}, {"username", true}, {"username_key", true},
			{"status", true}, {"security_version", true}, {"policy_version", true}, {"created_at", true},
		},
		UniqueKeys: [][]string{{"id"}, {"subject"}, {"username_key"}},
	},
	{
		Name: "user_emails",
		Columns: []columnSpec{
			{"user_id", true}, {"binding_id", true}, {"address", true}, {"address_key", true}, {"verified_at", true},
		},
		UniqueKeys:  [][]string{{"user_id"}, {"binding_id"}, {"address_key"}},
		ForeignKeys: []foreignKeySpec{{Columns: []string{"user_id"}, ReferencedTable: "users"}},
	},
	{
		Name: "clients",
		Columns: []columnSpec{
			{"client_id", true}, {"secret_digest", true}, {"status", true}, {"created_at", true},
		},
		UniqueKeys: [][]string{{"client_id"}},
	},
	{
		Name: "authorization_codes",
		Columns: []columnSpec{
			{"id", true}, {"digest", true}, {"client_id", true}, {"user_id", true},
			{"redirect_uri", true}, {"scope", true}, {"pkce_challenge", true},
			{"created_at", true}, {"expires_at", true}, {"used_at", false}, {"invalidated_at", false},
		},
		UniqueKeys: [][]string{{"id"}, {"digest"}},
		ForeignKeys: []foreignKeySpec{
			{Columns: []string{"client_id"}, ReferencedTable: "clients"},
			{Columns: []string{"user_id"}, ReferencedTable: "users"},
		},
	},
	{
		Name: "user_passwords",
		Columns: []columnSpec{
			{"user_id", true}, {"encoded_hash", true}, {"changed_at", true},
		},
		UniqueKeys:  [][]string{{"user_id"}},
		ForeignKeys: []foreignKeySpec{{Columns: []string{"user_id"}, ReferencedTable: "users"}},
	},
	{
		Name: "user_roles",
		Columns: []columnSpec{
			{"user_id", true}, {"role", true}, {"granted_at", true}, {"granted_by", false},
		},
		UniqueKeys: [][]string{{"user_id", "role"}},
		ForeignKeys: []foreignKeySpec{
			{Columns: []string{"user_id"}, ReferencedTable: "users"},
			{Columns: []string{"granted_by"}, ReferencedTable: "users"},
		},
	},
	{
		Name: "account_policies",
		Columns: []columnSpec{
			{"user_id", true}, {"can_edit_identity", true}, {"can_bind_external", true},
			{"can_close_account", true}, {"can_export_data", true}, {"client_mode", true},
			{"require_mfa", true}, {"updated_at", true},
		},
		UniqueKeys:  [][]string{{"user_id"}},
		ForeignKeys: []foreignKeySpec{{Columns: []string{"user_id"}, ReferencedTable: "users"}},
	},
	{
		Name: "account_allowed_clients",
		Columns: []columnSpec{
			{"user_id", true}, {"client_id", true}, {"created_at", true},
		},
		UniqueKeys: [][]string{{"user_id", "client_id"}},
		ForeignKeys: []foreignKeySpec{
			{Columns: []string{"user_id"}, ReferencedTable: "users"},
			{Columns: []string{"client_id"}, ReferencedTable: "clients"},
		},
	},
	{
		Name: "email_challenges",
		Columns: []columnSpec{
			{"challenge_hash", true}, {"purpose", true}, {"address", true}, {"address_key", true},
			{"code_mac", true}, {"placeholder", true}, {"failed_attempts", true},
			{"issued_at", true}, {"expires_at", true}, {"consumed_at", false},
		},
		UniqueKeys: [][]string{{"challenge_hash"}},
	},
	{
		Name: "security_budgets",
		Columns: []columnSpec{
			{"bucket", true}, {"key_digest", true}, {"window_start", true}, {"window_end", true}, {"count", true},
		},
		UniqueKeys: [][]string{{"bucket", "key_digest", "window_start"}},
	},
	{
		Name: "bootstrap_tokens",
		Columns: []columnSpec{
			{"token_hash", true}, {"user_id", true}, {"created_at", true}, {"expires_at", true}, {"consumed_at", false},
		},
		UniqueKeys:  [][]string{{"token_hash"}},
		ForeignKeys: []foreignKeySpec{{Columns: []string{"user_id"}, ReferencedTable: "users"}},
	},
}
