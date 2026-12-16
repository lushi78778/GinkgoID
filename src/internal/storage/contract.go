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
			{"id", true}, {"instance_id", true}, {"issuer", true}, {"created_at", true},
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
}
