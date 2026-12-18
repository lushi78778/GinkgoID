package config

// 测试双引擎存储配置的选择、互斥与凭据文件边界。
// 每个用例只改变一个配置条件，断言错误存在且诊断信息不回显秘密。

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func storageLookup(env map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) {
		v, ok := env[k]
		return v, ok
	}
}

func writeSecretFile(t *testing.T, dir, name, content string, perm os.FileMode) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), perm); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, perm); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadCore_SelectsSingleEngine(t *testing.T) {
	dir := t.TempDir()
	sqlitePath := filepath.Join(dir, "ginkgoid.db")

	core, err := LoadCore(storageLookup(map[string]string{
		"GINKGOID_ISSUER":      "https://id.example.org",
		"GINKGOID_DB_DRIVER":   "sqlite",
		"GINKGOID_SQLITE_PATH": sqlitePath,
	}))
	if err != nil {
		t.Fatalf("合法 sqlite 配置加载失败: %v", err)
	}
	if core.Storage.Driver != StorageDriverSQLite || core.Storage.SQLitePath != sqlitePath {
		t.Fatalf("sqlite 配置解析不符: %+v", core.Storage)
	}

	dsnFile := writeSecretFile(t, dir, "mysql.dsn", "user:pass@tcp(db:3306)/ginkgoid?tls=true\n", 0o600)
	core, err = LoadCore(storageLookup(map[string]string{
		"GINKGOID_ISSUER":         "https://id.example.org",
		"GINKGOID_DB_DRIVER":      "mysql",
		"GINKGOID_MYSQL_DSN_FILE": dsnFile,
	}))
	if err != nil {
		t.Fatalf("合法 mysql 配置加载失败: %v", err)
	}
	if core.Storage.Driver != StorageDriverMySQL || core.Storage.MySQLDSNFile != dsnFile {
		t.Fatalf("mysql 配置解析不符: %+v", core.Storage)
	}
}

func TestLoadCore_RejectsInvalidCombinations(t *testing.T) {
	dir := t.TempDir()
	dsnFile := writeSecretFile(t, dir, "mysql.dsn", "user:pass@tcp(db:3306)/ginkgoid", 0o600)
	looseDSN := writeSecretFile(t, dir, "loose.dsn", "user:pass@tcp(db:3306)/ginkgoid", 0o644)
	groupDSN := writeSecretFile(t, dir, "group.dsn", "user:pass@tcp(db:3306)/ginkgoid", 0o640)
	emptyDSN := writeSecretFile(t, dir, "empty.dsn", "\n", 0o600)
	multiDSN := writeSecretFile(t, dir, "multi.dsn", "a@tcp(db:3306)/x\nb@tcp(db:3306)/y\n", 0o600)
	caFile := writeSecretFile(t, dir, "ca.pem", "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n", 0o644)
	emptyCA := writeSecretFile(t, dir, "empty.pem", "\n", 0o644)
	dirPath := filepath.Join(dir, "as-dir")
	if err := os.Mkdir(dirPath, 0o700); err != nil {
		t.Fatal(err)
	}

	base := func() map[string]string {
		return map[string]string{
			"GINKGOID_ISSUER":            "https://id.example.org",
			"GINKGOID_DB_DRIVER":         "sqlite",
			"GINKGOID_SQLITE_PATH":       filepath.Join(dir, "ginkgoid.db"),
			"GINKGOID_MYSQL_DSN_FILE":    "",
			"GINKGOID_MYSQL_TLS_CA_FILE": "",
		}
	}
	cases := []struct {
		name string
		set  func(env map[string]string)
	}{
		{"缺少驱动", func(env map[string]string) { delete(env, "GINKGOID_DB_DRIVER") }},
		{"未知驱动", func(env map[string]string) { env["GINKGOID_DB_DRIVER"] = "postgres" }},
		{"sqlite缺少路径", func(env map[string]string) { env["GINKGOID_SQLITE_PATH"] = "" }},
		{"sqlite相对路径", func(env map[string]string) { env["GINKGOID_SQLITE_PATH"] = "data/ginkgoid.db" }},
		{"sqlite同时配置mysql参数", func(env map[string]string) { env["GINKGOID_MYSQL_DSN_FILE"] = dsnFile }},
		{"mysql缺少凭据文件", func(env map[string]string) {
			env["GINKGOID_DB_DRIVER"] = "mysql"
			env["GINKGOID_SQLITE_PATH"] = ""
		}},
		{"mysql相对凭据路径", func(env map[string]string) {
			env["GINKGOID_DB_DRIVER"] = "mysql"
			env["GINKGOID_SQLITE_PATH"] = ""
			env["GINKGOID_MYSQL_DSN_FILE"] = "secrets/mysql.dsn"
		}},
		{"mysql凭据文件不存在", func(env map[string]string) {
			env["GINKGOID_DB_DRIVER"] = "mysql"
			env["GINKGOID_SQLITE_PATH"] = ""
			env["GINKGOID_MYSQL_DSN_FILE"] = filepath.Join(dir, "missing.dsn")
		}},
		{"mysql凭据文件其他用户可读", func(env map[string]string) {
			env["GINKGOID_DB_DRIVER"] = "mysql"
			env["GINKGOID_SQLITE_PATH"] = ""
			env["GINKGOID_MYSQL_DSN_FILE"] = looseDSN
		}},
		{"mysql凭据文件为空", func(env map[string]string) {
			env["GINKGOID_DB_DRIVER"] = "mysql"
			env["GINKGOID_SQLITE_PATH"] = ""
			env["GINKGOID_MYSQL_DSN_FILE"] = emptyDSN
		}},
		{"mysql凭据文件多行", func(env map[string]string) {
			env["GINKGOID_DB_DRIVER"] = "mysql"
			env["GINKGOID_SQLITE_PATH"] = ""
			env["GINKGOID_MYSQL_DSN_FILE"] = multiDSN
		}},
		{"mysql凭据路径是目录", func(env map[string]string) {
			env["GINKGOID_DB_DRIVER"] = "mysql"
			env["GINKGOID_SQLITE_PATH"] = ""
			env["GINKGOID_MYSQL_DSN_FILE"] = dirPath
		}},
		{"mysql同时配置sqlite路径", func(env map[string]string) {
			env["GINKGOID_DB_DRIVER"] = "mysql"
			env["GINKGOID_MYSQL_DSN_FILE"] = dsnFile
		}},
		{"mysql相对CA路径", func(env map[string]string) {
			env["GINKGOID_DB_DRIVER"] = "mysql"
			env["GINKGOID_SQLITE_PATH"] = ""
			env["GINKGOID_MYSQL_DSN_FILE"] = dsnFile
			env["GINKGOID_MYSQL_TLS_CA_FILE"] = "ca.pem"
		}},
		{"mysql CA文件不存在", func(env map[string]string) {
			env["GINKGOID_DB_DRIVER"] = "mysql"
			env["GINKGOID_SQLITE_PATH"] = ""
			env["GINKGOID_MYSQL_DSN_FILE"] = dsnFile
			env["GINKGOID_MYSQL_TLS_CA_FILE"] = filepath.Join(dir, "missing.pem")
		}},
		{"mysql CA文件为空", func(env map[string]string) {
			env["GINKGOID_DB_DRIVER"] = "mysql"
			env["GINKGOID_SQLITE_PATH"] = ""
			env["GINKGOID_MYSQL_DSN_FILE"] = dsnFile
			env["GINKGOID_MYSQL_TLS_CA_FILE"] = emptyCA
		}},
		{"issuer缺失", func(env map[string]string) { delete(env, "GINKGOID_ISSUER") }},
		{"issuer使用HTTP", func(env map[string]string) { env["GINKGOID_ISSUER"] = "http://id.example.org" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := base()
			tc.set(env)
			_, err := LoadCore(storageLookup(env))
			if err == nil {
				t.Fatalf("case=%s 期望加载失败，实际成功", tc.name)
			}
			if strings.Contains(err.Error(), "pass@tcp") || strings.Contains(err.Error(), "user:pass") {
				t.Fatalf("错误信息泄露凭据: %v", err)
			}
		})
	}

	// 运行组只读的 0640 凭据文件可用，且带 CA 文件时也能通过。
	if _, err := LoadCore(storageLookup(map[string]string{
		"GINKGOID_ISSUER":            "https://id.example.org",
		"GINKGOID_DB_DRIVER":         "mysql",
		"GINKGOID_MYSQL_DSN_FILE":    groupDSN,
		"GINKGOID_MYSQL_TLS_CA_FILE": caFile,
	})); err != nil {
		t.Fatalf("0640 凭据与 CA 文件应被接受: %v", err)
	}
}

func TestStorageConfig_Redacted(t *testing.T) {
	cfg := StorageConfig{
		Driver:         StorageDriverMySQL,
		MySQLDSNFile:   "/run/secrets/ginkgoid_mysql_dsn",
		MySQLTLSCAFile: "/run/secrets/mysql_ca",
	}
	for _, rendered := range []string{
		cfg.String(), cfg.GoString(), cfg.Summary(),
	} {
		if strings.Contains(rendered, "/run/secrets") || strings.Contains(rendered, "mysql_dsn") {
			t.Fatalf("脱敏输出泄露路径: %q", rendered)
		}
	}
	if cfg.Summary() != "mysql（独立 CA 文件）" {
		t.Fatalf("摘要不符: %q", cfg.Summary())
	}
}

func TestCoreBrowserConfigDemoURL(t *testing.T) {
	const demo = "https://demo.example.org/"
	cfg, err := CoreBrowserConfig(storageLookup(map[string]string{"GINKGOID_DEMO_URL": " " + demo + " "}))
	if err != nil || cfg.DemoURL != demo {
		t.Fatalf("2.0 首页 Demo 配置无效: %v", err)
	}
	for _, url := range []string{"http://demo.example.org", "https://demo.example.org/callback", "javascript:alert(1)"} {
		if _, err := CoreBrowserConfig(storageLookup(map[string]string{"GINKGOID_DEMO_URL": url})); err == nil {
			t.Errorf("接受了无效的 Demo 地址 %q", url)
		}
	}
}

func TestCoreBrowserAuthorizationRevision(t *testing.T) {
	const key = "GINKGOID_OIDC_AUTHORIZATION_REVISION"
	if cfg, err := CoreBrowserConfig(storageLookup(nil)); err != nil || cfg.OIDCAuthRevision != 1 {
		t.Fatal("默认授权修订应为 1", err)
	}
	if cfg, err := CoreBrowserConfig(storageLookup(map[string]string{key: "42"})); err != nil || cfg.OIDCAuthRevision != 42 {
		t.Fatal("应读取显式授权修订", err)
	}
	for _, v := range []string{"", "0", "-1", "2026-12-19", "2147483648"} {
		if _, err := CoreBrowserConfig(storageLookup(map[string]string{key: v})); err == nil {
			t.Errorf("接受非法授权修订 %q", v)
		}
	}
}
