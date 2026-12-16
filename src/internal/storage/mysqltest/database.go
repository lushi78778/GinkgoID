// Package mysqltest 只在专用测试服务器上创建独立数据库，不清理传入 DSN 的库。
package mysqltest

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"errors"
	"github.com/go-sql-driver/mysql"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

func parse(raw string) (*mysql.Config, error) {
	cfg, err := mysql.ParseDSN(raw)
	if err != nil || cfg.DBName != "ginkgoid_test" || cfg.User != "ginkgo" || cfg.Net != "tcp" || cfg.TLSConfig != "true" || cfg.MultiStatements || cfg.AllowAllFiles || len(cfg.Params) > 0 {
		return nil, errors.New("测试 DSN 必须使用专用 ginkgo 账号、ginkgoid_test 库及 tls=true")
	}
	host, _, err := net.SplitHostPort(cfg.Addr)
	if err != nil || host != "127.0.0.1" && host != "localhost" && host != "::1" {
		return nil, errors.New("测试 MySQL 仅允许回环地址")
	}
	return cfg, nil
}

// Database 为每个用例生成独立名称。仅在 CREATE DATABASE 成功之后注册同名清理。
func Database(t *testing.T) (string, []byte) {
	t.Helper()
	raw := strings.TrimSpace(os.Getenv("GINKGOID_TEST_MYSQL_DSN"))
	if raw == "" {
		t.Skip("未配置真实 MySQL 用例")
	}
	cfg, err := parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := os.ReadFile(os.Getenv("GINKGOID_TEST_MYSQL_CA_FILE"))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		t.Fatal("测试 CA 无效")
	}
	host, _, _ := net.SplitHostPort(cfg.Addr)
	cfg.TLS = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool, ServerName: host}
	cfg.Timeout = 5 * time.Second
	c, err := mysql.NewConnector(cfg)
	if err != nil {
		t.Fatal("测试连接配置错误")
	}
	db := sql.OpenDB(c)
	t.Cleanup(func() { _ = db.Close() })
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	name := "gidtest" + hex.EncodeToString(b[:])
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err = db.ExecContext(ctx, "CREATE DATABASE "+name+" CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := db.ExecContext(ctx, "DROP DATABASE "+name); err != nil {
			t.Error(err)
		}
	})
	cfg.DBName = name
	return cfg.FormatDSN(), ca
}
