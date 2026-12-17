package storage

// MySQL 8 引擎实现：有界连接池、强制证书校验、每连接一致的 UTC 与严格 SQL 模式。
// 版本下限 8.0.16 是 CHECK 约束开始实际执行的技术下界；仅接受 8.0.x 与 8.4 LTS。

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
)

const (
	mysqlPoolMaxOpen = 8
	mysqlPoolMaxIdle = 4
	mysqlStrictMode  = "'STRICT_ALL_TABLES,ONLY_FULL_GROUP_BY,NO_ZERO_IN_DATE,NO_ZERO_DATE,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION'"
)

var mysqlVersionPattern = regexp.MustCompile(`^(\d+)\.(\d+)\.(\d+)`)

func openMySQL(ctx context.Context, rawDSN string, ca []byte, readOnly bool) (*Store, error) {
	cfg, err := mysql.ParseDSN(rawDSN)
	if err != nil {
		return nil, errors.New("MySQL DSN 格式无效")
	}
	if cfg.DBName == "" {
		return nil, errors.New("MySQL DSN 必须包含数据库名")
	}
	if cfg.Net == "" {
		cfg.Net = "tcp"
	}
	if cfg.Net != "tcp" {
		return nil, errors.New("MySQL 仅支持 tcp 连接")
	}
	if cfg.MultiStatements {
		return nil, errors.New("MySQL DSN 禁止启用 multiStatements")
	}
	if cfg.InterpolateParams {
		return nil, errors.New("MySQL DSN 禁止启用 interpolateParams")
	}
	if cfg.ClientFoundRows {
		return nil, errors.New("MySQL DSN 禁止启用 clientFoundRows，行数契约依赖实际变更行")
	}
	if cfg.AllowCleartextPasswords {
		return nil, errors.New("MySQL DSN 禁止启用明文口令")
	}
	if cfg.AllowAllFiles {
		return nil, errors.New("MySQL DSN 禁止启用 allowAllFiles")
	}
	if cfg.AllowFallbackToPlaintext {
		return nil, errors.New("MySQL DSN 禁止回退明文连接")
	}
	if cfg.ParseTime {
		return nil, errors.New("MySQL DSN 必须关闭 parseTime，时间以 Unix 秒保存")
	}
	if cfg.TLSConfig == "false" || cfg.TLSConfig == "skip-verify" || cfg.TLSConfig == "preferred" {
		return nil, errors.New("MySQL 连接必须校验证书链与主机名，禁止 false、skip-verify 或 preferred")
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 5 * time.Second
	}
	if cfg.ReadTimeout == 0 {
		cfg.ReadTimeout = 10 * time.Second
	}
	if cfg.WriteTimeout == 0 {
		cfg.WriteTimeout = 10 * time.Second
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if len(ca) > 0 {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(ca) {
			return nil, errors.New("MySQL CA 文件不是有效的 PEM 证书")
		}
		tlsCfg.RootCAs = pool
	}
	host, _, splitErr := net.SplitHostPort(cfg.Addr)
	if splitErr != nil {
		host = cfg.Addr
	}
	tlsCfg.ServerName = host
	cfg.TLS = tlsCfg
	cfg.Loc = time.UTC
	if cfg.Params == nil {
		cfg.Params = map[string]string{}
	}
	// 驱动在每个新连接建立时统一执行这些会话变量，不依赖某一条随机连接的一次 SET。
	if readOnly {
		cfg.Params["transaction_read_only"] = "ON"
	}
	cfg.Params["time_zone"] = "'+00:00'"
	cfg.Params["sql_mode"] = mysqlStrictMode

	connector, err := mysql.NewConnector(cfg)
	if err != nil {
		return nil, errors.New("MySQL 连接配置无效")
	}
	db := sql.OpenDB(connector)
	db.SetMaxOpenConns(mysqlPoolMaxOpen)
	db.SetMaxIdleConns(mysqlPoolMaxIdle)
	db.SetConnMaxLifetime(30 * time.Minute)
	db.SetConnMaxIdleTime(5 * time.Minute)
	if err := verifyMySQL(ctx, db); err != nil {
		_ = db.Close()
		return nil, err
	}
	return &Store{db: db, readers: db, exec: db, driver: DriverMySQL, mysqlDBName: cfg.DBName}, nil
}

func verifyMySQL(ctx context.Context, db *sql.DB) error {
	var version, zone, sqlMode, charset string
	if err := db.QueryRowContext(ctx, "SELECT VERSION(), @@session.time_zone, @@session.sql_mode, @@character_set_database").Scan(&version, &zone, &sqlMode, &charset); err != nil {
		return fmt.Errorf("连接 MySQL 失败: %w", err)
	}
	if err := checkMySQLVersion(version); err != nil {
		return err
	}
	if zone != "+00:00" && !strings.EqualFold(zone, "UTC") {
		return fmt.Errorf("MySQL 会话时区必须为 UTC，实际为 %q", zone)
	}
	upper := strings.ToUpper(sqlMode)
	if !strings.Contains(upper, "STRICT_ALL_TABLES") && !strings.Contains(upper, "STRICT_TRANS_TABLES") {
		return fmt.Errorf("MySQL 会话未启用严格 SQL 模式，实际为 %q", sqlMode)
	}
	if !strings.EqualFold(charset, "utf8mb4") {
		return fmt.Errorf("MySQL 默认数据库字符集必须为 utf8mb4，实际为 %q", charset)
	}
	return nil
}

// checkMySQLVersion 只接受 8.0.16 及以上 8.0 系列与 8.4 LTS；其他版本明确拒绝而非尽力兼容。
func checkMySQLVersion(raw string) error {
	m := mysqlVersionPattern.FindStringSubmatch(raw)
	if m == nil {
		return fmt.Errorf("无法识别 MySQL 版本 %q", raw)
	}
	major, _ := strconv.Atoi(m[1])
	minor, _ := strconv.Atoi(m[2])
	patch, _ := strconv.Atoi(m[3])
	if major != 8 || (minor == 0 && patch < 16) || (minor != 0 && minor != 4) {
		return fmt.Errorf("MySQL 版本 %d.%d.%d 不在支持范围（8.0.16 及以上 8.0 系列或 8.4 LTS）", major, minor, patch)
	}
	return nil
}

// mysqlVersion 返回服务器版本字符串，供诊断输出记录。
func mysqlVersion(ctx context.Context, st *Store) (string, error) {
	var version string
	if err := st.read().QueryRowContext(ctx, "SELECT VERSION()").Scan(&version); err != nil {
		return "", fmt.Errorf("查询 MySQL 版本: %w", err)
	}
	return version, nil
}
