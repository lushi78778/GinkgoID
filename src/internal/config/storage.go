package config

// 定义 2.0 存储选择与站点核心配置。
// 部署时显式选择 sqlite 或 mysql，两种引擎互斥；MySQL 凭据从受限权限的只读文件读取，
// 错误信息只描述问题位置，不回显 DSN、密码或证书内容。

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/model"
)

// 存储驱动取值。只接受这两个明确值，缺省不猜测。
const (
	StorageDriverSQLite = "sqlite"
	StorageDriverMySQL  = "mysql"
)

// 单个 MySQL DSN 文件与证书文件的大小上限，避免误读大文件。
const (
	maxDSNFileBytes = 4 << 10
	maxCAFileBytes  = 1 << 20
)

// StorageConfig 保存已校验的存储选择。MySQL 字段只记录文件路径，不保存凭据内容。
type StorageConfig struct {
	Driver         string
	SQLitePath     string
	MySQLDSNFile   string
	MySQLTLSCAFile string
}

// CoreConfig 保存不依赖签名密钥和邮件配置的站点核心参数，供 init、migrate 与 doctor 使用。
type CoreConfig struct {
	Issuer  string
	Storage StorageConfig
}

// LoadCore 加载站点 issuer 与存储选择。两条路径都必须在监听或写入前明确配置。
func LoadCore(lookup func(string) (string, bool)) (CoreConfig, error) {
	get := func(key string) string {
		if v, ok := lookup(key); ok {
			return strings.TrimSpace(v)
		}
		return ""
	}
	issuer := get("GINKGOID_ISSUER")
	if err := ValidateIssuer(issuer); err != nil {
		return CoreConfig{}, fmt.Errorf("GINKGOID_ISSUER: %w", err)
	}
	storage, err := LoadStorage(get)
	if err != nil {
		return CoreConfig{}, err
	}
	return CoreConfig{Issuer: issuer, Storage: storage}, nil
}

// LoadStorage 解析并校验存储驱动与互斥参数。
func LoadStorage(get func(string) string) (StorageConfig, error) {
	driver := get("GINKGOID_DB_DRIVER")
	sqlitePath := get("GINKGOID_SQLITE_PATH")
	dsnFile := get("GINKGOID_MYSQL_DSN_FILE")
	caFile := get("GINKGOID_MYSQL_TLS_CA_FILE")

	switch driver {
	case "":
		return StorageConfig{}, errors.New("GINKGOID_DB_DRIVER 为必填项，可选值为 sqlite 或 mysql")
	case StorageDriverSQLite:
		if dsnFile != "" || caFile != "" {
			return StorageConfig{}, errors.New("选择 sqlite 时不能同时配置 MySQL 连接参数")
		}
		if sqlitePath == "" {
			return StorageConfig{}, errors.New("GINKGOID_SQLITE_PATH 为必填项")
		}
		if !filepath.IsAbs(sqlitePath) {
			return StorageConfig{}, errors.New("GINKGOID_SQLITE_PATH 必须为绝对路径")
		}
		if strings.ContainsRune(sqlitePath, 0) {
			return StorageConfig{}, errors.New("GINKGOID_SQLITE_PATH 包含非法字符")
		}
		return StorageConfig{Driver: StorageDriverSQLite, SQLitePath: sqlitePath}, nil
	case StorageDriverMySQL:
		if sqlitePath != "" {
			return StorageConfig{}, errors.New("选择 mysql 时不能同时配置 GINKGOID_SQLITE_PATH")
		}
		if dsnFile == "" {
			return StorageConfig{}, errors.New("GINKGOID_MYSQL_DSN_FILE 为必填项")
		}
		if !filepath.IsAbs(dsnFile) {
			return StorageConfig{}, errors.New("GINKGOID_MYSQL_DSN_FILE 必须为绝对路径")
		}
		if _, err := readDSNFile(dsnFile); err != nil {
			return StorageConfig{}, fmt.Errorf("GINKGOID_MYSQL_DSN_FILE: %w", err)
		}
		if caFile != "" {
			if !filepath.IsAbs(caFile) {
				return StorageConfig{}, errors.New("GINKGOID_MYSQL_TLS_CA_FILE 必须为绝对路径")
			}
			if _, err := readCAFile(caFile); err != nil {
				return StorageConfig{}, fmt.Errorf("GINKGOID_MYSQL_TLS_CA_FILE: %w", err)
			}
		}
		return StorageConfig{Driver: StorageDriverMySQL, MySQLDSNFile: dsnFile, MySQLTLSCAFile: caFile}, nil
	default:
		return StorageConfig{}, fmt.Errorf("GINKGOID_DB_DRIVER 不支持取值 %q，仅允许 sqlite 或 mysql", driver)
	}
}

// readDSNFile 读取单行 MySQL DSN。文件必须只允许属主读写，或受控运行组只读，且不得含换行。
func readDSNFile(path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", errors.New("凭据文件不可读")
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("凭据路径必须是普通文件")
	}
	if info.Mode().Perm()&0o037 != 0 {
		return "", errors.New("凭据文件不得允许其他用户访问，组权限最多只读")
	}
	data, err := readLimited(path, maxDSNFileBytes)
	if err != nil {
		return "", errors.New("凭据文件不可读")
	}
	dsn := strings.TrimRight(string(data), "\r\n")
	if dsn == "" {
		return "", errors.New("凭据文件为空")
	}
	if strings.ContainsAny(dsn, "\r\n") {
		return "", errors.New("凭据文件必须只包含一行 DSN")
	}
	return dsn, nil
}

// readCAFile 读取 CA 证书文件。证书属于公开材料，只要求为可读普通文件。
func readCAFile(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, errors.New("证书文件不可读")
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("证书路径必须是普通文件")
	}
	data, err := readLimited(path, maxCAFileBytes)
	if err != nil || len(bytes.TrimSpace(data)) == 0 {
		return nil, errors.New("证书文件不可读或为空")
	}
	return data, nil
}

func readLimited(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, errors.New("文件过大或读取失败")
	}
	return data, nil
}

// String 隐藏存储配置的原始路径之外的信息；路径本身也可能包含站点信息，统一脱敏。
func (StorageConfig) String() string { return "<redacted>" }

// GoString 同样保护 %#v 调试输出。
func (v StorageConfig) GoString() string { return v.String() }

// Summary 返回可写入诊断输出的脱敏描述，只说明驱动与已配置项，不回显路径或凭据。
func (v StorageConfig) Summary() string {
	switch v.Driver {
	case StorageDriverSQLite:
		return "sqlite（本地持久卷）"
	case StorageDriverMySQL:
		if v.MySQLTLSCAFile != "" {
			return "mysql（独立 CA 文件）"
		}
		return "mysql（系统根证书）"
	default:
		return "未配置"
	}
}

// CoreBrowserConfig 供 2.0 Web 入口复用可信代理解析和由文档生成的协议版本。
func CoreBrowserConfig(lookup func(string) (string, bool)) (Config, error) {
	raw, _ := lookup("GINKGOID_TRUSTED_PROXY_CIDRS")
	proxies, err := parseCIDRList(raw)
	if err != nil {
		return Config{}, err
	}
	v, ok := lookup("GINKGOID_ALLOW_REGISTRATION")
	if !ok {
		v = "false"
	}
	allow, err := parseStrictBool(v)
	if err != nil {
		return Config{}, err
	}
	clients, err := externalClients(lookup)
	if err != nil {
		return Config{}, err
	}
	portal := false
	if raw, ok := lookup("GINKGOID_CORE_PORTAL"); ok {
		portal, err = parseStrictBool(raw)
		if err != nil {
			return Config{}, err
		}
	}
	get := func(key string) string { v, _ := lookup(key); return strings.TrimSpace(v) }
	authRevision := int64(1)
	if raw, present := lookup("GINKGOID_OIDC_AUTHORIZATION_REVISION"); present {
		authRevision, err = strconv.ParseInt(strings.TrimSpace(raw), 10, 31)
		if err != nil || authRevision < 1 {
			return Config{}, errors.New("GINKGOID_OIDC_AUTHORIZATION_REVISION 必须是正整数")
		}
	}
	demo := get("GINKGOID_DEMO_URL")
	if demo != "" {
		if err := ValidateIssuer(strings.TrimSuffix(demo, "/")); err != nil {
			return Config{}, fmt.Errorf("GINKGOID_DEMO_URL: %w", err)
		}
	}
	contact := get("GINKGOID_PRIVACY_CONTACT_EMAIL")
	if contact != "" {
		email, _, err := model.NormalizeEmail(contact)
		if err != nil {
			return Config{}, errors.New("GINKGOID_PRIVACY_CONTACT_EMAIL 不是有效邮箱")
		}
		contact = email
	}
	effective := get("GINKGOID_LEGAL_EFFECTIVE_DATE")
	if effective != "" {
		if _, err := time.Parse(time.DateOnly, effective); err != nil {
			return Config{}, errors.New("GINKGOID_LEGAL_EFFECTIVE_DATE 必须使用 YYYY-MM-DD")
		}
	}
	return Config{
		PortalEnabled: portal, External: clients, AllowRegistration: allow, TrustedProxyCIDRs: proxies, DemoURL: demo,
		ICPRecordNumber: get("GINKGOID_ICP_RECORD_NUMBER"), PSBRecordNumber: get("GINKGOID_PSB_RECORD_NUMBER"),
		TermsVersion: termsRevision, PrivacyPolicyVersion: privacyRevision, OIDCAuthRevision: authRevision, LegalEffectiveDate: effective,
		PrivacyController: get("GINKGOID_PRIVACY_CONTROLLER_NAME"), PrivacyContactEmail: contact,
		PrivacyStorage: get("GINKGOID_PRIVACY_STORAGE"), PrivacyMailDelivery: get("GINKGOID_PRIVACY_MAIL_DELIVERY"),
		PrivacyDistribution: get("GINKGOID_PRIVACY_DISTRIBUTION"),
	}, nil
}
