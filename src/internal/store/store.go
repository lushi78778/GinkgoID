package store

// 建立 SQLite 连接并提供初始化、事务和过期数据清理等共用能力。
// 传给事务回调的 Store 绑定同一事务。在回调内用它读写，可以把检查与写入放在同一一致性边界。

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"strings"

	"github.com/lushi78778/GinkgoID/src/internal/model"
	_ "modernc.org/sqlite" // 注册纯 Go SQLite 驱动。
)

//go:embed schema.sql
var initialSchema string

// ErrNotFound 表示按主键或唯一条件查询单行记录时未命中。
var ErrNotFound = errors.New("记录不存在")

// ErrConflict 表示写入触发 SQLite 唯一键或主键冲突。
var ErrConflict = errors.New("记录唯一约束冲突")

type sqlExecutor interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// Store 持有 SQLite 连接池或当前事务视图，对外提供带谓词的原子数据操作。
type Store struct {
	db   *sql.DB
	tx   *sql.Tx
	exec sqlExecutor
}

// Open 建立 SQLite 连接池、验证 WAL 与连接 PRAGMA 并返回根 Store；失败时关闭已打开连接。
func Open(ctx context.Context, path string) (*Store, error) {
	if path == "" || !filepath.IsAbs(path) {
		return nil, errors.New("数据库路径必须为非空绝对路径")
	}
	u := url.URL{Scheme: "file", Path: path}
	dsn := u.String() + "?_txlock=immediate&_pragma=foreign_keys(ON)&_pragma=busy_timeout(5000)&_pragma=synchronous(FULL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("打开 SQLite 连接: %w", err)
	}
	db.SetMaxOpenConns(4)
	db.SetMaxIdleConns(4)
	if err := verifyPragmas(ctx, db); err != nil {
		_ = db.Close()
		return nil, err
	}
	return &Store{db: db, exec: db}, nil
}

func verifyPragmas(ctx context.Context, db *sql.DB) error {
	var mode string
	if err := db.QueryRowContext(ctx, `PRAGMA journal_mode = WAL`).Scan(&mode); err != nil {
		return fmt.Errorf("切换 WAL 模式: %w", err)
	}
	if !strings.EqualFold(mode, "wal") {
		return fmt.Errorf("SQLite 未进入 WAL 模式，实际为 %q", mode)
	}
	var fk, busy, syncMode int
	if err := db.QueryRowContext(ctx, `PRAGMA foreign_keys`).Scan(&fk); err != nil || fk != 1 {
		return fmt.Errorf("foreign_keys PRAGMA 校验失败: val=%d err=%v", fk, err)
	}
	if err := db.QueryRowContext(ctx, `PRAGMA busy_timeout`).Scan(&busy); err != nil || busy < 5000 {
		return fmt.Errorf("busy_timeout PRAGMA 校验失败: val=%d err=%v", busy, err)
	}
	if err := db.QueryRowContext(ctx, `PRAGMA synchronous`).Scan(&syncMode); err != nil || syncMode != 2 {
		return fmt.Errorf("synchronous PRAGMA 校验失败: val=%d err=%v", syncMode, err)
	}
	return nil
}

// Close 关闭底层 SQLite 连接池，应在 HTTP 服务和清理任务停止后调用。
func (s *Store) Close(ctx context.Context) error {
	if s.db == nil {
		return nil
	}
	if err := ctx.Err(); err != nil {
		_ = s.db.Close()
		return err
	}
	return s.db.Close()
}

// Ping 执行轻量只读探活，供 /readyz 健康检查使用。
func (s *Store) Ping(ctx context.Context) error {
	if s.db == nil {
		return errors.New("store is not initialized")
	}
	return s.db.PingContext(ctx)
}

// SQLiteVersion 返回运行时 SQLite 内核版本字符串，供启动及发布验收核对，见技术文档 §14.2。
func (s *Store) SQLiteVersion(ctx context.Context) (string, error) {
	var ver string
	if err := s.exec.QueryRowContext(ctx, `SELECT sqlite_version()`).Scan(&ver); err != nil {
		return "", fmt.Errorf("查询 SQLite 版本: %w", err)
	}
	return ver, nil
}

// CheckIntegrity 在恢复期间检查数据库完整性和外键。
func (s *Store) CheckIntegrity(ctx context.Context) error {
	var result string
	if err := s.exec.QueryRowContext(ctx, "PRAGMA integrity_check").Scan(&result); err != nil {
		return fmt.Errorf("检查 SQLite 完整性: %w", err)
	}
	if result != "ok" {
		return errors.New("SQLite 完整性检查失败")
	}
	rows, err := s.exec.QueryContext(ctx, "PRAGMA foreign_key_check")
	if err != nil {
		return fmt.Errorf("检查 SQLite 外键: %w", err)
	}
	defer rows.Close()
	if rows.Next() {
		return errors.New("SQLite 存在不一致的外键")
	}
	return rows.Err()
}

// WithTx 在立即写入事务（BEGIN IMMEDIATE）内执行 fn，回调返回 nil 时提交，其他情况确保回滚。
func (s *Store) WithTx(ctx context.Context, fn func(*Store) error) error {
	if s.tx != nil {
		return errors.New("禁止嵌套调用 WithTx")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("开启写事务: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()
	txStore := &Store{db: s.db, tx: tx, exec: tx}
	// 回调只用 txStore 读写。根 Store 可能使用另一条连接，无法看到本事务内尚未提交的数据。
	if err := fn(txStore); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("提交写事务: %w", err)
	}
	committed = true
	return nil
}

// WithReadTx 在只读快照事务内执行 fn，WAL 模式下不获取全局写锁。
func (s *Store) WithReadTx(ctx context.Context, fn func(*Store) error) error {
	if s.tx != nil {
		return errors.New("禁止嵌套调用 WithReadTx")
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return fmt.Errorf("开启只读事务: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()
	txStore := &Store{db: s.db, tx: tx, exec: tx}
	return fn(txStore)
}

// Initialize 在空库内一次性创建当前结构。已有数据库只做检查，保留业务记录。
func (s *Store) Initialize(ctx context.Context) error {
	return s.WithTx(ctx, func(tx *Store) error {
		var hasObjects bool
		const existing = `SELECT EXISTS (SELECT 1 FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*')`
		if err := tx.exec.QueryRowContext(ctx, existing).Scan(&hasObjects); err != nil {
			return fmt.Errorf("检查数据库是否为空: %w", err)
		}
		if !hasObjects {
			if _, err := tx.exec.ExecContext(ctx, initialSchema); err != nil {
				return fmt.Errorf("初始化数据库: %w", err)
			}
			return nil
		}

		// 识别当前版本的完整业务表，禁止在旧的局部结构或其他应用的数据库上补表。
		const missingTable = `WITH required(name) AS (VALUES
			('users'), ('reserved_usernames'), ('account_subject_sequence'), ('user_login_activity'),
			('clients'), ('client_email_policies'), ('client_applications'), ('developer_profiles'),
			('browsers'), ('sessions'), ('user_emails'), ('email_challenges'),
			('login_totp'), ('login_passkeys'), ('login_recovery_codes'), ('login_challenges'),
			('privacy_policy_state'), ('authorization_requests'), ('consents'), ('consent_events'),
			('authorization_codes'), ('access_tokens'), ('refresh_tokens'), ('rate_limits'), ('restore_review')
		)
		SELECT name FROM required
		EXCEPT SELECT name FROM pragma_table_list WHERE schema = 'main' AND type = 'table' AND strict = 1
		LIMIT 1`
		var missing string
		err := tx.exec.QueryRowContext(ctx, missingTable).Scan(&missing)
		if err == nil {
			return fmt.Errorf("现有 SQLite 数据库缺少当前 GinkgoID 业务表 %s", missing)
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("检查数据库业务表: %w", err)
		}
		if _, err := tx.LastSubjectNumber(ctx); err != nil {
			return fmt.Errorf("检查现有数据库主体发号状态: %w", err)
		}
		return nil
	})
}

// PolicyVersion 读取上一次生效的 OP 隐私规则版本，首次启动尚未初始化时返回 ErrNotFound。
func (s *Store) PolicyVersion(ctx context.Context) (string, error) {
	var ver string
	err := s.exec.QueryRowContext(ctx, `SELECT policy_version FROM privacy_policy_state WHERE id = 1`).Scan(&ver)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", fmt.Errorf("读取隐私规则版本: %w", err)
	}
	return ver, nil
}

// SetPolicyVersion 写入或更新当前生效的 OP 隐私规则版本。
func (s *Store) SetPolicyVersion(ctx context.Context, version string) error {
	const q = `INSERT INTO privacy_policy_state(id, policy_version) VALUES (1, :policy_version)
		ON CONFLICT(id) DO UPDATE SET policy_version = excluded.policy_version`
	res, err := s.exec.ExecContext(ctx, q, sql.Named("policy_version", version))
	if err != nil {
		return fmt.Errorf("更新隐私规则版本: %w", err)
	}
	_, err = expectSingleRow(res)
	return err
}

// Cleanup 按外键依赖顺序分表以独立短写事务清理达到截止时间的历史记录，避免长时间持锁触发 SQLITE_BUSY，见技术文档 §8。
func (s *Store) Cleanup(ctx context.Context, limits model.CleanupLimits) error {
	stmts := []struct {
		query string
		arg   sql.NamedArg
	}{
		{`DELETE FROM authorization_requests WHERE expires_at <= :now`, sql.Named("now", limits.Now)},
		{`DELETE FROM email_challenges WHERE expires_at <= :now`, sql.Named("now", limits.Now)},
		{`DELETE FROM login_challenges WHERE expires_at <= :now`, sql.Named("now", limits.Now)},
		{`DELETE FROM access_tokens WHERE expires_at <= :now`, sql.Named("now", limits.Now)},
		{`DELETE FROM refresh_tokens WHERE grant_expires_at <= :refresh_before`, sql.Named("refresh_before", limits.RefreshBefore)},
		{`DELETE FROM authorization_codes
			WHERE expires_at <= :code_before
			  AND NOT EXISTS (SELECT 1 FROM access_tokens a WHERE a.code_id = authorization_codes.id)
			  AND NOT EXISTS (SELECT 1 FROM refresh_tokens r WHERE r.code_id = authorization_codes.id)`,
			sql.Named("code_before", limits.CodeBefore)},
		{`DELETE FROM sessions
			WHERE (expires_at <= :now OR revoked_at IS NOT NULL)
			  AND NOT EXISTS (SELECT 1 FROM authorization_codes c WHERE c.session_id = sessions.id)
			  AND NOT EXISTS (SELECT 1 FROM authorization_requests r WHERE r.reauth_session_id = sessions.id)`,
			sql.Named("now", limits.Now)},
		{`DELETE FROM browsers
			WHERE expires_at <= :now
			  AND NOT EXISTS (SELECT 1 FROM sessions s WHERE s.browser_id = browsers.id)
			  AND NOT EXISTS (SELECT 1 FROM authorization_requests r WHERE r.browser_id = browsers.id)`,
			sql.Named("now", limits.Now)},
		{`DELETE FROM rate_limits WHERE window_end <= :rate_before`, sql.Named("rate_before", limits.RateBefore)},
		{`DELETE FROM reserved_usernames WHERE reserved_until <= :now`, sql.Named("now", limits.Now)},
		{`DELETE FROM consent_events WHERE retain_until <= :now`, sql.Named("now", limits.Now)},
	}
	for _, st := range stmts {
		if err := s.WithTx(ctx, func(tx *Store) error {
			if _, err := tx.exec.ExecContext(ctx, st.query, st.arg); err != nil {
				return fmt.Errorf("清理过期数据: %w", err)
			}
			return nil
		}); err != nil {
			return err
		}
	}
	return nil
}

// RequireRestoreReview 为本次备份恢复清除旧验收结论并登记待验收状态。
func (s *Store) RequireRestoreReview(ctx context.Context, now int64) error {
	_, err := s.exec.ExecContext(ctx, `INSERT INTO restore_review(id, restored_at) VALUES (1, ?)
		ON CONFLICT(id) DO UPDATE SET restored_at = excluded.restored_at, reviewed_at = NULL, review_id = NULL`, now)
	return err
}

// RestoreReviewPending 返回当前数据库是否仍待完成恢复验收。
func (s *Store) RestoreReviewPending(ctx context.Context) (bool, error) {
	var pending bool
	err := s.exec.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM restore_review WHERE reviewed_at IS NULL)`).Scan(&pending)
	return pending, err
}

// ConfirmRestoreReview 记录运维人员已完成验收的记录编号，同编号重试保留首次确认时间。
func (s *Store) ConfirmRestoreReview(ctx context.Context, reviewID string, now int64) (int64, error) {
	res, err := s.exec.ExecContext(ctx, `UPDATE restore_review SET reviewed_at = COALESCE(reviewed_at, ?), review_id = ?
		WHERE id = 1 AND (reviewed_at IS NULL OR review_id = ?)`, now, reviewID, reviewID)
	if err != nil {
		return 0, err
	}
	return singleRowConditional(res)
}

// InvalidateAllCredentials 执行备份恢复后的全量凭据失效处置，见技术文档 §14.3。
func (s *Store) InvalidateAllCredentials(ctx context.Context, now int64) error {
	stmts := []struct {
		query string
		args  []any
	}{
		{`UPDATE sessions SET revoked_at = :now WHERE revoked_at IS NULL`, []any{sql.Named("now", now)}},
		{`UPDATE browsers SET generation = generation + 1`, nil},
		{`UPDATE access_tokens SET revoked_at = :now WHERE revoked_at IS NULL`, []any{sql.Named("now", now)}},
		{`UPDATE refresh_tokens SET revoked_at = :now WHERE revoked_at IS NULL`, []any{sql.Named("now", now)}},
		{`UPDATE authorization_codes SET invalidated_at = :now WHERE used_at IS NULL AND invalidated_at IS NULL`, []any{sql.Named("now", now)}},
		{`DELETE FROM authorization_requests`, nil},
		{`DELETE FROM email_challenges`, nil},
		{`DELETE FROM login_challenges`, nil},
		{`DELETE FROM consents`, nil},
	}
	for _, st := range stmts {
		if _, err := s.exec.ExecContext(ctx, st.query, st.args...); err != nil {
			return fmt.Errorf("执行全量凭据失效: %w", err)
		}
	}
	return nil
}

func isUniqueConstraintErr(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "UNIQUE constraint failed") || strings.Contains(msg, "PRIMARY KEY constraint failed")
}

func expectSingleRow(res sql.Result) (int64, error) {
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("读取受影响行数: %w", err)
	}
	if n != 1 {
		return n, fmt.Errorf("期望影响 1 行，实际影响 %d 行", n)
	}
	return n, nil
}

func singleRowConditional(res sql.Result) (int64, error) {
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("读取受影响行数: %w", err)
	}
	if n > 1 {
		return n, fmt.Errorf("条件写期望最多影响 1 行，实际影响 %d 行", n)
	}
	return n, nil
}

func boolToInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

func nullableInt64(p *int64) any {
	if p == nil {
		return nil
	}
	return *p
}

func nullableString(p *string) any {
	if p == nil {
		return nil
	}
	return *p
}

func nullableBytes(b []byte) any {
	if len(b) == 0 {
		return nil
	}
	return b
}

func scanOptionalInt64(n sql.NullInt64) *int64 {
	if !n.Valid {
		return nil
	}
	v := n.Int64
	return &v
}
