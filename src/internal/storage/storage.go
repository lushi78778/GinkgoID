package storage

// 提供 2.0 的引擎无关存储入口：按部署选择打开 SQLite 或 MySQL 8.4，统一只读快照、写事务与错误分类。
// 引擎差异封装在本包内；上层只看到 Store、事务回调与哨兵错误，不直接依赖具体驱动。

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/lushi78778/GinkgoID/src/internal/config"
)

// InstanceIssuer 返回初始化时登记的 HTTPS 来源。装配认证服务只接受已校验的实例记录。
func (s *Store) InstanceIssuer(ctx context.Context) (string, error) {
	meta, err := readInstanceMeta(ctx, s)
	if err != nil {
		return "", err
	}
	if err := config.ValidateIssuer(meta.issuer); err != nil {
		return "", err
	}
	return meta.issuer, nil
}

// Driver 表示部署选择的数据库引擎。
type Driver string

// 支持的引擎取值，与配置层保持一致。
const (
	DriverSQLite Driver = Driver(config.StorageDriverSQLite)
	DriverMySQL  Driver = Driver(config.StorageDriverMySQL)
)

// 存储层哨兵错误。调用方用 errors.Is 判断结果，不解析驱动原始文本。
var (
	// ErrNotFound 表示按唯一条件查询单行未命中。
	ErrNotFound = errors.New("记录不存在")
	// ErrConflict 表示写入触发唯一键或主键冲突。
	ErrConflict = errors.New("唯一约束冲突")
	// ErrConstraint 表示写入触发 CHECK 等非唯一约束。
	ErrConstraint = errors.New("数据约束校验失败")
	// ErrDeadlock 表示事务死锁，可整体回滚后重试。
	ErrDeadlock = errors.New("事务死锁")
	// ErrBusy 表示数据库忙或锁等待超时，可整体回滚后重试。
	ErrBusy = errors.New("数据库忙或锁等待超时")
	// ErrCommitUnknown 表示提交过程中连接中断或超时，无法确认事务是否已经生效。
	// 调用方不得盲目重试有外部副作用的操作，应按操作编号从权威库核对。
	ErrCommitUnknown = errors.New("事务提交结果未知")
)

// Options 保存打开存储所需的已解析参数。MySQLDSN 只在本进程内存中使用，不得写入日志。
type Options struct {
	Driver     Driver
	SQLitePath string
	MySQLDSN   string
	MySQLTLSCA []byte
}

// Store 持有连接池或当前事务视图。事务内必须使用传入的回调参数读写，根 Store 可能使用另一条连接。
type Store struct {
	db          *sql.DB
	readers     *sql.DB
	tx          *sql.Tx
	exec        sqlExecutor
	driver      Driver
	readOnly    bool
	sqlitePath  string
	mysqlDBName string
}

type sqlExecutor interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// OptionsFromConfig 读取配置指向的凭据与证书文件。配置层已完成路径与权限预检，这里再次检查防止打开前被替换。
func OptionsFromConfig(cfg config.StorageConfig) (Options, error) {
	switch cfg.Driver {
	case config.StorageDriverSQLite:
		return Options{Driver: DriverSQLite, SQLitePath: cfg.SQLitePath}, nil
	case config.StorageDriverMySQL:
		dsn, err := readRestrictedFile(cfg.MySQLDSNFile, 4<<10, true)
		if err != nil {
			return Options{}, fmt.Errorf("读取 MySQL 凭据文件: %w", err)
		}
		opts := Options{Driver: DriverMySQL, MySQLDSN: strings.TrimRight(string(dsn), "\r\n")}
		if cfg.MySQLTLSCAFile != "" {
			ca, err := readRestrictedFile(cfg.MySQLTLSCAFile, 1<<20, false)
			if err != nil {
				return Options{}, fmt.Errorf("读取 MySQL CA 文件: %w", err)
			}
			opts.MySQLTLSCA = ca
		}
		return opts, nil
	default:
		return Options{}, fmt.Errorf("不支持的存储驱动 %q", cfg.Driver)
	}
}

// Open 打开配置选中的引擎并校验连接级设置。只初始化选中的驱动，失败时关闭已打开资源。
func Open(ctx context.Context, opts Options) (*Store, error) {
	switch opts.Driver {
	case DriverSQLite:
		return openSQLite(ctx, opts.SQLitePath)
	case DriverMySQL:
		return openMySQL(ctx, opts.MySQLDSN, opts.MySQLTLSCA, false)
	default:
		return nil, fmt.Errorf("不支持的存储驱动 %q", opts.Driver)
	}
}

// OpenReadOnly 供 doctor 与 migrate plan 使用：SQLite 以只读模式打开，MySQL 禁止写事务。
func OpenReadOnly(ctx context.Context, opts Options) (*Store, error) {
	switch opts.Driver {
	case DriverSQLite:
		return openSQLiteReadOnly(ctx, opts.SQLitePath)
	case DriverMySQL:
		st, err := openMySQL(ctx, opts.MySQLDSN, opts.MySQLTLSCA, true)
		if err != nil {
			return nil, err
		}
		st.readOnly = true
		return st, nil
	default:
		return nil, fmt.Errorf("不支持的存储驱动 %q", opts.Driver)
	}
}

// Driver 返回当前引擎。
func (s *Store) Driver() Driver { return s.driver }

// InTx 表示当前 Store 是否绑定读或写事务，不能用它判断是否允许写入。
func (s *Store) InTx() bool { return s.tx != nil }

// Exec 在绑定的事务或连接池上执行写语句。多步写入必须由 WithTx 提供的事务 Store 调用。
// 返回错误已映射为 ErrConflict、ErrConstraint 等哨兵错误。
func (s *Store) Exec(ctx context.Context, query string, args ...any) (sql.Result, error) {
	if s.readOnly {
		return nil, errors.New("只读存储禁止写入")
	}
	res, err := s.exec.ExecContext(ctx, query, args...)
	return res, classify(err)
}

// Query 在事务内或只读池上执行查询。调用方负责关闭返回的游标。
func (s *Store) Query(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	rows, err := s.read().QueryContext(ctx, query, args...)
	return rows, classify(err)
}

// QueryRow 执行返回单行的查询。未命中时 Scan 返回 sql.ErrNoRows，其他驱动错误由调用方用 Classify 映射。
func (s *Store) QueryRow(ctx context.Context, query string, args ...any) *sql.Row {
	return s.read().QueryRowContext(ctx, query, args...)
}

// read 事务内沿用事务句柄；事务外 SQLite 走独立只读池，MySQL 走同一有界主池。
func (s *Store) read() sqlExecutor {
	if s.tx != nil {
		return s.exec
	}
	if s.driver == DriverSQLite && s.readers != nil {
		return s.readers
	}
	return s.exec
}

// Ping 执行轻量只读探活。
func (s *Store) Ping(ctx context.Context) error {
	if s.readers != nil && s.tx == nil {
		return s.readers.PingContext(ctx)
	}
	if s.tx != nil {
		var n int
		return s.tx.QueryRowContext(ctx, "SELECT 1").Scan(&n)
	}
	if s.db == nil {
		return errors.New("存储未初始化")
	}
	return s.db.PingContext(ctx)
}

// Close 关闭连接池。存在未结束事务时先回滚。
func (s *Store) Close(ctx context.Context) error {
	if s.tx != nil {
		_ = s.tx.Rollback()
		s.tx = nil
	}
	if s.driver == DriverSQLite && s.readers != nil && s.readers != s.db {
		defer s.readers.Close()
	}
	if s.db == nil {
		return nil
	}
	if err := ctx.Err(); err != nil {
		_ = s.db.Close()
		return err
	}
	return s.db.Close()
}

// 离线存储绑定了 MySQL 命名锁连接。事务也必须沿用该连接，不能从根池另取连接。
func (s *Store) beginTx(ctx context.Context, opts *sql.TxOptions) (*sql.Tx, error) {
	if conn, ok := s.exec.(*sql.Conn); ok {
		return conn.BeginTx(ctx, opts)
	}
	return s.db.BeginTx(ctx, opts)
}

// WithTx 在单个写事务内执行 fn。回调返回错误时回滚，成功时提交；驱动错误在返回前映射为哨兵错误。
// SQLite 使用 BEGIN IMMEDIATE；MySQL 使用 READ COMMITTED，由条件更新与显式锁保证并发语义。
func (s *Store) WithTx(ctx context.Context, fn func(*Store) error) error {
	if s.readOnly {
		return errors.New("只读连接禁止写事务")
	}
	if s.tx != nil {
		return errors.New("禁止嵌套调用 WithTx")
	}
	opts := &sql.TxOptions{}
	if s.driver == DriverMySQL {
		opts.Isolation = sql.LevelReadCommitted
	}
	tx, err := s.beginTx(ctx, opts)
	if err != nil {
		return classify(err)
	}
	finished := false
	defer func() {
		if !finished {
			_ = tx.Rollback()
		}
	}()
	txStore := &Store{db: s.db, readers: s.readers, tx: tx, exec: tx, driver: s.driver}
	if err := fn(txStore); err != nil {
		return classify(err)
	}
	if err := tx.Commit(); err != nil {
		return classifyCommit(err)
	}
	finished = true
	return nil
}

// RetryTx 对可安全整体重试的写事务做有限重试。仅 MySQL 死锁与锁等待超时重试，最多额外两次并短退避。
// SQLite 已在驱动层等待 busy_timeout，不叠加应用重试，避免超出请求期限。
func (s *Store) RetryTx(ctx context.Context, fn func(*Store) error) error {
	var err error
	for attempt := 0; attempt < 3; attempt++ {
		err = s.WithTx(ctx, fn)
		if err == nil || s.driver != DriverMySQL || !IsRetryable(err) {
			return err
		}
		if attempt == 2 {
			break
		}
		timer := time.NewTimer(time.Duration(25*(attempt+1)) * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return errors.Join(err, ctx.Err())
		case <-timer.C:
		}
	}
	return err
}

// WithReadTx 在只读快照事务内执行 fn。SQLite 使用独立只读池，MySQL 使用 REPEATABLE READ 一致性快照。
func (s *Store) WithReadTx(ctx context.Context, fn func(*Store) error) error {
	if s.tx != nil {
		return errors.New("禁止嵌套调用 WithReadTx")
	}
	var tx *sql.Tx
	var err error
	if s.driver == DriverSQLite {
		tx, err = s.readers.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	} else {
		tx, err = s.beginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	}
	if err != nil {
		return classify(err)
	}
	defer func() { _ = tx.Rollback() }()
	txStore := &Store{db: s.db, readers: s.readers, tx: tx, exec: tx, driver: s.driver, readOnly: true}
	return classify(fn(txStore))
}

// IsRetryable 判断错误是否来自可整体重试的事务竞争。
func IsRetryable(err error) bool {
	return errors.Is(err, ErrDeadlock) || errors.Is(err, ErrBusy)
}

// IsCommitUnknown 判断错误是否表示提交结果无法确认。此类结果不得直接重试签发或删除类操作。
func IsCommitUnknown(err error) bool {
	return errors.Is(err, ErrCommitUnknown)
}

// Classify 把驱动错误映射为哨兵错误；业务错误原样返回。
func Classify(err error) error { return classify(err) }

// IsNoRows 判断单行查询是否未命中。领域包通过它判断空结果，不直接依赖 database/sql。
func IsNoRows(err error) bool { return errors.Is(err, sql.ErrNoRows) }

// classifyCommit 区分“已确认回滚的提交失败”与“提交结果未知”。
// 死锁与锁等待超时在提交前已由引擎拒绝，属于确定回滚；连接中断、超时或取消无法确认服务端是否已提交。
func classifyCommit(err error) error {
	if err == nil {
		return nil
	}
	classified := classify(err)
	if errors.Is(classified, ErrDeadlock) || errors.Is(classified, ErrBusy) {
		return classified
	}
	if isUnknownCommitCause(err) {
		return errors.Join(ErrCommitUnknown, classified)
	}
	return classified
}

func isUnknownCommitCause(err error) bool {
	if errors.Is(err, driver.ErrBadConn) || errors.Is(err, mysql.ErrInvalidConn) ||
		errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) ||
		errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		return true
	}
	msg := strings.ToLower(err.Error())
	for _, marker := range []string{"connection reset", "broken pipe", "invalid connection", "lost connection", "server has gone away", "bad connection", "connection refused"} {
		if strings.Contains(msg, marker) {
			return true
		}
	}
	return false
}

// classify 只映射数据库驱动错误；业务哨兵错误与其他错误原样返回。
func classify(err error) error {
	if err == nil {
		return nil
	}
	var mysqlErr *mysql.MySQLError
	if errors.As(err, &mysqlErr) {
		switch mysqlErr.Number {
		case 1062:
			return errors.Join(ErrConflict, err)
		case 3819:
			return errors.Join(ErrConstraint, err)
		case 1213:
			return errors.Join(ErrDeadlock, err)
		case 1205:
			return errors.Join(ErrBusy, err)
		}
		return err
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "UNIQUE constraint failed"), strings.Contains(msg, "PRIMARY KEY constraint failed"):
		return errors.Join(ErrConflict, err)
	case strings.Contains(msg, "CHECK constraint failed"):
		return errors.Join(ErrConstraint, err)
	case strings.Contains(msg, "database is locked"), strings.Contains(msg, "database table is locked"), strings.Contains(msg, "SQLITE_BUSY"):
		return errors.Join(ErrBusy, err)
	}
	return err
}
