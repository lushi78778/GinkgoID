package storage

// 实现双引擎迁移器：成对迁移脚本、校验和、基线安装、维护互斥与结构校验。
// 新库只通过 Init 建立基线；已有库只通过 Apply 逐步升级。已发布迁移脚本不可修改，校验和不一致即拒绝启动。

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/lushi78778/GinkgoID/src/migrations"
)

// Migration 表示一个已加载的迁移脚本。
type Migration struct {
	Version  int
	Name     string
	SQL      string
	Checksum string
}

var migrationHeader = regexp.MustCompile(`^-- migration ([0-9]{4})_([a-z0-9_]+) [|] .+$`)

func loadMigrations(driver Driver) ([]Migration, error) {
	raw, err := migrations.FS.ReadFile(string(driver) + ".sql")
	if err != nil {
		return nil, fmt.Errorf("读取 %s 迁移脚本: %w", driver, err)
	}
	return parseMigrations(string(raw))
}

// 仅标题与文件头不参与校验。按字节偏移截取正文，保留旧脚本的注释、空白与末尾换行。
func parseMigrations(script string) ([]Migration, error) {
	var out []Migration
	start := 0
	finish := func(end int) error {
		if len(out) == 0 {
			return nil
		}
		m := &out[len(out)-1]
		m.SQL = script[start:end]
		if strings.TrimSpace(m.SQL) == "" {
			return fmt.Errorf("迁移 %04d 缺少正文", m.Version)
		}
		digest := sha256.Sum256([]byte(m.SQL))
		m.Checksum = hex.EncodeToString(digest[:])
		return nil
	}
	offset := 0
	for line := range strings.Lines(script) {
		if strings.HasPrefix(line, "-- migration") {
			if err := finish(offset); err != nil {
				return nil, err
			}
			match := migrationHeader.FindStringSubmatch(strings.TrimSuffix(line, "\n"))
			if match == nil {
				return nil, fmt.Errorf("迁移标题格式错误，预期编号 %04d", len(out)+1)
			}
			version, _ := strconv.Atoi(match[1])
			if version != len(out)+1 {
				return nil, fmt.Errorf("迁移版本不连续，预期 %04d，实际 %04d", len(out)+1, version)
			}
			out = append(out, Migration{Version: version, Name: match[2]})
			start = offset + len(line)
		} else if len(out) == 0 && strings.TrimSpace(line) != "" && !strings.HasPrefix(line, "-- ") {
			return nil, errors.New("迁移标题前只允许注释或空行")
		}
		offset += len(line)
	}
	if len(out) == 0 {
		return nil, errors.New("缺少迁移脚本")
	}
	if err := finish(len(script)); err != nil {
		return nil, err
	}
	return out, nil
}

// MigratePlan 描述当前数据库相对内嵌迁移脚本的差异，供 migrate plan 与 doctor 只读输出。
type MigratePlan struct {
	Driver           Driver
	Initialized      bool
	ForeignTables    []string
	Current          int
	Latest           int
	Pending          []Migration
	ChecksumMismatch []int
	Unknown          []int
	Interrupted      []int
	InstanceID       []byte
	InstanceIssuer   string
}

// Plan 只读检查迁移状态与站点标识，不创建任何表。
func Plan(ctx context.Context, st *Store) (MigratePlan, error) {
	all, err := loadMigrations(st.Driver())
	if err != nil {
		return MigratePlan{}, err
	}
	plan := MigratePlan{Driver: st.Driver(), Latest: all[len(all)-1].Version}
	has, err := st.hasTable(ctx, "schema_migrations")
	if err != nil {
		return MigratePlan{}, err
	}
	if !has {
		tables, err := st.listTables(ctx)
		if err != nil {
			return MigratePlan{}, err
		}
		plan.ForeignTables = tables
		plan.Pending = all
		return plan, nil
	}
	plan.Initialized = true

	rows, err := st.read().QueryContext(ctx,
		`SELECT version, engine, name, checksum, status, finished_at FROM schema_migrations ORDER BY version`)
	if err != nil {
		return MigratePlan{}, fmt.Errorf("读取 schema_migrations: %w", err)
	}
	defer rows.Close()
	applied := make(map[int]struct{})
	for rows.Next() {
		var version int
		var finished sql.NullInt64
		var engine, name, checksum, status string
		if err := rows.Scan(&version, &engine, &name, &checksum, &status, &finished); err != nil {
			return MigratePlan{}, err
		}
		if engine != string(st.Driver()) {
			return MigratePlan{}, fmt.Errorf("迁移记录引擎为 %q，与当前驱动 %q 不一致", engine, st.Driver())
		}
		// 未完成的记录无论版本是否被当前程序识别都属于中断迁移，优先于“更高版本”分类。
		if status != "completed" {
			plan.Interrupted = append(plan.Interrupted, version)
			continue
		}
		if version > plan.Latest {
			plan.Unknown = append(plan.Unknown, version)
			continue
		}
		if !finished.Valid || version != len(applied)+1 && len(plan.Interrupted) == 0 {
			return MigratePlan{}, fmt.Errorf("迁移完成时间缺失或历史序号不连续: %d", version)
		}
		if version < 1 {
			return MigratePlan{}, fmt.Errorf("非法迁移版本 %d", version)
		}
		embedded := all[version-1]
		if checksum != embedded.Checksum || name != embedded.Name {
			plan.ChecksumMismatch = append(plan.ChecksumMismatch, version)
		}
		applied[version] = struct{}{}
		if version > plan.Current {
			plan.Current = version
		}
	}
	if err := rows.Err(); err != nil {
		return MigratePlan{}, err
	}
	for _, m := range all {
		if _, ok := applied[m.Version]; !ok {
			plan.Pending = append(plan.Pending, m)
		}
	}
	if meta, err := readInstanceMeta(ctx, st); err == nil {
		plan.InstanceID = meta.instanceID
		plan.InstanceIssuer = meta.issuer
	} else if !errors.Is(err, ErrNotFound) {
		return MigratePlan{}, err
	}
	return plan, nil
}

type instanceMeta struct {
	instanceID []byte
	issuer     string
}

func readInstanceMeta(ctx context.Context, st *Store) (instanceMeta, error) {
	var meta instanceMeta
	err := st.read().QueryRowContext(ctx, `SELECT instance_id, issuer FROM instance_meta WHERE id = 1`).Scan(&meta.instanceID, &meta.issuer)
	if errors.Is(err, sql.ErrNoRows) {
		return instanceMeta{}, ErrNotFound
	}
	if err != nil {
		return instanceMeta{}, fmt.Errorf("读取实例标识: %w", err)
	}
	return meta, nil
}

// Init 在空库上建立 2.0 基线并写入站点标识。已有任何业务表时拒绝执行，绝不 DROP 重建。
func Init(ctx context.Context, st *Store, issuer string, now time.Time) (result error) {
	if st.readOnly {
		return errors.New("只读连接禁止初始化")
	}
	if issuer == "" {
		return errors.New("初始化需要站点 issuer")
	}
	lock, err := st.acquireLock(ctx, "初始化")
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, lock.Release()) }()
	st = lock.bound(st)

	tables, err := st.listTables(ctx)
	if err != nil {
		return err
	}
	if len(tables) > 0 {
		return fmt.Errorf("目标数据库不是空库（已存在表 %s），拒绝初始化", strings.Join(tables, ", "))
	}
	all, err := loadMigrations(st.Driver())
	if err != nil {
		return err
	}
	if err := st.createMigrationTable(ctx); err != nil {
		return err
	}
	for i, m := range all {
		baseline := i == 0 && m.Name == "baseline"
		if err := st.applyMigration(ctx, m, baseline, now); err != nil {
			return err
		}
	}
	if err := VerifyStructure(ctx, st); err != nil {
		return err
	}
	instanceID := make([]byte, 16)
	if _, err := rand.Read(instanceID); err != nil {
		return fmt.Errorf("生成实例标识: %w", err)
	}
	if _, err := st.exec.ExecContext(ctx,
		`INSERT INTO instance_meta(id, instance_id, issuer, created_at) VALUES(1, ?, ?, ?)`,
		instanceID, issuer, now.Unix()); err != nil {
		return fmt.Errorf("写入实例标识: %w", classify(err))
	}
	return nil
}

// Apply 按版本顺序执行待应用的迁移。运行中的服务或其他迁移程序持有实例锁时拒绝执行。
func Apply(ctx context.Context, st *Store, issuer string, now time.Time) (result error) {
	if st.readOnly {
		return errors.New("只读连接禁止执行迁移")
	}
	lock, err := st.acquireLock(ctx, "迁移")
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, lock.Release()) }()
	st = lock.bound(st)

	plan, err := Plan(ctx, st)
	if err != nil {
		return err
	}
	if !plan.Initialized {
		return errors.New("数据库尚未初始化，请先运行 init")
	}
	if len(plan.Interrupted) > 0 {
		return fmt.Errorf("存在未完成的迁移（版本 %v），请核对结构并人工处理后重试", plan.Interrupted)
	}
	if len(plan.ChecksumMismatch) > 0 {
		return fmt.Errorf("已应用迁移的校验和与当前程序不一致（版本 %v），已发布迁移脚本不可修改", plan.ChecksumMismatch)
	}
	if len(plan.Unknown) > 0 {
		return fmt.Errorf("数据库版本高于当前程序（版本 %v），请使用匹配版本的程序", plan.Unknown)
	}
	if len(plan.InstanceID) != 16 || plan.InstanceIssuer == "" {
		return errors.New("初始化未完成，缺少站点标识，禁止自动接管")
	}
	if plan.InstanceIssuer != issuer {
		return fmt.Errorf("配置 issuer 与数据库站点标识不一致（数据库为 %q）", plan.InstanceIssuer)
	}
	for _, m := range plan.Pending {
		if err := st.applyMigration(ctx, m, false, now); err != nil {
			return err
		}
	}
	return VerifyStructure(ctx, st)
}

// applyMigration 执行单个迁移脚本并记录状态。SQLite 在单事务内完成记录与脚本；MySQL DDL 自动提交，
// 先写 running 再逐条执行，失败后保留 running 行供人工核对。
func (s *Store) applyMigration(ctx context.Context, m Migration, baseline bool, now time.Time) error {
	stmts, err := splitSQLStatements(m.SQL)
	if err != nil {
		return fmt.Errorf("解析迁移 %d_%s: %w", m.Version, m.Name, err)
	}
	if len(stmts) == 0 {
		return fmt.Errorf("迁移 %d_%s 不包含可执行语句", m.Version, m.Name)
	}
	baselineInt := 0
	if baseline {
		baselineInt = 1
	}
	startedAt := now.Unix()
	if s.driver == DriverSQLite {
		return s.WithTx(ctx, func(tx *Store) error {
			if _, err := tx.exec.ExecContext(ctx,
				`INSERT INTO schema_migrations(version, engine, name, checksum, baseline, status, started_at) VALUES(?, ?, ?, ?, ?, 'running', ?)`,
				m.Version, string(s.driver), m.Name, m.Checksum, baselineInt, startedAt); err != nil {
				return err
			}
			for i, stmt := range stmts {
				if _, err := tx.exec.ExecContext(ctx, stmt); err != nil {
					return fmt.Errorf("执行迁移 %d_%s 第 %d 条语句: %w", m.Version, m.Name, i+1, err)
				}
			}
			_, err := tx.exec.ExecContext(ctx,
				`UPDATE schema_migrations SET status = 'completed', finished_at = ? WHERE version = ?`,
				time.Now().Unix(), m.Version)
			return err
		})
	}
	if _, err := s.exec.ExecContext(ctx,
		`INSERT INTO schema_migrations(version, engine, name, checksum, baseline, status, started_at) VALUES(?, ?, ?, ?, ?, 'running', ?)`,
		m.Version, string(s.driver), m.Name, m.Checksum, baselineInt, startedAt); err != nil {
		return fmt.Errorf("登记迁移 %d: %w", m.Version, classify(err))
	}
	for i, stmt := range stmts {
		if _, err := s.exec.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("执行迁移 %d_%s 第 %d 条语句（记录保留 running，需人工核对后处理）: %w", m.Version, m.Name, i+1, classify(err))
		}
	}
	if _, err := s.exec.ExecContext(ctx,
		`UPDATE schema_migrations SET status = 'completed', finished_at = ? WHERE version = ?`,
		time.Now().Unix(), m.Version); err != nil {
		return fmt.Errorf("完成迁移 %d: %w", m.Version, classify(err))
	}
	return nil
}

func (s *Store) createMigrationTable(ctx context.Context) error {
	var ddl string
	if s.driver == DriverSQLite {
		ddl = `CREATE TABLE schema_migrations (
			version INTEGER PRIMARY KEY,
			engine TEXT NOT NULL,
			name TEXT NOT NULL,
			checksum TEXT NOT NULL,
			baseline INTEGER NOT NULL DEFAULT 0 CHECK (baseline IN (0, 1)),
			status TEXT NOT NULL CHECK (status IN ('running', 'completed')),
			started_at INTEGER NOT NULL,
			finished_at INTEGER
		) STRICT`
	} else {
		ddl = `CREATE TABLE schema_migrations (
			version INT NOT NULL PRIMARY KEY,
			engine VARCHAR(16) NOT NULL,
			name VARCHAR(128) NOT NULL,
			checksum CHAR(64) NOT NULL,
			baseline TINYINT NOT NULL DEFAULT 0,
			status VARCHAR(16) NOT NULL,
			started_at BIGINT NOT NULL,
			finished_at BIGINT NULL,
			CONSTRAINT schema_migrations_status_chk CHECK (status IN ('running', 'completed')),
			CONSTRAINT schema_migrations_baseline_chk CHECK (baseline IN (0, 1))
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci`
	}
	if _, err := s.exec.ExecContext(ctx, ddl); err != nil {
		return fmt.Errorf("创建 schema_migrations: %w", classify(err))
	}
	return nil
}

// hasTable 判断指定表是否存在。
func (s *Store) hasTable(ctx context.Context, name string) (bool, error) {
	var query string
	if s.driver == DriverSQLite {
		query = `SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?)`
	} else {
		query = `SELECT EXISTS(SELECT 1 FROM information_schema.tables WHERE table_schema = DATABASE() AND table_name = ?)`
	}
	var exists bool
	if err := s.read().QueryRowContext(ctx, query, name).Scan(&exists); err != nil {
		return false, fmt.Errorf("检查表 %s: %w", name, err)
	}
	return exists, nil
}

// listTables 返回当前库的用户表，按名称排序。
func (s *Store) listTables(ctx context.Context) ([]string, error) {
	var query string
	if s.driver == DriverSQLite {
		query = `SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name`
	} else {
		query = `SELECT table_name FROM information_schema.tables WHERE table_schema = DATABASE() AND table_type = 'BASE TABLE' ORDER BY table_name`
	}
	rows, err := s.read().QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("列出数据库表: %w", err)
	}
	defer rows.Close()
	var tables []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		tables = append(tables, name)
	}
	return tables, rows.Err()
}

// splitSQLStatements 把迁移脚本拆成单条语句。支持 -- 与 /* */ 注释、单双引号与反引号转义；
// 未闭合的引号或注释直接报错，避免把半截语句发给引擎。
func splitSQLStatements(script string) ([]string, error) {
	var out []string
	var b strings.Builder
	const (
		stateNormal = iota
		stateSingle
		stateDouble
		stateBacktick
		stateLineComment
		stateBlockComment
	)
	state := stateNormal
	for i := 0; i < len(script); i++ {
		c := script[i]
		switch state {
		case stateLineComment:
			if c == '\n' {
				state = stateNormal
				b.WriteByte(c)
			}
		case stateBlockComment:
			if c == '*' && i+1 < len(script) && script[i+1] == '/' {
				state = stateNormal
				i++
			}
		case stateSingle:
			b.WriteByte(c)
			if c == '\\' && i+1 < len(script) {
				i++
				b.WriteByte(script[i])
				continue
			}
			if c == '\'' {
				if i+1 < len(script) && script[i+1] == '\'' {
					i++
					b.WriteByte(script[i])
					continue
				}
				state = stateNormal
			}
		case stateDouble:
			b.WriteByte(c)
			if c == '"' {
				if i+1 < len(script) && script[i+1] == '"' {
					i++
					b.WriteByte(script[i])
					continue
				}
				state = stateNormal
			}
		case stateBacktick:
			b.WriteByte(c)
			if c == '`' {
				state = stateNormal
			}
		default:
			switch {
			case c == '-' && i+1 < len(script) && script[i+1] == '-':
				state = stateLineComment
				i++
			case c == '/' && i+1 < len(script) && script[i+1] == '*':
				state = stateBlockComment
				i++
			case c == '\'':
				state = stateSingle
				b.WriteByte(c)
			case c == '"':
				state = stateDouble
				b.WriteByte(c)
			case c == '`':
				state = stateBacktick
				b.WriteByte(c)
			case c == ';':
				if stmt := strings.TrimSpace(b.String()); stmt != "" {
					out = append(out, stmt)
				}
				b.Reset()
			default:
				b.WriteByte(c)
			}
		}
	}
	switch state {
	case stateSingle, stateDouble, stateBacktick:
		return nil, errors.New("SQL 脚本包含未闭合的引号")
	case stateBlockComment:
		return nil, errors.New("SQL 脚本包含未闭合的块注释")
	}
	if stmt := strings.TrimSpace(b.String()); stmt != "" {
		out = append(out, stmt)
	}
	return out, nil
}
