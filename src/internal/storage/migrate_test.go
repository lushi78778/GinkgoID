package storage

// 验证双引擎迁移器：空库初始化、重复初始化拒绝、误指向旧库拒绝、校验和与中断检测、
// 站点 issuer 核对，以及两种引擎的逻辑结构等价。

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"
)

func fixedNow() time.Time {
	return time.Unix(1_800_000_000, 0).UTC()
}

func TestInitAndPlan(t *testing.T) {
	eachDriver(t, func(t *testing.T, driver Driver) {
		ctx := context.Background()
		st := openTestStore(t, driver)

		plan, err := Plan(ctx, st)
		if err != nil {
			t.Fatalf("空库计划失败: %v", err)
		}
		if plan.Initialized || plan.Latest != 19 || len(plan.Pending) != 19 || len(plan.ForeignTables) != 0 {
			t.Fatalf("空库计划不符: %+v", plan)
		}

		if err := Init(ctx, st, "https://id.example.org", fixedNow()); err != nil {
			t.Fatalf("初始化失败: %v", err)
		}
		plan, err = Plan(ctx, st)
		if err != nil {
			t.Fatalf("初始化后计划失败: %v", err)
		}
		if !plan.Initialized || plan.Current != 19 || len(plan.Pending) != 0 || plan.InstanceIssuer != "https://id.example.org" {
			t.Fatalf("初始化后计划不符: %+v", plan)
		}
		if len(plan.InstanceID) != 16 {
			t.Fatalf("实例标识长度应为 16，实际 %d", len(plan.InstanceID))
		}

		// 重复初始化必须拒绝，且不破坏已有数据。
		if err := Init(ctx, st, "https://id.example.org", fixedNow()); err == nil {
			t.Fatal("重复 init 应失败")
		}
		if err := Apply(ctx, st, "https://id.example.org", fixedNow()); err != nil {
			t.Fatalf("无待应用迁移时 apply 应成功: %v", err)
		}

		// 基线行标记为 baseline=1，后续迁移真实执行并记录 baseline=0。
		var rows, baseline int
		if err := st.read().QueryRowContext(ctx, `SELECT COUNT(*), SUM(baseline) FROM schema_migrations`).Scan(&rows, &baseline); err != nil {
			t.Fatalf("读取迁移记录失败: %v", err)
		}
		if rows != 19 || baseline != 1 {
			t.Fatalf("迁移记录不符: rows=%d baseline=%d", rows, baseline)
		}
	})
}

func TestInitRejectsUnrecognizedDatabase(t *testing.T) {
	eachDriver(t, func(t *testing.T, driver Driver) {
		ctx := context.Background()
		st := openTestStore(t, driver)
		if _, err := st.exec.ExecContext(ctx, `CREATE TABLE legacy_users (id INTEGER PRIMARY KEY, username TEXT)`); err != nil {
			t.Fatalf("创建旧表失败: %v", err)
		}
		err := Init(ctx, st, "https://id.example.org", fixedNow())
		if err == nil || !strings.Contains(err.Error(), "不是空库") {
			t.Fatalf("非空库应拒绝初始化，实际 %v", err)
		}
		has, err := st.hasTable(ctx, "schema_migrations")
		if err != nil || has {
			t.Fatalf("拒绝初始化后不应创建迁移表: has=%v err=%v", has, err)
		}
		if ok, err := st.hasTable(ctx, "legacy_users"); err != nil || !ok {
			t.Fatalf("旧表不得被删除: ok=%v err=%v", ok, err)
		}
	})
}

func TestApplyRejectsIssuerMismatch(t *testing.T) {
	eachDriver(t, func(t *testing.T, driver Driver) {
		ctx := context.Background()
		st := openTestStore(t, driver)
		if err := Init(ctx, st, "https://id.example.org", fixedNow()); err != nil {
			t.Fatalf("初始化失败: %v", err)
		}
		err := Apply(ctx, st, "https://other.example.org", fixedNow())
		if err == nil || !strings.Contains(err.Error(), "issuer") {
			t.Fatalf("issuer 不一致应拒绝，实际 %v", err)
		}
	})
}

func TestPlanDetectsTamperedChecksum(t *testing.T) {
	eachDriver(t, func(t *testing.T, driver Driver) {
		ctx := context.Background()
		st := openTestStore(t, driver)
		if err := Init(ctx, st, "https://id.example.org", fixedNow()); err != nil {
			t.Fatalf("初始化失败: %v", err)
		}
		if err := st.WithTx(ctx, func(tx *Store) error {
			_, err := tx.exec.ExecContext(ctx, `UPDATE schema_migrations SET checksum = ? WHERE version = 1`, strings.Repeat("0", 64))
			return err
		}); err != nil {
			t.Fatalf("篡改校验和失败: %v", err)
		}
		plan, err := Plan(ctx, st)
		if err != nil {
			t.Fatalf("计划失败: %v", err)
		}
		if len(plan.ChecksumMismatch) != 1 || plan.ChecksumMismatch[0] != 1 {
			t.Fatalf("应检出校验和不一致: %+v", plan.ChecksumMismatch)
		}
		if err := Apply(ctx, st, "https://id.example.org", fixedNow()); err == nil || !strings.Contains(err.Error(), "校验和") {
			t.Fatalf("校验和不一致时 apply 应拒绝，实际 %v", err)
		}
	})
}

func TestPlanDetectsInterruptedAndUnknownMigrations(t *testing.T) {
	eachDriver(t, func(t *testing.T, driver Driver) {
		ctx := context.Background()
		st := openTestStore(t, driver)
		if err := Init(ctx, st, "https://id.example.org", fixedNow()); err != nil {
			t.Fatalf("初始化失败: %v", err)
		}
		if err := st.WithTx(ctx, func(tx *Store) error {
			_, err := tx.exec.ExecContext(ctx, `UPDATE schema_migrations SET status = 'running', finished_at = NULL WHERE version = 1`)
			return err
		}); err != nil {
			t.Fatalf("构造中断状态失败: %v", err)
		}
		plan, err := Plan(ctx, st)
		if err != nil {
			t.Fatalf("计划失败: %v", err)
		}
		if len(plan.Interrupted) != 1 || plan.Interrupted[0] != 1 {
			t.Fatalf("应识别未完成迁移: %+v", plan.Interrupted)
		}
		if err := Apply(ctx, st, "https://id.example.org", fixedNow()); err == nil || !strings.Contains(err.Error(), "未完成") {
			t.Fatalf("存在未完成迁移时 apply 应拒绝，实际 %v", err)
		}

		// 恢复完成后插入一条高于当前程序的版本记录。
		if err := st.WithTx(ctx, func(tx *Store) error {
			_, err := tx.exec.ExecContext(ctx, `UPDATE schema_migrations SET status = 'completed', finished_at = 1 WHERE version = 1`)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if err := st.WithTx(ctx, func(tx *Store) error {
			_, err := tx.exec.ExecContext(ctx,
				`INSERT INTO schema_migrations(version, engine, name, checksum, baseline, status, started_at, finished_at) VALUES(99, ?, 'future', ?, 0, 'completed', 1, 1)`,
				string(driver), strings.Repeat("a", 64))
			return err
		}); err != nil {
			t.Fatal(err)
		}
		plan, err = Plan(ctx, st)
		if err != nil {
			t.Fatalf("计划失败: %v", err)
		}
		if len(plan.Unknown) != 1 || plan.Unknown[0] != 99 {
			t.Fatalf("应识别更高版本记录: %+v", plan.Unknown)
		}
		if err := Apply(ctx, st, "https://id.example.org", fixedNow()); err == nil || !strings.Contains(err.Error(), "高于当前程序") {
			t.Fatalf("数据库版本更高时 apply 应拒绝，实际 %v", err)
		}
	})
}

// schemaShape 读取引擎元数据，返回 表名 → 排序列名，用于跨引擎逻辑契约比较。
func schemaShape(t *testing.T, st *Store) map[string][]string {
	t.Helper()
	ctx := context.Background()
	tables, err := st.listTables(ctx)
	if err != nil {
		t.Fatalf("列出表失败: %v", err)
	}
	shape := make(map[string][]string, len(tables))
	for _, table := range tables {
		var query string
		if st.Driver() == DriverSQLite {
			query = `SELECT name FROM pragma_table_info(?) ORDER BY name`
		} else {
			query = `SELECT column_name FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = ? ORDER BY column_name`
		}
		rows, err := st.read().QueryContext(ctx, query, table)
		if err != nil {
			t.Fatalf("读取 %s 列失败: %v", table, err)
		}
		var cols []string
		for rows.Next() {
			var name string
			if err := rows.Scan(&name); err != nil {
				t.Fatal(err)
			}
			cols = append(cols, strings.ToLower(name))
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		_ = rows.Close()
		sort.Strings(cols)
		shape[table] = cols
	}
	return shape
}

func TestLogicalContractMatchesAcrossEngines(t *testing.T) {
	ctx := context.Background()
	sqlite := openTestStore(t, DriverSQLite)
	if err := Init(ctx, sqlite, "https://id.example.org", fixedNow()); err != nil {
		t.Fatalf("SQLite 初始化失败: %v", err)
	}
	mysqlStore := openTestStore(t, DriverMySQL)
	if err := Init(ctx, mysqlStore, "https://id.example.org", fixedNow()); err != nil {
		t.Fatalf("MySQL 初始化失败: %v", err)
	}
	want, got := schemaShape(t, sqlite), schemaShape(t, mysqlStore)
	if len(want) != len(got) {
		t.Fatalf("表数量不一致: sqlite=%d mysql=%d\nsqlite=%v\nmysql=%v", len(want), len(got), want, got)
	}
	for table, cols := range want {
		other, ok := got[table]
		if !ok {
			t.Fatalf("MySQL 缺少表 %s", table)
		}
		if strings.Join(cols, ",") != strings.Join(other, ",") {
			t.Fatalf("表 %s 列不一致:\nsqlite=%v\nmysql=%v", table, cols, other)
		}
	}
}

func TestVerifyStructureDetectsDrift(t *testing.T) {
	eachDriver(t, func(t *testing.T, driver Driver) {
		ctx := context.Background()
		st := openTestStore(t, driver)
		if err := Init(ctx, st, "https://id.example.org", fixedNow()); err != nil {
			t.Fatalf("初始化失败: %v", err)
		}
		if err := VerifyStructure(ctx, st); err != nil {
			t.Fatalf("基线结构应与契约一致: %v", err)
		}

		// 遗漏唯一索引与外部键：两种引擎用各自方式制造漂移。
		if driver == DriverSQLite {
			if _, err := st.Exec(ctx, `DROP TABLE user_emails`); err != nil {
				t.Fatal(err)
			}
			if _, err := st.Exec(ctx, `CREATE TABLE user_emails (
				user_id INTEGER PRIMARY KEY,
				binding_id BLOB NOT NULL,
				address TEXT NOT NULL,
				address_key TEXT NOT NULL,
				verified_at INTEGER NOT NULL
			) STRICT`); err != nil {
				t.Fatal(err)
			}
		} else {
			if _, err := st.Exec(ctx, `ALTER TABLE user_emails DROP INDEX user_emails_address_key_uq`); err != nil {
				t.Fatal(err)
			}
			if _, err := st.Exec(ctx, `ALTER TABLE user_emails DROP FOREIGN KEY user_emails_user_fk`); err != nil {
				t.Fatal(err)
			}
		}
		err := VerifyStructure(ctx, st)
		if err == nil || !strings.Contains(err.Error(), "缺少唯一约束 (address_key)") {
			t.Fatalf("应检出遗漏的唯一索引: %v", err)
		}
		if driver == DriverSQLite && !strings.Contains(err.Error(), "缺少外键 (user_id->users)") {
			t.Fatalf("SQLite 应同时检出遗漏的外键: %v", err)
		}
		if driver == DriverMySQL && !strings.Contains(err.Error(), "缺少外键 (user_id->users)") {
			t.Fatalf("MySQL 应同时检出遗漏的外键: %v", err)
		}

		// 契约外列：结构漂移同样必须被报告。
		if _, err := st.Exec(ctx, `ALTER TABLE clients ADD COLUMN extra_flag INTEGER`); err != nil {
			t.Fatal(err)
		}
		err = VerifyStructure(ctx, st)
		if err == nil || !strings.Contains(err.Error(), "契约外列 extra_flag") {
			t.Fatalf("应检出契约外列: %v", err)
		}
	})
}

func TestApplyRefusedWhileInstanceLockHeld(t *testing.T) {
	eachDriver(t, func(t *testing.T, driver Driver) {
		ctx := context.Background()
		st := openTestStore(t, driver)
		if err := Init(ctx, st, "https://id.example.org", fixedNow()); err != nil {
			t.Fatalf("初始化失败: %v", err)
		}
		lock, err := st.AcquireInstanceLock(ctx)
		if err != nil {
			t.Fatalf("获取实例锁失败: %v", err)
		}
		defer func() { _ = lock.Release() }()
		if err := Apply(ctx, st, "https://id.example.org", fixedNow()); err == nil || !strings.Contains(err.Error(), "被拒绝") {
			t.Fatalf("实例锁被占用时 apply 应拒绝，实际 %v", err)
		}
	})
}

func TestMigrationFailureLeavesRecoverableState(t *testing.T) {
	eachDriver(t, func(t *testing.T, driver Driver) {
		ctx := context.Background()
		st := openTestStore(t, driver)
		if err := Init(ctx, st, "https://id.example.org", fixedNow()); err != nil {
			t.Fatalf("初始化失败: %v", err)
		}
		// 使用高于当前内嵌最新版本的编号，模拟未来迁移执行到一半失败。
		broken := Migration{
			Version:  99,
			Name:     "broken",
			Checksum: strings.Repeat("b", 64),
			SQL:      "CREATE TABLE probe_migrate (id INTEGER PRIMARY KEY);\nINSERT INTO missing_table VALUES (1);",
		}
		if err := st.applyMigration(ctx, broken, false, fixedNow()); err == nil {
			t.Fatal("损坏的迁移应失败")
		}

		if driver == DriverSQLite {
			// SQLite 单事务回滚：表与迁移记录都不留下，修复后可直接重新应用。
			has, err := st.hasTable(ctx, "probe_migrate")
			if err != nil || has {
				t.Fatalf("SQLite 失败迁移应整体回滚: has=%v err=%v", has, err)
			}
			plan, err := Plan(ctx, st)
			if err != nil || len(plan.Interrupted) != 0 {
				t.Fatalf("SQLite 不应留下中断记录: %+v err=%v", plan.Interrupted, err)
			}
			if err := Apply(ctx, st, "https://id.example.org", fixedNow()); err != nil {
				t.Fatalf("回滚后 apply 应成功: %v", err)
			}
			return
		}

		// MySQL DDL 自动提交：已执行语句保留，记录停在 running，后续 apply 被阻断，人工核对后才能恢复。
		has, err := st.hasTable(ctx, "probe_migrate")
		if err != nil || !has {
			t.Fatalf("MySQL 已执行的 DDL 应保留: has=%v err=%v", has, err)
		}
		plan, err := Plan(ctx, st)
		if err != nil || len(plan.Interrupted) != 1 || plan.Interrupted[0] != 99 {
			t.Fatalf("MySQL 应保留 running 记录: %+v err=%v", plan.Interrupted, err)
		}
		if err := Apply(ctx, st, "https://id.example.org", fixedNow()); err == nil || !strings.Contains(err.Error(), "未完成") {
			t.Fatalf("存在中断迁移时 apply 应拒绝，实际 %v", err)
		}
		// 人工核对：清理已执行对象并撤销中断记录，随后恢复可重复。
		if _, err := st.Exec(ctx, `DROP TABLE probe_migrate`); err != nil {
			t.Fatal(err)
		}
		if _, err := st.Exec(ctx, `DELETE FROM schema_migrations WHERE version = 99`); err != nil {
			t.Fatal(err)
		}
		if err := Apply(ctx, st, "https://id.example.org", fixedNow()); err != nil {
			t.Fatalf("人工核对后 apply 应成功: %v", err)
		}
	})
}

func TestRefuseBrokenHistory(t *testing.T) {
	eachDriver(t, func(t *testing.T, d Driver) {
		ctx := context.Background()
		st := openTestStore(t, d)
		if err := Init(ctx, st, "https://id.example.org", fixedNow()); err != nil {
			t.Fatal(err)
		}
		for _, q := range []string{"UPDATE schema_migrations SET version=0 WHERE version=1", "UPDATE schema_migrations SET version=-1 WHERE version=0", "UPDATE schema_migrations SET version=1,finished_at=NULL WHERE version=-1"} {
			if _, err := st.Exec(ctx, q); err != nil {
				t.Fatal(err)
			}
			if _, err := Plan(ctx, st); err == nil {
				t.Fatal("接受异常迁移历史", q)
			}
		}
	})
}

func TestMigrationConnectionCannotFallBack(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t, DriverMySQL)
	lock, err := st.AcquireInstanceLock(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := lock.Check(ctx); err != nil {
		t.Fatal(err)
	}
	bound := lock.bound(st)
	if err := lock.Release(); err != nil {
		t.Fatal(err)
	}
	if err := lock.Check(ctx); err == nil {
		t.Fatal("已释放的锁仍有效")
	}
	if err := bound.createMigrationTable(ctx); err == nil {
		t.Fatal("丢锁后仍能继续执行 DDL")
	}
	if tables, err := st.listTables(ctx); err != nil || len(tables) != 0 {
		t.Fatal("迁移错误回退到连接池", err)
	}
}

// 已发布的 v1 基线经增量升级后必须与全新安装共用同一逻辑结构契约。
func TestUpgradeBaselineToIdentity(t *testing.T) {
	eachDriver(t, func(t *testing.T, d Driver) {
		ctx := context.Background()
		st := openTestStore(t, d)
		steps, err := loadMigrations(d)
		if err != nil {
			t.Fatal(err)
		}
		if err := st.createMigrationTable(ctx); err != nil {
			t.Fatal(err)
		}
		if err := st.applyMigration(ctx, steps[0], true, fixedNow()); err != nil {
			t.Fatal(err)
		}
		id := []byte("0123456789abcdef")
		const issuer = "https://id.example.org"
		if _, err := st.Exec(ctx, "INSERT INTO instance_meta(id,instance_id,issuer,created_at) VALUES (1,?,?,1)", id, issuer); err != nil {
			t.Fatal(err)
		}
		if _, err := st.InsertAccount(ctx, [16]byte{1}, "existing", "pending", 1); !errors.Is(err, ErrConstraint) {
			t.Fatal("建号必须处于写事务中", err)
		}
		if err := st.WithTx(ctx, func(tx *Store) error {
			_, err := tx.InsertAccount(ctx, [16]byte{1}, "existing", "pending", 1)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		for range 2 {
			if err := Apply(ctx, st, issuer, fixedNow()); err != nil {
				t.Fatal(err)
			}
		}
		if exists, err := st.SubjectExists(ctx, [16]byte{1}); !exists || err != nil {
			t.Fatal("升级丢失原主体", err)
		}
		plan, err := Plan(ctx, st)
		if err != nil || string(plan.InstanceID) != string(id) || plan.Current != len(steps) {
			t.Fatal("升级状态不一致", err)
		}
	})
}

// TestUpgradeFromV203 从已发布的结构 13 迁移两种申请，只有离线审计明确的应用归站点。
func TestUpgradeFromV203(t *testing.T) {
	eachDriver(t, func(t *testing.T, driver Driver) {
		ctx := t.Context()
		st := openTestStore(t, driver)
		now := fixedNow()
		migrations, err := loadMigrations(driver)
		if err != nil {
			t.Fatal(err)
		}
		if err := st.createMigrationTable(ctx); err != nil {
			t.Fatal(err)
		}
		for _, m := range migrations[:13] {
			if err := st.applyMigration(ctx, m, m.Version == 1, now); err != nil {
				t.Fatal(err)
			}
		}
		exec := func(q string, args ...any) {
			t.Helper()
			if _, err := st.Exec(ctx, q, args...); err != nil {
				t.Fatal(err)
			}
		}
		const issuer = "https://id.example.org"
		exec("INSERT INTO instance_meta(id,instance_id,issuer,created_at) VALUES(1,?,?,?)", []byte("0123456789abcdef"), issuer, now.Unix())
		exec("INSERT INTO users(id,subject,username,username_key,created_at) VALUES(1,?,'owner','owner',?)", []byte("0123456789abcdef"), now.Unix())
		for _, name := range []string{"private", "site"} {
			exec(`INSERT INTO portal_apps(app_id,owner_id,revision,title,domain,privacy_uri,redirect_uri,logout_uri,offline,introspect,stage,proof,deadline,reason)
 VALUES(?,1,1,?,'demo.example.org','https://demo.example.org/terms','https://demo.example.org/callback','https://demo.example.org/',0,0,'dns','proof',?,'')`, name, name, now.Unix()+86400)
		}
		exec("INSERT INTO management_events(event_id,actor_id,target,operation,reason,happened_at) VALUES(?,1,'site','site_submit','offline',?)", make([]byte, 32), now.Unix())
		if err := Apply(ctx, st, issuer, now); err != nil {
			t.Fatal(err)
		}
		var count, consents int
		var id string
		if err := st.QueryRow(ctx, "SELECT COUNT(*),MIN(app_id) FROM site_owned_apps").Scan(&count, &id); err != nil || count != 1 || id != "site" {
			t.Fatal("旧版站点自有应用的迁移不正确", id, count, err)
		}
		if err := st.QueryRow(ctx, "SELECT COUNT(*) FROM op_consents").Scan(&consents); err != nil || consents != 0 {
			t.Fatal("升级不应推断历史用户已经同意", consents, err)
		}
	})
}

// TestUpgradeFromV2210 验证已存在冻结边界的 16 版数据库升级时不会自动批准历史身份。
func TestUpgradeFromV2210(t *testing.T) {
	eachDriver(t, func(t *testing.T, driver Driver) {
		ctx := t.Context()
		st := openTestStore(t, driver)
		now := fixedNow()
		migrations, err := loadMigrations(driver)
		if err != nil {
			t.Fatal(err)
		}
		if err = st.createMigrationTable(ctx); err != nil {
			t.Fatal(err)
		}
		for _, m := range migrations[:16] {
			if err = st.applyMigration(ctx, m, m.Version == 1, now); err != nil {
				t.Fatal(err)
			}
		}
		const issuer = "https://id.example.org"
		if _, err = st.Exec(ctx, "INSERT INTO instance_meta(id,instance_id,issuer,created_at) VALUES(1,?,?,?)", []byte("0123456789abcdef"), issuer, now.Unix()); err != nil {
			t.Fatal(err)
		}
		if _, err = st.Exec(ctx, "INSERT INTO users(id,subject,username,username_key,status,created_at) VALUES(1,?,'historical','historical','disabled',?)", []byte("0123456789abcdef"), now.Unix()); err != nil {
			t.Fatal(err)
		}
		if _, err = st.Exec(ctx, "INSERT INTO offline_guards VALUES('hold','1')"); err != nil {
			t.Fatal(err)
		}
		plan, err := Plan(ctx, st)
		if err != nil || plan.Current != 16 || len(plan.Pending) != 3 || plan.Pending[0].Version != 17 {
			t.Fatal(plan, err)
		}
		if err = Apply(ctx, st, issuer, now); err != nil {
			t.Fatal(err)
		}
		var count int
		if err = st.QueryRow(ctx, "SELECT COUNT(*) FROM historical_recoveries").Scan(&count); err != nil || count != 0 {
			t.Fatal(count, err)
		}
		var status, hold string
		if err = st.QueryRow(ctx, "SELECT status FROM users WHERE id=1").Scan(&status); err != nil || status != "disabled" {
			t.Fatal(status, err)
		}
		if err = st.QueryRow(ctx, "SELECT detail FROM offline_guards WHERE purpose='hold'").Scan(&hold); err != nil || hold != "1" {
			t.Fatal(hold, err)
		}
	})
}

func TestUpgradeExternalSubject(t *testing.T) {
	eachDriver(t, func(t *testing.T, driver Driver) {
		ctx, now := t.Context(), fixedNow()
		st := openTestStore(t, driver)
		migrations, err := loadMigrations(driver)
		if err != nil {
			t.Fatal(err)
		}
		if err := st.createMigrationTable(ctx); err != nil {
			t.Fatal(err)
		}
		for _, m := range migrations[:17] {
			if err := st.applyMigration(ctx, m, m.Version == 1, now); err != nil {
				t.Fatal(err)
			}
		}
		const issuer = "https://id.example.org"
		if _, err := st.Exec(ctx, "INSERT INTO instance_meta(id,instance_id,issuer,created_at) VALUES(1,?,?,?)", []byte("0123456789abcdef"), issuer, now.Unix()); err != nil {
			t.Fatal(err)
		}
		if _, err := st.Exec(ctx, "INSERT INTO users(id,subject,username,username_key,status,created_at) VALUES(1,?,'visitor','visitor','active',1)", []byte("0123456789abcdef")); err != nil {
			t.Fatal(err)
		}
		key := make([]byte, 32)
		if _, err := st.Exec(ctx, "INSERT INTO external_flows(scope_hash,browser_hash,handle_hash,stage,user_id,security_version,upstream_id,expires_at,email_hash,mail_revision) VALUES(?,?,?,'signup',0,0,9223372036854775807,42,?,3)", key, key, key, key); err != nil {
			t.Fatal(err)
		}
		if _, err := st.Exec(ctx, "INSERT INTO external_links(provider,upstream_id,user_id,bound_at) VALUES('github',9223372036854775807,1,1)"); err != nil {
			t.Fatal(err)
		}
		if err := Apply(ctx, st, issuer, now); err != nil {
			t.Fatal(err)
		}
		const oldID = "9223372036854775807"
		var userID, mailRevision int64
		if err := st.QueryRow(ctx, "SELECT user_id FROM external_links WHERE provider='github' AND upstream_id=?", oldID).Scan(&userID); err != nil || userID != 1 {
			t.Fatal(userID, err)
		}
		if err := st.QueryRow(ctx, "SELECT mail_revision FROM external_flows WHERE upstream_id=? AND email_hash IS NOT NULL", oldID).Scan(&mailRevision); err != nil || mailRevision != 3 {
			t.Fatal(mailRevision, err)
		}
		if _, err := st.Exec(ctx, "INSERT INTO external_links(provider,upstream_id,user_id,bound_at) VALUES('huawei',?,1,1)", "AbCd"); err != nil {
			t.Fatal(err)
		}
		var exists bool
		if err := st.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM external_links WHERE provider='huawei' AND upstream_id=?)", "abcd").Scan(&exists); err != nil || exists {
			t.Fatal(exists, err)
		}
	})
}

func TestUpgradeRPEmailScope(t *testing.T) {
	eachDriver(t, func(t *testing.T, driver Driver) {
		ctx, now := t.Context(), fixedNow()
		st := openTestStore(t, driver)
		steps, err := loadMigrations(driver)
		if err != nil {
			t.Fatal(err)
		}
		if err := st.createMigrationTable(ctx); err != nil {
			t.Fatal(err)
		}
		for _, step := range steps[:18] {
			if err := st.applyMigration(ctx, step, step.Version == 1, now); err != nil {
				t.Fatal(err)
			}
		}
		exec := func(query string, args ...any) {
			t.Helper()
			if _, err := st.Exec(ctx, query, args...); err != nil {
				t.Fatal(err)
			}
		}
		const issuer = "https://id.example.org"
		exec("INSERT INTO instance_meta(id,instance_id,issuer,created_at) VALUES(1,?,?,?)", []byte("0123456789abcdef"), issuer, now.Unix())
		exec("INSERT INTO clients(client_id,secret_digest,created_at) VALUES('alpha',?,?)", make([]byte, 32), now.Unix())
		exec("INSERT INTO op_clients(client_id,redirect_uri,logout_uri,introspection,offline,notice_revision) VALUES('alpha','https://alpha.example.org/cb','https://alpha.example.org/logout',1,1,3)")
		if err := Apply(ctx, st, issuer, now); err != nil {
			t.Fatal(err)
		}
		var redirect, recipient, contact, purpose string
		var introspection, offline bool
		var revision int
		err = st.QueryRow(ctx, "SELECT redirect_uri,introspection,offline,notice_revision,email_recipient,email_contact,email_purpose FROM op_clients WHERE client_id='alpha'").
			Scan(&redirect, &introspection, &offline, &revision, &recipient, &contact, &purpose)
		if err != nil || redirect != "https://alpha.example.org/cb" || !introspection || !offline || revision != 3 || recipient != "" || contact != "" || purpose != "" {
			t.Fatal("升级应保留现有客户端权限，且邮箱共享默认关闭", err)
		}
	})
}

// 固定已上线的前 18 段迁移编号、名称和 SHA-256 清单。
func TestPublishedMigrationDigests(t *testing.T) {
	for driver, want := range map[Driver]string{
		DriverMySQL:  "49e8f49e5be04ac7863ed006eca22f1af3fa0d71713ba44cc05498a9bf71bc44",
		DriverSQLite: "63c5eb5cb191e14d7bef907fd189913f2747027630dc55651a3f254e6c5f09c9",
	} {
		steps, err := loadMigrations(driver)
		if err != nil || len(steps) < 18 {
			t.Fatal(driver, err)
		}
		h := sha256.New()
		for _, m := range steps[:18] {
			fmt.Fprintf(h, "%04d_%s %s\n", m.Version, m.Name, m.Checksum)
		}
		if fmt.Sprintf("%x", h.Sum(nil)) != want {
			t.Errorf("%s 已发布段发生变化", driver)
		}
	}
}

func TestMigrationHeaders(t *testing.T) {
	const head = "-- migration 0001_base | 基线\n"
	const first = head + "SELECT 1;\n"
	for _, bad := range []string{"", head, "SELECT 0;\n" + first, first + first, first + "-- migration 0003_gap | 跳号\nSELECT 2;", first + "-- migration bad\n"} {
		if _, err := parseMigrations(bad); err == nil {
			t.Errorf("未拒绝非法分段 %q", bad)
		}
	}
}
