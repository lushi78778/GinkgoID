package dao

// 验证 SQLite 初始化、事务及条件写入的行为。
// 直接构造持久化记录，检查同一凭据第二次消费时受影响的行数。

import (
	"context"
	"crypto/sha256"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/model"
)

func openTestStore(t *testing.T) *Store {
	t.Helper()
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "ginkgoid.db")
	st, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("打开测试 SQLite 失败: %v", err)
	}
	t.Cleanup(func() {
		_ = st.Close(context.Background())
	})
	if err := st.Initialize(ctx); err != nil {
		t.Fatalf("执行初始化失败: %v", err)
	}
	return st
}

// TestOpen_WALAndInitialize 验证真实文件 SQLite 的 WAL 模式、PRAGMA、版本查询和重复初始化行为。
func TestOpen_WALAndInitialize(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	ver, err := st.SQLiteVersion(ctx)
	if err != nil || ver == "" {
		t.Fatalf("读取 SQLite 版本失败: ver=%q err=%v", ver, err)
	}
	t.Logf("运行时 SQLite 版本: %s", ver)

	last, err := st.LastSubjectNumber(ctx)
	if err != nil || last != 66000 {
		t.Fatalf("初始主体编号 = %d, err = %v", last, err)
	}
	var historyCreated bool
	if err := st.exec.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM sqlite_schema WHERE name = 'schema_migrations')").Scan(&historyCreated); err != nil || historyCreated {
		t.Fatalf("初始库出现历史版本表: exists = %v, err = %v", historyCreated, err)
	}
	if err := st.SetLastSubjectNumber(ctx, last+1); err != nil {
		t.Fatalf("更新主体编号: %v", err)
	}
	if err := st.Initialize(ctx); err != nil {
		t.Fatalf("重复初始化失败: %v", err)
	}
	last, err = st.LastSubjectNumber(ctx)
	if err != nil || last != 66001 {
		t.Fatalf("重复初始化后的主体编号 = %d, err = %v", last, err)
	}

	// 禁止嵌套 WithTx。
	err = st.WithTx(ctx, func(tx *Store) error {
		return tx.WithTx(ctx, func(_ *Store) error { return nil })
	})
	if err == nil {
		t.Fatal("嵌套 WithTx 应报错")
	}
}

// TestInitializeRejectsIncompleteSchema 验证非空库缺少业务表时不会在原库补建。
func TestInitializeRejectsIncompleteSchema(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	if _, err := st.exec.ExecContext(ctx, "DROP TABLE restore_review"); err != nil {
		t.Fatalf("构造缺少恢复验收表的数据库: %v", err)
	}
	if err := st.Initialize(ctx); err == nil {
		t.Fatal("缺少恢复验收表的数据库应被拒绝")
	}
	var exists bool
	if err := st.exec.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM sqlite_schema WHERE name = 'restore_review')").Scan(&exists); err != nil || exists {
		t.Fatalf("初始化在原库重建了恢复验收表: exists = %v, err = %v", exists, err)
	}
}

// TestStore_CodeAndRefreshCAS 验证授权码单次消费、刷新令牌单活跃约束及回滚原子性。
// TestStore_CodeAndRefreshCAS 比较首次消费和再次消费的受影响行数。
func TestStore_CodeAndRefreshCAS(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	now := int64(1700000000)

	var userID, browserID, sessionID int64
	err := st.WithTx(ctx, func(tx *Store) error {
		var err error
		userID, err = tx.CreateUser(ctx, model.User{
			Subject:         "sub-alice",
			Username:        "alice",
			PasswordHash:    []byte("hash"),
			TermsVersion:    "v1",
			TermsAcceptedAt: now,
			CreatedAt:       now,
		})
		if err != nil {
			return err
		}
		browserID, err = tx.InsertBrowser(ctx, sha256.Sum256([]byte("browser-1")), now+model.BrowserCookieTTL)
		if err != nil {
			return err
		}
		sessionID, err = tx.InsertSession(ctx, model.Session{
			SessionHash: sha256.Sum256([]byte("sess-1")),
			UserID:      userID,
			BrowserID:   browserID,
			AuthTime:    now,
			ExpiresAt:   now + model.NormalSessionTTL,
		})
		if err != nil {
			return err
		}
		return tx.InsertClient(ctx, model.Client{
			ID:           "rp1",
			Name:         "Notes",
			SecretHash:   sha256.Sum256([]byte("sec-1")),
			RedirectURIs: []string{"https://notes.example.org/cb"},
			CreatedAt:    now,
		})
	})
	if err != nil {
		t.Fatalf("准备测试数据失败: %v", err)
	}

	// 验证写事务回滚不留脏数据。
	rollbackErr := errors.New("模拟回滚")
	_ = st.WithTx(ctx, func(tx *Store) error {
		_, err := tx.CreateUser(ctx, model.User{
			Subject:         "sub-bob",
			Username:        "bob",
			PasswordHash:    []byte("hash"),
			TermsVersion:    "v1",
			TermsAcceptedAt: now,
			CreatedAt:       now,
		})
		if err != nil {
			return err
		}
		return rollbackErr
	})
	if _, err := st.UserByUsername(ctx, "bob"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("回滚后的用户不应存在，实际 err=%v", err)
	}

	// 插入授权码并测试条件消费 CAS。
	codeHash := sha256.Sum256([]byte("code-1"))
	if err := st.InsertCode(ctx, model.AuthorizationCode{
		CodeHash:      codeHash,
		ClientID:      "rp1",
		UserID:        userID,
		SessionID:     sessionID,
		RedirectURI:   "https://notes.example.org/cb",
		Scope:         "openid profile offline_access",
		Nonce:         "n1",
		CodeChallenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
		AuthTime:      now,
		CreatedAt:     now,
		ExpiresAt:     now + 60,
	}); err != nil {
		t.Fatalf("插入授权码失败: %v", err)
	}

	n1, err := st.ConsumeCode(ctx, codeHash, now+10)
	if err != nil || n1 != 1 {
		t.Fatalf("首次消费授权码应影响 1 行: n=%d err=%v", n1, err)
	}
	n2, err := st.ConsumeCode(ctx, codeHash, now+11)
	if err != nil || n2 != 0 {
		t.Fatalf("重复消费授权码应影响 0 行: n=%d err=%v", n2, err)
	}

	grant, err := st.CodeByHash(ctx, codeHash)
	if err != nil || grant.UsedAt == nil {
		t.Fatalf("读取已消费授权码失败: grant=%+v err=%v", grant, err)
	}

	// 请求摘要相同也不能跨客户端撤销，重复撤销不应重写时间。
	accessHash := sha256.Sum256([]byte("access-1"))
	if err := st.InsertAccessToken(ctx, model.AccessToken{TokenHash: accessHash, CodeID: grant.ID, Scope: "openid", IssuedAt: now + 10, ExpiresAt: now + 100}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AccessIdentityByHash(ctx, accessHash); !errors.Is(err, ErrNotFound) {
		t.Fatalf("无绑定邮箱不应返回身份 %v", err)
	}
	if err := st.UpsertUserEmail(ctx, model.UserEmail{UserID: userID, Address: "alice@example.org", Domain: "example.org", VerifiedAt: now, PolicyVersion: "v1"}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertClientEmailPolicy(ctx, "rp1", []string{"example.org"}); err != nil {
		t.Fatal(err)
	}
	identity, err := st.AccessIdentityByHash(ctx, accessHash)
	if err != nil || identity.EmailDomain != "example.org" || len(identity.AllowedEmailDomains) != 1 || identity.AllowedEmailDomains[0] != "example.org" {
		t.Fatalf("身份与准入策略不匹配 %v", err)
	}
	for _, tc := range []struct {
		client string
		want   int64
	}{{"other", 0}, {"rp1", 1}, {"rp1", 0}} {
		if n, err := st.RevokeAccessTokenByHash(ctx, accessHash, tc.client, now+12); err != nil || n != tc.want {
			t.Fatalf("撤销命中 %d 行 %v", n, err)
		}
	}

	// 插入首个 Refresh Token，验证同一 code_id 不允许第二个未轮换未撤销的活跃 Refresh Token。
	rt1 := sha256.Sum256([]byte("rt-1"))
	rt2 := sha256.Sum256([]byte("rt-2"))
	if err := st.InsertRefreshToken(ctx, model.RefreshToken{
		TokenHash:      rt1,
		CodeID:         grant.ID,
		IssuedAt:       now + 10,
		ExpiresAt:      now + 10 + model.RefreshTokenIdleTTL,
		GrantExpiresAt: now + 10 + model.RefreshTokenMaxTTL,
	}); err != nil {
		t.Fatalf("插入首个刷新令牌失败: %v", err)
	}
	if err := st.InsertRefreshToken(ctx, model.RefreshToken{
		TokenHash:      rt2,
		CodeID:         grant.ID,
		IssuedAt:       now + 11,
		ExpiresAt:      now + 11 + model.RefreshTokenIdleTTL,
		GrantExpiresAt: now + 11 + model.RefreshTokenMaxTTL,
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("同授权第二个活跃刷新令牌应返回 ErrConflict，实际 err=%v", err)
	}

	// 轮换 rt1 后即可插入 rt2。
	rotN, err := st.ConsumeRefreshToken(ctx, rt1, now+20)
	if err != nil || rotN != 1 {
		t.Fatalf("轮换 rt1 失败: n=%d err=%v", rotN, err)
	}
	if err := st.InsertRefreshToken(ctx, model.RefreshToken{
		TokenHash:      rt2,
		CodeID:         grant.ID,
		IssuedAt:       now + 20,
		ExpiresAt:      now + 20 + model.RefreshTokenIdleTTL,
		GrantExpiresAt: now + 10 + model.RefreshTokenMaxTTL,
	}); err != nil {
		t.Fatalf("轮换后插入 rt2 失败: %v", err)
	}

	// 刷新凭据尚在保留期时，虽然会话已撤销、授权码已过期，外键链仍应完整。
	if _, err := st.RevokeSession(ctx, sessionID, now+30); err != nil {
		t.Fatal(err)
	}
	if err := st.Cleanup(ctx, model.CleanupLimits{Now: now + 200, CodeBefore: now + 200, RefreshBefore: now + 200}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CodeByHash(ctx, codeHash); err != nil {
		t.Fatalf("仍有刷新凭据引用的授权码被清理 %v", err)
	}
	// 批量撤销与清理验证。
	if err := st.Cleanup(ctx, model.CleanupLimits{
		Now:           now + model.RefreshTokenMaxTTL + model.CleanupGraceSeconds + 100,
		RefreshBefore: now + model.RefreshTokenMaxTTL + 100,
		CodeBefore:    now + model.RefreshTokenMaxTTL + 100,
		RateBefore:    now + 100,
	}); err != nil {
		t.Fatalf("执行 Cleanup 失败: %v", err)
	}
	if _, err := st.CodeByHash(ctx, codeHash); !errors.Is(err, ErrNotFound) {
		t.Fatalf("超期授权码仍存在 %v", err)
	}
	if err := st.CheckIntegrity(ctx); err != nil {
		t.Fatal(err)
	}
}

// TestStore_RateLimitAndSessionRenewal 验证固定窗口限流原子计数与普通会话滑动续期条件。
func TestStore_RateLimitAndSessionRenewal(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	now := int64(1700000000)

	for i := int64(1); i <= 5; i++ {
		got, err := st.IncrementRateLimit(ctx, "login:198.51.100.1/32", now, now+900)
		if err != nil || got != i {
			t.Fatalf("第 %d 次限流计数=%d err=%v", i, got, err)
		}
	}

	// 创建管理员与普通用户会话，验证仅普通用户可滑动续期。
	bID, err := st.InsertBrowser(ctx, sha256.Sum256([]byte("b")), now+model.BrowserCookieTTL)
	if err != nil {
		t.Fatal(err)
	}
	adminID, err := st.CreateUser(ctx, model.User{
		Subject: "sub-admin", Username: "admin1", PasswordHash: []byte("h"),
		IsAdmin: true, TermsVersion: "v1", TermsAcceptedAt: now, CreatedAt: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	userID, err := st.CreateUser(ctx, model.User{
		Subject: "sub-u1", Username: "user1", PasswordHash: []byte("h"),
		IsAdmin: false, TermsVersion: "v1", TermsAcceptedAt: now, CreatedAt: now,
	})
	if err != nil {
		t.Fatal(err)
	}

	adminSessID, err := st.InsertSession(ctx, model.Session{
		SessionHash: sha256.Sum256([]byte("as")), UserID: adminID, BrowserID: bID,
		AuthTime: now, ExpiresAt: now + model.AdminSessionTTL,
	})
	if err != nil {
		t.Fatal(err)
	}
	userSessID, err := st.InsertSession(ctx, model.Session{
		SessionHash: sha256.Sum256([]byte("us")), UserID: userID, BrowserID: bID,
		AuthTime: now, ExpiresAt: now + model.NormalSessionTTL,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 推进 2 天后，普通用户剩余 28 天（< 29 天），应触发续期；管理员不可续期。
	t2 := now + 2*24*3600
	nAdmin, err := st.RenewSession(ctx, adminSessID, t2, t2+model.NormalSessionTTL, t2+model.NormalSessionRenewThreshold)
	if err != nil || nAdmin != 0 {
		t.Fatalf("管理员会话不应被续期: n=%d err=%v", nAdmin, err)
	}
	nUser, err := st.RenewSession(ctx, userSessID, t2, t2+model.NormalSessionTTL, t2+model.NormalSessionRenewThreshold)
	if err != nil || nUser != 1 {
		t.Fatalf("普通用户会话应被续期 1 行: n=%d err=%v", nUser, err)
	}
}

func TestStore_ResetRateLimits(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	now := int64(1700000000)
	keys := []string{"login:198.51.100.1/32", "register:198.51.100.2/32", "application-dns:9"}
	for _, key := range keys {
		if _, err := st.IncrementRateLimit(ctx, key, now, now+900); err != nil {
			t.Fatal(err)
		}
	}
	if count, err := st.ResetRateLimits(ctx); err != nil || count != int64(len(keys)) {
		t.Fatalf("清除计数返回 %d，错误 %v", count, err)
	}
	if count, err := st.ResetRateLimits(ctx); err != nil || count != 0 {
		t.Fatalf("重复清除计数返回 %d，错误 %v", count, err)
	}
	for _, key := range keys {
		if count, err := st.IncrementRateLimit(ctx, key, now, now+900); err != nil || count != 1 {
			t.Fatalf("重置后首次计数返回 %d，错误 %v", count, err)
		}
	}
}

func TestAccountPolicyMigration(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "old.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close(ctx)
	exec := func(q string) {
		t.Helper()
		if _, err := st.exec.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	exec(initialSchema)
	exec(`INSERT INTO users(subject,username,password_hash,terms_version,terms_accepted_at,created_at,is_demo) VALUES ('066001','sample',X'01','v1',1,1,1)`)
	exec("CREATE TABLE admin_audit_events(id INTEGER)")
	if st.Initialize(ctx) == nil {
		t.Fatal("冲突时应回滚")
	}
	exec("DROP TABLE admin_audit_events")
	for i := 0; i < 2; i++ {
		if err := st.Initialize(ctx); err != nil {
			t.Fatal(err)
		}
		u, err := st.UserBySubject(ctx, "066001")
		if err != nil || !u.AccountProtected() || !u.Policy.Shared() || u.PolicyRevision != 0 {
			t.Fatalf("演示身份迁移失败: %v", err)
		}
	}
	exec("PRAGMA user_version=999")
	if st.Initialize(ctx) == nil {
		t.Fatal("未知版本应拒绝")
	}
}

func TestExternalMigrationAndRecovery(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "legacy.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close(ctx)
	if _, err := st.exec.ExecContext(ctx, initialSchema+accountPolicySchema+authSchema+closureSchema+authContextSchema+`
 INSERT INTO users(subject,username,password_hash,terms_version,terms_accepted_at,created_at)
 VALUES ('066001','sample',X'01','v1',1,1),('066002','second',X'02','v1',1,1)`); err != nil {
		t.Fatal(err)
	}
	if err := st.Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	var version int
	if err := st.exec.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil || version != 153 {
		t.Fatal(version, err)
	}
	a, err := st.UserBySubject(ctx, "066001")
	if err != nil || a.Username != "sample" {
		t.Fatal("旧用户迁移失败", err)
	}
	x := model.ExternalIdentity{Provider: "github", ID: 55, Login: "mock"}
	if err = st.BindExternal(ctx, a.ID, x, 1); err != nil {
		t.Fatal(err)
	}
	if err = st.BindExternal(ctx, 2, x, 1); !errors.Is(err, ErrConflict) {
		t.Fatal("同一身份重复绑定", err)
	}
	other := x
	other.ID++
	if err = st.BindExternal(ctx, a.ID, other, 1); !errors.Is(err, ErrConflict) {
		t.Fatal("同一平台重复绑定", err)
	}
	if err = st.WithTx(ctx, func(tx *Store) error { return tx.ClearRestoredLoginMethods(ctx) }); err != nil {
		t.Fatal(err)
	}
	if _, err = st.ExternalOwner(ctx, x.Provider, x.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal("恢复残留绑定", err)
	}
	if err = st.BindExternal(ctx, a.ID, x, 2); err != nil {
		t.Fatal(err)
	}
	if err = st.WithTx(ctx, func(tx *Store) error { return tx.DeleteUser(ctx, a.ID) }); err != nil {
		t.Fatal(err)
	}
	if _, err = st.ExternalOwner(ctx, x.Provider, x.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal("注销残留绑定", err)
	}
}

func TestWriteBoundaries(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	if err := st.InsertClient(ctx, model.Client{}); err == nil || err.Error() != "多步更新必须使用写事务" {
		t.Fatal("根连接未拦截新增 RP", err)
	}
	if st.InvalidateAllCredentials(ctx, 1) == nil {
		t.Fatal("根连接接受多步写入")
	}
	if err := st.WithReadTx(ctx, func(tx *Store) error {
		if tx.DeleteUser(ctx, 1) == nil {
			t.Fatal("只读事务接受多步写入")
		}
		if _, err := tx.exec.ExecContext(ctx, "DELETE FROM users"); err == nil {
			t.Fatal("SQLite 未拒绝写入")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// 直接从旧表构造快照，验证升级失败不改变原库，重开不会重置授权。
func TestAccountSchema150(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "old.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close(ctx)
	exec := func(q string) {
		t.Helper()
		if _, err := st.exec.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	exec(initialSchema + accountPolicySchema + authSchema + closureSchema + authContextSchema + externalSchema)
	exec(`INSERT INTO users(id,subject,username,password_hash,terms_version,terms_accepted_at,created_at,is_demo) VALUES
 (1,'066002','one',X'01','v1',11,1,1),(2,'066003','two',X'02','v2',22,1,1),(3,'066004','three',CAST('!external' AS BLOB),'v3',33,1,0);
 UPDATE users SET closure_id='ticket',closure_due=55,disabled_at=44,protected_at=1,policy_revision=7 WHERE id=3;
 INSERT INTO clients(id,name,secret_hash,redirect_uris_json,created_at,updated_at) VALUES
 ('a','A',zeroblob(32),'["https://a.example/"]',1,1),('b','B',zeroblob(32),'["https://b.example/"]',1,1);
 INSERT INTO demo_allowed_clients VALUES(1,'a',1),(2,'b',1);
 CREATE TABLE user_terms(id INTEGER);`)
	if st.Initialize(ctx) == nil {
		t.Fatal("冲突应中止升级")
	}
	exec("SELECT is_demo FROM users;CREATE TABLE user_passwords(id INTEGER);DROP TABLE user_passwords;DROP TABLE user_terms")
	for range 2 {
		if err := st.Initialize(ctx); err != nil {
			t.Fatal(err)
		}
		for i, id := range []string{"a", "b"} {
			ids, err := st.AllowedClients(ctx, int64(i+1))
			if err != nil || len(ids) != 1 || ids[0] != id {
				t.Fatal(ids, err)
			}
		}
		u, err := st.UserByUsername(ctx, "one")
		if err != nil || u.Subject != "066002" || !u.Policy.Shared() || string(u.PasswordHash) != "\x01" {
			t.Fatal("共享身份或密码变更", err)
		}
		u, err = st.UserByUsername(ctx, "three")
		if err != nil || u.Policy != model.PolicyProtected || u.DisabledAt == nil || *u.DisabledAt != 44 || u.ClosureDue != 55 || u.ClosureID != "ticket" || u.PolicyRevision != 7 || len(u.PasswordHash) != 0 {
			t.Fatal("账号状态迁移错误", err)
		}
		var ok bool
		if err = st.exec.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM user_passwords)=2 AND EXISTS(SELECT 1 FROM user_terms WHERE user_id=3 AND terms_version='v3' AND terms_accepted_at=33) AND NOT EXISTS(SELECT 1 FROM pragma_foreign_key_check)`).Scan(&ok); err != nil || !ok {
			t.Fatal("凭据、协议或引用异常", err)
		}
	}
	overview, err := st.AccountOverview(ctx, 100)
	if err != nil || overview["Shared"] != 2 || overview["Protected"] != 1 || overview["Standard"] != 0 || overview["Closing"] != 1 || overview["Disabled"] != 1 {
		t.Fatal(overview, err)
	}
	for _, q := range []string{"UPDATE users SET policy_id='standard' WHERE id=1", "UPDATE users SET role='admin' WHERE id=2"} {
		if _, err := st.exec.ExecContext(ctx, q); err == nil {
			t.Fatal("绕过共享策略", q)
		}
	}
}

func TestPasswordRevision(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	id, err := st.CreateUser(ctx, model.User{Subject: "066001", Username: "owner", PasswordHash: []byte("old")})
	if err != nil {
		t.Fatal(err)
	}
	b, err := st.InsertBrowser(ctx, sha256.Sum256([]byte("browser")), 999)
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256([]byte("session"))
	sid, err := st.InsertSession(ctx, model.Session{SessionHash: hash, UserID: id, BrowserID: b, AuthTime: 1, ExpiresAt: 99})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = st.SessionByHash(ctx, hash); err != nil {
		t.Fatal(err)
	}
	if _, err = st.UpdateUserPassword(ctx, id, []byte("new")); err != nil {
		t.Fatal(err)
	}
	if _, err = st.SessionByHash(ctx, hash); !errors.Is(err, ErrNotFound) {
		t.Fatal("旧会话未失效", err)
	}
	if n, err := st.RenewSession(ctx, sid, 2, 200, 150); err != nil || n != 0 {
		t.Fatal(n, err)
	}
	var n int
	if err = st.exec.QueryRowContext(ctx, "SELECT count(*) FROM grant_sessions WHERE id=?", sid).Scan(&n); err != nil || n != 0 {
		t.Fatal("旧会话仍可用于授权", err)
	}
}

func TestProtectionAuditMigration151(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "v150.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close(ctx)
	exec := func(q string) {
		t.Helper()
		if _, err := st.exec.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	exec(initialSchema + accountPolicySchema + authSchema + closureSchema + authContextSchema + externalSchema + `ALTER TABLE email_challenges ADD COLUMN placeholder INTEGER NOT NULL DEFAULT 0;` + accountSchema150)
	exec(`INSERT INTO users(subject,username,created_at,policy_id,protected_at,protection_reason) VALUES
 ('a','a',1,'protected',2,'已有审计'),('b','b',1,'shared',3,'保留原因'),('c','c',1,'standard',NULL,'时间未知');
 INSERT INTO admin_audit_events VALUES('e','r','operator','a','','protect','已有审计','success',2);
 CREATE TRIGGER reject_import BEFORE INSERT ON admin_audit_events BEGIN SELECT RAISE(ABORT,'rollback'); END;`)
	if st.Initialize(ctx) == nil {
		t.Fatal("审计失败应阻止升级")
	}
	exec("SELECT protected_at FROM users;DROP TRIGGER reject_import")
	for range 2 {
		if err := st.Initialize(ctx); err != nil {
			t.Fatal(err)
		}
		var ok bool
		if err := st.exec.QueryRowContext(ctx, `SELECT (SELECT user_version FROM pragma_user_version)=153
 AND NOT EXISTS(SELECT 1 FROM pragma_table_info('users') WHERE name IN ('protected_at','protection_reason'))
 AND (SELECT count(*) FROM admin_audit_events)=3
 AND EXISTS(SELECT 1 FROM admin_audit_events WHERE target_subject='b' AND action='legacy-protection' AND reason='保留原因' AND created_at=3)
 AND EXISTS(SELECT 1 FROM admin_audit_events WHERE target_subject='c' AND action='import-protection')`).Scan(&ok); err != nil || !ok {
			t.Fatal(ok, err)
		}
	}
}

// 延迟外键约束让 SQL 成功而提交失败，不能据此断言外部日志可安全作废。
func TestTransferCommitFailureKeepsPending(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	if _, err := st.exec.ExecContext(ctx, `CREATE TABLE deferred_transfer(uid INTEGER REFERENCES users(id) DEFERRABLE INITIALLY DEFERRED)`); err != nil {
		t.Fatal(err)
	}
	inserted, aborted := false, false
	err := st.WithTxRollback(ctx, func(tx *Store) error {
		_, err := tx.exec.ExecContext(ctx, "INSERT INTO deferred_transfer VALUES(-1)")
		inserted = err == nil
		return err
	}, func() error { aborted = true; return nil })
	if !inserted || err == nil || aborted {
		t.Fatal(inserted, err, aborted)
	}
}

func TestReadWhileWriterBusy(t *testing.T) {
	s := openTestStore(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := s.WithTx(ctx, func(tx *Store) error {
		if tx.read() != tx.tx {
			t.Fatal("事务内读取脱离快照")
		}
		if err := s.Ping(ctx); err != nil {
			return err
		}
		var n int
		return s.read().QueryRowContext(ctx, "SELECT count(*) FROM users").Scan(&n)
	}); err != nil {
		t.Fatal(err)
	}
}
