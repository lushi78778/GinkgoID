package identity

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/storage"
	"github.com/lushi78778/GinkgoID/src/internal/storage/storagetest"
)

func TestHistoricalRecovery(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, d storage.Driver) {
		ctx := t.Context()
		src, dst := newTestStore(t, d), newTestStore(t, d)
		h, now := testHasher(t), time.Now().Unix()
		old, _ := bootstrapPasswordAdmin(t, src, h, "historical", "old@example.org", now-60)
		closing := registerUser(t, src, h, "closing", "closing@example.org", "registration", now-60)
		other := registerUser(t, src, h, "shared", "shared@example.org", "registration", now-60)
		// 快照中已有注销申请或共享策略的账号保持冻结。
		if _, err := src.Exec(ctx, "INSERT INTO closures(user_id,ticket,started,due_at,rule) VALUES(?,?,?,?,?)", closing.ID, make([]byte, 32), now-100, now+600, "rule"); err != nil {
			t.Fatal(err)
		}
		if _, err := src.Exec(ctx, "UPDATE account_policies SET client_mode='allowlist' WHERE user_id=?", other.ID); err != nil {
			t.Fatal(err)
		}
		archive := bytes.Repeat([]byte{3}, 32)
		data, err := storage.Backup(ctx, src, archive, KeyReference(testCodeKey()))
		if err != nil {
			t.Fatal(err)
		}
		_, plan, err := storage.RecoveryPlan(ctx, dst, data, archive)
		if err != nil {
			t.Fatal(err)
		}
		if err = storage.ApplyRecovery(ctx, dst, data, archive, plan); err != nil {
			t.Fatal(err)
		}
		root, _ := bootstrapPasswordAdmin(t, dst, h, "newowner", "new@example.org", now-60)
		enrolled := enrollTestFactor(t, dst, h, root.Username, "admin-password-123", now-60)
		b := NewBrowserToken()
		first, err := LoginPassword(ctx, dst, h, root.Username, "admin-password-123", "source", b, now)
		if err != nil {
			t.Fatal(err)
		}
		m, _ := NewMFA(testCodeKey())
		r, err := m.VerifyTOTP(ctx, dst, first.Token, b, enrollmentCode(t, enrolled, now), atUnix(now))
		if err != nil {
			t.Fatal(err)
		}
		admin := Operator{r.Token, b}
		op := func(u User, action string) error {
			return admin.ManageUser(ctx, dst, u.Subject, securityVersion(t, dst, u.ID), action, "独立复核记录", "")
		}
		if err = op(old, "historical_approve"); !errors.Is(err, ErrForbidden) {
			t.Fatal("隔离时批准", err)
		}
		if err = ConfirmRecovery(ctx, dst, testCodeKey(), plan, func() error { return nil }); err != nil {
			t.Fatal(err)
		}
		// 隔离确认会撤销管理员会话，重新完成当前步之后的 TOTP。
		b = NewBrowserToken()
		first, err = LoginPassword(ctx, dst, h, root.Username, "admin-password-123", "source", b, now+30)
		if err != nil {
			t.Fatal(err)
		}
		r, err = m.VerifyTOTP(ctx, dst, first.Token, b, enrollmentCode(t, enrolled, now+30), atUnix(now+30))
		if err != nil {
			t.Fatal(err)
		}
		admin = Operator{r.Token, b}
		// 测试时钟向后偏移的模拟会话无法用于正式管理，保持当前服务器时间一致。
		if _, err = dst.Exec(ctx, "UPDATE login_credentials SET issued_at=? WHERE user_id=?", now, root.ID); err != nil {
			t.Fatal(err)
		}
		if err = op(old, "enable"); !errors.Is(err, ErrForbidden) {
			t.Fatal("直接启用历史账号", err)
		}
		for _, u := range []User{closing, other} {
			if err = op(u, "historical_approve"); !errors.Is(err, ErrForbidden) {
				t.Fatal("错误历史账号进入重建", u.Username, err)
			}
		}
		const email = "old@example.org"
		limits := DefaultBudgetLimits()
		limits.AddressLimit = 20
		issue := func() emailChallenge {
			t.Helper()
			msg, err := requestPasswordReset(ctx, dst, testCodeKey(), limits, email, "source", now)
			if err != nil {
				t.Fatal(err)
			}
			return msg
		}
		if msg := issue(); !msg.Placeholder {
			t.Fatal("未经批准即签发")
		}
		if err = op(old, "historical_approve"); err != nil {
			t.Fatal(err)
		}
		list, err := admin.Users(ctx, dst, 0)
		if err != nil || len(list) != 4 || !list[0].Historical || !list[0].ReviewEligible || !list[0].ReviewExists {
			t.Fatal(list, err)
		}
		firstMail := issue()
		if firstMail.Placeholder {
			t.Fatal("批准后仍无法发信")
		}
		if err = op(old, "historical_cancel"); err != nil {
			t.Fatal(err)
		}
		agree := ResetAgreement{Terms: "T2", Privacy: "P2", AcceptedTerms: true, AcceptedPrivacy: true}
		reset := func(msg emailChallenge, a ResetAgreement) error {
			return ConfirmPasswordReset(ctx, dst, h, testCodeKey(), msg.Challenge, email, msg.Code, "new-password-123", a, atUnix(now+1))
		}
		if err = reset(firstMail, agree); !errors.Is(err, ErrInvalidCode) {
			t.Fatal("撤销后旧验证码有效", err)
		}
		if err = op(old, "historical_approve"); err != nil {
			t.Fatal(err)
		}
		expiring := issue()
		if _, err = dst.Exec(ctx, "UPDATE historical_recoveries SET expires_at=? WHERE user_id=?", now, old.ID); err != nil {
			t.Fatal(err)
		}
		if msg := issue(); !msg.Placeholder {
			t.Fatal("过期复核仍发信")
		}
		if err = reset(expiring, agree); !errors.Is(err, ErrInvalidCode) {
			t.Fatal("过期复核仍能重建", err)
		}
		if err = op(old, "historical_approve"); err != nil {
			t.Fatal(err)
		}
		var oldBinding []byte
		if err = dst.QueryRow(ctx, "SELECT binding_id FROM user_emails WHERE user_id=?", old.ID).Scan(&oldBinding); err != nil {
			t.Fatal(err)
		}
		second, third := issue(), issue()
		if err = reset(second, ResetAgreement{}); err == nil {
			t.Fatal("未重新确认协议")
		}
		wait := make(chan error, 2)
		go func() { wait <- reset(second, agree) }()
		go func() { wait <- reset(third, agree) }()
		x, y := <-wait, <-wait
		if x != nil {
			x, y = y, x
		}
		if x != nil || !errors.Is(y, ErrInvalidCode) {
			t.Fatal("并发重建", x, y)
		}
		after, err := UserByID(ctx, dst, old.ID)
		if err != nil || after.Subject != old.Subject || after.Status != string(StatusActive) {
			t.Fatal(after, err)
		}
		if err = op(old, "historical_approve"); err == nil {
			t.Fatal("已完成账号重复批准")
		}
		policy, err := PolicyOf(ctx, dst, old.ID)
		if err != nil || !policy.CanEditIdentity || !policy.RequireMFA || policy.ClientMode != ClientModeAll {
			t.Fatal(policy, err)
		}
		var roles int
		if err = dst.QueryRow(ctx, "SELECT COUNT(*) FROM user_roles WHERE user_id=?", old.ID).Scan(&roles); err != nil || roles != 0 {
			t.Fatal(roles, err)
		}
		if oldLogin, err := CheckPassword(ctx, dst, h, old.ID, "admin-password-123"); err != nil || oldLogin {
			t.Fatal("旧密码有效", err)
		}
		if newLogin, err := CheckPassword(ctx, dst, h, old.ID, "new-password-123"); err != nil || !newLogin {
			t.Fatal("新密码无效", err)
		}
		var binding []byte
		var verifiedAt int64
		if err = dst.QueryRow(ctx, "SELECT binding_id,verified_at FROM user_emails WHERE user_id=?", old.ID).Scan(&binding, &verifiedAt); err != nil || bytes.Equal(binding, oldBinding) || verifiedAt != now+1 {
			t.Fatal("邮箱绑定未重建", err)
		}
		var terms, privacy string
		if err = dst.QueryRow(ctx, "SELECT terms_version,privacy_version FROM signup_agreements WHERE user_id=?", old.ID).Scan(&terms, &privacy); err != nil || terms != "T2" || privacy != "P2" {
			t.Fatal(terms, privacy, err)
		}
		b = NewBrowserToken()
		first, err = LoginPassword(ctx, dst, h, old.Username, "new-password-123", "source", b, now+2)
		if err != nil || !first.FirstOnly {
			t.Fatal("没有要求重新登记动态码", first, err)
		}
		if _, err = SessionUser(ctx, dst, first.Token, b, now+2); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatal("未登记动态码获得正式会话", err)
		}
		e, err := m.BeginEnrollment(ctx, dst, first.Token, b, now+2)
		if err != nil {
			t.Fatal(err)
		}
		r, err = m.ActivateAndRenew(ctx, dst, first.Token, b, e.Packet, enrollmentCode(t, e, now+2), e.Codes[0], atUnix(now+2))
		if err != nil {
			t.Fatal(err)
		}
		if r.Token != "" {
			t.Fatal("首次登记后应重新登录")
		}
		first, err = LoginPassword(ctx, dst, h, old.Username, "new-password-123", "source", b, now+32)
		if err != nil || !first.FirstOnly {
			t.Fatal(first, err)
		}
		r, err = m.VerifyTOTP(ctx, dst, first.Token, b, enrollmentCode(t, e, now+32), atUnix(now+32))
		if err != nil {
			t.Fatal(err)
		}
		if _, err = SessionUser(ctx, dst, r.Token, b, now+32); err != nil {
			t.Fatal(err)
		}
		if err = op(old, "disable"); err != nil {
			t.Fatal(err)
		}
		if err = op(old, "enable"); err != nil {
			t.Fatal("已重建个人账号不应永久冻结", err)
		}
		newData, err := storage.Backup(ctx, dst, archive, KeyReference(testCodeKey()))
		if err != nil {
			t.Fatal(err)
		}
		snap, err := storage.OpenSnapshot(newData, archive)
		if err != nil {
			t.Fatal(err)
		}
		if _, present := snap.Tables["historical_recoveries"]; present {
			t.Fatal("复核状态不应进入逻辑备份")
		}
	})
}
