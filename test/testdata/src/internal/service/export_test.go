package service

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

func TestDataExports(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t, false, false)
	session, browser, _ := env.setupVerifiedAdminAndRP(t)
	if err := env.svcs.Maintenance.RunCleanup(ctx); err != nil {
		t.Fatal(err)
	}
	overview, err := env.svcs.Account.Overview(ctx, AdminActor{SessionCredential: session, BrowserCredential: browser})
	if err != nil || overview["Ran"] != 1 || overview["Failed"] != 0 || overview["DBKiB"] <= 0 || overview["Schema"] <= 0 || overview["MailSent"] < 1 {
		t.Fatal(overview, err)
	}
	export := func(admin bool) ([]byte, error) {
		file, err := env.svcs.Account.ExportData(ctx, session, browser, "owner-password-123", admin, "", "")
		if err != nil {
			return nil, err
		}
		return file.Data, env.svcs.Account.FinishExport(ctx, file, true)
	}
	data, err := export(true)
	if err != nil || !bytes.HasPrefix(data, []byte("\xef\xbb\xbf")) || !bytes.Contains(data, []byte("owner")) {
		t.Fatal("用户清单生成失败", err)
	}
	for _, v := range []string{"=1+1", " +123", "-1", "@SUM", "\tcmd"} {
		if !strings.HasPrefix(csvText(v), "'") {
			t.Fatal("未防护公式")
		}
	}
	data, err = export(false)
	if err != nil {
		t.Fatal(err)
	}
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil || len(z.File) != 8 {
		t.Fatal("个人包不完整", err)
	}
	for _, f := range z.File {
		r, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(r)
		r.Close()
		if err != nil || bytes.Contains(b, []byte(session)) || bytes.Contains(b, []byte("owner-password-123")) || bytes.Contains(b, []byte("PasswordHash")) {
			t.Fatal("不应导出凭据", f.Name)
		}
	}
	env.execTestSQL(t, "UPDATE users SET is_admin=0")
	if _, err := export(true); !errors.Is(err, ErrForbidden) {
		t.Fatal("普通用户越权导出", err)
	}
	env.execTestSQL(t, "UPDATE users SET is_demo=1")
	if _, err := export(false); !errors.Is(err, ErrForbidden) {
		t.Fatal("演示账号导出", err)
	}
}

func TestExportLimitAndDisconnect(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t, false, false)
	session, browser, _ := env.setupVerifiedAdminAndRP(t)
	a := env.svcs.Account
	env.execTestSQL(t, `WITH RECURSIVE ids(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM ids WHERE i<500)
 INSERT INTO users(subject,username,password_hash,terms_version,terms_accepted_at,created_at)
 SELECT printf('%06d',70000+i),'sample'||i,X'01','v1',1,1 FROM ids`)
	export := func(state string) (*ExportFile, error) {
		return a.ExportData(ctx, session, browser, "owner-password-123", true, "", state)
	}
	if _, err := export(""); !errors.Is(err, ErrExportLimit) {
		t.Fatal("超过上限未拒绝", err)
	}
	f, err := export("pending")
	if err != nil || bytes.Count(f.Data, []byte("\n")) != 501 {
		t.Fatal("500 条导出不完整", err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := a.FinishExport(canceled, f, false); err != nil {
		t.Fatal(err)
	}
	if err := a.FinishExport(ctx, f, true); err == nil {
		t.Fatal("终态被改写")
	}
	events, err := a.AuditLog(ctx, AdminActor{SessionCredential: session, BrowserCredential: browser}, "", "", "account-csv", "", "")
	if err != nil || len(events) != 1 || events[0].Result != "interrupted" {
		t.Fatal("断流未被记录", err)
	}
}

func TestAuditDateAndDeniedExport(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t, false, false)
	session, browser, _ := env.setupVerifiedAdminAndRP(t)
	a := env.svcs.Account
	actor := AdminActor{SessionCredential: session, BrowserCredential: browser}
	if _, err := a.ExportData(ctx, session, browser, "invalid-password", true, "", ""); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatal(err)
	}
	date := time.Unix(a.rt.nowUnix(), 0).In(time.FixedZone("UTC+8", 28800))
	day := date.Format(time.DateOnly)
	events, err := a.AuditLog(ctx, actor, "", "", "export-confirm", day, day)
	if err != nil || len(events) != 1 || events[0].Result != "denied" || events[0].Reason != "" {
		t.Fatal("验证失败审计异常", err)
	}
	if _, err := a.AuditLog(ctx, actor, "", "", "", date.AddDate(0, 0, 1).Format(time.DateOnly), day); !errors.Is(err, ErrInvalidInput) {
		t.Fatal("接受逆序日期")
	}
	rows, err := a.ManagedAccounts(ctx, actor, "", "admin", "", 1)
	if err != nil || len(rows) != 1 || rows[0].Matches != 1 {
		t.Fatal("筛选计数不一致", err)
	}
}

func TestPersonalExportDates(t *testing.T) {
	ctx := context.Background()
	e := newTestEnv(t, false, false)
	session, browser, _ := e.setupVerifiedAdminAndRP(t)
	a := e.svcs.Account
	export := func(from, to string) (*ExportFile, error) {
		return a.ExportRange(ctx, session, browser, "owner-password-123", false, "", "", from, to)
	}
	day := time.Unix(a.rt.nowUnix(), 0).In(time.FixedZone("UTC+8", 28800)).Format(time.DateOnly)
	if _, err := export(day, ""); !errors.Is(err, ErrInvalidInput) {
		t.Fatal(err)
	}
	e.execTestSQL(t, `WITH RECURSIVE ids(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM ids WHERE i<5001)
 INSERT INTO auth_events(user_id,method,result,source,first_at,last_at,expires_at)
 SELECT 1,'old','ok','',1,1,9999999999 FROM ids`)
	if _, err := export("", ""); !errors.Is(err, ErrExportLimit) {
		t.Fatal(err)
	}
	f, err := export(day, day)
	if err != nil {
		t.Fatal(err)
	}
	z, err := zip.NewReader(bytes.NewReader(f.Data), int64(len(f.Data)))
	if err != nil {
		t.Fatal(err)
	}
	file, err := z.Open("login_events.json")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	data, err := io.ReadAll(file)
	if err != nil || bytes.Contains(data, []byte(`"old"`)) || !bytes.Contains(data, []byte("password")) {
		t.Fatal("日期筛选错误", err)
	}
	w := archiveWriter{ctx: ctx, remaining: 1, dst: new(bytes.Buffer)}
	if _, err := w.Write([]byte("ab")); !errors.Is(err, ErrSummaryLimit) || w.dst.Len() != 0 {
		t.Fatal("超限写入", err)
	}
}
