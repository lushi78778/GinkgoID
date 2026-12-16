package main

import (
	"context"
	"io"
	"testing"

	"github.com/lushi78778/GinkgoID/src/internal/mailer"
)

func TestCoreJobConfig(t *testing.T) {
	env := map[string]string{}
	lookup := envLookup(env)
	j, err := loadCoreJobs(lookup)
	if err != nil || j.enabled {
		t.Fatal(j.enabled, err)
	}
	env["GINKGOID_CORE_JOBS"] = "unknown"
	if _, err := loadCoreJobs(lookup); err == nil {
		t.Fatal("未知后台模式")
	}
	env["GINKGOID_CORE_JOBS"] = "cleanup"
	j, err = loadCoreJobs(lookup)
	if err != nil || !j.enabled || j.send != nil {
		t.Fatal(err)
	}
	env["GINKGOID_CORE_JOBS"] = "cleanup-mail"
	if _, err := loadCoreJobs(lookup); err == nil {
		t.Fatal("未配置 SMTP")
	}
	env["GINKGOID_SMTP_ADDR"] = "smtp.example.org:465"
	env["GINKGOID_SMTP_FROM"] = "notice@example.org"
	env["GINKGOID_SMTP_USER"] = "notice"
	env["GINKGOID_SMTP_PASSWORD_B64"] = "dGVzdA=="
	if j, err = loadCoreJobs(lookup); err != nil || !j.enabled || j.send == nil {
		t.Fatal(err)
	}
	if err := runBootstrap(context.Background(), []string{"approve-recovery", "AAAAAAAAAAAAAAAAAAAAAA"}, lookup, io.Discard); err == nil || err.Error() != "用法：bootstrap create 用户名、bootstrap reissue 或 bootstrap approve-recovery 主体标识 --confirm" {
		t.Fatal(err)
	}
}

func checkCoreJobs(t *testing.T, lookup func(string) (string, bool)) {
	t.Helper()
	ctx := context.Background()
	rt, closeDB, err := openRuntime(ctx, lookup, false)
	if err != nil {
		t.Fatal(err)
	}
	defer closeDB()
	for _, q := range []string{
		"INSERT INTO users(id,subject,username,username_key,created_at) VALUES(17,?, 'user17','user17',1)",
		"INSERT INTO user_emails(user_id,binding_id,address,address_key,verified_at) VALUES(17,?,'u@example.org','u@example.org',1)",
	} {
		if _, err := rt.Exec(ctx, q, make([]byte, 16)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := rt.Exec(ctx, "INSERT INTO unlink_notices(event_id,binding_id,provider,available_at,attempts) VALUES(?,?,'github',1,0)", make([]byte, 32), make([]byte, 16)); err != nil {
		t.Fatal(err)
	}
	if _, err := rt.Exec(ctx, "INSERT INTO passkey_challenges(scope_hash,challenge_hash,session_data,expires_at) VALUES(?,?,?,2)", make([]byte, 32), make([]byte, 32), []byte("{}")); err != nil {
		t.Fatal(err)
	}
	j := coreJobs{enabled: true}
	if err := j.tick(ctx, rt, 2); err != nil {
		t.Fatal(err)
	}
	var remaining int
	if err := rt.QueryRow(ctx, "SELECT COUNT(*) FROM passkey_challenges").Scan(&remaining); err != nil || remaining != 0 {
		t.Fatal(remaining, err)
	}
	sent := 0
	j.send = func(_ context.Context, m mailer.Message) error {
		if m.To != "u@example.org" {
			t.Fatal("收件人不符")
		}
		sent++
		return nil
	}
	for range 2 {
		if err := j.tick(ctx, rt, 3); err != nil {
			t.Fatal(err)
		}
	}
	if sent != 1 {
		t.Fatal(sent)
	}
	if err := rt.lock.Release(); err != nil {
		t.Fatal(err)
	}
	if err := j.tick(ctx, rt, 4); err == nil {
		t.Fatal("丢锁后继续处理")
	}
}
