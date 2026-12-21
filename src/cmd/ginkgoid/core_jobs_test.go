package main

import (
	"context"
	"encoding/binary"
	"io"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/mailer"
	"github.com/lushi78778/GinkgoID/src/internal/storage"
	"github.com/lushi78778/GinkgoID/src/internal/storage/storagetest"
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
	if err := runBootstrap(context.Background(), []string{"approve-recovery", "AAAAAAAAAAAAAAAAAAAAAA"}, lookup, io.Discard); err == nil || err.Error() != "用法：bootstrap create 用户名 或 bootstrap reissue" {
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

// 每轮只给首封邮件执行机会，模拟慢 SMTP 在领取后耗尽时间。后续轮次应覆盖全部队列。
func TestJobQueueProgress(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, d storage.Driver) {
		ctx := t.Context()
		s := storagetest.Open(t, d)
		if err := storage.Init(ctx, s, "https://id.example.org", time.Now()); err != nil {
			t.Fatal(err)
		}
		lock, err := s.AcquireInstanceLock(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer lock.Release()
		rt := &coreRuntime{Store: s, lock: lock}
		exec := func(q string, args ...any) {
			t.Helper()
			if _, err := s.Exec(ctx, q, args...); err != nil {
				t.Fatal(err)
			}
		}
		binding := make([]byte, 16)
		exec("INSERT INTO users(id,subject,username,username_key,created_at) VALUES(17,?,'alice','alice',1)", binding)
		exec("INSERT INTO user_emails(user_id,binding_id,address,address_key,verified_at) VALUES(17,?,'a@example.org','a@example.org',1)", binding)
		for i := range 3 {
			id := make([]byte, 32)
			id[0] = byte(i)
			exec("INSERT INTO privacy_outbox VALUES(?,17,'requested',1,0,1000)", id)
			exec("INSERT INTO security_notices(event_id,kind,address,available_at,expires_at,attempts) VALUES(?,'role','a@example.org',1,1000,0)", id)
			exec("INSERT INTO unlink_notices VALUES(?,?,'github',1,0)", id, binding)
		}
		j := coreJobs{enabled: true}
		for i, body := range []string{"冷静期", "管理员", "解除"} {
			tick, cancel := context.WithCancel(ctx)
			now := int64(20 + i)
			id := make([]byte, 32)
			id[0] = byte(i)
			exec("INSERT INTO passkey_challenges(scope_hash,challenge_hash,session_data,expires_at) VALUES(?,?,?,?)", id, id, []byte("{}"), now)
			sent := 0
			j.send = func(_ context.Context, m mailer.Message) error {
				sent++
				if !strings.Contains(m.Body, body) || rt.stats.cleaned.Load() != int64(i+1) {
					t.Error("未按轮次选择队列或未优先清理")
				}
				cancel()
				return mailer.ErrBusy
			}
			err := j.tick(tick, rt, now)
			cancel()
			if err != nil || sent != 1 || rt.stats.mailFailures.Load() != int64(i+1) || rt.stats.lastCleanup.Load() != now {
				t.Fatal(i, err, sent, rt.stats.mailFailures.Load())
			}
		}
		// 仅统计已到期且仍可投递的通知，过期但尚未清理的记录不能算积压。
		now := time.Now().Unix()
		exec("UPDATE privacy_outbox SET available_at=?, expires_at=?", now-1, now)
		exec("UPDATE privacy_outbox SET expires_at=? WHERE event_id=?", now+600, make([]byte, 32))
		exec("INSERT INTO closures VALUES(17,?,1,?,'test')", make([]byte, 32), now)
		l, srv, err := rt.metrics("127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		w := httptest.NewRecorder()
		srv.Handler.ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
		for _, want := range []string{"ginkgoid_cleanup_passes_total 3", "ginkgoid_cleanup_backlog 0", "ginkgoid_cleanup_rows_total 3", "ginkgoid_cleanup_last_success_timestamp_seconds 22", "ginkgoid_privacy_job_errors_total 0", "ginkgoid_notification_errors_total 3", "ginkgoid_privacy_outbox_due 1", "ginkgoid_closures_due 1"} {
			if !strings.Contains(w.Body.String(), want+"\n") {
				t.Errorf("缺少指标 %s", want)
			}
		}

		// 同一轮中发现实例锁丢失应停止后续队列。
		sent := 0
		j.send = func(context.Context, mailer.Message) error {
			sent++
			if err := lock.Release(); err != nil {
				t.Fatal(err)
			}
			return nil
		}
		if err := j.tick(ctx, rt, 24); err == nil || sent != 1 {
			t.Fatal("丢锁后未停止", err, sent)
		}
	})
}

func TestCleanupCatchUp(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, d storage.Driver) {
		ctx := t.Context()
		s := storagetest.Open(t, d)
		if err := storage.Init(ctx, s, "https://id.example.org", time.Now()); err != nil {
			t.Fatal(err)
		}
		lock, err := s.AcquireInstanceLock(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer lock.Release()
		rt := &coreRuntime{Store: s, lock: lock}
		// 513 条同秒过期，另留一条有效记录，覆盖末批和探测多读的一行。
		args := make([]any, 0, 1028)
		for i := range 514 {
			key := make([]byte, 32)
			binary.BigEndian.PutUint64(key, uint64(i))
			args = append(args, key, 1+i/513)
		}
		q := "INSERT INTO security_budgets(bucket,key_digest,window_start,window_end,count) VALUES " + strings.TrimSuffix(strings.Repeat("('burst',?,0,?,1),", 514), ",")
		if _, err := s.Exec(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
		j := coreJobs{enabled: true}
		for i := range 2 {
			if err := j.tick(ctx, rt, 1); err != nil {
				t.Fatal(err)
			}
			if rt.stats.cleaned.Load() != int64(512+i) || rt.stats.cleanupPasses.Load() != int64(4+i) || rt.stats.backlog.Load() != int64(1-i) || rt.stats.cleanupNS.Load() <= 0 {
				t.Fatal("清理分批或积压状态错误", rt.stats.cleaned.Load(), rt.stats.cleanupPasses.Load(), rt.stats.backlog.Load())
			}
		}
		var left int
		if err := s.QueryRow(ctx, "SELECT COUNT(*) FROM security_budgets WHERE window_end=2").Scan(&left); err != nil || left != 1 {
			t.Fatal(left, err)
		}
	})
}
