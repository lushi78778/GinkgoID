package main

import (
	"context"
	"encoding/base64"
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/identity"
	"github.com/lushi78778/GinkgoID/src/internal/mailer"
	"github.com/lushi78778/GinkgoID/src/internal/storage"
)

// 默认只读。只有显式开启通知才读取邮件凭据，避免迁移、诊断和纯探针依赖 SMTP。
type coreJobs struct {
	enabled   bool
	send      identity.SendMail
	privacy   identity.PrivacyJobs
	nextQueue int
}

func loadCoreJobs(lookup func(string) (string, bool)) (coreJobs, error) {
	get := func(key string) string { v, _ := lookup(key); return strings.TrimSpace(v) }
	switch get("GINKGOID_CORE_JOBS") {
	case "", "off":
		return coreJobs{}, nil
	case "cleanup":
		return coreJobs{enabled: true}, nil
	case "cleanup-mail":
	default:
		return coreJobs{}, errors.New("GINKGOID_CORE_JOBS 仅支持 off、cleanup 或 cleanup-mail")
	}
	password, err := base64.StdEncoding.Strict().DecodeString(get("GINKGOID_SMTP_PASSWORD_B64"))
	if err != nil {
		return coreJobs{}, errors.New("SMTP 密码编码无效")
	}
	sender, err := mailer.New(mailer.Config{Addr: get("GINKGOID_SMTP_ADDR"), Username: get("GINKGOID_SMTP_USER"), From: get("GINKGOID_SMTP_FROM"), Password: strings.TrimRight(string(password), "\r\n")})
	if err != nil {
		return coreJobs{}, err
	}
	return coreJobs{enabled: true, send: sender.Send}, nil
}

func checkJobLock(parent context.Context, rt *coreRuntime) error {
	ctx, cancel := context.WithTimeout(parent, 2*time.Second)
	defer cancel()
	return rt.lock.Check(ctx)
}

// 有积压才追赶。仍用同一截止时间，每批重新核对实例锁，限制写入突发。
// 首批沿用整轮超时，额外批次只在清理开始三秒内启动，为后续通知留出时间。
func runCleanup(ctx context.Context, rt *coreRuntime, now int64) error {
	start := time.Now()
	m := &rt.stats
	defer func() { m.cleanupNS.Add(time.Since(start).Nanoseconds()) }()
	for pass := range 4 {
		if ctx.Err() != nil {
			return nil
		}
		if pass > 0 && time.Since(start) >= 3*time.Second {
			break
		}
		if err := checkJobLock(ctx, rt); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		result, err := identity.CleanupExpired(ctx, rt.Store, now, 128)
		m.cleaned.Add(result.Rows)
		m.cleanupPasses.Add(1)
		if err != nil {
			m.cleanupFailures.Add(1)
			slog.Warn("身份流程清理失败，下一轮重试")
			return nil
		}
		if !result.More {
			m.backlog.Store(0)
			break
		}
		m.backlog.Store(1)
	}
	m.lastCleanup.Store(now)
	return nil
}

// 单实例串行处理，每轮限制数据库工作量和邮件数。记录任务类别，不记录收件人或 SMTP 原文。
func (j *coreJobs) tick(parent context.Context, rt *coreRuntime, now int64) error {
	if !j.enabled {
		return nil
	}
	if err := checkJobLock(parent, rt); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(parent, 15*time.Second)
	defer cancel()
	if err := j.privacy.Run(ctx, rt.Store, now); err != nil {
		rt.stats.privacyFailures.Add(1)
		slog.Warn("注销处置或导出审计核对失败，下一轮重试")
	}
	if ctx.Err() != nil {
		return nil
	}
	if err := runCleanup(ctx, rt, now); err != nil {
		return err
	}
	if j.send == nil {
		return nil
	}

	// SMTP 最长可能占用八秒。轮流选择首队列，避免两个慢投递耗尽整轮时间后长期饿死末队列。
	queues := [...]struct {
		name    string
		deliver func(context.Context, *storage.Store, identity.SendMail, int64) (bool, error)
	}{
		{"privacy", identity.DeliverPrivacyNotice},
		{"security", identity.DeliverSecurityNotice},
		{"unlink", identity.DeliverUnlinkNotice},
	}
	start := j.nextQueue
	j.nextQueue = (start + 1) % len(queues)
	for i := range queues {
		if ctx.Err() != nil {
			break
		}
		if err := checkJobLock(parent, rt); err != nil {
			return err
		}
		q := queues[(start+i)%len(queues)]
		if _, err := q.deliver(ctx, rt.Store, j.send, now); err != nil {
			rt.stats.mailFailures.Add(1)
			slog.Warn("通知投递失败，按队列退避重试", "queue", q.name)
		}
	}
	return nil
}

func (j coreJobs) run(ctx context.Context, rt *coreRuntime) error {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			if err := j.tick(ctx, rt, time.Now().Unix()); err != nil && ctx.Err() == nil {
				return errors.New("后台任务无法确认实例锁，停止服务")
			}
		}
	}
}
