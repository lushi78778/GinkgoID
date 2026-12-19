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
)

// 默认只读。只有显式开启通知才读取邮件凭据，避免迁移、诊断和纯探针依赖 SMTP。
type coreJobs struct {
	enabled bool
	send    identity.SendMail
	privacy identity.PrivacyJobs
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
	if err := j.privacy.Run(ctx, rt.Store, j.send, now); err != nil {
		slog.Warn("注销处置或通知投递失败，下一轮重试")
	}
	if _, err := identity.CleanupExpired(ctx, rt.Store, now, 128); err != nil {
		rt.stats.cleanupFailures.Add(1)
		slog.Warn("身份流程清理失败，下一轮重试")
	}
	if j.send != nil {
		if err := checkJobLock(parent, rt); err != nil {
			return err
		}
		if _, err := identity.DeliverSecurityNotice(ctx, rt.Store, j.send, now); err != nil {
			rt.stats.mailFailures.Add(1)
			slog.Warn("账号安全通知投递失败，按队列退避重试")
		}
		if err := checkJobLock(parent, rt); err != nil {
			return err
		}
		if _, err := identity.DeliverUnlinkNotice(ctx, rt.Store, j.send, now); err != nil {
			rt.stats.mailFailures.Add(1)
			slog.Warn("解绑通知投递失败，按队列退避重试")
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
