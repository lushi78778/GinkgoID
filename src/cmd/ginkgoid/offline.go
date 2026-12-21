package main

import (
	"context"
	"crypto/hmac"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/identity"
	"github.com/lushi78778/GinkgoID/src/internal/storage"
)

func offlineKey(lookup func(string) (string, bool), name string) []byte {
	v, _ := lookup(name)
	key, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(v))
	if err != nil || len(key) != 32 {
		return nil
	}
	return key
}

// 落盘完成后才以硬链接发布，既不覆盖旧备份也不暴露半成品。
func publishSnapshot(path string, data []byte) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".snapshot-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = os.Link(f.Name(), path); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
func readSnapshot(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > storage.SnapshotLimit {
		return nil, errors.New("无效备份文件")
	}
	return io.ReadAll(io.LimitReader(f, storage.SnapshotLimit+1))
}

func runOffline(ctx context.Context, args []string, lookup func(string) (string, bool), out io.Writer) error {
	usage := errors.New("用法：backup 文件 | recover plan 文件 | recover apply 文件 摘要 | recover review 摘要 | recover confirm 摘要 新文件 | mfa-rotate plan 或 apply")
	if len(args) < 2 {
		return usage
	}
	if args[0] == "recover" && args[1] == "review" && len(args) == 3 && len(args[2]) == 64 {
		return serveCore(ctx, lookup, args[2])
	}
	rt, closeDB, err := openRuntime(ctx, lookup, false)
	if err != nil {
		return err
	}
	defer closeDB()
	s, err := rt.lock.OfflineStore()
	if err != nil {
		return err
	}
	mfa := offlineKey(lookup, "GINKGOID_MFA_KEY_B64")
	key := offlineKey(lookup, "GINKGOID_BACKUP_KEY_B64")
	next := offlineKey(lookup, "GINKGOID_NEXT_MFA_KEY_B64")
	if args[0] == "mfa-rotate" {
		if len(args) != 2 || args[1] != "plan" && args[1] != "apply" {
			return usage
		}
		if len(next) != 32 || len(mfa) != 32 || hmac.Equal(next, key) || hmac.Equal(next, offlineKey(lookup, "GINKGOID_EMAIL_HMAC_KEY_B64")) {
			return errors.New("需要独立的新旧密钥")
		}
		report, err := identity.RotateFactors(ctx, s, mfa, next, args[1] == "apply", 0)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(out, "当前库旧引用 %d，新引用 %d。旧备份须逐份核对，禁止自动销毁旧密钥。\n", report.Old, report.New)
		return err
	}
	if len(key) != 32 || hmac.Equal(key, mfa) || hmac.Equal(key, offlineKey(lookup, "GINKGOID_EMAIL_HMAC_KEY_B64")) {
		return errors.New("需要独立的备份密钥")
	}
	save := func(path string) error {
		if len(mfa) != 32 {
			return errors.New("备份须记录动态码密钥版本")
		}
		if err := identity.VerifyFactorKey(ctx, s, mfa); err != nil {
			return err
		}
		data, err := storage.Backup(ctx, s, key, identity.KeyReference(mfa))
		if err != nil {
			return err
		}
		if _, err = storage.OpenSnapshot(data, key); err != nil {
			return err
		}
		// 快照序列化与回读可能耗时，发布前再验证一次独占条件。
		if err := rt.lock.Check(ctx); err != nil {
			return err
		}
		return publishSnapshot(path, data)
	}
	if args[0] == "backup" && len(args) == 2 {
		if err := identity.CheckOfflineState(ctx, s, mfa, ""); err != nil {
			return err
		}
		return save(args[1])
	}
	if args[0] != "recover" || len(args) < 3 {
		return usage
	}
	if args[1] == "confirm" && len(args) == 4 {
		if len(args[2]) != 64 {
			return usage
		}
		if err := identity.CheckOfflineState(ctx, s, mfa, args[2]); err != nil {
			return err
		}
		return identity.ConfirmRecovery(ctx, s, mfa, args[2], func() error { return save(args[3]) })
	}
	data, err := readSnapshot(args[2])
	if err != nil {
		return err
	}
	snap, plan, err := storage.RecoveryPlan(ctx, s, data, key)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(out, "源实例 %s，快照 %s，动态码密钥引用 %s（%d 行）。账号 %d，角色 %d，注销申请 %d。缺失历史：快照之后至今，注销、改密和管理员交接均不可判定，全部历史账号将被冻结。计划 %s\n", snap.Instance, time.Unix(snap.Created, 0).UTC().Format(time.RFC3339), snap.KeyRef, len(snap.Tables["login_totp"]), len(snap.Tables["users"]), len(snap.Tables["user_roles"]), len(snap.Tables["closures"]), plan); err != nil {
		return err
	}
	if args[1] == "plan" && len(args) == 3 {
		return nil
	}
	if args[1] == "apply" && len(args) == 4 {
		return storage.ApplyRecovery(ctx, s, data, key, args[3])
	}
	return usage
}
