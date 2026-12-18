package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/identity"
)

// runSiteApp 是本机唯一管理员的站点自有演示应用登记入口，必须停服获取独占锁。
func runSiteApp(ctx context.Context, args []string, lookup func(string) (string, bool), stdin io.Reader, out io.Writer) error {
	prepare := len(args) == 7 && args[0] == "prepare"
	manual := len(args) == 5 && args[0] == "activate" && args[4] == "--confirm-domain-owned"
	activate := len(args) == 4 && args[0] == "activate" || manual
	if !prepare && !activate {
		return errors.New("用法：site-app prepare 管理员 名称 域名 隐私链接 登录回调 退出回调；site-app activate 管理员 应用编号 演示用户名 [--confirm-domain-owned]（密码由标准输入提供）")
	}
	rt, closeDB, err := openRuntime(ctx, lookup, false)
	if err != nil {
		return err
	}
	defer closeDB()
	if err := identity.CheckOfflineState(ctx, rt.Store, offlineKey(lookup, "GINKGOID_MFA_KEY_B64"), ""); err != nil {
		return err
	}
	if prepare {
		a, err := identity.PrepareSiteApp(ctx, rt.Store, args[1], identity.Application{Title: args[2], Domain: args[3], Privacy: args[4], Redirect: args[5], Logout: args[6]}, time.Now().Unix())
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(out, "%s\n_ginkgoid.%s\nginkgoid=%s\n", a.ID, a.Domain, a.Proof)
		return err
	}
	raw, err := io.ReadAll(io.LimitReader(stdin, 1026))
	if err != nil || len(raw) > 1025 {
		return errors.New("无法读取演示密码")
	}
	password := strings.TrimSuffix(string(raw), "\n")
	h, err := identity.NewHasher(identity.DefaultPasswordParams, 1, nil)
	if err != nil {
		return err
	}
	dnsLookup := identity.TXTLookup(net.DefaultResolver.LookupTXT)
	if manual {
		dnsLookup = nil
	}
	secret, err := identity.ActivateSiteApp(ctx, rt.Store, h, args[1], args[2], args[3], password, dnsLookup)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "%s\n%s\n", args[2], secret)
	return err
}
