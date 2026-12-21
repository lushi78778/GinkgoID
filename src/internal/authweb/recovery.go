package authweb

import (
	"net/http"
	"strings"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/identity"
	"github.com/lushi78778/GinkgoID/src/internal/model"
)

const setupCookie = "__Host-gid2-setup"

// 管理员引导不受公开注册开关控制，需要站点启用邮件投递。
// 票据不写入 Cookie 或隐藏字段，第二步需重新输入，邮件证明限定在当前浏览器。
func (a *handler) setup(w http.ResponseWriter, r *http.Request, p *page, browser, source string) error {
	if a.send == nil {
		http.NotFound(w, r)
		return nil
	}
	p.Screen = "setup"
	if r.Method == "GET" {
		return nil
	}
	ctx, now := r.Context(), time.Now().Unix()
	f := r.PostForm.Get
	key := a.mac("admin-setup", browser)
	ticket := strings.TrimSpace(f("ticket"))
	addr, _, err := model.NormalizeEmail(f("email"))
	if err != nil {
		return identity.ErrInvalidInput
	}
	p.Email = addr
	if r.URL.Path == "/setup/send" {
		handle, err := a.send.AdminSetup(ctx, a.st, key, ticket, addr, source, now)
		if err != nil {
			return err
		}
		put(w, setupCookie, handle, int(identity.EmailChallengeTTL))
		p.Screen = "setup-confirm"
		return nil
	}
	p.Screen = "setup-confirm"
	u, err := identity.CompleteAdminSetup(ctx, a.st, a.h, ticket, addr, f("password"), identity.SetupProof{Key: key, Challenge: read(r, setupCookie), Code: f("code")}, currentUnix)
	if err != nil {
		return err
	}
	put(w, setupCookie, "", -1)
	p.Name, p.Screen = u.Username, "password"
	return nil
}

func (a *handler) recoverAccount(w http.ResponseWriter, r *http.Request, p *page, actor identity.Operator) error {
	ctx, now := r.Context(), time.Now().Unix()
	admin, err := identity.RecoveryRole(ctx, a.st, actor.Token, actor.Browser, now)
	if err != nil {
		return err
	}
	p.Screen, p.Admin = "recover", admin
	if r.Method == "GET" {
		return nil
	}
	f := r.PostForm.Get
	if f("confirm") != "on" {
		return identity.ErrInvalidInput
	}
	code := strings.TrimSpace(f("recovery"))
	// 管理员与普通账号走同一套恢复流程：立即清除旧设备，随后重新登记。
	result, err := a.m.Recover(ctx, a.st, actor.Token, actor.Browser, code, currentUnix)
	if err != nil {
		return err
	}
	put(w, sessionCookie, result.Token, int(result.ExpiresAt-now))
	p.Screen = ""
	redirect(w, r, "/verify")
	return nil
}
