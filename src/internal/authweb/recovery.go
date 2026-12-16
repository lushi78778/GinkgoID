package authweb

import (
	"net/http"
	"strings"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/identity"
	"github.com/lushi78778/GinkgoID/src/internal/mailer"
	"github.com/lushi78778/GinkgoID/src/internal/model"
)

const setupCookie = "__Host-gid2-setup"

// 管理员引导不受公开注册开关控制，只有启用邮件投递的测试站可用。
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
		req, err := identity.RequestSetupEmail(ctx, a.st, key, ticket, addr, source, now)
		if err != nil {
			return err
		}
		body := "GinkgoID 管理员设置验证码为 " + req.Code + "，有效期最多 10 分钟。请勿转发。"
		if req.Placeholder {
			body = "该邮箱已关联现有账号，无法用于初始化。"
		}
		if err := a.send(ctx, mailer.Message{To: addr, Subject: "GinkgoID 管理员邮箱验证", Body: body}); err != nil {
			return err
		}
		put(w, setupCookie, req.Challenge, 600)
		p.Screen = "setup-confirm"
		return nil
	}
	p.Screen = "setup-confirm"
	u, err := identity.CompleteAdminSetup(ctx, a.st, a.h, ticket, addr, f("password"), identity.SetupProof{Key: key, Challenge: read(r, setupCookie), Code: f("code")}, now)
	if err != nil {
		return err
	}
	put(w, setupCookie, "", -1)
	p.Name, p.Screen = u.Username, "password"
	return nil
}

func (a *handler) recoverAccount(w http.ResponseWriter, r *http.Request, p *page, browser, token string) error {
	ctx, now := r.Context(), time.Now().Unix()
	admin, err := identity.RecoveryRole(ctx, a.st, token, browser, now)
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
	if admin {
		enrollment, err := a.m.BeginAdminRecovery(ctx, a.st, token, browser, strings.TrimSpace(f("permit")), code, now)
		if err != nil {
			return err
		}
		p.Enroll, p.Screen = enrollment, "enroll"
		return nil
	}
	// 普通账号立即清除旧设备，随后只允许重新登记。跳转后表单会使用新凭据生成 CSRF。
	result, err := a.m.Recover(ctx, a.st, token, browser, code, now)
	if err != nil {
		return err
	}
	put(w, sessionCookie, result.Token, int(result.ExpiresAt-now))
	p.Screen = ""
	redirect(w, r, "/verify")
	return nil
}
