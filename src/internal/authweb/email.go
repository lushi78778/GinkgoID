package authweb

import (
	"net/http"

	"github.com/lushi78778/GinkgoID/src/internal/identity"
	"github.com/lushi78778/GinkgoID/src/internal/mailer"
	"github.com/lushi78778/GinkgoID/src/internal/model"
)

const emailCookie = "__Host-gid2-email"

func (a *handler) changeEmail(w http.ResponseWriter, r *http.Request, p *page, actor identity.Operator, source string) error {
	if a.send == nil {
		http.NotFound(w, r)
		return nil
	}
	p.Screen = "security-error"
	f := r.PostForm.Get
	address, _, err := model.NormalizeEmail(f("email"))
	if err != nil {
		return identity.ErrInvalidInput
	}
	c := identity.EmailChange{Browser: actor.Browser, Token: actor.Token, Key: a.key}
	p.Email = address
	if r.URL.Path == "/account/email/send" {
		req, err := c.Request(r.Context(), a.st, address, source)
		if err != nil {
			return err
		}
		body := "您的换绑验证码为 " + req.Code + "，请在登录后五分钟内完成。请勿转发。"
		if req.Placeholder {
			body = "该地址已关联账号，无法用于换绑。如非本人操作请忽略。"
		}
		if err := a.send(r.Context(), mailer.Message{To: address, Subject: "GinkgoID 邮箱换绑验证", Body: body}); err != nil {
			return err
		}
		// 发送成功才切换挑战。首屏 CSRF 需要使用即将写回的 Cookie。
		put(w, emailCookie, req.Challenge, 300)
		p.emailHandle = req.Challenge
		p.Screen = "email-change"
		return nil
	}
	p.Screen = "email-change"
	result, err := c.ConfirmAndRenew(r.Context(), a.st, a.h, address, read(r, emailCookie), f("code"), f("current"))
	if err != nil {
		return err
	}
	put(w, emailCookie, "", -1)
	p.Screen = ""
	renewAccount(w, r, result, currentUnix())
	return nil
}
