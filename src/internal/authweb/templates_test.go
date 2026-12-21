package authweb

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/lushi78778/GinkgoID/src/internal/identity"
	"github.com/lushi78778/GinkgoID/src/internal/mailer"
	"github.com/lushi78778/GinkgoID/src/internal/storage"
)

// 通过生产模板核对不同表单的提交路径、字段及脚本，防止复用片段时串用验证码或令牌。
func TestPageAssetsAndFields(t *testing.T) {
	app := testApp(t, storage.DriverSQLite, "https://id.example.org", func(context.Context, mailer.Message) error { return nil }).(*handler)
	for _, tc := range []struct {
		screen, path string
		restricted   bool
		required     []string
	}{
		{"home", "", false, nil},
		{"article", "", false, nil},
		{"login", "", false, []string{`data-passkey="login"`, `value="bound:/passkey/login"`}},
		{"account", "", false, []string{`data-passkey="register"`, `value="bound:/passkey/register"`, `name="next"`, `name="repeat"`}},
		{"account", "", true, []string{"受管理策略限制"}},
		{"verify", "", false, []string{`pattern="[0-9]{6}"`}},
		{"setup-confirm", "", false, []string{`value="bound:/setup"`, `name="ticket"`, `name="password"`}},
		{"confirm", "", false, []string{`value="bound:/register"`, `name="terms"`, `name="privacy"`}},
		{"forgot-confirm", "", false, []string{`value="bound:/forgot"`, `name="repeat"`}},
		{"email-change", "", false, []string{`value="bound:/account/email"`, `name="current"`}},
		{"apps", "/developer", false, []string{"data-check"}},
		{"audit", "/admin/audit", false, nil},
		{"users", "/admin/users", false, nil},
		{"secret", "/developer", false, []string{"data-sensitive", `href="/developer">返回开发者门户`}},
		{"secret", "/admin/apps", false, []string{`href="/admin/apps">返回应用管理`}},
	} {
		t.Run(tc.screen, func(t *testing.T) {
			p := &page{Screen: tc.screen, Submit: "/register", CSRF: func(path string) string { return "bound:" + path }}
			p.Path, p.Restricted = tc.path, tc.restricted
			w := httptest.NewRecorder()
			app.render(w, p, 200)
			body := w.Body.String()
			if w.Code != 200 {
				t.Fatalf("页面渲染失败 %d", w.Code)
			}
			for _, s := range tc.required {
				if !strings.Contains(body, s) {
					t.Errorf("缺少 %s", s)
				}
			}
			switch tc.screen {
			case "setup-confirm", "confirm", "forgot-confirm", "email-change":
				if strings.Count(body, `pattern="[0-9]{8}"`) != 1 {
					t.Error("邮箱验证码字段缺失或重复")
				}
			}
			for file, want := range map[string]bool{
				"core.js":         tc.screen != "home" && tc.screen != "article",
				"passkeys.js":     strings.Contains(body, "data-passkey="),
				"core_portal.js":  tc.screen == "apps",
				"core_portal.css": tc.path != "",
			} {
				if strings.Contains(body, "/static/"+file) != want {
					t.Errorf("页面资源 %s 加载条件错误", file)
				}
			}
			if strings.Count(body, "<form ") != strings.Count(body, `name="csrf"`) {
				t.Error("表单与防伪令牌数量不一致")
			}
		})
	}
}

func TestBrowserTitle(t *testing.T) {
	for _, tc := range []struct {
		p    page
		want string
	}{
		{page{Screen: "article", DocumentTitle: "GinkgoID 账号服务协议"}, "GinkgoID 账号服务协议"},
		{page{Screen: "apps"}, "开发者门户 · GinkgoID"},
		{page{Screen: "apps", Admin: true}, "接入审核与客户端管理 · GinkgoID"},
		{page{Screen: "external", Mode: "signup"}, "第三方注册 · GinkgoID"},
		{page{Screen: "external", Mode: "bind"}, "确认绑定 · GinkgoID"},
		{page{Screen: "password", Name: "private-user"}, "输入密码 · GinkgoID"},
		{page{Screen: "consent", Hint: "private-hint"}, "确认授权 · GinkgoID"},
	} {
		if got := tc.p.BrowserTitle(); got != tc.want {
			t.Errorf("页面 %s 的标题为 %q，预期 %q", tc.p.Screen, got, tc.want)
		}
	}
}

func TestManagementPagination(t *testing.T) {
	const size = identity.ManagedUsersPageSize
	var p managementPage
	p.setUsers(make([]identity.ManagedUser, size+1), 0)
	if len(p.Users) != size || p.HasPrevious || p.NextOffset != size {
		t.Fatal("第一页应隐藏探测行")
	}
	p.setUsers(make([]identity.ManagedUser, size), size)
	if !p.HasPrevious || p.PreviousOffset != 0 || p.NextOffset != 0 {
		t.Fatal("整页末尾不应再提供空页")
	}
}
