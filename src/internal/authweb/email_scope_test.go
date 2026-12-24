package authweb

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/identity"
	"github.com/lushi78778/GinkgoID/src/internal/mailer"
	"github.com/lushi78778/GinkgoID/src/internal/oidc"
	"github.com/lushi78778/GinkgoID/src/internal/storage"
	"github.com/lushi78778/GinkgoID/src/internal/storage/storagetest"
)

func TestRPEmailConsent(t *testing.T) {
	private, _ := testPair(t)
	storagetest.EachDriver(t, func(t *testing.T, driver storage.Driver) {
		const origin = "https://id.example.org"
		const address = "sample@example.org"
		const redirectURI = "https://alpha.example.org/cb"
		a := testApp(t, driver, origin, func(context.Context, mailer.Message) error { return nil }).(*handler)
		var err error
		a.signing, err = oidc.NewKeySet(private, nil)
		if err != nil {
			t.Fatal(err)
		}
		token, browser, secret := identity.NewBrowserToken(), identity.NewBrowserToken(), identity.NewBrowserToken()
		storagetest.Synthetic(t, a.st, token, browser, secret)
		exec := func(q string, args ...any) {
			t.Helper()
			if _, err := a.st.Exec(t.Context(), q, args...); err != nil {
				t.Fatal(err)
			}
		}
		now := time.Now().Unix()
		exec("INSERT INTO user_emails(user_id,binding_id,address,address_key,verified_at) VALUES(1,?,?,?,?)", []byte("0123456789abcdef"), address, address, now)
		exec("INSERT INTO user_passwords(user_id,encoded_hash,changed_at) VALUES(1,'synthetic',?)", now)
		exec("INSERT INTO user_roles(user_id,role,granted_at) VALUES(1,'admin',?)", now)
		exec("INSERT INTO portal_apps(app_id,owner_id,revision,title,domain,privacy_uri,redirect_uri,logout_uri,offline,introspect,stage,proof,deadline,reason) VALUES('alpha',1,1,'Alpha','alpha.example.org','https://alpha.example.org/privacy',?,'https://alpha.example.org/logout',1,1,'active','',0,'')", redirectURI)
		exec("UPDATE login_credentials SET auth_method='verified' WHERE user_id=1")

		jar, get, post, request := browserRequests(t, a, origin)
		jar[browserCookie] = &http.Cookie{Name: browserCookie, Value: browser}
		jar[sessionCookie] = &http.Cookie{Name: sessionCookie, Value: token}
		verifier := identity.NewBrowserToken()
		q := url.Values{"client_id": {"alpha"}, "redirect_uri": {redirectURI}, "response_type": {"code"}, "scope": {"openid email"}, "state": {"sample"}, "code_challenge_method": {"S256"}, "code_challenge": {oidc.ComputeS256Challenge(verifier)}}
		begin := func() string {
			t.Helper()
			return request("/authorize?"+q.Encode(), "", "", "", 303).Header().Get("Location")
		}
		locationQuery := func(location string) url.Values {
			t.Helper()
			u, err := url.Parse(location)
			if err != nil || u.Scheme != "https" || u.Host != "alpha.example.org" || u.Path != "/cb" {
				t.Fatal("授权回调地址错误", err)
			}
			return u.Query()
		}
		machine := func(path, bearer string, body url.Values, expected int) map[string]any {
			t.Helper()
			method := http.MethodPost
			if body == nil {
				method = http.MethodGet
			}
			r := httptest.NewRequest(method, origin+path, strings.NewReader(body.Encode()))
			if bearer != "" {
				r.Header.Set("Authorization", "Bearer "+bearer)
			} else if body != nil {
				r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				r.SetBasicAuth("alpha", secret+"alpha")
			}
			w := httptest.NewRecorder()
			a.ServeHTTP(w, r)
			var result map[string]any
			if w.Code != expected || json.Unmarshal(w.Body.Bytes(), &result) != nil {
				t.Fatalf("%s 状态 %d，预期 %d", path, w.Code, expected)
			}
			return result
		}
		if scopes, _ := machine("/.well-known/openid-configuration", "", nil, 200)["scopes_supported"].([]any); !slices.Contains(scopes, any("email")) {
			t.Fatal("发现文档缺少 email 范围")
		}
		if callback := locationQuery(begin()); callback.Get("error") != "invalid_scope" {
			t.Fatal("未审批的 RP 获得了邮箱范围")
		}
		// 用户即使拥有该 RP，也不能从开发者入口开通邮箱。
		a.cfg.PortalEnabled = true
		post(get("/developer", 200), "/developer", url.Values{
			"op": {"email_scope"}, "id": {"alpha"}, "revision": {"1"}, "confirm": {"on"}, "email_enabled": {"on"},
			"email_recipient": {"Alpha 运营方"}, "email_contact": {"contact@alpha.example.org"}, "email_purpose": {"发送账单"},
		}, 403)
		updateApproval := func(rev int, enable bool) {
			t.Helper()
			form := url.Values{"op": {"email_scope"}, "id": {"alpha"}, "revision": {strconv.Itoa(rev)}, "confirm": {"on"}}
			if enable {
				form.Set("email_enabled", "on")
				form.Set("email_recipient", "Alpha 运营方")
				form.Set("email_contact", "contact@alpha.example.org")
				form.Set("email_purpose", "发送账单")
			}
			page := get("/admin/apps", 200)
			// HTML 禁止嵌套 form；浏览器会忽略内层起始标签并改变后续按钮归属。
			open := false
			for _, tag := range regexp.MustCompile(`<(/?)form\b`).FindAllStringSubmatch(page, -1) {
				closing := tag[1] == "/"
				if closing != open {
					t.Fatal("应用管理页存在嵌套或不配对的表单")
				}
				open = !closing
			}
			if open {
				t.Fatal("应用管理页存在未闭合表单")
			}
			// 应用卡片有多个表单，选择邮箱审批表单的 CSRF 和修订。
			i := strings.Index(page, "<summary>邮箱共享审批</summary>")
			if i < 0 {
				t.Fatal("管理页缺少邮箱审批入口")
			}
			post(page[i:], "/admin/apps", form, 303)
		}
		updateApproval(1, true)
		q.Set("prompt", "none")
		if callback := locationQuery(begin()); callback.Get("error") != "consent_required" {
			t.Fatal("用户未同意时不能静默签发邮箱范围")
		}
		q.Del("prompt")
		approve := func(email bool) string {
			t.Helper()
			if begin() != "/consent" {
				t.Fatal("未进入授权确认页")
			}
			page := get("/consent", 200)
			if !strings.Contains(page, "Alpha 运营方") || !strings.Contains(page, "发送账单") ||
				!strings.Contains(page, "contact@alpha.example.org") || !strings.Contains(page, `name="share_email"`) ||
				strings.Contains(page, `name="share_email" checked`) {
				t.Fatal("缺少独立、默认不勾选的邮箱同意")
			}
			form := url.Values{"decision": {"allow"}}
			if email {
				form.Set("share_email", "on")
			}
			return locationQuery(post(page, "/consent", form, 303).Header().Get("Location")).Get("code")
		}
		swap := func(code string) map[string]any {
			t.Helper()
			if code == "" {
				t.Fatal("没有签发登录授权码")
			}
			return machine("/token", "", url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirectURI}, "code_verifier": {verifier}}, 200)
		}
		without := swap(approve(false))
		withoutToken := without["access_token"].(string)
		user := machine("/userinfo", withoutToken, nil, 200)
		if without["scope"] != "openid" || user["email"] != nil || user["email_verified"] != nil || user["sub"] == nil {
			t.Fatal("未同意邮箱应能登录且不能泄露邮箱")
		}

		with := swap(approve(true))
		withToken := with["access_token"].(string)
		user = machine("/userinfo", withToken, nil, 200)
		if with["scope"] != "openid email" || user["email"] != address || user["email_verified"] != true {
			t.Fatal("已同意时应返回本站验证邮箱")
		}
		claims, err := a.signing.VerifyHint(with["id_token"].(string), origin, time.Now().Unix())
		if err != nil || claims.Subject != user["sub"] {
			t.Fatal("UserInfo 的 sub 必须与 ID Token 相同", err)
		}
		payload, err := base64.RawURLEncoding.DecodeString(strings.Split(with["id_token"].(string), ".")[1])
		var idClaims map[string]any
		if err != nil || json.Unmarshal(payload, &idClaims) != nil || idClaims["email"] != nil || idClaims["email_verified"] != nil {
			t.Fatal("ID Token 不得包含邮箱")
		}
		q.Set("prompt", "none")
		if silent := swap(locationQuery(begin()).Get("code")); silent["scope"] != "openid email" {
			t.Fatal("仅在已有明确同意后允许静默复用")
		}
		q.Del("prompt")
		introspection := machine("/introspect", "", url.Values{"token": {withToken}}, 200)
		if introspection["active"] != true || introspection["email"] != nil || introspection["email_verified"] != nil {
			t.Fatal("内省响应不得包含邮箱")
		}

		exec("UPDATE user_emails SET verified_at=0 WHERE user_id=1")
		machine("/userinfo", withToken, nil, 401)
		unverified := swap(locationQuery(begin()).Get("code"))
		if unverified["scope"] != "openid" || machine("/userinfo", unverified["access_token"].(string), nil, 200)["email"] != nil {
			t.Fatal("没有本站已验证邮箱时只允许基础登录范围")
		}
		exec("UPDATE user_emails SET verified_at=? WHERE user_id=1", now)

		updateApproval(2, false)
		machine("/userinfo", withToken, nil, 401)
		machine("/userinfo", withoutToken, nil, 200)
		if callback := locationQuery(begin()); callback.Get("error") != "invalid_scope" {
			t.Fatal("撤销后不应允许请求邮箱")
		}
		updateApproval(3, true)
		machine("/userinfo", withToken, nil, 401)
		q.Set("prompt", "none")
		if callback := locationQuery(begin()); callback.Get("error") != "consent_required" {
			t.Fatal("重新审批后必须重新取得用户同意")
		}
	})
}
