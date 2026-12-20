package authweb

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/identity"
	"github.com/lushi78778/GinkgoID/src/internal/mailer"
	"github.com/lushi78778/GinkgoID/src/internal/oidc"

	"github.com/lushi78778/GinkgoID/src/internal/storage"
	"github.com/lushi78778/GinkgoID/src/internal/storage/storagetest"
)

func testPair(t *testing.T) ([]byte, []byte) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: priv}), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub})
}

func TestProtocol(t *testing.T) {
	priv, pub := testPair(t)
	next, nextPub := testPair(t)
	storagetest.EachDriver(t, func(t *testing.T, d storage.Driver) {
		const origin = "https://id.example.org"
		ctx := t.Context()
		a := testApp(t, d, origin, func(context.Context, mailer.Message) error { return nil }).(*handler)
		var err error
		a.signing, err = oidc.NewKeySet(priv, [][]byte{nextPub})
		if err != nil {
			t.Fatal(err)
		}
		token, browser, secret := identity.NewBrowserToken(), identity.NewBrowserToken(), identity.NewBrowserToken()
		storagetest.Synthetic(t, a.st, token, browser, secret)
		jar, get, post, req := browserRequests(t, a, origin)
		set := func(name, value string) { jar[name] = &http.Cookie{Name: name, Value: value} }
		set(browserCookie, browser)
		set(sessionCookie, token)
		machine := func(path, id string, v url.Values, status int) map[string]any {
			t.Helper()
			method := "POST"
			if v == nil {
				method = "GET"
			}
			r := httptest.NewRequest(method, origin+path, strings.NewReader(v.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if path == "/userinfo" {
				r.Header.Set("Authorization", "Bearer "+id)
			} else if id != "" {
				r.SetBasicAuth(id, secret+id)
			}
			w := httptest.NewRecorder()
			a.ServeHTTP(w, r)
			if w.Code != status || len(w.Result().Cookies()) != 0 {
				t.Fatalf("%s 状态 %d", path, w.Code)
			}
			var body map[string]any
			if w.Body.Len() > 0 && json.Unmarshal(w.Body.Bytes(), &body) != nil {
				t.Fatal("响应不是 JSON")
			}
			return body
		}
		metadata := machine("/.well-known/openid-configuration", "", nil, 200)
		if metadata["issuer"] != origin || metadata["authorization_response_iss_parameter_supported"] != true {
			t.Fatal("Discovery 未声明正确的授权回调签发方")
		}
		if len(machine("/jwks.json", "", nil, 200)["keys"].([]any)) != 2 {
			t.Fatal("公钥重叠")
		}
		verifier := identity.NewBrowserToken()
		const redirectURI = "https://alpha.example.org/cb"
		q := url.Values{"client_id": {"alpha"}, "redirect_uri": {redirectURI}, "response_type": {"code"}, "scope": {"openid profile offline_access"}, "nonce": {"sample"}, "state": {"original"}, "code_challenge_method": {"S256"}, "code_challenge": {oidc.ComputeS256Challenge(verifier)}}
		authorize := func() string { return "/authorize?" + q.Encode() }
		get(authorize()+"&state=again", 400)
		q.Set("redirect_uri", "https://elsewhere.example.org/")
		if req(authorize(), "", "", "", 400).Header().Get("Location") != "" {
			t.Fatal("非法回调")
		}
		q.Set("redirect_uri", redirectURI)
		q.Set("prompt", "none")
		checkErrorResponse := func(w *httptest.ResponseRecorder, code string) {
			t.Helper()
			location, err := url.Parse(w.Header().Get("Location"))
			if err != nil {
				t.Fatal(err)
			}
			params := location.Query()
			location.RawQuery = ""
			if location.String() != redirectURI || params.Get("error") != code || params.Get("state") != "original" || len(params["iss"]) != 1 || params.Get("iss") != origin {
				t.Fatal("授权错误回调未返回正确的地址、错误码、state 或 issuer")
			}
		}
		checkErrorResponse(req(authorize(), "", "", "", 303), "consent_required")
		q.Del("prompt")
		q.Set("max_age", "0")
		if req(authorize(), "", "", "", 303).Header().Get("Location") != "/reauth" || jar[sessionCookie] == nil || jar[sessionCookie].Value != token {
			t.Fatal("重新认证不得清除旧会话")
		}
		get("/reauth", 200)
		get("/resume", 400)
		get("/account", 200)
		q.Set("max_age", "1")
		q.Set("prompt", "none")
		checkErrorResponse(req(authorize(), "", "", "", 303), "login_required")
		q.Del("prompt")
		beginReauth := func() {
			t.Helper()
			delete(jar, sessionCookie)
			if req(authorize(), "", "", "", 303).Header().Get("Location") != "/reauth" {
				t.Fatal("缺少会话时应进入重认证")
			}
			set(sessionCookie, token)
		}
		for _, tc := range []struct{ clientStatus, callback string }{
			{"paused", redirectURI},
			{"active", "https://alpha.example.org/updated"},
		} {
			beginReauth()
			if _, err := a.st.Exec(ctx, "UPDATE clients SET status=? WHERE client_id='alpha'", tc.clientStatus); err != nil {
				t.Fatal(err)
			}
			if _, err := a.st.Exec(ctx, "UPDATE op_clients SET redirect_uri=? WHERE client_id='alpha'", tc.callback); err != nil {
				t.Fatal(err)
			}
			if req("/resume", "", "", "", 400).Header().Get("Location") != "" || jar[resumeOP] != nil {
				t.Fatal("暂停或回调变更后不得向原地址回跳")
			}
			if _, err := a.st.Exec(ctx, "UPDATE clients SET status='active' WHERE client_id='alpha'"); err != nil {
				t.Fatal(err)
			}
			if _, err := a.st.Exec(ctx, "UPDATE op_clients SET redirect_uri=? WHERE client_id='alpha'", redirectURI); err != nil {
				t.Fatal(err)
			}
		}
		beginReauth()
		checkErrorResponse(req("/resume", "", "", "", 303), "login_required")
		q.Del("max_age")
		consent := func() string {
			t.Helper()
			if req(authorize(), "", "", "", 303).Header().Get("Location") != "/consent" {
				t.Fatal("未进入同意")
			}
			return get("/consent", 200)
		}
		change := func(mode string) {
			if _, err := a.st.Exec(ctx, "UPDATE account_policies SET client_mode=? WHERE user_id=1", mode); err != nil {
				t.Fatal(err)
			}
		}
		for _, inspect := range []bool{false, true} {
			page := consent()
			change("allowlist")
			var w *httptest.ResponseRecorder
			if inspect {
				w = req("/consent", "", "", "", 303)
			} else {
				w = post(page, "/consent", url.Values{"decision": {"allow"}}, 303)
			}
			if jar[flowOP] != nil {
				t.Fatal("策略拒绝未结束流程")
			}
			checkErrorResponse(w, "access_denied")
			change("all")
		}
		w := post(consent(), "/consent", url.Values{"decision": {"allow"}}, 303)
		u, err := url.Parse(w.Header().Get("Location"))
		if err != nil || u.Query().Get("state") != "original" || len(u.Query()["iss"]) != 1 || u.Query().Get("iss") != origin {
			t.Fatal("回调")
		}
		data := url.Values{"grant_type": {"authorization_code"}, "redirect_uri": {redirectURI}, "code": {u.Query().Get("code")}, "code_verifier": {verifier}}
		machine("/token", "", data, 401)
		machine("/token", "beta", data, 400)
		// 请求格式错误与已认证客户端提交失效凭据的错误不同。
		for _, bad := range []url.Values{
			{}, {"grant_type": {"refresh_token", "authorization_code"}},
			{"grant_type": {"authorization_code"}, "redirect_uri": {redirectURI}, "code_verifier": {verifier}},
			{"grant_type": {"refresh_token"}, "refresh_token": {""}},
		} {
			if machine("/token", "alpha", bad, 400)["error"] != "invalid_request" {
				t.Error("必填字段缺失、空值或重复时应返回 invalid_request")
			}
		}
		if machine("/token", "alpha", url.Values{"grant_type": {"password"}}, 400)["error"] != "unsupported_grant_type" {
			t.Fatal("未声明的授权类型错误响应不正确")
		}
		// 首次提交缺少 verifier 时不消费授权码。后续补齐仍可正常换码。
		data.Del("code_verifier")
		if machine("/token", "alpha", data, 400)["error"] != "invalid_request" {
			t.Fatal("漏传 verifier 的错误响应")
		}
		data.Set("code_verifier", verifier)
		issued := machine("/token", "alpha", data, 200)
		access := issued["access_token"].(string)
		hint := issued["id_token"].(string)
		if machine("/userinfo", access, nil, 200)["preferred_username"] != "sample" {
			t.Fatal("用户资料")
		}
		values := url.Values{"token": {access}}
		if machine("/introspect", "beta", values, 200)["active"] != false {
			t.Fatal("越权内省")
		}
		machine("/revoke", "beta", values, 200)
		if machine("/introspect", "alpha", values, 200)["active"] != true {
			t.Fatal("跨应用撤销")
		}
		// 另取一个授权族。重放缺少 verifier 的已用码也必须撤销该族，不能影响第一个授权族。
		extra := post(consent(), "/consent", url.Values{"decision": {"allow"}}, 303)
		extraURI, err := url.Parse(extra.Header().Get("Location"))
		if err != nil || extraURI.Query().Get("code") == "" {
			t.Fatal("独立授权失败")
		}
		data.Set("code", extraURI.Query().Get("code"))
		second := machine("/token", "alpha", data, 200)
		data.Del("code_verifier")
		if machine("/token", "alpha", data, 400)["error"] != "invalid_request" {
			t.Fatal("重放请求格式错误")
		}
		machine("/userinfo", second["access_token"].(string), nil, 401)
		machine("/userinfo", access, nil, 200)

		a.signing, err = oidc.NewKeySet(next, [][]byte{pub})
		if err != nil {
			t.Fatal(err)
		}
		claims, err := a.signing.VerifyHint(hint, origin, time.Now().Unix())
		if err != nil || claims.Nonce != "sample" || claims.Expires-claims.Issued != 300 || claims.Audience[0] != "alpha" || claims.AuthTime <= 0 || claims.AuthTime > claims.Issued {
			t.Fatal("轮换后旧签名失效", err)
		}
		if _, err := a.signing.VerifyHint(hint, origin, claims.Expires); err == nil {
			t.Fatal("过期提示")
		}
		if _, err := a.signing.VerifyHint(hint+"x", origin, time.Now().Unix()); err == nil {
			t.Fatal("篡改提示")
		}
		rotated := machine("/token", "alpha", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {issued["refresh_token"].(string)}}, 200)
		if _, ok := rotated["id_token"]; ok {
			t.Fatal("刷新不得签发 ID Token")
		}
		for _, field := range []string{"claims", "auth_time", "sub", "nonce", "sid"} {
			if _, ok := issued[field]; ok {
				t.Fatal("内部签名参数被序列化到令牌响应", field)
			}
		}
		access = rotated["access_token"].(string)
		end := url.Values{"id_token_hint": {hint}, "post_logout_redirect_uri": {"https://unregistered.example.org/"}, "state": {"bye"}}
		path := func() string { return "/end-session?" + end.Encode() }
		get(path(), 400)
		end.Set("post_logout_redirect_uri", "https://alpha.example.org/logout")
		set(browserCookie, identity.NewBrowserToken())
		get(path(), 400)
		set(browserCookie, browser)
		page := get(path(), 200)
		machine("/userinfo", access, nil, 200)
		end.Set("confirm", "yes")
		// 两个标签页的退出确认不能串用。改动参数不应清理会话或返回重定向。
		end.Set("id_token_hint", second["id_token"].(string))
		post(page, "/end-session", end, 403)
		end.Set("id_token_hint", hint)
		end.Set("state", "other")
		if stale := post(page, "/end-session", end, 403); stale.Header().Get("Location") != "" || jar[sessionCookie] == nil {
			t.Fatal("退出确认必须绑定已展示的表单")
		}
		end.Set("state", "bye")
		end.Del("post_logout_redirect_uri")
		post(page, "/end-session", end, 403)
		end.Set("post_logout_redirect_uri", "https://alpha.example.org/logout")
		machine("/userinfo", access, nil, 200)
		// 模拟管理员在确认页停留期间调整退出地址。即使旧表单仍可验签也不能回跳。
		setReturn := func(uri string) {
			t.Helper()
			if _, err := a.st.Exec(ctx, "UPDATE op_clients SET logout_uri=? WHERE client_id='alpha'", uri); err != nil {
				t.Fatal(err)
			}
		}
		setReturn("https://alpha.example.org/other")
		if stale := post(page, "/end-session", end, 400); stale.Header().Get("Location") != "" || jar[sessionCookie] == nil {
			t.Fatal("旧退出地址不能消费会话")
		}
		machine("/userinfo", access, nil, 200)
		setReturn("https://alpha.example.org/logout")
		w = post(page, "/end-session", end, 303)
		if w.Header().Get("Location") != "https://alpha.example.org/logout?state=bye" || len(jar) != 0 {
			t.Fatal("退出失败")
		}
		machine("/userinfo", access, nil, 401)
		if _, err := identity.SessionUser(ctx, a.st, token, browser, time.Now().Unix()); err == nil {
			t.Fatal("本站会话残留")
		}
	})
}
