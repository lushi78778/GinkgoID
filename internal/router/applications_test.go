package router

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

func verifyApplicationLifecycle(t *testing.T,
	do func(*http.Request, cookieJar) *httptest.ResponseRecorder, admin cookieJar,
	dnsRecords map[string][]string, latestCode func() string) {
	t.Helper()
	const issuer = "https://id.example.org"
	const password = "registrant-password-123"
	const secretHeading = "一次性客户端凭据"
	const domain = "app.example.org"
	const callback = "https://" + domain + "/callback"
	get := func(path string, jar cookieJar) *httptest.ResponseRecorder {
		return do(httptest.NewRequest(http.MethodGet, issuer+path, nil), jar)
	}
	post := func(path string, form url.Values, jar cookieJar) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, issuer+path, strings.NewReader(form.Encode()))
		req.Header.Set("Origin", issuer)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		return do(req, jar)
	}
	expect := func(rec *httptest.ResponseRecorder, status int) {
		t.Helper()
		if rec.Code != status {
			t.Fatalf("状态 %d，预期 %d，响应：%s", rec.Code, status, rec.Body.String())
		}
	}
	formCSRF := func(rec *httptest.ResponseRecorder, path string) string {
		t.Helper()
		_, form, ok := strings.Cut(rec.Body.String(), `action="`+path+`"`)
		if !ok {
			t.Fatalf("找不到表单 %s", path)
		}
		return extractInputValue(t, strings.SplitN(form, "</form>", 2)[0], "csrf")
	}
	registrationForm := func(jar cookieJar, username, address string) url.Values {
		t.Helper()
		page := get("/register", jar)
		expect(page, http.StatusOK)
		if strings.Contains(page.Body.String(), `action="/register"`) {
			t.Fatal("未请求验证码就显示了注册完成表单")
		}
		send := post("/register/email", url.Values{
			"email": {address}, "csrf": {formCSRF(page, "/register/email")},
		}, jar)
		expect(send, http.StatusSeeOther)
		location, err := url.Parse(send.Header().Get("Location"))
		if err != nil || location.Query().Get("ch") == "" {
			t.Fatal("注册验证码缺少挑战句柄")
		}
		confirm := get(location.String(), jar)
		expect(confirm, http.StatusOK)
		return url.Values{
			"username": {username}, "password": {password}, "csrf": {formCSRF(confirm, "/register")},
			"email_challenge": {location.Query().Get("ch")}, "email_code": {latestCode()},
			"accept_terms": {"on"}, "age_confirm": {"on"},
		}
	}
	owner := cookieJar{}
	duplicate := cookieJar{}
	first := registrationForm(owner, "siteowner", "siteowner@example.org")
	alternate := registrationForm(duplicate, "otherowner", "SiteOwner@EXAMPLE.ORG")
	validCode := first.Get("email_code")
	first.Del("email_code")
	expect(post("/register", first, owner), http.StatusBadRequest)
	first.Set("email_code", validCode)
	expect(post("/register", first, owner), http.StatusSeeOther)
	expect(post("/register", alternate, duplicate), http.StatusBadRequest)
	conflictingUsername := registrationForm(duplicate, "SiteOwner", "different@example.org")
	expect(post("/register", conflictingUsername, duplicate), http.StatusConflict)

	init := httptest.NewRequest(http.MethodPost, issuer+"/browser/init", nil)
	init.Header.Set("Origin", issuer)
	init.Header.Set("X-Ginkgo-Browser-Init", "1")
	expect(do(init, owner), http.StatusNoContent)
	expect(post("/login", url.Values{
		"username": {"siteowner"}, "password": {password}, "csrf": {formCSRF(get("/login", owner), "/login")},
	}, owner), http.StatusSeeOther)
	expect(get("/admin/applications", owner), http.StatusForbidden)

	form := url.Values{
		"name": {"Calendar"}, "domain": {domain}, "responsible_name": {"Test Owner"},
		"icp_record_number": {"示例备案 1"}, "psb_record_number": {"示例联网 1"},
		"processing_address": {"测试地区"}, "purpose": {"登录测试"},
		"contact": {"owner@app.example.org"}, "privacy_policy_url": {"https://app.example.org/privacy"},
		"scope": {"openid"}, "redirect_uris": {callback}, "csrf": {formCSRF(get("/account/apps", owner), "/account/apps")},
	}
	form.Set("domain", "*.example.org")
	expect(post("/account/apps", form, owner), http.StatusBadRequest)
	form.Set("domain", domain)
	form.Set("redirect_uris", "https://sub."+domain+"/callback")
	expect(post("/account/apps", form, owner), http.StatusBadRequest)
	form.Set("redirect_uris", callback)
	expect(post("/account/apps", form, owner), http.StatusSeeOther)
	myApps := get("/account/apps", owner)
	match := regexp.MustCompile(`action="/account/apps/([A-Za-z0-9_-]+)"`).FindStringSubmatch(myApps.Body.String())
	if len(match) != 2 {
		t.Fatal("申请页缺少域名验证表单")
	}
	id := match[1]
	actionPath := "/account/apps/" + id
	ownerCSRF := formCSRF(myApps, actionPath)
	credentials := url.Values{"current_password": {password}, "csrf": {ownerCSRF}, "action": {"claim"}}
	expect(post(actionPath, credentials, owner), http.StatusConflict)
	if strings.Contains(get("/admin/applications", admin).Body.String(), "Calendar") {
		t.Fatal("未通过域名验证的申请进入了审核队列")
	}
	dnsAction := url.Values{"csrf": {ownerCSRF}, "action": {"verify_dns"}}
	submitAction := url.Values{"csrf": {ownerCSRF}, "action": {"submit_for_review"}}
	expect(post(actionPath, submitAction, owner), http.StatusConflict)
	expect(post(actionPath, dnsAction, owner), http.StatusConflict)
	dnsRecords["_ginkgoid-verify."+domain+"."] = []string{"ginkgoid-verification=" + id}
	expect(post(actionPath, dnsAction, owner), http.StatusSeeOther)
	if strings.Contains(get("/admin/applications", admin).Body.String(), "Calendar") {
		t.Fatal("已核验但未提交的申请进入了审核队列")
	}
	expect(post(actionPath, submitAction, owner), http.StatusSeeOther)

	reviewPath := "/admin/applications/" + id
	adminCSRF := formCSRF(get("/admin/applications", admin), reviewPath)
	review := url.Values{"csrf": {adminCSRF}, "decision": {"approved"}}
	expect(post(reviewPath, review, admin), http.StatusBadRequest)
	review.Set("information_checked", "on")
	expect(post(reviewPath, review, admin), http.StatusSeeOther)
	expect(post(reviewPath, review, admin), http.StatusConflict)

	claim := post(actionPath, credentials, owner)
	expect(claim, http.StatusSeeOther)
	secretURL := claim.Header().Get("Location")
	page := get(secretURL, owner)
	expect(page, http.StatusOK)
	if !strings.Contains(page.Body.String(), secretHeading) {
		t.Fatal("获批申请未展示客户端凭据")
	}
	expect(get(secretURL, owner), http.StatusGone)
	expect(post(actionPath, credentials, owner), http.StatusConflict)

	clientID := strings.TrimPrefix(strings.SplitN(secretURL, "?", 2)[0], "/account/apps/credentials/")
	auth := url.Values{
		"client_id": {clientID}, "response_type": {"code"}, "redirect_uri": {callback}, "scope": {"openid profile"},
		"code_challenge": {"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"}, "code_challenge_method": {"S256"},
		"state": {"test-state"}, "nonce": {"test-nonce"},
	}
	redirect := get("/authorize?"+auth.Encode(), owner)
	expect(redirect, http.StatusSeeOther)
	if !strings.Contains(redirect.Header().Get("Location"), "error=invalid_scope") {
		t.Fatal("应用接受了超出核准范围的申请")
	}
	credentials.Set("action", "rotate")
	rotated := post(actionPath, credentials, owner)
	expect(rotated, http.StatusSeeOther)
	expect(get(rotated.Header().Get("Location"), owner), http.StatusOK)
	credentials.Set("action", "disable")
	expect(post(actionPath, credentials, owner), http.StatusSeeOther)
	auth.Set("scope", "openid")
	expect(get("/authorize?"+auth.Encode(), owner), http.StatusBadRequest)
}
