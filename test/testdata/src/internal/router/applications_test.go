package router

// 从 HTTP 路由覆盖开发者、申请及客户端凭据页面。
// 请求经过与生产相同的路由，再观察页面、状态和数据库效果。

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
	advance func(), dnsRecords map[string][]string, latestCode func() string, backdateDNS func(string)) {
	t.Helper()
	const issuer = "https://id.example.org"
	const password = "registrant-password-123"
	const secretHeading = "一次性客户端凭据"
	const domain = "app.example.org"
	const callback = "https://" + domain + ":8443/callback?from=demo"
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
	registrationForm := func(jar cookieJar, username, address string, firstPage ...*httptest.ResponseRecorder) url.Values {
		t.Helper()
		var page *httptest.ResponseRecorder
		if len(firstPage) == 0 {
			page = get("/register", jar)
		} else {
			page = firstPage[0]
		}
		expect(page, http.StatusOK)
		if strings.Contains(page.Body.String(), `action="/register"`) {
			t.Fatal("未请求验证码就显示了注册完成表单")
		}
		send := post("/register/email", url.Values{
			"email": {address}, "csrf": {formCSRF(page, "/register/email")},
			"form_id": {extractInputValue(t, page.Body.String(), "form_id")},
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
			"form_id":      {location.Query().Get("form")},
			"accept_terms": {"on"}, "age_confirm": {"on"},
		}
	}
	owner := cookieJar{}
	duplicate := cookieJar{}
	initialRegistration := get("/register", owner)
	// 两个首次打开的注册页均未携带既有 Cookie，模拟第二份响应稍后抵达。
	owner.absorb(get("/register", nil).Result())
	first := registrationForm(owner, "siteowner", "siteowner@example.org", initialRegistration)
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
	loginOwner := func() {
		csrf := formCSRF(get("/login", owner), "/login")
		choices := post("/login", url.Values{"step": {"identify"}, "username": {"siteowner"}, "csrf": {csrf}}, owner)
		expect(post("/login", url.Values{"username": {"siteowner"}, "password": {password}, "csrf": {csrf}, "step": {"authenticate"}, "method": {"password"}, "identity_proof": {extractInputValue(t, choices.Body.String(), "identity_proof")}}, owner), http.StatusSeeOther)
	}
	loginOwner()
	expect(get("/admin/developers", owner), http.StatusForbidden)
	if strings.Contains(get("/account/apps", owner).Body.String(), `action="/account/apps"`) {
		t.Fatal("未认证账号出现 RP 申请表单")
	}
	developer := url.Values{
		"kind": {"individual"}, "name": {"Calendar Developer"}, "contact_name": {"Test Contact"},
		"homepage": {"https://app.example.org/"}, "purpose": {"测试日历站点统一登录"},
	}
	submitDeveloper := func() {
		developer.Set("csrf", formCSRF(get("/account/developer", owner), "/account/developer"))
		expect(post("/account/developer", developer, owner), http.StatusSeeOther)
	}
	submitDeveloper()
	queue := get("/admin/developers", admin)
	reviewMatch := regexp.MustCompile(`action="/admin/developers/([0-9]+)"`).FindStringSubmatch(queue.Body.String())
	if len(reviewMatch) != 2 {
		t.Fatal("开发者申请未进入管理员队列")
	}
	developerPath := "/admin/developers/" + reviewMatch[1]
	reviewForm := url.Values{"csrf": {formCSRF(queue, developerPath)}, "decision": {"rejected"}}
	expect(post(developerPath, reviewForm, admin), http.StatusBadRequest)
	reviewForm.Set("note", "请补充用途")
	expect(post(developerPath, reviewForm, admin), http.StatusSeeOther)
	submitDeveloper()
	reviewForm.Set("decision", "approved")
	expect(post(developerPath, reviewForm, admin), http.StatusSeeOther)
	expect(post(developerPath, reviewForm, admin), http.StatusConflict)

	loginOwner()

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
	credentials := url.Values{"password": {password}, "csrf": {ownerCSRF}, "action": {"claim"}}
	expect(post(actionPath, credentials, owner), http.StatusConflict)
	if strings.Contains(get("/admin/applications", admin).Body.String(), "Calendar") {
		t.Fatal("未通过域名验证的申请进入了审核队列")
	}
	dnsAction := url.Values{"csrf": {ownerCSRF}, "action": {"verify_dns"}}
	expect(post(actionPath, dnsAction, owner), http.StatusConflict)
	dnsRecords["_ginkgoid-verify."+domain+"."] = []string{"ginkgoid-verification=" + id}
	expect(post(actionPath, dnsAction, owner), http.StatusSeeOther)
	if !strings.Contains(get("/admin/applications", admin).Body.String(), "Calendar") {
		t.Fatal("自动核验结果未记录")
	}
	backdateDNS(id)
	dnsName := "_ginkgoid-verify." + domain + "."
	verifiedTXT := dnsRecords[dnsName]
	delete(dnsRecords, dnsName)
	expect(post(actionPath, credentials, owner), http.StatusConflict)
	if page := get("/account/apps", owner).Body.String(); !strings.Contains(page, "verify_dns") || !strings.Contains(page, "delete_draft") {
		t.Fatal("已批准的未领取申请应保留复验和删除入口")
	}
	dnsRecords[dnsName] = verifiedTXT

	claim := post(actionPath, credentials, owner)
	expect(claim, http.StatusSeeOther)
	secretURL := claim.Header().Get("Location")
	page := get(secretURL, owner)
	expect(page, http.StatusOK)
	if !strings.Contains(page.Body.String(), secretHeading) {
		t.Fatal("获批申请未展示客户端凭据")
	}
	if strings.Contains(secretURL, "?") || strings.Contains(page.Body.String(), "credential-secret") {
		t.Fatal("GET 暴露凭据")
	}
	expect(get(secretURL, owner), 200)
	pickup := url.Values{"once": {extractInputValue(t, page.Body.String(), "once")}, "csrf": {formCSRF(page, secretURL)}}
	shown := post(secretURL, pickup, owner)
	expect(shown, 200)
	if !strings.Contains(shown.Body.String(), "credential-secret") {
		t.Fatal("领取未展示密钥")
	}
	expect(post(secretURL, pickup, owner), 410)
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
	advance()
	credentials.Set("action", "rotate")
	rotated := post(actionPath, credentials, owner)
	expect(rotated, http.StatusSeeOther)
	expect(get(rotated.Header().Get("Location"), owner), http.StatusOK)
	// 第七次轮换受限，仍可更新回调和暂停应用。
	for i := 1; i < 6; i++ {
		expect(post(actionPath, credentials, owner), http.StatusSeeOther)
	}
	expect(post(actionPath, credentials, owner), http.StatusTooManyRequests)
	advance()
	credentials.Set("action", "update_paths")
	credentials.Set("redirect_paths", "https://other.example.org/callback")
	expect(post(actionPath, credentials, owner), http.StatusBadRequest)
	credentials.Set("redirect_paths", "//other.example.org/callback")
	expect(post(actionPath, credentials, owner), http.StatusBadRequest)
	credentials.Set("redirect_paths", "/new-callback")
	expect(post(actionPath, credentials, owner), http.StatusSeeOther)
	auth.Set("scope", "openid")
	expect(get("/authorize?"+auth.Encode(), owner), http.StatusBadRequest)
	auth.Set("redirect_uri", "https://"+domain+":8443/new-callback?from=demo")
	expect(get("/authorize?"+auth.Encode(), owner), http.StatusSeeOther)
	credentials.Set("action", "pause")
	expect(post(actionPath, credentials, owner), http.StatusSeeOther)
	expect(get("/authorize?"+auth.Encode(), owner), http.StatusBadRequest)
	credentials.Set("action", "resume")
	expect(post(actionPath, credentials, owner), http.StatusSeeOther)
	expect(get("/authorize?"+auth.Encode(), owner), http.StatusSeeOther)

	adminPath := "/admin/clients/" + clientID
	adminAction := url.Values{"csrf": {formCSRF(get(adminPath, admin), adminPath)}, "action": {"pause"}}
	expect(post(adminPath, adminAction, admin), http.StatusSeeOther)
	expect(post(actionPath, credentials, owner), http.StatusForbidden)
	expect(get("/authorize?"+auth.Encode(), owner), http.StatusBadRequest)
	// 管理员暂停域名后，开发者不得重新提交同一域名的申请绕过暂停。
	reapply := url.Values{
		"csrf": {formCSRF(get("/account/apps", owner), "/account/apps")}, "name": {"Calendar Retry"},
		"domain": {domain}, "responsible_name": {"Alice"}, "icp_record_number": {"京ICP备2026000001号-1"},
		"psb_record_number": {"京公网安备 11010502000001号"}, "processing_address": {"中国境内服务器"},
		"redirect_uris": {callback}, "purpose": {"日历同步"}, "contact": {"ops@calendar.example.org"},
		"privacy_policy_url": {"https://calendar.example.org/privacy"}, "scope": {"openid"},
	}
	expect(post("/account/apps", reapply, owner), http.StatusConflict)
	adminAction.Set("action", "resume")
	expect(post(adminPath, adminAction, admin), http.StatusSeeOther)
	expect(get("/authorize?"+auth.Encode(), owner), http.StatusSeeOther)

	advance()
	credentials.Set("action", "delete")
	expect(post(actionPath, credentials, owner), http.StatusSeeOther)
	expect(get(adminPath, admin), http.StatusNotFound)
	expect(get("/authorize?"+auth.Encode(), owner), http.StatusBadRequest)
	if !strings.Contains(get("/account/apps", owner).Body.String(), "已删除") {
		t.Fatal("申请人页面没有显示已删除状态")
	}

	// 开发者可以删除误填的待核验草稿。
	draftForm := url.Values{
		"csrf": {formCSRF(get("/account/apps", owner), "/account/apps")}, "name": {"Draft To Delete"},
		"domain": {"draft.example.org"}, "responsible_name": {"Alice"}, "icp_record_number": {"京ICP备2026000001号-2"},
		"psb_record_number": {"京公网安备 11010502000002号"}, "processing_address": {"中国境内服务器"},
		"redirect_uris": {"https://draft.example.org/callback"}, "purpose": {"测试草稿删除"}, "contact": {"ops@draft.example.org"},
		"privacy_policy_url": {"https://draft.example.org/privacy"}, "scope": {"openid"},
	}
	expect(post("/account/apps", draftForm, owner), http.StatusSeeOther)
	appsPage := get("/account/apps", owner)
	draftMatch := regexp.MustCompile(`action="(/account/apps/[^"]+)"`).FindStringSubmatch(appsPage.Body.String())
	if len(draftMatch) != 2 {
		t.Fatal("未找到待核验草稿操作路径")
	}
	draftPath := draftMatch[1]
	draftID := strings.TrimPrefix(draftPath, "/account/apps/")
	// 编辑令牌绑定本人草稿；校验失败保留原申请，提交成功必须更换 DNS 证明。
	editURL := "/account/apps?edit=" + draftID
	expect(get(editURL, admin), http.StatusNotFound)
	editPage := get(editURL, owner)
	expect(editPage, http.StatusOK)
	draftForm.Set("edit", draftID)
	expect(post("/account/apps", draftForm, owner), http.StatusForbidden)
	draftForm.Set("csrf", formCSRF(editPage, "/account/apps"))
	draftForm.Set("domain", "wrong.example.org")
	bad := post("/account/apps", draftForm, owner)
	expect(bad, http.StatusBadRequest)
	if !strings.Contains(bad.Body.String(), `value="wrong.example.org"`) {
		t.Fatal("提交错误时未回填域名")
	}
	expect(get(editURL, owner), http.StatusOK)
	draftForm.Set("domain", "draft.example.org")
	draftForm.Set("name", "Revised Draft")
	expect(post("/account/apps", draftForm, owner), http.StatusSeeOther)
	expect(post("/account/apps", draftForm, owner), http.StatusNotFound)
	expect(get(editURL, owner), http.StatusNotFound)
	appsPage = get("/account/apps", owner)
	draftMatch = regexp.MustCompile(`action="(/account/apps/[^"]+)"`).FindStringSubmatch(appsPage.Body.String())
	if len(draftMatch) != 2 || draftMatch[1] == draftPath || !strings.Contains(appsPage.Body.String(), "Revised Draft") {
		t.Fatal("修改未换发 TXT 或未保存新名称")
	}
	draftPath = draftMatch[1]
	draftID = strings.TrimPrefix(draftPath, "/account/apps/")
	draftForm.Set("edit", draftID)
	draftForm.Set("csrf", formCSRF(get("/account/apps?edit="+draftID, owner), "/account/apps"))
	dnsRecords["_ginkgoid-verify.draft.example.org."] = []string{"ginkgoid-verification=" + draftID}
	draftAction := url.Values{"csrf": {formCSRF(appsPage, draftPath)}, "action": {"verify_dns"}}
	expect(post(draftPath, draftAction, owner), http.StatusSeeOther)
	expect(post("/account/apps", draftForm, owner), http.StatusConflict)
	backdateDNS(draftID)
	draftAction.Set("action", "delete_draft")
	expect(post(draftPath, draftAction, owner), http.StatusSeeOther)
	if strings.Contains(get("/account/apps", owner).Body.String(), "Revised Draft") {
		t.Fatal("待核验草稿删除后仍展示在列表中")
	}

	// 管理员可撤销已通过的开发者认证资格。
	revokeCSRF := formCSRF(get("/admin/developers", admin), developerPath)
	expect(post(developerPath, url.Values{"csrf": {revokeCSRF}, "decision": {"revoked"}, "note": {"安全复核撤销"}}, admin), http.StatusSeeOther)
	expect(post("/account/apps", reapply, owner), http.StatusForbidden)
}
