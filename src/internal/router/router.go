package router

// 列出全部 HTTP 路由，并给请求安装共用的限制和安全头。
// 每条路由必须在路由表中声明安全域；未声明安全域或绕过路由表直接注册的调用由架构测试拦截。

import (
	"net/http"
	"strings"

	"github.com/lushi78778/GinkgoID/src/internal/controller"
)

const maxRequestTargetBytes = 8 << 10 // 8 KiB。

// SecurityDomain 表示路由所属的安全域，决定入口强制检查与事务内复核要求，见 2.0 方案 2.2。
type SecurityDomain string

// 安全域取值。新增路由必须归入其中之一。
const (
	DomainOps       SecurityDomain = "ops"       // 运维探针
	DomainPublic    SecurityDomain = "public"    // 公开元数据、协议文档与静态资源
	DomainProtocol  SecurityDomain = "protocol"  // OAuth / OIDC 机器端点
	DomainBrowser   SecurityDomain = "browser"   // 浏览器表单与跳转
	DomainAccount   SecurityDomain = "account"   // 个人账户
	DomainDeveloper SecurityDomain = "developer" // 开发者门户
	DomainAdmin     SecurityDomain = "admin"     // 管理端页面与同源管理 API
)

// Route 是向架构测试公开的只读路由描述。
type Route struct {
	Method string
	Path   string
	Domain SecurityDomain
}

type route struct {
	method  string
	path    string
	domain  SecurityDomain
	handler func(*controller.Handler) http.HandlerFunc
}

func validDomain(d SecurityDomain) bool {
	switch d {
	case DomainOps, DomainPublic, DomainProtocol, DomainBrowser, DomainAccount, DomainDeveloper, DomainAdmin:
		return true
	}
	return false
}

// routeTable 是全部路由的唯一登记处。新增路由必须在此声明安全域。
func routeTable() []route {
	return []route{
		// 运维探针。
		{"GET", "/healthz", DomainOps, func(h *controller.Handler) http.HandlerFunc { return h.Healthz }},
		{"GET", "/readyz", DomainOps, func(h *controller.Handler) http.HandlerFunc { return h.Readyz }},

		// 公开元数据端点。
		{"GET", "/.well-known/openid-configuration", DomainPublic, func(h *controller.Handler) http.HandlerFunc { return h.Discovery }},
		{"GET", "/jwks.json", DomainPublic, func(h *controller.Handler) http.HandlerFunc { return h.JWKS }},

		// OIDC 核心协议端点。
		{"GET", "/authorize", DomainProtocol, func(h *controller.Handler) http.HandlerFunc { return h.Authorize }},
		{"POST", "/authorize", DomainProtocol, func(h *controller.Handler) http.HandlerFunc { return h.Authorize }},
		{"GET", "/authorize/resume", DomainProtocol, func(h *controller.Handler) http.HandlerFunc { return h.AuthorizeResume }},
		{"POST", "/token", DomainProtocol, func(h *controller.Handler) http.HandlerFunc { return h.Token }},
		{"POST", "/revoke", DomainProtocol, func(h *controller.Handler) http.HandlerFunc { return h.Revoke }},
		{"GET", "/userinfo", DomainProtocol, func(h *controller.Handler) http.HandlerFunc { return h.UserInfo }},
		{"POST", "/userinfo", DomainProtocol, func(h *controller.Handler) http.HandlerFunc { return h.UserInfo }},

		// 公开页与静态资源。
		{"GET", "/{$}", DomainPublic, func(h *controller.Handler) http.HandlerFunc { return h.Home }},
		{"GET", "/terms", DomainPublic, func(h *controller.Handler) http.HandlerFunc { return h.Terms }},
		{"GET", "/privacy", DomainPublic, func(h *controller.Handler) http.HandlerFunc { return h.Privacy }},
		{"GET", "/developers", DomainPublic, func(h *controller.Handler) http.HandlerFunc { return h.DeveloperGuide }},
		{"GET", "/static/{asset}", DomainPublic, func(h *controller.Handler) http.HandlerFunc { return h.Static }},

		// 浏览器交互端点。
		{"POST", "/browser/init", DomainBrowser, func(h *controller.Handler) http.HandlerFunc { return h.BrowserInit }},
		{"GET", "/auth/{provider}/callback", DomainBrowser, func(h *controller.Handler) http.HandlerFunc { return h.ExternalCallback }},
		{"POST", "/auth/confirm", DomainBrowser, func(h *controller.Handler) http.HandlerFunc { return h.ExternalPost }},
		{"GET", "/login", DomainBrowser, func(h *controller.Handler) http.HandlerFunc { return h.LoginGet }},
		{"POST", "/login", DomainBrowser, func(h *controller.Handler) http.HandlerFunc { return h.LoginPost }},
		{"GET", "/register", DomainBrowser, func(h *controller.Handler) http.HandlerFunc { return h.RegisterGet }},
		{"POST", "/register/email", DomainBrowser, func(h *controller.Handler) http.HandlerFunc { return h.RegisterEmailPost }},
		{"POST", "/register", DomainBrowser, func(h *controller.Handler) http.HandlerFunc { return h.RegisterPost }},
		{"GET", "/consent", DomainBrowser, func(h *controller.Handler) http.HandlerFunc { return h.ConsentGet }},
		{"POST", "/consent", DomainBrowser, func(h *controller.Handler) http.HandlerFunc { return h.ConsentPost }},
		{"POST", "/logout", DomainBrowser, func(h *controller.Handler) http.HandlerFunc { return h.LogoutPost }},

		// 个人账户。
		{"POST", "/account/external", DomainAccount, func(h *controller.Handler) http.HandlerFunc { return h.ExternalManage }},
		{"GET", "/account", DomainAccount, func(h *controller.Handler) http.HandlerFunc { return h.AccountGet }},
		{"GET", "/account/login-methods", DomainAccount, func(h *controller.Handler) http.HandlerFunc { return h.LoginMethodsGet }},
		{"POST", "/account/login-methods", DomainAccount, func(h *controller.Handler) http.HandlerFunc { return h.LoginMethodsPost }},
		{"GET", "/account/password", DomainAccount, func(h *controller.Handler) http.HandlerFunc { return h.AccountPasswordGet }},
		{"POST", "/account/password", DomainAccount, func(h *controller.Handler) http.HandlerFunc { return h.AccountPasswordPost }},
		{"GET", "/account/username", DomainAccount, func(h *controller.Handler) http.HandlerFunc { return h.AccountUsernameGet }},
		{"POST", "/account/username", DomainAccount, func(h *controller.Handler) http.HandlerFunc { return h.AccountUsernamePost }},
		{"POST", "/account/consents/{client_id}/revoke", DomainAccount, func(h *controller.Handler) http.HandlerFunc { return h.AccountRevokeConsentPost }},
		{"GET", "/account/email", DomainAccount, func(h *controller.Handler) http.HandlerFunc { return h.AccountEmailGet }},
		{"POST", "/account/email", DomainAccount, func(h *controller.Handler) http.HandlerFunc { return h.AccountEmailPost }},
		{"GET", "/account/closure", DomainAccount, func(h *controller.Handler) http.HandlerFunc { return h.AccountClosure }},
		{"POST", "/account/closure", DomainAccount, func(h *controller.Handler) http.HandlerFunc { return h.AccountClosure }},
		{"POST", "/account/export", DomainAccount, func(h *controller.Handler) http.HandlerFunc { return h.ExportData }},

		// 开发者门户。
		{"GET", "/account/developer", DomainDeveloper, func(h *controller.Handler) http.HandlerFunc { return h.DeveloperGet }},
		{"POST", "/account/developer", DomainDeveloper, func(h *controller.Handler) http.HandlerFunc { return h.DeveloperPost }},
		{"GET", "/account/apps", DomainDeveloper, func(h *controller.Handler) http.HandlerFunc { return h.ApplicationsGet }},
		{"POST", "/account/apps", DomainDeveloper, func(h *controller.Handler) http.HandlerFunc { return h.ApplicationsPost }},
		{"POST", "/account/apps/{application_id}", DomainDeveloper, func(h *controller.Handler) http.HandlerFunc { return h.ApplicationCredentialsPost }},
		{"GET", "/account/apps/credentials/{client_id}", DomainDeveloper, func(h *controller.Handler) http.HandlerFunc { return h.ApplicationCredentials }},
		{"POST", "/account/apps/credentials/{client_id}", DomainDeveloper, func(h *controller.Handler) http.HandlerFunc { return h.ApplicationCredentials }},

		// 管理页面与同源管理 API。
		{"POST", "/admin/users/export", DomainAdmin, func(h *controller.Handler) http.HandlerFunc { return h.ExportData }},
		{"GET", "/admin/users", DomainAdmin, func(h *controller.Handler) http.HandlerFunc { return h.AdminUsers }},
		{"POST", "/admin/users/search", DomainAdmin, func(h *controller.Handler) http.HandlerFunc { return h.AdminUsers }},
		{"GET", "/admin/users/{sub}", DomainAdmin, func(h *controller.Handler) http.HandlerFunc { return h.AdminUsers }},
		{"POST", "/admin/users/{sub}/email", DomainAdmin, func(h *controller.Handler) http.HandlerFunc { return h.RevealAccountEmail }},
		{"POST", "/admin/users/{sub}/manage", DomainAdmin, func(h *controller.Handler) http.HandlerFunc { return h.AdminManageAccount }},
		{"GET", "/admin/auth-events", DomainAdmin, func(h *controller.Handler) http.HandlerFunc { return h.AdminAuthEvents }},
		{"POST", "/admin/auth-events", DomainAdmin, func(h *controller.Handler) http.HandlerFunc { return h.AdminAuthEvents }},
		{"GET", "/admin/audit", DomainAdmin, func(h *controller.Handler) http.HandlerFunc { return h.AdminUsers }},
		{"GET", "/admin/clients", DomainAdmin, func(h *controller.Handler) http.HandlerFunc { return h.AdminClientsGet }},
		{"GET", "/admin/developers", DomainAdmin, func(h *controller.Handler) http.HandlerFunc { return h.AdminDevelopersGet }},
		{"POST", "/admin/developers/{user_id}", DomainAdmin, func(h *controller.Handler) http.HandlerFunc { return h.AdminDeveloperReviewPost }},
		{"GET", "/admin/applications", DomainAdmin, func(h *controller.Handler) http.HandlerFunc { return h.AdminApplicationsGet }},
		{"GET", "/admin/clients/{client_id}", DomainAdmin, func(h *controller.Handler) http.HandlerFunc { return h.AdminClientDetailGet }},
		{"GET", "/admin/clients/{client_id}/secret", DomainAdmin, func(h *controller.Handler) http.HandlerFunc { return h.AdminClientSecret }},
		{"POST", "/admin/clients/{client_id}/secret", DomainAdmin, func(h *controller.Handler) http.HandlerFunc { return h.AdminClientSecret }},
		{"POST", "/admin/clients/{client_id}", DomainAdmin, func(h *controller.Handler) http.HandlerFunc { return h.AdminClientDetailPost }},
		{"GET", "/admin/api/clients", DomainAdmin, func(h *controller.Handler) http.HandlerFunc { return h.AdminAPIClientsGet }},
		{"POST", "/admin/api/clients", DomainAdmin, func(h *controller.Handler) http.HandlerFunc { return h.AdminAPIClientsPost }},
		{"GET", "/admin/api/clients/{client_id}", DomainAdmin, func(h *controller.Handler) http.HandlerFunc { return h.AdminAPIClientGet }},
		{"PATCH", "/admin/api/clients/{client_id}", DomainAdmin, func(h *controller.Handler) http.HandlerFunc { return h.AdminAPIClientPatch }},
		{"DELETE", "/admin/api/clients/{client_id}", DomainAdmin, func(h *controller.Handler) http.HandlerFunc { return h.AdminAPIClientDelete }},
		{"POST", "/admin/api/clients/{client_id}/rotate-secret", DomainAdmin, func(h *controller.Handler) http.HandlerFunc { return h.AdminAPIClientRotatePost }},
	}
}

// Routes 返回路由表的安全域描述，供架构测试核对。返回副本，调用方修改不影响路由。
func Routes() []Route {
	table := routeTable()
	out := make([]Route, 0, len(table))
	for _, rt := range table {
		out = append(out, Route{Method: rt.method, Path: rt.path, Domain: rt.domain})
	}
	return out
}

// New 注册 GinkgoID 的全部 HTTP 路由并返回挂载全局中间件后的 http.Handler。
func New(h *controller.Handler) http.Handler {
	mux := http.NewServeMux()

	for _, rt := range routeTable() {
		if !validDomain(rt.domain) {
			panic("路由未声明有效安全域: " + rt.method + " " + rt.path)
		}
		if rt.method == "" || rt.path == "" || rt.handler == nil {
			panic("路由定义不完整: " + rt.method + " " + rt.path)
		}
		handler := rt.handler(h)
		if rt.method != "GET" {
			switch rt.domain {
			case DomainAccount, DomainDeveloper, DomainBrowser, DomainAdmin:
				handler = h.BrowserWrite(handler, strings.HasPrefix(rt.path, "/admin/api/"))
			case DomainProtocol:
			default:
				panic("公开域禁止写操作")
			}
		}
		mux.HandleFunc(rt.method+" "+rt.path, handler)
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 动态响应及错误、跳转默认禁止缓存。静态资源、发现文档和公钥端点自行声明公开缓存。
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")

		// 先限制请求目标的长度，再交给路由匹配和路由内的参数解析。
		if len(r.RequestURI) > maxRequestTargetBytes || len(r.URL.String()) > maxRequestTargetBytes {
			http.Error(w, "request URI too long", http.StatusRequestURITooLong)
			return
		}

		// 显式拦截 HEAD，防止 ServeMux 将 HEAD 分派到会创建授权流程的 GET。
		if r.Method == http.MethodHead {
			w.Header().Set("Allow", "GET, POST")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		mux.ServeHTTP(w, r)
	})
}
