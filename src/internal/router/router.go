package router

// 列出全部 HTTP 路由，并给请求安装共用的限制和安全头。
// 从方法和路径找到 Handler。路由处理请求形状，身份和业务许可由后续层继续判断。

import (
	"net/http"

	"github.com/lushi78778/GinkgoID/src/internal/controller"
)

const maxRequestTargetBytes = 8 << 10 // 8 KiB。

// New 注册 GinkgoID 的全部 HTTP 路由并返回挂载全局中间件后的 http.Handler。
func New(h *controller.Handler) http.Handler {
	mux := http.NewServeMux()

	// 健康检查端点。
	mux.HandleFunc("GET /healthz", h.Healthz)
	mux.HandleFunc("GET /readyz", h.Readyz)

	// 公开元数据端点。
	mux.HandleFunc("GET /.well-known/openid-configuration", h.Discovery)
	mux.HandleFunc("GET /jwks.json", h.JWKS)

	// OIDC 核心协议端点。
	mux.HandleFunc("GET /authorize", h.Authorize)
	mux.HandleFunc("POST /authorize", h.Authorize)
	mux.HandleFunc("GET /authorize/resume", h.AuthorizeResume)
	mux.HandleFunc("POST /token", h.Token)
	mux.HandleFunc("POST /revoke", h.Revoke)
	mux.HandleFunc("GET /userinfo", h.UserInfo)
	mux.HandleFunc("POST /userinfo", h.UserInfo)

	// 公开页与静态资源。
	mux.HandleFunc("GET /{$}", h.Home)
	mux.HandleFunc("GET /terms", h.Terms)
	mux.HandleFunc("GET /privacy", h.Privacy)
	mux.HandleFunc("GET /developers", h.DeveloperGuide)
	mux.HandleFunc("GET /static/{asset}", h.Static)

	// 浏览器交互端点。
	mux.HandleFunc("POST /browser/init", h.BrowserInit)
	mux.HandleFunc("GET /auth/{provider}/callback", h.ExternalCallback)
	mux.HandleFunc("POST /auth/confirm", h.ExternalPost)
	mux.HandleFunc("POST /account/external", h.ExternalManage)
	mux.HandleFunc("GET /login", h.LoginGet)
	mux.HandleFunc("POST /login", h.LoginPost)
	mux.HandleFunc("GET /register", h.RegisterGet)
	mux.HandleFunc("POST /register/email", h.RegisterEmailPost)
	mux.HandleFunc("POST /register", h.RegisterPost)
	mux.HandleFunc("GET /consent", h.ConsentGet)
	mux.HandleFunc("POST /consent", h.ConsentPost)
	mux.HandleFunc("GET /account", h.AccountGet)
	mux.HandleFunc("GET /account/login-methods", h.LoginMethodsGet)
	mux.HandleFunc("POST /account/login-methods", h.LoginMethodsPost)
	mux.HandleFunc("GET /account/developer", h.DeveloperGet)
	mux.HandleFunc("POST /account/developer", h.DeveloperPost)
	mux.HandleFunc("GET /account/apps", h.ApplicationsGet)
	mux.HandleFunc("POST /account/apps", h.ApplicationsPost)
	mux.HandleFunc("POST /account/apps/{application_id}", h.ApplicationCredentialsPost)
	mux.HandleFunc("GET /account/apps/credentials/{client_id}", h.ApplicationCredentials)
	mux.HandleFunc("POST /account/apps/credentials/{client_id}", h.ApplicationCredentials)
	mux.HandleFunc("GET /account/password", h.AccountPasswordGet)
	mux.HandleFunc("POST /account/password", h.AccountPasswordPost)
	mux.HandleFunc("GET /account/username", h.AccountUsernameGet)
	mux.HandleFunc("POST /account/username", h.AccountUsernamePost)
	mux.HandleFunc("POST /account/consents/{client_id}/revoke", h.AccountRevokeConsentPost)
	mux.HandleFunc("GET /account/email", h.AccountEmailGet)
	mux.HandleFunc("POST /account/email", h.AccountEmailPost)
	mux.HandleFunc("POST /logout", h.LogoutPost)

	// 管理页面与同源管理 API。
	mux.HandleFunc("POST /admin/users/export", h.ExportData)
	mux.HandleFunc("GET /account/closure", h.AccountClosure)
	mux.HandleFunc("POST /account/closure", h.AccountClosure)
	mux.HandleFunc("POST /account/export", h.ExportData)
	mux.HandleFunc("GET /admin/users", h.AdminUsers)
	mux.HandleFunc("POST /admin/users/search", h.AdminUsers)
	mux.HandleFunc("GET /admin/users/{sub}", h.AdminUsers)
	mux.HandleFunc("POST /admin/users/{sub}/email", h.RevealAccountEmail)
	mux.HandleFunc("POST /admin/users/{sub}/manage", h.AdminManageAccount)
	mux.HandleFunc("GET /admin/auth-events", h.AdminAuthEvents)
	mux.HandleFunc("POST /admin/auth-events", h.AdminAuthEvents)
	mux.HandleFunc("GET /admin/audit", h.AdminUsers)
	mux.HandleFunc("GET /admin/clients", h.AdminClientsGet)
	mux.HandleFunc("GET /admin/developers", h.AdminDevelopersGet)
	mux.HandleFunc("POST /admin/developers/{user_id}", h.AdminDeveloperReviewPost)
	mux.HandleFunc("GET /admin/applications", h.AdminApplicationsGet)
	mux.HandleFunc("GET /admin/clients/{client_id}", h.AdminClientDetailGet)
	mux.HandleFunc("GET /admin/clients/{client_id}/secret", h.AdminClientSecret)
	mux.HandleFunc("POST /admin/clients/{client_id}/secret", h.AdminClientSecret)
	mux.HandleFunc("POST /admin/clients/{client_id}", h.AdminClientDetailPost)
	mux.HandleFunc("GET /admin/api/clients", h.AdminAPIClientsGet)
	mux.HandleFunc("POST /admin/api/clients", h.AdminAPIClientsPost)
	mux.HandleFunc("GET /admin/api/clients/{client_id}", h.AdminAPIClientGet)
	mux.HandleFunc("PATCH /admin/api/clients/{client_id}", h.AdminAPIClientPatch)
	mux.HandleFunc("DELETE /admin/api/clients/{client_id}", h.AdminAPIClientDelete)
	mux.HandleFunc("POST /admin/api/clients/{client_id}/rotate-secret", h.AdminAPIClientRotatePost)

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
