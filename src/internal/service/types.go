package service

// 定义服务的依赖配置、入参、返回结果和授权流程状态。
// HTTP Cookie 和表单在 Handler 中拆解。Service 返回业务结果或下一步，由 Handler 决定如何传给客户端。

import (
	"context"
	"crypto/rsa"
	"io"
	"log/slog"
	"net/netip"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/config"
	"github.com/lushi78778/GinkgoID/src/internal/mailer"
	"github.com/lushi78778/GinkgoID/src/internal/model"
)

// JournalPort 定义 Service 层消费的独立处置日志窄接口（≤5 个方法），见技术文档 §4 与 §9.1。
type JournalPort interface {
	Append(ctx context.Context, entry model.PrivacyJournalEntry) error
	Pending(ctx context.Context) ([]model.PrivacyJournalEntry, error)
	ReadAll(ctx context.Context) ([]model.PrivacyJournalEntry, error)
	ReadSubjectNumber(ctx context.Context) (int64, error)
	ReserveSubjectNumber(ctx context.Context, lastInDB int64) (int64, error)
}

// MailSender 定义邮件发送函数端口，由入口注入并在数据库事务外调用，见技术文档 §18.4。
type MailSender func(ctx context.Context, msg mailer.Message) error

// Options 保存装配全部 Service 所需的运行配置、密钥与依赖端口。
type Options struct {
	// LookupTXT 可替换系统 DNS 解析器，用于确定性测试接入申请。
	LookupTXT            func(context.Context, string) ([]string, error)
	Issuer               string
	TermsVersion         string
	PrivacyPolicyVersion string
	AllowRegistration    bool
	EnableOfflineAccess  bool
	RequireNonce         bool
	BcryptCost           int
	BcryptMaxConcurrency int
	RegisterLimit        int
	RegisterWindowSec    int64
	LoginLimit           int
	LoginWindowSec       int64
	EmailMode            config.EmailMode
	AllowedEmailDomains  []string
	RPRedirectHosts      []string
	SigningKey           *rsa.PrivateKey
	PrivacyKeys          config.PrivacyKeyRing
	EmailHMACKey         []byte
	Journal              JournalPort
	SendMail             MailSender
	SendFallbackMail     MailSender
	PrimaryMailIsAliyun  bool
	MailDailyLimit       int
	AliyunMailDailyLimit int
	AliyunMailTotalLimit int
	Clock                func() time.Time
	Rand                 io.Reader
	Logger               *slog.Logger
}

// Services 聚合 GinkgoID 全部业务服务实例。
type Services struct {
	Account       *AccountService
	Session       *SessionService
	Email         *EmailVerificationService
	Client        *ClientService
	Application   *ApplicationService
	Authorization *AuthorizationService
	Token         *TokenService
	Maintenance   *MaintenanceService
}

// RegisterInput 表示自助注册提交参数，见技术文档 §6.5 与 §18.4。
type RegisterInput struct {
	Username       string
	Password       string
	EmailChallenge string
	EmailCode      string
	AcceptTerms    bool
	AgeConfirm     bool
	FlowOrFormKey  string
	Tx             string
	RateLimitKey   string
}

// LoginInput 表示浏览器登录提交参数，见技术文档 §6.5。
type LoginInput struct {
	Method, Code, Challenge, Response string
	Username                          string
	Password                          string
	BrowserCredential                 string
	ExpectedGen                       int64
	CurrentSession                    string
	Tx                                string
	FlowCookie                        string
	RateLimitKey                      string
	ClientIP                          netip.Addr
}

// BootstrapInput 表示本地 CLI 初始化首位管理员参数，见技术文档 §14.3。
type BootstrapInput struct {
	Username string
	Password string
}

// CreateUserInput 表示本地 CLI 创建普通账户参数，见技术文档 §14.3。
type CreateUserInput struct {
	Username string
	Password string
}

// ChangeUsernameInput 表示已登录用户修改用户名参数，见技术文档 §8.1。
type ChangeUsernameInput struct {
	SessionCredential string
	BrowserCredential string
	CurrentUsername   string
	NewUsername       string
	CurrentPassword   string
	RateLimitKey      string
}

// AdminActor 表示管理端操作者的会话凭据。
type AdminActor struct {
	SessionCredential string
	BrowserCredential string
}

// SessionResult 描述会话校验与登录后的公开状态与 Cookie 决策。
type SessionResult struct {
	SessionID         int64
	UserID            int64
	Subject           string
	Username          string
	IsAdmin           bool
	SetupOnly         bool
	AuthTime          int64
	ExpiresAt         int64
	BrowserID         int64
	BrowserGeneration int64
	BrowserExpiresAt  int64
	NewCredential     string
	Renewed           bool
	HasVerifiedEmail  bool
}

// BrowserResult 描述浏览器关联初始化或查询的结果。
type BrowserResult struct {
	ID            int64
	Generation    int64
	ExpiresAt     int64
	NewCredential string
}

// LogoutInput 表示浏览器级显式登出参数，见技术文档 §11.3。
type LogoutInput struct {
	BrowserCredential string
	ExpectedGen       int64
	UnboundFlows      []FlowPair
}

// FlowPair 表示请求 Cookie 中可核实的未关联授权流程句柄对。
type FlowPair struct {
	Tx         string
	FlowCookie string
}

// AuthorizationInput 表示初次 GET /authorize 的协议参数，见技术文档 §6.2。
type AuthorizationInput struct {
	ResponseType        string
	ResponseMode        string
	ClientID            string
	RedirectURI         string
	Scope               string
	CodeChallenge       string
	CodeChallengeMethod string
	State               string
	Nonce               string
	Prompt              string
	MaxAge              string
	Display             string
	IDTokenHint         string
	RequestParam        string
	RequestURIParam     string
	RegistrationParam   string
	SessionCredential   string
	BrowserCredential   string
	FlowCookieCount     int
	DeferSessionCheck   bool
	RateLimitKey        string
}

// FlowInput 表示继续或检查已有授权流程时的绑定参数。
type FlowInput struct {
	Tx                string
	FlowCookie        string
	SessionCredential string
	BrowserCredential string
}

// ConsentInput 表示用户提交同意页决定时的参数，见技术文档 §6.5 与 §9.4。
type ConsentInput struct {
	Tx                string
	FlowCookie        string
	SessionCredential string
	BrowserCredential string
	Decision          string
	OfflineDecision   string
	SnapshotNoticeVer int64
	SnapshotPolicyVer string
	SnapshotRevision  int64
	SnapshotScope     string
}

// AuthorizationStepKind 表示授权端点或流程续接后的下一步动作枚举。
type AuthorizationStepKind string

const (
	// StepLocalError 表示客户端或回调不可信，必须展示本地 400 错误页。
	StepLocalError AuthorizationStepKind = "local_error"
	// StepRedirectError 表示可信回调上的 OAuth/OIDC 协议错误 303 跳转。
	StepRedirectError AuthorizationStepKind = "redirect_error"
	// StepRedirectCode 表示已完成认证与同意，303 携带 code 与 state 回跳 RP。
	StepRedirectCode AuthorizationStepKind = "redirect_code"
	// StepResume 表示表单 POST 已校验，浏览器先以 GET 续接再评估会话。
	StepResume AuthorizationStepKind = "resume"
	// StepNeedLogin 表示需要浏览器进入 OP 登录页。
	StepNeedLogin AuthorizationStepKind = "need_login"
	// StepNeedEmail 表示账户尚未验证邮箱或域不满足策略，需进入邮箱绑定页。
	StepNeedEmail AuthorizationStepKind = "need_email"
	// StepNeedConsent 表示需要用户进入同意页确认在线或离线授权。
	StepNeedConsent AuthorizationStepKind = "need_consent"
)

// AuthorizationStep 描述授权评估或提交后的业务下一步与安全回调信息。
type AuthorizationStep struct {
	Kind             AuthorizationStepKind
	RedirectURI      string
	Code             string
	State            string
	ErrorCode        string
	ErrorDescription string
	Tx               string
	FlowCookie       string
	FlowExpiresAt    int64
	ClearFlowCookie  bool
	BrowserExpiresAt int64
	HTTPStatus       int
}

// FlowView 表示渲染登录、注册或同意表单所需的服务端授权上下文。
type FlowView struct {
	Tx               string
	ClientID         string
	ClientName       string
	ClientPurpose    string
	ClientContact    string
	ClientPrivacyURL string
	RedirectOrigin   string
	SeparateHandler  bool
	NoticeVersion    int64
	PolicyVersion    string
	ConsentRevision  int64
	RequestedScope   string
	OnlineScope      string
	OfferOffline     bool
	ExpiresAt        int64
}

// UserConsentView 表示账户页展示的单个 RP 已授权摘要。
type UserConsentView struct {
	ClientID         string
	ClientName       string
	OnlineScope      string
	GrantedAt        *int64
	HasActiveOffline bool
}

// RevokeConsentInput 表示在线或 CLI 撤回指定 RP 授权的参数，见技术文档 §9.4。
type RevokeConsentInput struct {
	SessionCredential string
	BrowserCredential string
	Subject           string
	ClientID          string
	RequestID         string
}

// CodeInput 表示 POST /token 授权码兑换参数，见技术文档 §6.3。
type CodeInput struct {
	ClientID     string
	ClientSecret string
	Code         string
	RedirectURI  string
	CodeVerifier string
}

// RefreshInput 表示 POST /token 刷新令牌参数，见技术文档 §6.3。
type RefreshInput struct {
	ClientID     string
	ClientSecret string
	RefreshToken string
	Scope        string
	HasScope     bool
}

// TokenResult 表示 /token 端点成功签发的明文凭据响应。
type TokenResult struct {
	TokenType    string `json:"token_type"`
	AccessToken  string `json:"access_token"`
	ExpiresIn    int64  `json:"expires_in"`
	Scope        string `json:"scope"`
	IDToken      string `json:"id_token,omitempty"`
	RefreshToken string `json:"refresh_token,omitempty"`
}

// UserInfoResult 表示 /userinfo 端点按 scope 组装的公开声明。
type UserInfoResult struct {
	Sub               string `json:"sub"`
	PreferredUsername string `json:"preferred_username,omitempty"`
}

// ClientInput 表示管理端创建 RP 的输入参数，见技术文档 §6.6。
type ClientInput struct {
	Name                string
	RedirectURIs        []string
	Purpose             string
	Contact             string
	PrivacyPolicyURL    string
	SeparateHandler     bool
	AllowedEmailDomains []string
}

// ClientPatch 表示管理端局部更新 RP 的参数，见技术文档 §6.6。
type ClientPatch struct {
	Name                *string
	RedirectURIs        *[]string
	Purpose             *string
	Contact             *string
	PrivacyPolicyURL    *string
	SeparateHandler     *bool
	RefreshNotice       bool
	AllowedEmailDomains *[]string
	Disabled            *bool
}

// ClientView 表示管理端列表与详情响应的公开 RP 字段（不含 secret 摘要）。
type ClientView struct {
	ClientID            string   `json:"client_id"`
	Name                string   `json:"name"`
	RedirectURIs        []string `json:"redirect_uris"`
	Purpose             string   `json:"purpose"`
	Contact             string   `json:"contact"`
	PrivacyPolicyURL    string   `json:"privacy_policy_url"`
	SeparateHandler     bool     `json:"separate_handler"`
	NoticeVersion       int64    `json:"notice_version"`
	AllowedEmailDomains []string `json:"allowed_email_domains"`
	VerifiedDomain      string   `json:"verified_domain,omitempty"`
	AuthorizedScope     string   `json:"authorized_scope,omitempty"`
	CreatedAt           int64    `json:"created_at"`
	UpdatedAt           int64    `json:"updated_at"`
	DisabledAt          *int64   `json:"disabled_at"`
	PausedByAdmin       bool     `json:"paused_by_admin"`
}

// ClientCreated 表示新建 RP 或轮换 secret 后的一次性明文凭据结果。
type ClientCreated struct {
	Client       ClientView
	ClientSecret string
}

// SendEmailInput 表示发送注册或账户绑定邮箱验证码的参数，见技术文档 §18.4。
type SendEmailInput struct {
	Email             string
	Purpose           string
	FlowOrFormKey     string
	Tx                string
	SessionCredential string
	BrowserCredential string
	CurrentPassword   string
	RateLimitKey      string
}

// SendEmailResult 表示发信后用于 PRG 回跳的挑战句柄与到期时间。
type SendEmailResult struct {
	Challenge string
	ExpiresAt int64
}

// ConfirmBindEmailInput 表示账户页提交邮箱验证码完成首次绑定或换绑的参数。
type ConfirmBindEmailInput struct {
	SessionCredential string
	BrowserCredential string
	FlowOrFormKey     string
	LegacyFormKey     string
	Tx                string
	Challenge         string
	Code              string
}

// UserEmailView 表示账户页展示的已绑定邮箱掩码信息。
type UserEmailView struct {
	Bound      bool
	MaskedAddr string
	VerifiedAt int64
}

// TransferAdminInput 表示本地 CLI 执行管理员权限交接的参数，见技术文档 §14.3。
type TransferAdminInput struct {
	FromSubject string
	ToSubject   string
	ActionID    string
}

// DeleteUserInput 表示本地 CLI 执行用户注销删除的参数，见技术文档 §14.3 与 §18.6。
type DeleteUserInput struct {
	Subject   string
	RequestID string
}
