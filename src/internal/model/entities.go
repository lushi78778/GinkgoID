package model

// 定义账号、客户端、会话、授权和令牌的领域数据。
// 这里的结构可表示数据库内部状态，例如撤销时间及凭据摘要。HTTP 层用自己的响应结构选择对外字段。

// 以下常量定义首期协议契约规定的凭据有效期、窗口与保留期限（单位：秒）。
const (
	// NormalSessionTTL 表示普通账户滑动会话的默认有效期（30 天）。
	NormalSessionTTL int64 = 30 * 24 * 3600
	// NormalSessionRenewThreshold 表示普通账户触发条件续期的剩余寿命阈值（29 天）。
	NormalSessionRenewThreshold int64 = 29 * 24 * 3600
	// AdminSessionTTL 表示管理员会话的固定有效期（8 小时）。
	AdminSessionTTL int64 = 8 * 3600
	// SetupSessionTTL 表示未验证邮箱账户的验证用会话固定有效期（10 分钟）。
	SetupSessionTTL int64 = 10 * 60
	// BrowserCookieTTL 表示浏览器关联 Cookie 的默认有效期（120 天）。
	BrowserCookieTTL int64 = 120 * 24 * 3600
	// FlowTTL 表示授权流程与独立表单 Cookie 的有效期（10 分钟）。
	FlowTTL int64 = 10 * 60
	// AuthorizationCodeTTL 表示一次性授权码的有效期（60 秒），见 RFC 6749 §4.1.2。
	AuthorizationCodeTTL int64 = 60
	// IDTokenTTL 表示 RS256 ID Token 的有效期（5 分钟）。
	IDTokenTTL int64 = 5 * 60
	// AccessTokenTTL 表示不透明 Access Token 的有效期（10 分钟）。
	AccessTokenTTL int64 = 10 * 60
	// RefreshTokenIdleTTL 表示 Refresh Token 的单次闲置有效期上限（30 天）。
	RefreshTokenIdleTTL int64 = 30 * 24 * 3600
	// RefreshTokenMaxTTL 表示单次离线授权的 Refresh Token 总有效期上限（90 天）。
	RefreshTokenMaxTTL int64 = 90 * 24 * 3600
	// EmailChallengeTTL 表示邮箱验证码挑战的有效期（10 分钟）。
	EmailChallengeTTL int64 = 10 * 60
	// EmailChallengeMaxFailures 表示单个邮箱挑战允许的最大连续验证失败次数。
	EmailChallengeMaxFailures int = 5
	// UsernameReserveTTL 表示注销用户名的防冒充冷却保留期（90 天）。
	UsernameReserveTTL int64 = 90 * 24 * 3600
	// ConsentEventRetainShort 表示同一处理者内部 RP 的最少同意证据保留期（1 年）。
	ConsentEventRetainShort int64 = 365 * 24 * 3600
	// ConsentEventRetainLong 表示独立处理者提供或受托发信场景的最少证据保留期（3 年）。
	ConsentEventRetainLong int64 = 3 * 365 * 24 * 3600
	// CleanupGraceSeconds 表示已过期刷新墓碑、授权码与限流窗口的清理宽限期（24 小时）。
	CleanupGraceSeconds int64 = 24 * 3600
)

// 以下常量定义同意事件类型，对应 consent_events.event_type 约束。
const (
	// ConsentEventRPOnline 表示用户授予 RP 在线信息提供同意。
	ConsentEventRPOnline = "rp_online"
	// ConsentEventRPOffline 表示用户授予 RP 离线刷新访问同意。
	ConsentEventRPOffline = "rp_offline"
	// ConsentEventRPWithdraw 表示用户撤回对 RP 的在线及离线授权。
	ConsentEventRPWithdraw = "rp_withdraw"
	// ConsentEventEmailBind 表示用户完成首次邮箱绑定或邮箱换绑的处理证据。
	ConsentEventEmailBind = "email_bind"
	// ConsentEventEmailWithdraw 表示依法移除邮箱绑定的处置证据。
	ConsentEventEmailWithdraw = "email_withdraw"
)

// 以下常量定义邮箱挑战用途，对应 email_challenges.purpose 约束。
const (
	// EmailPurposeRegister 表示自助注册前的邮箱验证挑战。
	EmailPurposeRegister = "register"
	// EmailPurposeBind 表示已有账户首次绑定或换绑邮箱的验证挑战。
	EmailPurposeBind = "bind"
)

// User 表示持久化层中的本地账户记录。
type User struct {
	ClosureID       string
	ClosureDue      int64
	Policy          AccountPolicy
	ProtectedAt     *int64
	PolicyRevision  int64
	ID              int64
	Subject         string
	PrivacySubject  string
	Username        string
	PasswordHash    []byte
	IsAdmin         bool
	TermsVersion    string
	TermsAcceptedAt int64
	DisabledAt      *int64
	CreatedAt       int64
}

// AccountProtected 统一判断共享身份、注销冷静期和显式保护，禁用状态另行检查。
func (u User) AccountProtected() bool { return u.ClosureDue != 0 || !u.Policy.CanEditIdentity() }

// UserIdentity 表示用于备份恢复重放匹配 subject_mac 的最小账户标识。
type UserIdentity struct {
	ID             int64
	PrivacySubject string
	Username       string
}

// LoginRecord 记录一次成功登录。At 为 Unix 时间戳，单位是秒。
type LoginRecord struct {
	At int64
	IP string
}

// LoginActivity 读取指定账号的最近两次成功登录记录。没有记录时返回空视图。
type LoginActivity struct {
	Latest   LoginRecord
	Previous LoginRecord
}

// Browser 表示同一浏览器配置的关联记录及登出代数。
type Browser struct {
	ID         int64
	CookieHash [32]byte
	Generation int64
	ExpiresAt  int64
}

// Session 表示浏览器在 OP 侧的会话记录。
type Session struct {
	PasskeyVerifiedAt *int64
	ID                int64
	SessionHash       [32]byte
	UserID            int64
	BrowserID         int64
	SetupOnly         bool
	AuthTime          int64
	ExpiresAt         int64
	RevokedAt         *int64
}

// Client 表示管理员登记的 Relying Party 配置与告知元数据。
type Client struct {
	ID                  string
	Name                string
	SecretHash          [32]byte
	RedirectURIs        []string
	Purpose             string
	Contact             string
	PrivacyPolicyURL    string
	SeparateHandler     bool
	NoticeVersion       int64
	AllowedEmailDomains []string
	AuthorizedScope     string
	VerifiedDomain      string
	CreatedAt           int64
	UpdatedAt           int64
	DisabledAt          *int64
	DeletedAt           *int64
	PausedByAdmin       bool
}

// DeveloperProfile 保存开发者提交的主体资料和审核状态。
type DeveloperProfile struct {
	UserID      int64
	Username    string
	Email       string
	Kind        string
	Name        string
	ContactName string
	Homepage    string
	Purpose     string
	Status      string
	ReviewNote  string
}

// ClientApplication 是域名核验申请及获批后关联的客户端。
type ClientApplication struct {
	ID                string
	ApplicantID       int64
	Domain            string
	Name              string
	ResponsibleName   string
	ICPRecordNumber   string
	PSBRecordNumber   string
	ProcessingAddress string
	RedirectURIs      []string
	Purpose           string
	Contact           string
	PrivacyPolicyURL  string
	SeparateHandler   bool
	Scope             string
	Status            string
	DNSVerifiedAt     *int64
	SubmittedAt       *int64
	ReviewNote        string
	ClientID          string
	ClientDisabled    bool
	ClientDeleted     bool
	ClientAdminPaused bool
	CreatedAt         int64
}

// DNSRecordName 返回本申请的精确域名核验记录名。
func (a ClientApplication) DNSRecordName() string {
	return "_ginkgoid-verify." + a.Domain
}

// DNSRecordValue 返回申请专属的公开 TXT 核验值。
func (a ClientApplication) DNSRecordValue() string {
	return "ginkgoid-verification=" + a.ID
}

// AuthorizationRequest 表示保存在服务端的短期授权交互快照。
type AuthorizationRequest struct {
	ID              int64
	TxHash          [32]byte
	BrowserHash     [32]byte
	BrowserID       *int64
	ClientID        string
	RedirectURI     string
	Scope           string
	State           string
	Nonce           string
	CodeChallenge   string
	NoticeVersion   int64
	PolicyVersion   string
	Prompt          string
	MaxAge          *int64
	ReauthSessionID *int64
	ExpiresAt       int64
	FinishedAt      *int64
}

// PendingAt 与 DAO 结束流程的条件一致。到期当秒即失效，浏览器绑定和授权策略由服务另行校验。
func (r AuthorizationRequest) PendingAt(now int64) bool {
	return r.FinishedAt == nil && r.ExpiresAt > now
}

// Consent 表示用户对单个 RP 的可复用在线同意及防旧表单重放修订号。
type Consent struct {
	UserID        int64
	ClientID      string
	Scope         string
	NoticeVersion int64
	PolicyVersion string
	Revision      int64
	GrantedAt     *int64
}

// UserConsentSummary 表示账户页展示的单个 RP 有效在线或离线授权摘要。
type UserConsentSummary struct {
	ClientID         string
	ClientName       string
	OnlineScope      string
	GrantedAt        *int64
	HasActiveOffline bool
}

// ConsentEvent 表示独立于业务表生命周期的最少同意或撤回证据记录。
type ConsentEvent struct {
	ID                    [16]byte
	KeyVersion            string
	SubjectMAC            [32]byte
	EventType             string
	ClientID              *string
	NoticeVersion         *int64
	PolicyVersion         string
	NoticeSnapshotJSON    string
	RequestID             *string
	RetainOnAccountDelete bool
	OccurredAt            int64
	RetainUntil           int64
}

// AuthorizationCode 表示一次性授权码的绑定快照。
type AuthorizationCode struct {
	ID                    int64
	CodeHash              [32]byte
	ClientID              string
	UserID                int64
	SessionID             int64
	RedirectURI           string
	Scope                 string
	Nonce                 string
	CodeChallenge         string
	OfflineConsentEventID []byte
	AuthTime              int64
	CreatedAt             int64
	ExpiresAt             int64
	UsedAt                *int64
	InvalidatedAt         *int64
}

// CodeGrant 表示换码时联表查询的授权码及关联用户状态。
type CodeGrant struct {
	AuthorizationCode
	Subject        string
	PrivacySubject string
	UserDisabledAt *int64
}

// AccessToken 表示 UserInfo 访问凭据的持久化摘要与范围。
type AccessToken struct {
	TokenHash [32]byte
	CodeID    int64
	Scope     string
	IssuedAt  int64
	ExpiresAt int64
	RevokedAt *int64
}

// AccessIdentity 表示 UserInfo 联表读取的令牌、RP 与用户状态快照。
type AccessIdentity struct {
	AuthorizedScope     string // 客户端当前获批范围，与访问令牌签发时的 Scope 分开校验。
	EmailDomain         string
	AllowedEmailDomains []string
	Scope               string
	ExpiresAt           int64
	RevokedAt           *int64
	ClientDisabledAt    *int64
	Subject             string
	Username            string
	UserDisabledAt      *int64
}

// RefreshToken 表示离线刷新凭据的持久化摘要与双期限状态。
type RefreshToken struct {
	TokenHash      [32]byte
	CodeID         int64
	IssuedAt       int64
	ExpiresAt      int64
	GrantExpiresAt int64
	RotatedAt      *int64
	RevokedAt      *int64
}

// RefreshGrant 表示刷新令牌联表读取的归属授权、范围与用户状态。
type RefreshGrant struct {
	CodeID         int64
	ClientID       string
	UserID         int64
	SessionID      int64
	Scope          string
	RotatedAt      *int64
	RevokedAt      *int64
	ExpiresAt      int64
	GrantExpiresAt int64
	UserDisabledAt *int64
}

// UserEmail 表示账户当前已验证的邮箱绑定记录。
type UserEmail struct {
	UserID        int64
	BindingID     [16]byte
	Address       string
	Domain        string
	PolicyVersion string
	VerifiedAt    int64
}

// EmailChallenge 表示注册或账户绑定的短期邮箱验证码挑战。
type EmailChallenge struct {
	Placeholder       bool
	ChallengeHash     [32]byte
	BrowserHash       [32]byte
	Address           string
	Domain            string
	Purpose           string
	PolicyVersion     string
	UserID            *int64
	SessionID         *int64
	ExpectedBindingID []byte
	FlowTxHash        []byte
	CodeMAC           [32]byte
	FailedAttempts    int
	IssuedAt          int64
	ExpiresAt         int64
	UsedAt            *int64
}

// TokenSelector 指定批量撤销访问令牌或刷新令牌时的唯一作用范围。
type TokenSelector struct {
	CodeID       *int64
	SessionID    *int64
	ClientID     *string
	UserID       *int64
	PairUserID   *int64
	PairClientID *string
}

// CleanupLimits 指定周期性清理任务的各表截止时间戳（Unix 秒）。
type CleanupLimits struct {
	Now           int64
	RefreshBefore int64
	CodeBefore    int64
	RateBefore    int64
}

// PrivacyJournalEntry 表示写入独立处置日志 /privacy-state/actions.log 的单行 JSONL 记录。
type PrivacyJournalEntry struct {
	TransferTarget     string `json:"transfer_target,omitempty"`
	TargetRevision     int64  `json:"target_revision,omitempty"`
	ClosureDue         int64  `json:"closure_due,omitempty"`
	PolicyRevision     int64  `json:"policy_revision,omitempty"`
	ActionID           string `json:"action_id"`
	Action             string `json:"action"`
	Status             string `json:"status"`
	KeyVersion         string `json:"key_version"`
	SubjectMAC         string `json:"subject_mac"`
	BindingID          string `json:"binding_id,omitempty"`
	UsernameKeyVersion string `json:"username_key_version,omitempty"`
	UsernameMAC        string `json:"username_mac,omitempty"`
	RequestID          string `json:"request_id,omitempty"`
	OccurredAt         int64  `json:"occurred_at"`
}

// LoginEvent 表示一次认证或授权活动，也可表示同一分钟内同来源的同类失败尝试。
type LoginEvent struct {
	ClientID, Device          string
	ID                        int64 `json:"-"`
	FirstAt, LastAt, Attempts int64
	Method, Result, Source    string
}

// ExternalIdentity 保存第三方稳定标识与展示信息，不包含访问令牌。
type ExternalIdentity struct {
	Provider, Login       string
	ID, BoundAt, LastUsed int64
}
