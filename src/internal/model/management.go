package model

// ManagedAccount 仅包含后台展示所需字段，邮箱必须脱敏。
type ManagedAccount struct {
	ClosureDue                                                 int64
	Closing                                                    bool
	Matches                                                    int
	AllowedClients                                             []string
	Owned                                                      []string
	ClientRevision                                             string
	Grants                                                     []UserConsentSummary
	Subject, Username, Email                                   string
	Policy                                                     AccountPolicy
	Admin, Disabled, TOTP                                      bool
	Revision, Created, LastLogin, Passkeys, Recovery, Sessions int64
}

// AdminEvent 保存可核对的管理动作，不记录认证材料。
type AdminEvent struct {
	Result                        string
	Actor, Target, Action, Reason string
	At                            int64
}

// AuthFilter 仅供管理员按北京时间单日精确筛选安全事件。
type AuthFilter struct {
	Day, Subject, ClientID, Method, Result string
}

// AuthReview 保持账号编号与个人下载模型隔离。未知主体不提供输入内容。
type AuthReview struct {
	Subject string
	LoginEvent
}
