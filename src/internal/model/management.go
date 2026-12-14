package model

// ManagedAccount 仅包含后台展示所需字段，邮箱必须脱敏。
type ManagedAccount struct {
	Closing                                                    bool
	Matches                                                    int
	Owned                                                      []string
	ClientRevision                                             string
	Grants                                                     []UserConsentSummary
	Subject, Username, Email                                   string
	Admin, Demo, Protected, Disabled, TOTP                     bool
	Revision, Created, LastLogin, Passkeys, Recovery, Sessions int64
}

// AdminEvent 保存可核对的管理动作，不记录认证材料。
type AdminEvent struct {
	Result                        string
	Actor, Target, Action, Reason string
	At                            int64
}
