package model

// ExternalIdentity 保存第三方稳定标识与展示信息，不包含访问令牌。
type ExternalIdentity struct {
	Provider, Login string
	ID              int64
}
