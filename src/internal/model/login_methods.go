package model

// 登录凭据只在服务与持久化层之间传递，页面仅使用经过筛选的展示字段。

// LoginTOTP 保存加密的动态验证码密钥、最后消费的时间格及连续失败次数。
type LoginTOTP struct {
	KeyVersion     string
	Secret         []byte
	LastStep       int64
	FailedAttempts int
	CooldownUntil  int64
}

// LoginPasskey 保存通行密钥对应的公钥凭据、登记时间及可选的克隆冻结时间。
type LoginPasskey struct {
	ID         []byte
	Credential []byte
	CreatedAt  int64
	ClonedAt   *int64
}
