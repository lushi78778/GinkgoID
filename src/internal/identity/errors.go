package identity

// 定义身份域的哨兵错误与稳定原因码。调用方用 errors.Is / errors.As 判断，不解析错误文本。

import "errors"

var (
	// ErrNotFound 表示按标识查询记录未命中。
	ErrNotFound = errors.New("记录不存在")
	// ErrForbidden 表示操作者不具备执行该操作的资格。
	ErrForbidden = errors.New("无权限执行该操作")
	// ErrInvalidState 表示账号当前生命周期状态不允许该操作。
	ErrInvalidState = errors.New("账号状态不允许该操作")
	// ErrLastAdmin 表示该操作会移除最后一名可用管理员。
	ErrLastAdmin = errors.New("不能移除最后一名可用管理员")
	// ErrAdminExists 表示站点已存在管理员，不能再次引导。
	ErrAdminExists = errors.New("站点已存在管理员")
	// ErrInvalidToken 表示一次性设置令牌无效、已使用或已过期。
	ErrInvalidToken = errors.New("设置令牌无效或已过期")
	// ErrInvalidCode 表示邮箱验证码无效、已过期、已使用或挑战不可核销。
	ErrInvalidCode = errors.New("验证码无效或已过期")
	// ErrEmailTaken 表示邮箱已被其他账号占用。
	ErrEmailTaken = errors.New("邮箱已被占用")
	// ErrUsernameTaken 表示用户名已被占用。
	ErrUsernameTaken = errors.New("用户名已被占用")
	// ErrPolicyInvalid 表示账号策略取值非法或记录缺失。
	ErrPolicyInvalid = errors.New("账号策略无效")
	// ErrInvalidCredentials 表示当前密码或凭据校验失败。
	ErrInvalidCredentials = errors.New("凭据无效")
	// ErrExternalUnbound 表示第三方账号尚未关联任何本站账号。
	ErrExternalUnbound = errors.New("第三方账号尚未关联本站账号")
	// ErrHasherBusy 表示密码计算并发许可已满，调用方应稍后重试。
	ErrHasherBusy = errors.New("密码计算并发已满，请稍后重试")
)

// BudgetExceededError 表示某类持久化安全预算在当前窗口内已耗尽。
type BudgetExceededError struct {
	Bucket     string
	RetryAfter int64
}

func (e *BudgetExceededError) Error() string { return "请求过于频繁" }

// DenyReason 是账号操作被拒绝的稳定原因码，供页面与服务端共用。
type DenyReason string

// 稳定拒绝原因码。空字符串表示允许。
const (
	DenyAccountPending   DenyReason = "account_pending"
	DenyAccountDisabled  DenyReason = "account_disabled"
	DenyAccountClosing   DenyReason = "account_closing"
	DenyAccountDeleted   DenyReason = "account_deleted"
	DenyPolicyRestricted DenyReason = "policy_restricted"
)
