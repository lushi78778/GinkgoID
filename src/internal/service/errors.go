package service

// 定义服务可向边界层报告的业务失败和限流信息。
// 调用方可用 errors.Is 判断拒绝原因，再转换成协议错误或页面提示。基础设施错误由调用链按原语义处理。

import (
	"errors"
	"fmt"

	"github.com/lushi78778/GinkgoID/src/internal/dao"
)

// ErrInvalidInput 表示用例参数缺失、冲突或超出约定边界。
var ErrInvalidInput = errors.New("输入不合法")

// ErrInvalidCredentials 表示用户名或密码无法通过登录校验。
var ErrInvalidCredentials = errors.New("登录凭据无效")

// ErrUsernameUnavailable 表示注册或改名的用户名已占用或处于注销冷却期。
var ErrUsernameUnavailable = errors.New("用户名不可用")

// ErrRegistrationClosed 表示当前关闭自助注册。
var ErrRegistrationClosed = errors.New("注册已关闭")

// ErrRateLimited 表示操作超过当前固定窗口允许的次数。
var ErrRateLimited = errors.New("请求过于频繁")

// ErrUnauthenticated 表示会话凭据缺失、无效、过期或撤销。
var ErrUnauthenticated = errors.New("会话未认证")

// ErrForbidden 表示有效会话的角色或邮箱准入状态不允许当前操作。
var ErrForbidden = errors.New("权限不足")

// ErrInvalidClient 表示客户端认证失败或 RP 无法用于当前协议请求。
var ErrInvalidClient = errors.New("客户端无效")

// ErrClientNotFound 表示管理端或撤回操作请求的 RP 不存在。
var ErrClientNotFound = errors.New("客户端不存在")

// ErrClientDisabled 表示管理操作要求当前 RP 仍然启用。
var ErrClientDisabled = errors.New("客户端已停用")

// ErrInvalidGrant 表示授权码或刷新凭据无效、过期、已撤销或绑定不符。
var ErrInvalidGrant = errors.New("授权凭据无效")

// ErrTokenReused 表示所属客户端再次使用已轮换的刷新令牌，且同次授权的撤销已提交。
var ErrTokenReused = errors.New("刷新凭据已被重用")

// ErrInvalidScope 表示 scope 无效、不含 openid 或超出原授权范围。
var ErrInvalidScope = errors.New("授权范围无效")

// ErrUnsupportedGrantType 表示请求的 grant_type 不受支持或离线能力已关闭。
var ErrUnsupportedGrantType = errors.New("不支持的授权类型")

// ErrInvalidAccessToken 表示访问凭据无法用于访问 UserInfo。
var ErrInvalidAccessToken = errors.New("访问凭据无效")

// ErrInsufficientScope 表示有效访问凭据缺少 UserInfo 所需的 openid scope。
var ErrInsufficientScope = errors.New("授权范围不足")

// ErrFlowUnavailable 表示授权交互不存在、已结束、已过期或浏览器绑定不符。
var ErrFlowUnavailable = errors.New("授权交互不可用")

// ErrConsentChanged 表示签名有效的同意表单已因告知、修订号或登录状态变化而过时。
var ErrConsentChanged = errors.New("告知或同意状态已变化")

// ErrAdminExists 表示管理员初始化中发现已有管理员。
var ErrAdminExists = errors.New("管理员已存在")

// ErrLastAdmin 表示拒绝停用或注销最后一位启用管理员。
var ErrLastAdmin = errors.New("不能停用或注销最后一位管理员")

// ErrEmailRequired 表示账户尚未完成必需的邮箱验证，仅能访问邮箱验证与登出。
var ErrEmailRequired = errors.New("账户尚未验证邮箱")

// ErrEmailNotAllowed 表示邮箱域名不符合全局或目标 RP 的允许清单策略。
var ErrEmailNotAllowed = errors.New("邮箱域不符合准入策略")

// ErrBcryptBusy 表示进程内 bcrypt 并发信号量已满，应返回 503 并提示稍后重试。
var ErrBcryptBusy = errors.New("密码校验服务繁忙")

// ErrMailerUnavailable 表示外部 SMTP 发信传输不可用。
var ErrMailerUnavailable = errors.New("邮件发送服务暂不可用")

// RateLimitError 包装 ErrRateLimited 并携带需要等待的重试秒数。
type RateLimitError struct {
	Bucket            string
	RetryAfterSeconds int64
}

// Error 返回限流错误的可读描述。
func (e *RateLimitError) Error() string {
	return fmt.Sprintf("请求过于频繁，请在 %d 秒后重试", e.RetryAfterSeconds)
}

// Unwrap 允许调用方通过 errors.Is(err, ErrRateLimited) 识别限流错误。
func (e *RateLimitError) Unwrap() error {
	return ErrRateLimited
}

// RejectedLoginMethod 统一归类登录方式校验失败，避免 HTTP 层依赖数据库错误。
func RejectedLoginMethod(err error) bool {
	return errors.Is(err, ErrInvalidCredentials) || errors.Is(err, ErrInvalidInput) ||
		errors.Is(err, ErrUnauthenticated) || errors.Is(err, ErrEmailRequired) ||
		errors.Is(err, ErrEmailNotAllowed) || errors.Is(err, ErrFlowUnavailable) ||
		errors.Is(err, dao.ErrNotFound) || errors.Is(err, dao.ErrConflict)
}
