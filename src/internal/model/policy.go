package model

// AccountPolicy 是内置账号策略。角色、禁用状态和注销申请独立判断。
type AccountPolicy string

const (
	PolicyStandard  AccountPolicy = "standard"
	PolicyProtected AccountPolicy = "protected"
	PolicyShared    AccountPolicy = "shared"
)

// CanEditIdentity 仅允许普通个人策略修改身份和凭据。
func (p AccountPolicy) CanEditIdentity() bool { return p == PolicyStandard }

// Personal 受保护账号仍可查看自己的资料，共享和未知策略禁止访问个人数据。
func (p AccountPolicy) Personal() bool { return p == PolicyStandard || p == PolicyProtected }

// Shared 标识受限共享策略，允许的客户端另按账号检查。
func (p AccountPolicy) Shared() bool { return p == PolicyShared }

// Protected 仅代表保护策略，不能用于判定资料修改权限。
func (p AccountPolicy) Protected() bool { return p == PolicyProtected }

// Label 供个人页与管理页使用，未知策略不能显示为标准账号。
func (p AccountPolicy) Label() string {
	switch p {
	case PolicyStandard:
		return "标准账号"
	case PolicyShared:
		return "共享账号"
	case PolicyProtected:
		return "受保护账号"
	default:
		return "未知策略"
	}
}
