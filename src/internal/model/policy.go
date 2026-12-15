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
