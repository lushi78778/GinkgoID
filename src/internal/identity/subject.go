// Package identity 管理主体、邮箱、用户名与账号生命周期。
// 当前包含 2.0 主体标识模型与最小用户创建原型；完整注册、邮箱与账号策略在后续里程碑补齐。
package identity

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
)

// SubjectBytes 是主体标识的随机字节数。外部使用无填充 Base64URL，共 22 个字符。
const SubjectBytes = 16

// ErrInvalidSubject 表示主体标识不是规范的 16 字节无填充 Base64URL。
var ErrInvalidSubject = errors.New("主体标识格式无效")

// NewSubject 从随机源读取 16 字节并编码为主体标识。r 为空时使用系统 CSPRNG。
func NewSubject(r io.Reader) (string, error) {
	if r == nil {
		r = rand.Reader
	}
	var raw [SubjectBytes]byte
	if _, err := io.ReadFull(r, raw[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw[:]), nil
}

// ValidateSubject 判断字符串是否为规范的 16 字节无填充 Base64URL，拒绝填充与非规范编码。
func ValidateSubject(raw string) bool {
	if len(raw) != 22 {
		return false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil || len(decoded) != SubjectBytes {
		return false
	}
	return base64.RawURLEncoding.EncodeToString(decoded) == raw
}

// DecodeSubject 把主体标识还原为 16 字节定长数组，供数据库 BINARY(16) / BLOB 持久化。
func DecodeSubject(raw string) ([SubjectBytes]byte, error) {
	var out [SubjectBytes]byte
	if !ValidateSubject(raw) {
		return out, ErrInvalidSubject
	}
	decoded, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return out, ErrInvalidSubject
	}
	copy(out[:], decoded)
	return out, nil
}
