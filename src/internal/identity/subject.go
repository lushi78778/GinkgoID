// Package identity 管理主体、邮箱、用户名与账号生命周期。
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

// 在数据库边界保留原始字节，对外返回时再编码为无填充 Base64URL。
func newSubject(r io.Reader) ([SubjectBytes]byte, error) {
	if r == nil {
		r = rand.Reader
	}
	var raw [SubjectBytes]byte
	_, err := io.ReadFull(r, raw[:])
	return raw, err
}

// ValidateSubject 判断字符串是否为规范的 16 字节无填充 Base64URL，拒绝填充与非规范编码。
func ValidateSubject(raw string) bool {
	_, err := DecodeSubject(raw)
	return err == nil
}

// DecodeSubject 只接受规范编码，一次解码后直接取得数据库使用的 16 字节主体。
func DecodeSubject(raw string) ([SubjectBytes]byte, error) {
	var out [SubjectBytes]byte
	if len(raw) != base64.RawURLEncoding.EncodedLen(SubjectBytes) {
		return out, ErrInvalidSubject
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(raw)
	if err != nil || len(decoded) != len(out) {
		return out, ErrInvalidSubject
	}
	copy(out[:], decoded)
	return out, nil
}
