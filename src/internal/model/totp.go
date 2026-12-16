package model

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/binary"
	"fmt"
)

// TOTPCode 生成标准六位动态码。时间窗口和重放策略由各版本的认证流程决定。
func TOTPCode(secret []byte, step int64) string {
	counter := binary.BigEndian.AppendUint64(nil, uint64(step))
	mac := hmac.New(sha1.New, secret)
	_, _ = mac.Write(counter)
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	value := (binary.BigEndian.Uint32(sum[offset:]) & 0x7fffffff) % 1000000
	return fmt.Sprintf("%06d", value)
}
