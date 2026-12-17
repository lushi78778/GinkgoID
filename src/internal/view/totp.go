// Package view 提供 HTTP 页面共用的渲染辅助函数。
package view

import (
	"encoding/base64"
	"html/template"
	"net/url"

	"github.com/skip2/go-qrcode"
)

// TOTPQRCode 以本地生成的 PNG 内嵌登记密钥，无需向图片服务发送凭据。
func TOTPQRCode(account, secret string) template.URL {
	if account == "" || secret == "" {
		return ""
	}
	params := url.Values{
		"secret": {secret}, "issuer": {"GinkgoID"}, "algorithm": {"SHA1"},
		"digits": {"6"}, "period": {"30"},
	}
	uri := url.URL{Scheme: "otpauth", Host: "totp", Path: "/GinkgoID:" + account, RawQuery: params.Encode()}
	png, err := qrcode.Encode(uri.String(), qrcode.Medium, 192)
	if err != nil {
		return ""
	}
	return template.URL("data:image/png;base64," + base64.StdEncoding.EncodeToString(png))
}
