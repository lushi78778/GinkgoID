package identity

import (
	"context"
	"net/url"

	"github.com/lushi78778/GinkgoID/src/internal/storage"
)

// Site 将认证服务固定到同一个数据库和 issuer。构造时只读一次实例记录，
// 通行密钥和上游回调均不接受请求 Host 或表单指定的站点地址。
type Site struct {
	st     *storage.Store
	origin string
	host   string
	rpID   string
}

// LoadSite 在启动阶段加载站点，保留非默认 HTTPS 端口，WebAuthn RP ID 只取主机名。
func LoadSite(ctx context.Context, st *storage.Store) (Site, error) {
	origin, err := st.InstanceIssuer(ctx)
	if err != nil {
		return Site{}, err
	}
	u, err := url.Parse(origin)
	if err != nil || origin != "https://"+u.Host {
		return Site{}, ErrInvalidInput
	}
	return Site{st: st, origin: origin, host: u.Host, rpID: u.Hostname()}, nil
}

// Origin 返回 OIDC、浏览器同源校验和第三方回调共用的地址。
func (s Site) Origin() string { return s.origin }

// Host 返回与请求 Host 精确匹配的主机及可选端口。
func (s Site) Host() string { return s.host }
