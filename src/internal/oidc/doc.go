// Package oidc 提供无状态的 JWT、JWK 和 PKCE 原语，仅依赖标准库。
//
// 签名及 PKCE 可用已知输入和输出独立验证。
// 授权何时允许签发则由 Service 查询业务状态后决定。
package oidc
