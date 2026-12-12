// Package mailer 为 GinkgoID 必需邮箱验证提供基于标准库的隐式 TLS SMTP 传输。
//
// 验证码和安全通知由 Service 决定，邮件传输由本包实现。
// 接口让测试可以替换发送端，复现链路而无需连接外部邮箱。
package mailer
