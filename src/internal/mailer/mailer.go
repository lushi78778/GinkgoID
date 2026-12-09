package mailer

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/smtp"
	"strings"
	"time"
)

const defaultSMTPTimeout = 10 * time.Second

// Config 描述隐式 TLS SMTP 传输所需的连接与认证参数，见技术文档 §18.5。
type Config struct {
	Addr        string
	Username    string
	Password    string
	From        string
	Timeout     time.Duration
	TLSConfig   *tls.Config
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
}

// Message 表示待发送的纯文本验证或安全提醒邮件。
type Message struct {
	To      string
	Subject string
	Body    string
}

// SMTPMailer 使用 Go 标准库实现隐式 TLS SMTP 发信客户端。
type SMTPMailer struct {
	addr        string
	host        string
	username    string
	password    string
	from        string
	timeout     time.Duration
	tlsConfig   *tls.Config
	dialContext func(ctx context.Context, network, addr string) (net.Conn, error)
}

// New 校验 SMTP 配置并返回可用的 SMTPMailer 实例。
func New(cfg Config) (*SMTPMailer, error) {
	host, _, err := net.SplitHostPort(cfg.Addr)
	if err != nil || host == "" {
		return nil, errors.New("SMTP 地址必须为 host:port 格式")
	}
	if cfg.Username == "" || cfg.Password == "" || cfg.From == "" {
		return nil, errors.New("SMTP 用户名、密码与发件人不能为空")
	}
	if hasHeaderBreak(cfg.From) {
		return nil, errors.New("SMTP 发件人地址包含非法换行")
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultSMTPTimeout
	}
	return &SMTPMailer{
		addr:        cfg.Addr,
		host:        host,
		username:    cfg.Username,
		password:    cfg.Password,
		from:        cfg.From,
		timeout:     timeout,
		tlsConfig:   cfg.TLSConfig,
		dialContext: cfg.DialContext,
	}, nil
}

// Send 通过隐式 TLS 连接发送纯文本邮件，并遵循上下文截止时间与服务端证书校验。
func (m *SMTPMailer) Send(ctx context.Context, msg Message) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if msg.To == "" || msg.Subject == "" || hasHeaderBreak(msg.To) || hasHeaderBreak(msg.Subject) {
		return errors.New("邮件收件人或主题非法")
	}
	tlsCfg := m.tlsConfig
	if tlsCfg == nil {
		tlsCfg = &tls.Config{
			ServerName: m.host,
			MinVersion: tls.VersionTLS12,
		}
	} else {
		tlsCfg = tlsCfg.Clone()
		if tlsCfg.ServerName == "" {
			tlsCfg.ServerName = m.host
		}
	}

	dialCtx, cancel := context.WithTimeout(ctx, m.timeout)
	defer cancel()
	var conn net.Conn
	var err error
	if m.dialContext != nil {
		rawConn, dialErr := m.dialContext(dialCtx, "tcp", m.addr)
		if dialErr != nil {
			return fmt.Errorf("建立隐式 TLS SMTP 连接: %w", dialErr)
		}
		tlsConn := tls.Client(rawConn, tlsCfg)
		if hsErr := tlsConn.HandshakeContext(dialCtx); hsErr != nil {
			_ = rawConn.Close()
			return fmt.Errorf("建立隐式 TLS SMTP 连接: %w", hsErr)
		}
		conn = tlsConn
	} else {
		dialer := &tls.Dialer{
			NetDialer: &net.Dialer{Timeout: m.timeout},
			Config:    tlsCfg,
		}
		conn, err = dialer.DialContext(dialCtx, "tcp", m.addr)
		if err != nil {
			return fmt.Errorf("建立隐式 TLS SMTP 连接: %w", err)
		}
	}
	defer func() {
		_ = conn.Close()
	}()

	deadline := time.Now().Add(m.timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return fmt.Errorf("设置 SMTP 超时: %w", err)
	}

	client, err := smtp.NewClient(conn, m.host)
	if err != nil {
		return fmt.Errorf("初始化 SMTP 客户端: %w", err)
	}
	defer func() {
		_ = client.Close()
	}()

	auth := smtp.PlainAuth("", m.username, m.password, m.host)
	if err := client.Auth(auth); err != nil {
		return fmt.Errorf("SMTP 认证失败: %w", err)
	}
	if err := client.Mail(m.from); err != nil {
		return fmt.Errorf("SMTP MAIL FROM: %w", err)
	}
	if err := client.Rcpt(msg.To); err != nil {
		return fmt.Errorf("SMTP RCPT TO: %w", err)
	}
	w, err := client.Data()
	if err != nil {
		return fmt.Errorf("SMTP DATA: %w", err)
	}
	payload := fmt.Sprintf(
		"From: %s\r\nTo: %s\r\nSubject: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n%s\r\n",
		m.from, msg.To, msg.Subject, msg.Body,
	)
	if _, err := w.Write([]byte(payload)); err != nil {
		return fmt.Errorf("写入邮件正文: %w", err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("结束邮件正文: %w", err)
	}
	if err := client.Quit(); err != nil {
		return fmt.Errorf("SMTP QUIT: %w", err)
	}
	return nil
}

func hasHeaderBreak(s string) bool {
	return strings.ContainsAny(s, "\r\n")
}
