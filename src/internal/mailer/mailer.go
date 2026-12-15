package mailer

// 将业务给出的收件地址、主题和正文通过 SMTP 发送。
// 应用层决定何时发送和发送什么。传输层负责 TLS、SMTP 交互和消息格式。

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"mime"
	"net"
	"net/smtp"
	"net/textproto"
	"strings"
	"time"
)

const (
	defaultSMTPTimeout       = 8 * time.Second
	defaultMaxSMTPConcurrent = 8
)

var (
	// ErrInvalidMessage 表示邮件输入无效，其他通道也不应发送。
	ErrInvalidMessage = errors.New("邮件收件人或主题非法")
	// ErrBusy 表示本地 SMTP 并发配额用尽，拥塞请求不转发到兜底通道。
	ErrBusy = errors.New("等待 SMTP 发信并发配额超时")
	// ErrDeliveryUnknown 表示邮件正文已结束，但未取得最终 SMTP 响应。
	ErrDeliveryUnknown = errors.New("SMTP 投递结果未知")
	// ErrDeliveryRejected 表示 SMTP 永久拒绝收件人或正文。
	ErrDeliveryRejected = errors.New("SMTP 永久拒绝邮件")
)

// Config 描述隐式 TLS（如 465）或强制 STARTTLS（587）SMTP 传输所需的连接与认证参数。
type Config struct {
	Addr           string
	Username       string
	Password       string
	From           string
	Timeout        time.Duration
	MaxConcurrency int
	TLSConfig      *tls.Config
	DialContext    func(ctx context.Context, network, addr string) (net.Conn, error)
}

// Message 表示待发送的纯文本验证或安全提醒邮件。
type Message struct {
	To      string
	Subject string
	Body    string
}

// SMTPMailer 使用 Go 标准库实现隐式 TLS / 强制 STARTTLS SMTP 发信客户端。
type SMTPMailer struct {
	addr        string
	host        string
	port        string
	username    string
	password    string
	from        string
	timeout     time.Duration
	sem         chan struct{}
	tlsConfig   *tls.Config
	dialContext func(ctx context.Context, network, addr string) (net.Conn, error)
}

// New 校验 SMTP 配置并返回可用的 SMTPMailer 实例。
func New(cfg Config) (*SMTPMailer, error) {
	host, port, err := net.SplitHostPort(cfg.Addr)
	if err != nil || host == "" || port == "" {
		return nil, errors.New("SMTP 地址必须为 host:port 格式")
	}
	if cfg.Username == "" || cfg.Password == "" || cfg.From == "" {
		return nil, errors.New("SMTP 用户名、密码与发件人不能为空")
	}
	if !validMailbox(cfg.From) {
		return nil, errors.New("SMTP 发件人地址包含非法换行")
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultSMTPTimeout
	}
	maxConc := cfg.MaxConcurrency
	if maxConc <= 0 {
		maxConc = defaultMaxSMTPConcurrent
	}
	return &SMTPMailer{
		addr:        cfg.Addr,
		host:        host,
		port:        port,
		username:    cfg.Username,
		password:    cfg.Password,
		from:        cfg.From,
		timeout:     timeout,
		sem:         make(chan struct{}, maxConc),
		tlsConfig:   cfg.TLSConfig,
		dialContext: cfg.DialContext,
	}, nil
}

// Send 通过隐式 TLS（或 587 端口强制 STARTTLS）发送纯文本邮件，统一控制全链路总超时与并发上限。
func (m *SMTPMailer) Send(ctx context.Context, msg Message) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !validMailbox(msg.To) || msg.Subject == "" || hasHeaderBreak(msg.Subject) {
		return ErrInvalidMessage
	}
	sendCtx, cancel := context.WithTimeout(ctx, m.timeout)
	defer cancel()
	deadline, _ := sendCtx.Deadline()

	select {
	case m.sem <- struct{}{}:
		defer func() { <-m.sem }()
	case <-sendCtx.Done():
		return fmt.Errorf("%w: %w", ErrBusy, sendCtx.Err())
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
		if tlsCfg.MinVersion < tls.VersionTLS12 {
			tlsCfg.MinVersion = tls.VersionTLS12
		}
	}

	useStartTLS := m.port == "587"
	var conn net.Conn
	var err error
	if useStartTLS {
		if m.dialContext != nil {
			conn, err = m.dialContext(sendCtx, "tcp", m.addr)
		} else {
			var d net.Dialer
			conn, err = d.DialContext(sendCtx, "tcp", m.addr)
		}
		if err != nil {
			return fmt.Errorf("建立 STARTTLS SMTP 连接: %w", err)
		}
	} else if m.dialContext != nil {
		rawConn, dialErr := m.dialContext(sendCtx, "tcp", m.addr)
		if dialErr != nil {
			return fmt.Errorf("建立隐式 TLS SMTP 连接: %w", dialErr)
		}
		tlsConn := tls.Client(rawConn, tlsCfg)
		if hsErr := tlsConn.HandshakeContext(sendCtx); hsErr != nil {
			_ = rawConn.Close()
			return fmt.Errorf("建立隐式 TLS SMTP 连接: %w", hsErr)
		}
		conn = tlsConn
	} else {
		dialer := &tls.Dialer{
			NetDialer: &net.Dialer{Timeout: m.timeout},
			Config:    tlsCfg,
		}
		conn, err = dialer.DialContext(sendCtx, "tcp", m.addr)
		if err != nil {
			return fmt.Errorf("建立隐式 TLS SMTP 连接: %w", err)
		}
	}
	defer func() {
		_ = conn.Close()
	}()

	if err := conn.SetDeadline(deadline); err != nil {
		return fmt.Errorf("设置 SMTP 超时: %w", err)
	}

	stop := context.AfterFunc(sendCtx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()
	client, err := smtp.NewClient(conn, m.host)
	if err != nil {
		return fmt.Errorf("初始化 SMTP 客户端: %w", err)
	}
	defer func() {
		_ = client.Close()
	}()

	if useStartTLS {
		if err := client.StartTLS(tlsCfg); err != nil {
			return fmt.Errorf("SMTP STARTTLS 握手失败: %w", err)
		}
	}

	auth := smtp.PlainAuth("", m.username, m.password, m.host)
	if err := client.Auth(auth); err != nil {
		return fmt.Errorf("SMTP 认证失败: %w", err)
	}
	if err := client.Mail(m.from); err != nil {
		return fmt.Errorf("SMTP MAIL FROM: %w", err)
	}
	if err := client.Rcpt(msg.To); err != nil {
		if smtpPermanent(err) {
			return fmt.Errorf("%w: %w", ErrDeliveryRejected, err)
		}
		return fmt.Errorf("SMTP RCPT TO: %w", err)
	}
	w, err := client.Data()
	if err != nil {
		return fmt.Errorf("SMTP DATA: %w", err)
	}
	payload := fmt.Sprintf(
		"From: %s\r\nTo: %s\r\nDate: %s\r\nMessage-ID: %s\r\nSubject: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n%s\r\n",
		m.from,
		msg.To,
		time.Now().UTC().Format(time.RFC1123Z),
		buildMessageID(m.from),
		mime.QEncoding.Encode("utf-8", msg.Subject),
		normalizeCRLF(msg.Body),
	)
	if _, err := w.Write([]byte(payload)); err != nil {
		return fmt.Errorf("写入邮件正文: %w", err)
	}
	if err := w.Close(); err != nil {
		var reply *textproto.Error
		if !errors.As(err, &reply) {
			return fmt.Errorf("%w: %w", ErrDeliveryUnknown, err)
		}
		if smtpPermanent(reply) {
			return fmt.Errorf("%w: %w", ErrDeliveryRejected, err)
		}
		return fmt.Errorf("SMTP DATA 被暂时拒绝: %w", err)
	}
	// DATA 已返回成功。关闭连接时的异常不改变服务器已接收邮件的事实。
	return nil
}

func smtpPermanent(err error) bool {
	var reply *textproto.Error
	return errors.As(err, &reply) && reply.Code >= 500 && reply.Code < 600
}

func buildMessageID(from string) string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	domain := "localhost"
	if _, d, ok := strings.Cut(from, "@"); ok && d != "" {
		domain = d
	}
	return fmt.Sprintf("<%s@%s>", hex.EncodeToString(b[:]), domain)
}

func hasHeaderBreak(s string) bool {
	return strings.ContainsAny(s, "\r\n")
}

// normalizeCRLF 将正文中的所有换行（\r\n、\r、\n）规范化为 RFC 5321/5322 要求的 CRLF。
func normalizeCRLF(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	return strings.ReplaceAll(s, "\n", "\r\n")
}

// 只接受裸邮箱地址，拒绝显示名、地址列表及 SMTP 命令分隔符。
func validMailbox(addr string) bool {
	local, domain, ok := strings.Cut(addr, "@")
	if !ok || local == "" || domain == "" || strings.Contains(domain, "@") {
		return false
	}
	for _, r := range addr {
		if r <= 32 || r >= 127 || strings.ContainsRune(`<>,;:"()[]\`, r) {
			return false
		}
	}
	return true
}
