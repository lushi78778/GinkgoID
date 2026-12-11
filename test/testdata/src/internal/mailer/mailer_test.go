package mailer

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

// TestSMTPMailer_ImplicitTLS 验证隐式 TLS SMTP 发信流程与换行头注入拦截，见技术文档 §18.5。
func TestSMTPMailer_ImplicitTLS(t *testing.T) {
	serverCert, certPool := generateSelfSignedCert(t)
	received := make(chan string, 1)

	m, err := New(Config{
		Addr:      "localhost:465",
		Username:  "noreply@example.org",
		Password:  "secret-pass",
		From:      "noreply@example.org",
		Timeout:   5 * time.Second,
		TLSConfig: &tls.Config{RootCAs: certPool, ServerName: "localhost", MinVersion: tls.VersionTLS12},
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			clientSide, serverSide := net.Pipe()
			go serveMockSMTPS(tls.Server(serverSide, &tls.Config{
				Certificates: []tls.Certificate{serverCert},
				MinVersion:   tls.VersionTLS12,
			}), received)
			return clientSide, nil
		},
	})
	if err != nil {
		t.Fatalf("构建 SMTPMailer 失败: %v", err)
	}

	// 拒绝含换行的收件人以防 SMTP 头注入。
	if err := m.Send(context.Background(), Message{To: "a@example.org\r\nBcc: evil@example.org", Subject: "Hi", Body: "code"}); err == nil {
		t.Fatal("含换行的收件人应被拒绝")
	}

	if err := m.Send(context.Background(), Message{
		To:      "alice@example.org",
		Subject: "GinkgoID 验证码",
		Body:    "您的验证码为 12345678，10 分钟内有效。",
	}); err != nil {
		t.Fatalf("发送邮件失败: %v", err)
	}

	got := <-received
	if !strings.Contains(got, "12345678") || !strings.Contains(got, "To: alice@example.org") ||
		!strings.Contains(got, "Date: ") || !strings.Contains(got, "Message-ID: <") ||
		!strings.Contains(got, "Subject: =?utf-8?") || !strings.Contains(got, "Content-Transfer-Encoding: 8bit") {
		t.Errorf("收到邮件内容不符合 RFC 5322/2047 预期: %q", got)
	}
}

func serveMockSMTPS(conn net.Conn, received chan<- string) {
	defer func() {
		_ = conn.Close()
	}()
	r := bufio.NewReader(conn)
	writeLine := func(s string) {
		_, _ = conn.Write([]byte(s + "\r\n"))
	}
	writeLine("220 localhost ESMTP")
	var dataBuf strings.Builder
	inData := false
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		trimmed := strings.TrimRight(line, "\r\n")
		if inData {
			if trimmed == "." {
				inData = false
				writeLine("250 OK")
				received <- dataBuf.String()
				continue
			}
			dataBuf.WriteString(line)
			continue
		}
		upper := strings.ToUpper(trimmed)
		switch {
		case strings.HasPrefix(upper, "EHLO"):
			writeLine("250-localhost")
			writeLine("250 AUTH PLAIN")
		case strings.HasPrefix(upper, "AUTH"):
			writeLine("235 Authenticated")
		case strings.HasPrefix(upper, "MAIL FROM:"):
			writeLine("250 OK")
		case strings.HasPrefix(upper, "RCPT TO:"):
			writeLine("250 OK")
		case upper == "DATA":
			inData = true
			writeLine("354 End data with <CR><LF>.<CR><LF>")
		case upper == "QUIT":
			writeLine("221 Bye")
			// 读取对端 TLS closeNotify 后再关闭，避免 net.Pipe 同步写阻塞。
			var buf [1]byte
			_, _ = r.Read(buf[:])
			return
		default:
			writeLine("250 OK")
		}
	}
}

func generateSelfSignedCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("生成测试证书私钥失败: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("签发自签名测试证书失败: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("解析自签名测试证书失败: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, pool
}

func TestNormalizeCRLF(t *testing.T) {
	got := normalizeCRLF("line1\nline2\r\nline3\rline4")
	want := "line1\r\nline2\r\nline3\r\nline4"
	if got != want {
		t.Fatalf("normalizeCRLF = %q, want %q", got, want)
	}
}
