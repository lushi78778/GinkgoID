package authweb

import (
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"
)

// 客户端只发送请求，不读取响应，缩短写期限验证慢连接最终释放资源。
func TestSlowDownload(t *testing.T) {
	done := make(chan error, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var started bool
		err := writeDownload(w, make([]byte, 8<<20), false, 150*time.Millisecond, &started)
		if !started {
			t.Error("未开始写出")
		}
		done <- err
	}))
	defer srv.Close()
	conn, err := net.DialTCP("tcp", nil, srv.Listener.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err = conn.SetReadBuffer(1024); err != nil {
		t.Fatal(err)
	}
	if _, err = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal(err)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("慢连接未超时")
	}
}
