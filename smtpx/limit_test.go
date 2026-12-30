package smtpx

import (
	"io"
	"net"
	"testing"
)

// A server that never stops talking is cut off.
func TestLimitedConn(t *testing.T) {
	client, server := net.Pipe()
	defer func() { _ = client.Close() }()
	go func() {
		for {
			if _, err := server.Write(make([]byte, 32<<10)); err != nil {
				return
			}
		}
	}()
	n, err := io.Copy(io.Discard, &limitedConn{Conn: client, left: maxReplies})
	if err == nil || n > maxReplies+64<<10 {
		t.Errorf("read %d bytes, err %v", n, err)
	}
}
