package smtpx_test

import (
	"context"
	"errors"
	"testing"

	"github.com/Jorvik-Labs/jorvik-mcpkit/egress"

	"github.com/Jorvik-Labs/imap-mcp/smtpx"
)

// A refused connection keeps its cause and isn't reported as a timeout.
func TestConnectFailureIsNotATimeout(t *testing.T) {
	acct := smtpx.Account{Host: "192.168.1.20", Port: 465, Security: "tls", Username: "u", Password: "p"}
	err := smtpx.Check(context.Background(), acct, smtpx.Options{Dialer: smtpx.GuardedDialer()})
	if !errors.Is(err, smtpx.ErrConnection) || !errors.Is(err, egress.ErrBlockedAddress) || errors.Is(err, smtpx.ErrTimeout) {
		t.Fatalf("got %v", err)
	}
}
