package imaptest

import "testing"

// TestStartWithoutConnecting starts a server and ends the test at once,
// without connecting. The cleanup must not race the Serve goroutine's
// start-up (go-imap's Serve adds to a WaitGroup that Close waits on); run it
// under -race with a high -count.
func TestStartWithoutConnecting(t *testing.T) {
	for _, mode := range []Mode{ImplicitTLS, StartTLS, Plaintext} {
		t.Run("", func(t *testing.T) {
			Start(t, Options{Mode: mode})
		})
	}
}
