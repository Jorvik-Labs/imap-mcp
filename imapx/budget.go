package imapx

import (
	"errors"
	"net"
	"sync/atomic"
)

// maxResponse is how many bytes a mail server may send in answer to one
// command, whatever it announced. The largest honest answer is a 10 MB draft.
// It bounds what is read, not what reading it costs: go-imap needs far more
// memory than that for some malformed answers, such as thousands of nested
// lists. So a hostile server can still crash the process its own user's call
// runs in; a host should run one call at a time in each process, as Jorvik
// does.
const maxResponse = 16 << 20

// budgetConn fails reads once the server has sent more than its allowance.
// It sits below TLS, so everything the server sends counts.
type budgetConn struct {
	net.Conn
	left atomic.Int64
}

func newBudgetConn(c net.Conn) *budgetConn {
	b := &budgetConn{Conn: c}
	b.reset()
	return b
}

// reset starts a new allowance, for the next command.
func (b *budgetConn) reset() { b.left.Store(maxResponse) }

func (b *budgetConn) Read(p []byte) (int, error) {
	if b.left.Load() <= 0 {
		return 0, errors.New("the server sent too much data")
	}
	n, err := b.Conn.Read(p)
	b.left.Add(-int64(n))
	return n, err
}
