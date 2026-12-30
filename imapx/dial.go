// Package imapx is a small IMAP client for the mail tools. It wraps
// go-imap v2 with the safety rules every connection needs: it is
// dialled through an SSRF-safe dialer, transport security is mandatory
// (implicit TLS on 993, STARTTLS on 143, never plaintext auth), the
// certificate is verified against the configured hostname, and every
// command has a timeout and a limit on how much the server may send.
package imapx

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"mime"
	"net"
	"os"
	"strconv"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapclient"
	"github.com/emersion/go-message/charset"

	"github.com/Jorvik-Labs/jorvik-mcpkit/egress"
)

// Security is how a connection is protected.
type Security string

// Supported transport security modes.
const (
	SecurityTLS      Security = "tls"      // implicit TLS, port 993
	SecuritySTARTTLS Security = "starttls" // STARTTLS upgrade, port 143
)

// Ports dialled for each security mode. Nothing else is ever allowed.
const (
	PortTLS      = 993
	PortSTARTTLS = 143
)

// Default timeouts.
const (
	DefaultDialTimeout    = 10 * time.Second
	DefaultCommandTimeout = 30 * time.Second
)

// Errors callers can match. Their messages are safe to show to users.
var (
	ErrAuthFailed = errors.New("imapx: the mail server rejected the username or password")
	ErrInsecure   = errors.New("imapx: the mail server does not offer a secure connection")
	ErrTimeout    = errors.New("imapx: the mail server did not respond in time")
	// ErrConnection is a failure on the mail server's side of the
	// connection: refused, TLS or greeting failed, or the connection broke
	// mid-command. It is the mail server's problem, not ours.
	ErrConnection   = errors.New("imapx: the connection to the mail server failed")
	ErrInvalidConf  = errors.New("imapx: invalid server settings")
	ErrInvalidInput = errors.New("imapx: invalid request")
	ErrStaleRef     = errors.New("imapx: this message reference is no longer valid for that folder: the folder was reset on the server, or the reference is from a different mailbox. Search again for fresh message references")
	ErrOtherMailbox = errors.New("imapx: this message reference belongs to a different mailbox; use it with the mailbox it came from")
	ErrNoSuchFolder = errors.New("imapx: folder not found")
	// ErrMessagesGone: none of the referenced messages exist any more.
	ErrMessagesGone = errors.New("imapx: none of the given messages are in that folder any more (they may have been moved or deleted); nothing was changed. Search again for current references")
)

// Account is what is needed to log in to a mailbox. The password is never
// printed: String and GoString omit it, so a stray %v cannot leak it.
type Account struct {
	Host     string
	Port     int
	Security Security
	Username string
	Password string
}

// String implements fmt.Stringer without the password.
func (a Account) String() string {
	return fmt.Sprintf("%s@%s:%d (%s)", a.Username, a.Host, a.Port, a.Security)
}

// GoString implements fmt.GoStringer without the password.
func (a Account) GoString() string { return "imapx.Account{" + a.String() + "}" }

// Validate checks the server settings. Port and security must pair up
// exactly: 993 with implicit TLS, 143 with STARTTLS.
func (a Account) Validate() error {
	if a.Host == "" || a.Username == "" {
		return fmt.Errorf("%w: host and username are required", ErrInvalidConf)
	}
	if net.ParseIP(a.Host) == nil && len(a.Host) > 253 {
		return fmt.Errorf("%w: host name too long", ErrInvalidConf)
	}
	switch {
	case a.Security == SecurityTLS && a.Port == PortTLS:
	case a.Security == SecuritySTARTTLS && a.Port == PortSTARTTLS:
	default:
		return fmt.Errorf("%w: use port %d with %q or port %d with %q", ErrInvalidConf,
			PortTLS, SecurityTLS, PortSTARTTLS, SecuritySTARTTLS)
	}
	return nil
}

// ContextDialer opens network connections. *egress.Dialer satisfies it.
type ContextDialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// GuardedDialer returns the production dialer: public addresses only, IMAP
// ports only.
func GuardedDialer() *egress.Dialer {
	return &egress.Dialer{Ports: []int{PortTLS, PortSTARTTLS}, Timeout: DefaultDialTimeout}
}

// Options tune how connections are made.
type Options struct {
	// Dialer is required. Production code uses GuardedDialer.
	Dialer ContextDialer
	// RootCAs overrides the system roots; tests use it to trust a local CA.
	RootCAs *x509.CertPool
	// DialTimeout bounds TCP connect plus TLS handshake. Defaults to 10s.
	DialTimeout time.Duration
	// CommandTimeout bounds each IMAP command. Defaults to 30s.
	CommandTimeout time.Duration
}

// Conn is a logged-in IMAP connection. It is not safe for concurrent use.
type Conn struct {
	c          *imapclient.Client
	budget     *budgetConn
	cmdTimeout time.Duration

	selected     string
	selectedRO   bool
	uidValidity  uint32
	folderCache  []Folder
	folderCached bool
	mailbox      string // see SetMailbox
}

// SetMailbox names the mailbox this connection is to: refs it returns carry
// the ID, and refs naming another mailbox are refused.
func (c *Conn) SetMailbox(id string) { c.mailbox = id }

// own refuses refs that name a different mailbox.
func (c *Conn) own(refs ...Ref) error {
	for _, r := range refs {
		if r.Mailbox != "" && c.mailbox != "" && r.Mailbox != c.mailbox {
			return fmt.Errorf("%w (it is from mailbox %s)", ErrOtherMailbox, r.Mailbox)
		}
	}
	return nil
}

// stamp sets the mailbox on refs this connection returns.
func (c *Conn) stamp(refs []Ref) {
	for i := range refs {
		refs[i].Mailbox = c.mailbox
	}
}

type (
	imapFetchBuffer = imapclient.FetchMessageBuffer
	imapMoveData    = imapclient.MoveData
)

// wordDecoder decodes RFC 2047 encoded words in any charset go-message knows.
var wordDecoder = &mime.WordDecoder{CharsetReader: charset.Reader}

// Dial connects, secures the connection and logs in.
func Dial(ctx context.Context, acct Account, opts Options) (*Conn, error) {
	if err := acct.Validate(); err != nil {
		return nil, err
	}
	if opts.Dialer == nil {
		return nil, fmt.Errorf("%w: no dialer", ErrInvalidConf)
	}
	dialTimeout := opts.DialTimeout
	if dialTimeout == 0 {
		dialTimeout = DefaultDialTimeout
	}
	cmdTimeout := opts.CommandTimeout
	if cmdTimeout == 0 {
		cmdTimeout = DefaultCommandTimeout
	}

	dctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	dialed, err := opts.Dialer.DialContext(dctx, "tcp", net.JoinHostPort(acct.Host, strconv.Itoa(acct.Port)))
	if err != nil {
		if dctx.Err() != nil {
			return nil, fmt.Errorf("%w: connect: %w", ErrTimeout, err)
		}
		return nil, fmt.Errorf("%w: connect: %w", ErrConnection, err)
	}
	raw := newBudgetConn(dialed)

	// The dialer connected to an IP it checked; the certificate is still
	// verified against the hostname the user configured (SNI).
	tlsConfig := &tls.Config{
		ServerName: acct.Host,
		RootCAs:    opts.RootCAs,
		MinVersion: tls.VersionTLS12,
	}
	clientOpts := &imapclient.Options{TLSConfig: tlsConfig, WordDecoder: wordDecoder}

	// Until login completes, a stuck server is cut off by closing the socket.
	setupCtx, setupCancel := context.WithTimeout(ctx, dialTimeout+cmdTimeout)
	defer setupCancel()
	stop := context.AfterFunc(setupCtx, func() { _ = raw.Close() })
	defer stop()

	var client *imapclient.Client
	switch acct.Security {
	case SecurityTLS:
		tlsConn := tls.Client(raw, tlsConfig)
		hctx, hcancel := context.WithTimeout(setupCtx, dialTimeout)
		err = tlsConn.HandshakeContext(hctx)
		hcancel()
		if err != nil {
			_ = raw.Close()
			return nil, setupError(setupCtx, "tls handshake", err)
		}
		client = imapclient.New(tlsConn, clientOpts)
	case SecuritySTARTTLS:
		// NewStartTLS fails if the server refuses STARTTLS and rejects
		// PREAUTH on the cleartext connection, so auth never goes in clear.
		client, err = imapclient.NewStartTLS(raw, clientOpts)
		if err != nil {
			_ = raw.Close()
			var imapErr *imap.Error
			if setupCtx.Err() == nil && errors.As(err, &imapErr) {
				return nil, ErrInsecure // STARTTLS refused: never fall back to cleartext
			}
			return nil, setupError(setupCtx, "starttls", err)
		}
	}

	if err := client.WaitGreeting(); err != nil {
		_ = client.Close()
		return nil, setupError(setupCtx, "greeting", err)
	}
	if err := client.Login(acct.Username, acct.Password).Wait(); err != nil {
		_ = client.Close()
		if setupCtx.Err() != nil {
			return nil, fmt.Errorf("%w: login", ErrTimeout)
		}
		var imapErr *imap.Error
		if errors.As(err, &imapErr) && imapErr.Type == imap.StatusResponseTypeNo {
			return nil, ErrAuthFailed
		}
		return nil, fmt.Errorf("%w: login: %w", ErrConnection, err)
	}
	if !stop() {
		// The setup deadline fired just as login finished; the socket is gone.
		_ = client.Close()
		return nil, fmt.Errorf("%w: login", ErrTimeout)
	}
	return &Conn{c: client, budget: raw, cmdTimeout: cmdTimeout}, nil
}

func setupError(ctx context.Context, step string, err error) error {
	if ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
		return fmt.Errorf("%w: %s", ErrTimeout, step)
	}
	return fmt.Errorf("%w: %s: %w", ErrConnection, step, err)
}

// Close logs out (briefly) and closes the connection.
func (c *Conn) Close() error {
	done := make(chan struct{})
	go func() {
		_ = c.c.Logout().Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
	}
	return c.c.Close()
}

// do runs one command (or a pipelined batch) under the command timeout, the
// response allowance and ctx. If either expires the socket is closed, which unblocks the client;
// the Conn is unusable afterwards.
func (c *Conn) do(ctx context.Context, fn func() error) error {
	cctx, cancel := context.WithTimeout(ctx, c.cmdTimeout)
	defer cancel()
	c.budget.reset()
	stop := context.AfterFunc(cctx, func() { _ = c.c.Close() })
	err := fn()
	if !stop() || cctx.Err() != nil {
		if err == nil {
			err = errors.New("connection closed")
		}
		return fmt.Errorf("%w: %w", ErrTimeout, err)
	}
	// A server's refusal (NO/BAD) and our own errors are passed on as they
	// are; anything else is the connection failing.
	if err != nil && !known(err) {
		return fmt.Errorf("%w: %w", ErrConnection, err)
	}
	return err
}

// known reports whether err is a mail server's refusal or one of ours.
func known(err error) bool {
	var imapErr *imap.Error
	if errors.As(err, &imapErr) {
		return true
	}
	for _, e := range []error{ErrAuthFailed, ErrInsecure, ErrTimeout, ErrConnection, ErrInvalidConf, ErrInvalidInput,
		ErrStaleRef, ErrOtherMailbox, ErrNoSuchFolder, ErrNotFound, ErrBadCursor, ErrMessagesGone} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}
