// Package smtpx sends mail and checks outgoing (SMTP) sign-ins, with the
// same safety rules as imapx: every connection is dialled
// through an SSRF-safe dialer on the submission ports only, transport
// security is mandatory (implicit TLS on 465, STARTTLS on 587 with the
// upgrade required, never authentication in clear), the certificate is
// verified against the configured hostname, and the whole session is
// bounded by a timeout.
package smtpx

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/smtp"
	"net/textproto"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Jorvik-Labs/jorvik-mcpkit/egress"
)

// Security is how a connection is protected.
type Security string

// Supported transport security modes.
const (
	SecurityTLS      Security = "tls"      // implicit TLS, port 465
	SecuritySTARTTLS Security = "starttls" // STARTTLS upgrade (required), port 587
)

// Ports dialled for each mode. Port 25 (relay) is never used.
const (
	PortTLS      = 465
	PortSTARTTLS = 587
)

// Defaults.
const (
	DefaultDialTimeout    = 10 * time.Second
	DefaultSessionTimeout = 20 * time.Second
	// DefaultHelloName is the name given in EHLO.
	DefaultHelloName = "mcp.jorvik.ai"
)

// Errors callers can match. Their messages are safe to show to users and
// never carry server text, addresses or credentials.
var (
	ErrAuthFailed   = errors.New("smtpx: the outgoing mail server rejected the username or password")
	ErrInsecure     = errors.New("smtpx: the outgoing mail server does not offer a secure connection")
	ErrNoAuth       = errors.New("smtpx: the outgoing mail server offers no supported sign-in method")
	ErrTimeout      = errors.New("smtpx: the outgoing mail server did not respond in time")
	ErrConnection   = errors.New("smtpx: the connection to the outgoing mail server failed")
	ErrInvalidConf  = errors.New("smtpx: invalid outgoing server settings")
	ErrInvalidInput = errors.New("smtpx: invalid envelope")
)

// Error is a refusal by the server at one stage of the session. Text is the
// server's own words: show it to the person, never log it (it can name
// recipients).
type Error struct {
	Stage string // "mail", "rcpt", "data"
	Code  int
	Text  string
	// Uncertain is set when the refusal or failure came after the message
	// was handed over, so it may still have been delivered.
	Uncertain bool
}

func (e *Error) Error() string {
	return fmt.Sprintf("smtpx: the outgoing mail server refused the message (%s, %d)", e.Stage, e.Code)
}

// Account is what is needed to sign in to an outgoing server. String and
// GoString omit the password.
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
func (a Account) GoString() string { return "smtpx.Account{" + a.String() + "}" }

// Validate checks the settings: 465 with implicit TLS or 587 with STARTTLS.
func (a Account) Validate() error {
	if a.Host == "" || a.Username == "" {
		return fmt.Errorf("%w: host and username are required", ErrInvalidConf)
	}
	if len(a.Host) > 253 || strings.ContainsAny(a.Host, " \t\r\n/@") {
		return fmt.Errorf("%w: invalid host name", ErrInvalidConf)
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

// GuardedDialer returns the production dialer: public addresses only,
// submission ports only.
func GuardedDialer() *egress.Dialer {
	return &egress.Dialer{Ports: []int{PortTLS, PortSTARTTLS}, Timeout: DefaultDialTimeout}
}

// Options tune how connections are made.
type Options struct {
	// Dialer is required. Production code uses GuardedDialer.
	Dialer ContextDialer
	// RootCAs overrides the system roots; tests use it to trust a local CA.
	RootCAs *x509.CertPool
	// SessionTimeout bounds the whole session. Defaults to 20s.
	SessionTimeout time.Duration
	// HelloName is sent in EHLO. Defaults to DefaultHelloName.
	HelloName string
}

// Check connects, secures the connection and signs in, then quits without
// sending anything.
func Check(ctx context.Context, acct Account, opts Options) error {
	c, done, err := open(ctx, acct, opts)
	if err != nil {
		return err
	}
	defer done()
	_ = c.Quit()
	return nil
}

// Send signs in and hands data to the server for the envelope sender from
// and recipients rcpts. A recipient refusal aborts before any data is sent,
// so a message is delivered to all recipients or none (as far as this
// server is concerned). A failure after the data was handed over is an
// *Error with Uncertain set.
func Send(ctx context.Context, acct Account, opts Options, from string, rcpts []string, data []byte) error {
	if err := ValidAddress(from); err != nil {
		return err
	}
	if len(rcpts) == 0 {
		return fmt.Errorf("%w: no recipients", ErrInvalidInput)
	}
	for _, r := range rcpts {
		if err := ValidAddress(r); err != nil {
			return err
		}
	}
	c, done, err := open(ctx, acct, opts)
	if err != nil {
		return err
	}
	defer done()
	if err := c.Mail(from); err != nil {
		return refusal(ctx, "mail", err, false)
	}
	for _, r := range rcpts {
		if err := c.Rcpt(r); err != nil {
			_ = c.Reset()
			return refusal(ctx, "rcpt", err, false)
		}
	}
	w, err := c.Data()
	if err != nil {
		return refusal(ctx, "data", err, false)
	}
	if _, err := w.Write(data); err != nil {
		_ = w.Close()
		return refusal(ctx, "data", err, true)
	}
	if err := w.Close(); err != nil {
		return refusal(ctx, "data", err, true)
	}
	_ = c.Quit()
	return nil
}

// ValidAddress accepts a plain addr-spec that is safe on an SMTP command
// line: one '@', a dotted domain, no spaces, brackets or control
// characters, at most 254 bytes.
func ValidAddress(a string) error {
	at := strings.LastIndexByte(a, '@')
	if len(a) > 254 || at < 1 || at == len(a)-1 || strings.Count(a, "@") != 1 ||
		!strings.Contains(a[at+1:], ".") || strings.HasSuffix(a, ".") {
		return fmt.Errorf("%w: invalid address", ErrInvalidInput)
	}
	for _, r := range a {
		if r <= ' ' || r == 0x7f || strings.ContainsRune("<>()[],;:\\\"", r) {
			return fmt.Errorf("%w: invalid address", ErrInvalidInput)
		}
	}
	return nil
}

// maxReplies is how many bytes a server may send in one session. Honest
// replies are a few lines; the rest is TLS certificates.
const maxReplies = 1 << 20

// limitedConn fails reads once the server has sent more than left.
type limitedConn struct {
	net.Conn
	left int64
}

func (c *limitedConn) Read(p []byte) (int, error) {
	if c.left <= 0 {
		return 0, errors.New("the server sent too much data")
	}
	n, err := c.Conn.Read(p)
	c.left -= int64(n)
	return n, err
}

// open dials, secures and authenticates. done closes the connection.
func open(ctx context.Context, acct Account, opts Options) (*smtp.Client, func(), error) {
	if err := acct.Validate(); err != nil {
		return nil, nil, err
	}
	if opts.Dialer == nil {
		return nil, nil, fmt.Errorf("%w: no dialer", ErrInvalidConf)
	}
	timeout := opts.SessionTimeout
	if timeout == 0 {
		timeout = DefaultSessionTimeout
	}
	hello := opts.HelloName
	if hello == "" {
		hello = DefaultHelloName
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	dialed, err := opts.Dialer.DialContext(ctx, "tcp", net.JoinHostPort(acct.Host, strconv.Itoa(acct.Port)))
	if err != nil {
		// Read before cancel, which would make every failure a timeout.
		timedOut := ctx.Err() != nil
		cancel()
		if timedOut {
			return nil, nil, fmt.Errorf("%w: connect", ErrTimeout)
		}
		return nil, nil, fmt.Errorf("%w: connect: %w", ErrConnection, err)
	}
	raw := &limitedConn{Conn: dialed, left: maxReplies}
	deadline, _ := ctx.Deadline()
	_ = raw.SetDeadline(deadline)
	// A cancelled call closes the socket, which unblocks any read.
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	done := func() {
		stop()
		cancel()
		_ = raw.Close()
	}
	fail := func(step string, err error) (*smtp.Client, func(), error) {
		classified := setupError(ctx, step, err) // before done() cancels ctx
		done()
		return nil, nil, classified
	}

	// The dialer connected to an IP it checked; the certificate is still
	// verified against the configured hostname (SNI).
	tlsConfig := &tls.Config{ServerName: acct.Host, RootCAs: opts.RootCAs, MinVersion: tls.VersionTLS12}
	var conn net.Conn = raw
	if acct.Security == SecurityTLS {
		tc := tls.Client(raw, tlsConfig)
		if err := tc.HandshakeContext(ctx); err != nil {
			return fail("tls handshake", err)
		}
		conn = tc
	}
	c, err := smtp.NewClient(conn, acct.Host)
	if err != nil {
		return fail("greeting", err)
	}
	if err := c.Hello(hello); err != nil {
		return fail("ehlo", err)
	}
	if acct.Security == SecuritySTARTTLS {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			done()
			return nil, nil, ErrInsecure // never fall back to cleartext
		}
		if err := c.StartTLS(tlsConfig); err != nil {
			var tpErr *textproto.Error
			if errors.As(err, &tpErr) {
				done()
				return nil, nil, ErrInsecure
			}
			return fail("starttls", err)
		}
	}
	if state, ok := c.TLSConnectionState(); !ok || !state.HandshakeComplete {
		done()
		return nil, nil, ErrInsecure
	}
	ok, mechs := c.Extension("AUTH")
	if !ok {
		done()
		return nil, nil, ErrNoAuth
	}
	var a smtp.Auth
	switch fields := strings.Fields(strings.ToUpper(mechs)); {
	case contains(fields, "PLAIN"):
		a = smtp.PlainAuth("", acct.Username, acct.Password, acct.Host)
	case contains(fields, "LOGIN"):
		a = &loginAuth{username: acct.Username, password: acct.Password}
	default:
		done()
		return nil, nil, ErrNoAuth
	}
	if err := c.Auth(a); err != nil {
		var tpErr *textproto.Error
		// Any refusal of the sign-in (535, 534, 530, ...) is a bad login.
		if errors.As(err, &tpErr) {
			done()
			return nil, nil, ErrAuthFailed
		}
		return fail("auth", err)
	}
	return c, done, nil
}

func contains(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

func setupError(ctx context.Context, step string, err error) error {
	if ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
		return fmt.Errorf("%w: %s", ErrTimeout, step)
	}
	return fmt.Errorf("%w: %s: %w", ErrConnection, step, err)
}

// refusal classifies an error during the transaction.
func refusal(ctx context.Context, stage string, err error, handedOver bool) error {
	var tpErr *textproto.Error
	if errors.As(err, &tpErr) {
		return &Error{Stage: stage, Code: tpErr.Code, Text: oneLine(tpErr.Msg), Uncertain: handedOver}
	}
	if handedOver {
		return &Error{Stage: stage, Uncertain: true}
	}
	return setupError(ctx, stage, err)
}

// oneLine flattens and bounds server text.
func oneLine(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 200 {
		s = strings.ToValidUTF8(s[:200], "") + "…"
	}
	return s
}

// loginAuth is the LOGIN mechanism, for servers that don't offer PLAIN. Like
// smtp.PlainAuth it refuses to send credentials over a connection without TLS.
type loginAuth struct {
	username, password string
	step               int
}

func (a *loginAuth) Start(server *smtp.ServerInfo) (string, []byte, error) {
	if !server.TLS {
		return "", nil, ErrInsecure
	}
	return "LOGIN", nil, nil
}

func (a *loginAuth) Next(_ []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	a.step++
	switch a.step {
	case 1:
		return []byte(a.username), nil
	case 2:
		return []byte(a.password), nil
	}
	return nil, errors.New("smtpx: unexpected LOGIN challenge")
}
