// Package smtptest runs a small in-process SMTP submission server with a
// throwaway CA, for tests that must not touch real mail servers. It
// records what it was given and can refuse recipients.
package smtptest

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// Hostname is the name in the server certificate.
const Hostname = "smtp.example.test"

// Test credentials.
const (
	Username = "alice@example.test"
	Password = "correct horse battery staple"
)

// Mode selects how the server secures connections.
type Mode int

// Server modes.
const (
	ImplicitTLS Mode = iota // TLS from the first byte (port 465 style)
	StartTLS                // cleartext greeting, STARTTLS offered (port 587 style)
	Plaintext               // no TLS, but AUTH offered in clear; clients must refuse
)

// Options configure a test server.
type Options struct {
	Mode Mode
	// AuthMechs advertised; defaults to "PLAIN LOGIN".
	AuthMechs string
	// RejectRcpt refuses these recipients with 550.
	RejectRcpt []string
}

// Message is one accepted message.
type Message struct {
	From string
	To   []string
	Data string
}

// Server is a running test server.
type Server struct {
	Addr   string
	Roots  *x509.CertPool
	Dialer *Dialer

	opts Options
	tls  *tls.Config
	mu   sync.Mutex
	msgs []Message
	// Logins counts successful sign-ins.
	logins int
	// Clear records whether a password was ever received in clear.
	clear bool
}

// Messages returns the messages accepted so far.
func (s *Server) Messages() []Message {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Message(nil), s.msgs...)
}

// Logins returns how many sign-ins succeeded.
func (s *Server) Logins() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.logins
}

// SawCleartextAuth reports whether credentials ever arrived without TLS.
func (s *Server) SawCleartextAuth() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.clear
}

// Dialer connects every request to the test server, standing in for
// the egress guard (which rightly refuses loopback).
type Dialer struct {
	addr string
	mu   sync.Mutex
	seen []string
}

// DialContext implements smtpx.ContextDialer.
func (d *Dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	d.mu.Lock()
	d.seen = append(d.seen, address)
	d.mu.Unlock()
	var nd net.Dialer
	return nd.DialContext(ctx, network, d.addr)
}

// Dialled returns the addresses requested so far.
func (d *Dialer) Dialled() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.seen...)
}

// Start runs a server until the test ends.
func Start(t testing.TB, opts Options) *Server {
	t.Helper()
	if opts.AuthMechs == "" {
		opts.AuthMechs = "PLAIN LOGIN"
	}
	cert, roots := newCert(t, Hostname)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Addr: ln.Addr().String(), Roots: roots, Dialer: &Dialer{addr: ln.Addr().String()}, opts: opts,
		tls: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(c)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return s
}

func (s *Server) serve(c net.Conn) {
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	secure := false
	if s.opts.Mode == ImplicitTLS {
		c = tls.Server(c, s.tls)
		secure = true
	}
	r, w := bufio.NewReader(c), bufio.NewWriter(c)
	say := func(line string) {
		_, _ = w.WriteString(line + "\r\n")
		_ = w.Flush()
	}
	read := func() (string, bool) {
		l, err := r.ReadString('\n')
		return strings.TrimRight(l, "\r\n"), err == nil
	}
	say("220 " + Hostname + " ESMTP test")
	var authed bool
	var cur *Message
	for {
		line, ok := read()
		if !ok {
			return
		}
		verb := strings.ToUpper(strings.SplitN(line, " ", 2)[0])
		arg := strings.TrimSpace(strings.TrimPrefix(line, strings.SplitN(line, " ", 2)[0]))
		switch verb {
		case "EHLO", "HELO":
			lines := []string{"250-" + Hostname, "250-8BITMIME"}
			if s.opts.Mode == StartTLS && !secure {
				lines = append(lines, "250-STARTTLS")
			}
			if secure || s.opts.Mode == Plaintext {
				lines = append(lines, "250-AUTH "+s.opts.AuthMechs)
			}
			lines = append(lines, "250 SIZE 20000000")
			for _, l := range lines {
				_, _ = w.WriteString(l + "\r\n")
			}
			_ = w.Flush()
		case "STARTTLS":
			if s.opts.Mode != StartTLS || secure {
				say("502 not available")
				continue
			}
			say("220 go ahead")
			tc := tls.Server(c, s.tls)
			if err := tc.Handshake(); err != nil {
				return
			}
			c, secure = tc, true
			r, w = bufio.NewReader(c), bufio.NewWriter(c)
		case "AUTH":
			parts := strings.Fields(arg)
			var user, pass string
			switch {
			case len(parts) >= 1 && strings.EqualFold(parts[0], "PLAIN"):
				enc := ""
				if len(parts) == 2 {
					enc = parts[1]
				} else {
					say("334 ")
					enc, _ = read()
				}
				b, _ := base64.StdEncoding.DecodeString(enc)
				f := strings.Split(string(b), "\x00")
				if len(f) == 3 {
					user, pass = f[1], f[2]
				}
			case len(parts) >= 1 && strings.EqualFold(parts[0], "LOGIN"):
				say("334 VXNlcm5hbWU6")
				u, _ := read()
				say("334 UGFzc3dvcmQ6")
				p, _ := read()
				ub, _ := base64.StdEncoding.DecodeString(u)
				pb, _ := base64.StdEncoding.DecodeString(p)
				user, pass = string(ub), string(pb)
			default:
				say("504 unsupported")
				continue
			}
			s.mu.Lock()
			if !secure {
				s.clear = true
			}
			s.mu.Unlock()
			if user == Username && pass == Password {
				authed = true
				s.mu.Lock()
				s.logins++
				s.mu.Unlock()
				say("235 ok")
			} else {
				say("535 5.7.8 bad credentials")
			}
		case "MAIL":
			if !authed {
				say("530 authentication required")
				continue
			}
			cur = &Message{From: addrOf(arg)}
			say("250 ok")
		case "RCPT":
			if cur == nil {
				say("503 need MAIL")
				continue
			}
			to := addrOf(arg)
			if contains(s.opts.RejectRcpt, to) {
				say("550 5.1.1 <" + to + ">: Recipient address rejected")
				continue
			}
			cur.To = append(cur.To, to)
			say("250 ok")
		case "DATA":
			if cur == nil || len(cur.To) == 0 {
				say("503 need RCPT")
				continue
			}
			say("354 go ahead")
			var b strings.Builder
			for {
				l, ok := read()
				if !ok {
					return
				}
				if l == "." {
					break
				}
				l = strings.TrimPrefix(l, ".")
				b.WriteString(l + "\r\n")
			}
			cur.Data = b.String()
			s.mu.Lock()
			s.msgs = append(s.msgs, *cur)
			s.mu.Unlock()
			cur = nil
			say("250 queued")
		case "RSET":
			cur = nil
			say("250 ok")
		case "NOOP":
			say("250 ok")
		case "QUIT":
			say("221 bye")
			return
		default:
			say("500 unknown")
		}
	}
}

func addrOf(arg string) string {
	i, j := strings.IndexByte(arg, '<'), strings.IndexByte(arg, '>')
	if i < 0 || j < i {
		return ""
	}
	return arg[i+1 : j]
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if strings.EqualFold(x, v) {
			return true
		}
	}
	return false
}

// newCert makes a CA and a leaf for host, returning the leaf and a pool
// trusting the CA.
func newCert(t testing.TB, host string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "smtptest CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: host}, DNSNames: []string{host},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	return tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}, pool
}
