// Package imaptest runs an in-process IMAP server (go-imap's imapmemserver)
// with a throwaway CA, for tests that must not touch real mail servers.
package imaptest

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapserver"
	"github.com/emersion/go-imap/v2/imapserver/imapmemserver"
)

// Hostname is the name in the server certificate.
const Hostname = "imap.example.test"

// Test credentials.
const (
	Username = "alice@example.test"
	Password = "correct horse battery staple"
)

// Mode selects how the server secures connections.
type Mode int

// Server modes.
const (
	ImplicitTLS Mode = iota // TLS from the first byte (port 993 style)
	StartTLS                // cleartext greeting, STARTTLS offered (port 143 style)
	Plaintext               // no TLS at all; clients must refuse it
)

// Options configure a test server.
type Options struct {
	Mode Mode
	// Caps advertised. Defaults to IMAP4rev1 + IMAP4rev2 (which implies MOVE,
	// UIDPLUS, LIST-STATUS, ...).
	Caps imap.CapSet
	// Folders created besides INBOX.
	Folders []string
}

// Server is a running test server.
type Server struct {
	Addr   string
	Roots  *x509.CertPool
	User   *imapmemserver.User
	Dialer *Dialer
}

// Dialer connects every request to the test server and records what was
// asked for, standing in for the egress guard (which rightly
// refuses loopback).
type Dialer struct {
	addr string
	mu   sync.Mutex
	seen []string
}

// DialContext implements imapx.ContextDialer.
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
	serverCert, roots := newCert(t, Hostname)
	tlsConfig := &tls.Config{Certificates: []tls.Certificate{serverCert}, MinVersion: tls.VersionTLS12}

	mem := imapmemserver.New()
	user := imapmemserver.NewUser(Username, Password)
	for _, f := range append([]string{"INBOX"}, opts.Folders...) {
		if err := user.Create(f, nil); err != nil {
			t.Fatalf("create %s: %v", f, err)
		}
	}
	mem.AddUser(user)

	caps := opts.Caps
	if caps == nil {
		caps = imap.CapSet{imap.CapIMAP4rev1: {}, imap.CapIMAP4rev2: {}}
	}
	srvOpts := &imapserver.Options{
		NewSession: func(*imapserver.Conn) (imapserver.Session, *imapserver.GreetingData, error) {
			return mem.NewSession(), nil, nil
		},
		Caps:   caps,
		Logger: discardLogger{},
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	switch opts.Mode {
	case ImplicitTLS:
		ln = tls.NewListener(ln, tlsConfig)
	case StartTLS:
		srvOpts.TLSConfig = tlsConfig
	case Plaintext:
		srvOpts.InsecureAuth = true
	}
	srv := imapserver.New(srvOpts)
	// go-imap's Serve calls listenerWaitGroup.Add(1) after it starts, and
	// Close calls Wait on the same group: if the test ends before Serve has
	// begun (a test that never connects), Add races Wait. So stop Serve by
	// closing the listener, wait for it to return, and only then Close the
	// server (which still closes any open connections). Serve's Add and Done
	// then happen before Close's Wait through the channel.
	served := make(chan struct{})
	go func() {
		defer close(served)
		_ = srv.Serve(ln)
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		<-served
		_ = srv.Close()
	})

	return &Server{
		Addr:   ln.Addr().String(),
		Roots:  roots,
		User:   user,
		Dialer: &Dialer{addr: ln.Addr().String()},
	}
}

type discardLogger struct{}

func (discardLogger) Printf(string, ...any) {}

// Append stores a raw RFC 5322 message in folder and returns its UID.
func (s *Server) Append(t testing.TB, folder string, raw string, flags ...imap.Flag) uint32 {
	t.Helper()
	data, err := s.User.Append(folder, literal{bytes.NewReader([]byte(raw)), int64(len(raw))}, &imap.AppendOptions{Flags: flags})
	if err != nil {
		t.Fatalf("append to %s: %v", folder, err)
	}
	return uint32(data.UID)
}

// UIDValidity returns a folder's UIDVALIDITY.
func (s *Server) UIDValidity(t testing.TB, folder string) uint32 {
	t.Helper()
	sd, err := s.User.Status(folder, &imap.StatusOptions{UIDValidity: true})
	if err != nil {
		t.Fatalf("status %s: %v", folder, err)
	}
	return sd.UIDValidity
}

// Count returns the number of messages in folder.
func (s *Server) Count(t testing.TB, folder string) uint32 {
	t.Helper()
	sd, err := s.User.Status(folder, &imap.StatusOptions{NumMessages: true})
	if err != nil {
		t.Fatalf("status %s: %v", folder, err)
	}
	return *sd.NumMessages
}

type literal struct {
	io.Reader
	size int64
}

func (l literal) Size() int64 { return l.size }

// newCert makes a CA and a leaf for host, returning the leaf and a pool
// trusting the CA.
func newCert(t testing.TB, host string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "imaptest CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)

	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	return tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}, pool
}
