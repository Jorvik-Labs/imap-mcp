package smtpx_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Jorvik-Labs/imap-mcp/smtpx"
	"github.com/Jorvik-Labs/imap-mcp/smtpx/smtptest"
)

func acct(sec smtpx.Security, port int) smtpx.Account {
	return smtpx.Account{Host: smtptest.Hostname, Port: port, Security: sec, Username: smtptest.Username, Password: smtptest.Password}
}

const msg = "From: alice@example.test\r\nTo: bob@example.test\r\nSubject: hi\r\n\r\nHello\r\n.leading dot\r\n"

func TestSendImplicitTLSAndSTARTTLS(t *testing.T) {
	for name, tc := range map[string]struct {
		mode smtptest.Mode
		mech string
		a    smtpx.Account
	}{
		"implicit tls, plain": {smtptest.ImplicitTLS, "PLAIN", acct(smtpx.SecurityTLS, 465)},
		"starttls, login":     {smtptest.StartTLS, "LOGIN", acct(smtpx.SecuritySTARTTLS, 587)},
	} {
		t.Run(name, func(t *testing.T) {
			srv := smtptest.Start(t, smtptest.Options{Mode: tc.mode, AuthMechs: tc.mech})
			opts := smtpx.Options{Dialer: srv.Dialer, RootCAs: srv.Roots}
			if err := smtpx.Check(context.Background(), tc.a, opts); err != nil {
				t.Fatalf("check: %v", err)
			}
			if err := smtpx.Send(context.Background(), tc.a, opts, "alice@example.test", []string{"bob@example.test", "carol@example.test"}, []byte(msg)); err != nil {
				t.Fatalf("send: %v", err)
			}
			got := srv.Messages()
			if len(got) != 1 || got[0].From != "alice@example.test" || len(got[0].To) != 2 || got[0].Data != msg {
				t.Fatalf("got %+v", got)
			}
			if srv.SawCleartextAuth() || srv.Logins() != 2 {
				t.Fatalf("cleartext=%v logins=%d", srv.SawCleartextAuth(), srv.Logins())
			}
			if d := srv.Dialer.Dialled(); d[0] != smtptest.Hostname+":"+map[smtpx.Security]string{"tls": "465", "starttls": "587"}[tc.a.Security] {
				t.Fatalf("dialled %v", d)
			}
		})
	}
}

// Credentials never go over a connection without TLS.
func TestRefusesCleartext(t *testing.T) {
	srv := smtptest.Start(t, smtptest.Options{Mode: smtptest.Plaintext})
	opts := smtpx.Options{Dialer: srv.Dialer, RootCAs: srv.Roots}
	if err := smtpx.Check(context.Background(), acct(smtpx.SecuritySTARTTLS, 587), opts); !errors.Is(err, smtpx.ErrInsecure) {
		t.Fatalf("starttls without STARTTLS: %v", err)
	}
	if err := smtpx.Check(context.Background(), acct(smtpx.SecurityTLS, 465), opts); err == nil {
		t.Fatal("implicit TLS against a plaintext server succeeded")
	}
	if srv.SawCleartextAuth() {
		t.Fatal("credentials sent in clear")
	}
}

func TestCertificateVerified(t *testing.T) {
	srv := smtptest.Start(t, smtptest.Options{Mode: smtptest.ImplicitTLS})
	err := smtpx.Check(context.Background(), acct(smtpx.SecurityTLS, 465), smtpx.Options{Dialer: srv.Dialer}) // system roots
	if err == nil || !errors.Is(err, smtpx.ErrConnection) {
		t.Fatalf("untrusted cert: %v", err)
	}
	a := acct(smtpx.SecurityTLS, 465)
	a.Host = "other.example.test"
	if err := smtpx.Check(context.Background(), a, smtpx.Options{Dialer: srv.Dialer, RootCAs: srv.Roots}); err == nil {
		t.Fatal("wrong host name accepted")
	}
}

func TestAuthFailed(t *testing.T) {
	srv := smtptest.Start(t, smtptest.Options{Mode: smtptest.ImplicitTLS})
	a := acct(smtpx.SecurityTLS, 465)
	a.Password = "wrong"
	err := smtpx.Check(context.Background(), a, smtpx.Options{Dialer: srv.Dialer, RootCAs: srv.Roots})
	if !errors.Is(err, smtpx.ErrAuthFailed) || strings.Contains(err.Error(), "wrong") {
		t.Fatalf("err = %v", err)
	}
}

// A refused recipient aborts the whole message before any data is sent.
func TestRecipientRefusedSendsNothing(t *testing.T) {
	srv := smtptest.Start(t, smtptest.Options{Mode: smtptest.ImplicitTLS, RejectRcpt: []string{"carol@example.test"}})
	err := smtpx.Send(context.Background(), acct(smtpx.SecurityTLS, 465), smtpx.Options{Dialer: srv.Dialer, RootCAs: srv.Roots},
		"alice@example.test", []string{"bob@example.test", "carol@example.test"}, []byte(msg))
	var se *smtpx.Error
	if !errors.As(err, &se) || se.Stage != "rcpt" || se.Code != 550 || se.Uncertain || !strings.Contains(se.Text, "rejected") {
		t.Fatalf("err = %#v", err)
	}
	if strings.Contains(err.Error(), "carol") {
		t.Fatalf("error text names the recipient: %v", err)
	}
	if n := len(srv.Messages()); n != 0 {
		t.Fatalf("%d messages accepted", n)
	}
}

func TestValidation(t *testing.T) {
	for _, a := range []smtpx.Account{
		{Host: "h.example", Port: 25, Security: smtpx.SecurityTLS, Username: "u"},
		{Host: "h.example", Port: 465, Security: smtpx.SecuritySTARTTLS, Username: "u"},
		{Host: "h.example", Port: 587, Security: "none", Username: "u"},
		{Host: "", Port: 465, Security: smtpx.SecurityTLS, Username: "u"},
	} {
		if err := a.Validate(); !errors.Is(err, smtpx.ErrInvalidConf) {
			t.Errorf("%v: %v", a, err)
		}
	}
	for _, bad := range []string{"", "bob", "bob@", "@example.com", "bob@localhost", "a b@example.com", "bob@example.com\r\nRCPT TO:<eve@example.com>",
		"<bob@example.com>", "bob@example.com>", "a@b@example.com", "bob@example.com."} {
		if err := smtpx.ValidAddress(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if err := smtpx.ValidAddress("bob.smith+tag@mail.example.co.uk"); err != nil {
		t.Error(err)
	}
	if s := (smtpx.Account{Username: "u", Password: "hunter2"}).String(); strings.Contains(s, "hunter2") {
		t.Fatal(s)
	}
}
