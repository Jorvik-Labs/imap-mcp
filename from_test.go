package imapmcp

import (
	"bytes"
	"net/mail"
	"strings"
	"testing"
)

// A draft's From carries the sender name when one is set, quoted or RFC 2047
// encoded so that it reads back exactly and never adds a header.
func TestFromAddress(t *testing.T) {
	for name, tc := range map[string]struct {
		mb       Mailbox
		header   string
		wantName string
		wantAddr string
	}{
		"no name":       {Mailbox{Email: "jo@example.test"}, "jo@example.test", "", "jo@example.test"},
		"username only": {Mailbox{Username: "jo@example.test"}, "jo@example.test", "", "jo@example.test"},
		"ascii":         {Mailbox{Email: "jo@example.test", DisplayName: "Jo Bloggs"}, `"Jo Bloggs" <jo@example.test>`, "Jo Bloggs", "jo@example.test"},
		"non-ascii":     {Mailbox{Email: "zoe@example.test", DisplayName: "Zoë Ångström"}, "=?utf-8?q?Zo=C3=AB_=C3=85ngstr=C3=B6m?= <zoe@example.test>", "Zoë Ångström", "zoe@example.test"},
		"quotes, comma": {Mailbox{Email: "jo@example.test", DisplayName: `Bloggs, Jo "JB" <x@evil.test>`}, `"Bloggs, Jo \"JB\" <x@evil.test>" <jo@example.test>`, `Bloggs, Jo "JB" <x@evil.test>`, "jo@example.test"},
	} {
		got := tc.mb.From()
		if got != tc.header {
			t.Errorf("%s: From = %s, want %s", name, got, tc.header)
		}
		// One address, read back as given; one header line.
		msg, err := mail.ReadMessage(strings.NewReader("From: " + got + "\r\n\r\n"))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(msg.Header) != 1 || strings.ContainsAny(got, "\r\n") {
			t.Errorf("%s: headers = %v", name, msg.Header)
		}
		addrs, err := msg.Header.AddressList("From")
		if err != nil || len(addrs) != 1 || addrs[0].Name != tc.wantName || addrs[0].Address != tc.wantAddr {
			t.Errorf("%s: parsed %v, %v", name, addrs, err)
		}
	}
}

// A name that could break a header is refused, so From never sees one;
// check the pair together.
func TestFromAddressRejectsInjection(t *testing.T) {
	if _, ok := NormalizeDisplayName("Jo\r\nBcc: evil@example.test"); ok {
		t.Fatal("accepted a CR/LF name")
	}
	// Even if one got through, mail.Address encodes it onto one line.
	got := Mailbox{Email: "jo@example.test", DisplayName: "Jo\r\nBcc: evil@example.test"}.From()
	if bytes.ContainsAny([]byte(got), "\r\n") {
		t.Fatalf("From = %q", got)
	}
}
