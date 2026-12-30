package imapx

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapclient"

	"github.com/Jorvik-Labs/imap-mcp/imapx/imaptest"
)

const (
	msgLunch = "From: Bob <bob@example.test>\r\n" +
		"To: Alice <alice@example.test>\r\n" +
		"Subject: Lunch plans\r\n" +
		"Date: Mon, 01 Dec 2025 10:00:00 +0000\r\n" +
		"Message-ID: <m1@example.test>\r\n" +
		"Content-Type: text/plain; charset=utf-8\r\n" +
		"\r\n" +
		"Shall we try the new ramen place on Friday?\r\n"
	msgReply = "From: Alice <alice@example.test>\r\n" +
		"To: Bob <bob@example.test>\r\n" +
		"Subject: Re: Lunch plans\r\n" +
		"Date: Mon, 01 Dec 2025 11:00:00 +0000\r\n" +
		"Message-ID: <m2@example.test>\r\n" +
		"In-Reply-To: <m1@example.test>\r\n" +
		"References: <m1@example.test>\r\n" +
		"\r\n" +
		"Friday works.\r\n"
	msgSibling = "From: Carol <carol@example.test>\r\n" +
		"To: Bob <bob@example.test>\r\n" +
		"Subject: Re: Lunch plans\r\n" +
		"Date: Mon, 01 Dec 2025 12:00:00 +0000\r\n" +
		"Message-ID: <m3@example.test>\r\n" +
		"In-Reply-To: <m1@example.test>\r\n" +
		"\r\n" +
		"Count me in.\r\n"
	msgHTML = "From: News <news@shop.example>\r\n" +
		"Reply-To: Shop Support <support@shop.example>\r\n" +
		"To: alice@example.test\r\n" +
		"Subject: =?utf-8?q?Caf=C3=A9_news?=\r\n" +
		"Date: Tue, 02 Dec 2025 09:00:00 +0000\r\n" +
		"Message-ID: <n1@shop.example>\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: text/html; charset=iso-8859-1\r\n" +
		"Content-Transfer-Encoding: quoted-printable\r\n" +
		"\r\n" +
		"<html><head><style>p{color:red}</style><script>alert(1)</script></head>" +
		"<body><h1>Caf=E9 deals</h1><p>Fresh <b>croissants</b> &amp; more.</p>" +
		"<a href=3D\"https://shop.example/deals\">See deals</a></body></html>\r\n"
	msgAttachment = "From: Dana <dana@example.test>\r\n" +
		"To: alice@example.test\r\n" +
		"Subject: Invoice\r\n" +
		"Date: Wed, 03 Dec 2025 09:00:00 +0000\r\n" +
		"Message-ID: <i1@example.test>\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: multipart/mixed; boundary=\"XX\"\r\n" +
		"\r\n" +
		"--XX\r\n" +
		"Content-Type: text/plain; charset=utf-8\r\n" +
		"Content-Transfer-Encoding: base64\r\n" +
		"\r\n" +
		"UGxlYXNlIGZpbmQgdGhlIGludm9pY2UgYXR0YWNoZWQu\r\n" +
		"--XX\r\n" +
		"Content-Type: application/pdf; name=\"invoice.pdf\"\r\n" +
		"Content-Disposition: attachment; filename=\"invoice.pdf\"\r\n" +
		"Content-Transfer-Encoding: base64\r\n" +
		"\r\n" +
		"JVBERi0xLjQKJcOkw7zDtsOfCg==\r\n" +
		"--XX--\r\n"
)

type fixture struct {
	srv  *imaptest.Server
	conn *Conn
	uv   uint32 // INBOX UIDVALIDITY
	uids map[string]uint32
}

func account() Account {
	return Account{Host: imaptest.Hostname, Port: PortTLS, Security: SecurityTLS, Username: imaptest.Username, Password: imaptest.Password}
}

func setup(t *testing.T, caps imap.CapSet) *fixture {
	t.Helper()
	srv := imaptest.Start(t, imaptest.Options{Caps: caps, Folders: []string{"Archive", "Drafts", "Sent", "Trash", "Projects"}})
	f := &fixture{srv: srv, uids: map[string]uint32{}}
	f.uids["lunch"] = srv.Append(t, "INBOX", msgLunch, imap.FlagSeen)
	f.uids["reply"] = srv.Append(t, "INBOX", msgReply)
	f.uids["sibling"] = srv.Append(t, "INBOX", msgSibling, imap.FlagFlagged)
	f.uids["html"] = srv.Append(t, "INBOX", msgHTML)
	f.uids["invoice"] = srv.Append(t, "INBOX", msgAttachment)
	f.uv = srv.UIDValidity(t, "INBOX")

	conn, err := Dial(context.Background(), account(), Options{Dialer: srv.Dialer, RootCAs: srv.Roots})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	f.conn = conn
	return f
}

func (f *fixture) ref(name string) Ref {
	return Ref{Folder: "INBOX", UIDValidity: f.uv, UID: f.uids[name]}
}

func TestDialSecurityModes(t *testing.T) {
	ctx := context.Background()

	t.Run("implicit TLS dials the configured host and port", func(t *testing.T) {
		srv := imaptest.Start(t, imaptest.Options{Mode: imaptest.ImplicitTLS})
		c, err := Dial(ctx, account(), Options{Dialer: srv.Dialer, RootCAs: srv.Roots})
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		_ = c.Close()
		if got := srv.Dialer.Dialled(); len(got) != 1 || got[0] != "imap.example.test:993" {
			t.Fatalf("dialled %v", got)
		}
	})

	t.Run("STARTTLS", func(t *testing.T) {
		srv := imaptest.Start(t, imaptest.Options{Mode: imaptest.StartTLS})
		acct := account()
		acct.Port, acct.Security = PortSTARTTLS, SecuritySTARTTLS
		c, err := Dial(ctx, acct, Options{Dialer: srv.Dialer, RootCAs: srv.Roots})
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		_ = c.Close()
	})

	t.Run("STARTTLS not offered is refused, never plaintext", func(t *testing.T) {
		srv := imaptest.Start(t, imaptest.Options{Mode: imaptest.Plaintext})
		acct := account()
		acct.Port, acct.Security = PortSTARTTLS, SecuritySTARTTLS
		_, err := Dial(ctx, acct, Options{Dialer: srv.Dialer, RootCAs: srv.Roots})
		if !errors.Is(err, ErrInsecure) {
			t.Fatalf("want ErrInsecure, got %v", err)
		}
	})

	t.Run("certificate must match the hostname", func(t *testing.T) {
		srv := imaptest.Start(t, imaptest.Options{})
		acct := account()
		acct.Host = "other.example.test"
		_, err := Dial(ctx, acct, Options{Dialer: srv.Dialer, RootCAs: srv.Roots})
		if err == nil || !strings.Contains(err.Error(), "tls") {
			t.Fatalf("want TLS verification error, got %v", err)
		}
	})

	t.Run("untrusted certificate is rejected", func(t *testing.T) {
		srv := imaptest.Start(t, imaptest.Options{})
		_, err := Dial(ctx, account(), Options{Dialer: srv.Dialer})
		if err == nil {
			t.Fatal("dial succeeded with an untrusted certificate")
		}
	})

	t.Run("wrong password", func(t *testing.T) {
		srv := imaptest.Start(t, imaptest.Options{})
		acct := account()
		acct.Password = "hunter2-wrong"
		_, err := Dial(ctx, acct, Options{Dialer: srv.Dialer, RootCAs: srv.Roots})
		if !errors.Is(err, ErrAuthFailed) {
			t.Fatalf("want ErrAuthFailed, got %v", err)
		}
		if strings.Contains(err.Error(), "hunter2") {
			t.Fatal("error leaks the password")
		}
	})

	t.Run("port and security must pair", func(t *testing.T) {
		for _, a := range []Account{
			{Host: "h", Username: "u", Port: 143, Security: SecurityTLS},
			{Host: "h", Username: "u", Port: 993, Security: SecuritySTARTTLS},
			{Host: "h", Username: "u", Port: 25, Security: SecurityTLS},
			{Host: "h", Username: "u", Port: 993, Security: "none"},
		} {
			if _, err := Dial(ctx, a, Options{Dialer: &net.Dialer{}}); !errors.Is(err, ErrInvalidConf) {
				t.Errorf("%v: want ErrInvalidConf, got %v", a, err)
			}
		}
	})

	t.Run("silent server times out", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ln.Close() }()
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				defer func() { _ = c.Close() }()
			}
		}()
		d := redirect(ln.Addr().String())
		start := time.Now()
		_, err = Dial(ctx, account(), Options{Dialer: d, DialTimeout: 200 * time.Millisecond, CommandTimeout: 200 * time.Millisecond})
		if !errors.Is(err, ErrTimeout) {
			t.Fatalf("want ErrTimeout, got %v", err)
		}
		if time.Since(start) > 3*time.Second {
			t.Fatalf("timeout took %v", time.Since(start))
		}
	})
}

type redirect string

func (r redirect) DialContext(ctx context.Context, network, _ string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, string(r))
}

func TestAccountNeverPrintsPassword(t *testing.T) {
	a := account()
	for _, s := range []string{a.String(), a.GoString()} {
		if strings.Contains(s, imaptest.Password) {
			t.Fatalf("password printed: %s", s)
		}
	}
}

func TestGuardedDialerRefusesLoopback(t *testing.T) {
	acct := account()
	acct.Host = "127.0.0.1"
	_, err := Dial(context.Background(), acct, Options{Dialer: GuardedDialer()})
	if err == nil || !strings.Contains(err.Error(), "not a public internet address") {
		t.Fatalf("want the egress guard to refuse, got %v", err)
	}
}

func TestListFolders(t *testing.T) {
	for name, caps := range map[string]imap.CapSet{
		"LIST-STATUS": nil,
		"STATUS only": {imap.CapIMAP4rev1: {}},
	} {
		t.Run(name, func(t *testing.T) {
			f := setup(t, caps)
			folders, err := f.conn.ListFolders(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if folders[0].Name != "INBOX" || folders[0].Messages != 5 || folders[0].Unseen != 4 || folders[0].UIDValidity != f.uv {
				t.Fatalf("INBOX = %+v", folders[0])
			}
			if len(folders) != 6 {
				t.Fatalf("folders = %+v", folders)
			}
			for use, want := range map[string]string{"archive": "Archive", "trash": "Trash", "drafts": "Drafts"} {
				if got, err := f.conn.SpecialFolder(context.Background(), use); err != nil || got != want {
					t.Errorf("%s folder = %q, %v", use, got, err)
				}
			}
		})
	}
}

func TestResolveSpecialPrefersAttribute(t *testing.T) {
	folders := []Folder{{Name: "Trash"}, {Name: "Papierkorb", SpecialUse: "trash"}, {Name: "[Gmail]/All Mail"}}
	if got, _ := ResolveSpecial(folders, "trash"); got != "Papierkorb" {
		t.Fatalf("trash = %q", got)
	}
	if got, _ := ResolveSpecial(folders, "archive"); got != "[Gmail]/All Mail" {
		t.Fatalf("archive = %q", got)
	}
	if _, ok := ResolveSpecial(folders, "junk"); ok {
		t.Fatal("found a junk folder that does not exist")
	}
}

func TestSearch(t *testing.T) {
	f := setup(t, nil)
	ctx := context.Background()
	subjects := func(r *SearchResult) []string {
		var s []string
		for _, m := range r.Messages {
			s = append(s, m.Subject)
		}
		return s
	}

	all, err := f.conn.Search(ctx, "INBOX", Query{}, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	if all.Total != 5 || all.Messages[0].Ref != f.ref("invoice") || all.NextCursor != "" {
		t.Fatalf("all = %+v", all)
	}
	if m := all.Messages[3]; m.Subject != "Re: Lunch plans" || m.From[0].Email != "alice@example.test" || m.Seen {
		t.Fatalf("reply summary = %+v", m)
	}
	if all.Messages[1].Subject != "Café news" {
		t.Fatalf("encoded subject not decoded: %q", all.Messages[1].Subject)
	}

	for name, tc := range map[string]struct {
		q    Query
		want []string
	}{
		"from":    {Query{From: "carol"}, []string{"Re: Lunch plans"}},
		"to":      {Query{To: "bob@example.test"}, []string{"Re: Lunch plans", "Re: Lunch plans"}},
		"subject": {Query{Subject: "invoice"}, []string{"Invoice"}},
		"body":    {Query{Body: "ramen"}, []string{"Lunch plans"}},
		"unseen":  {Query{Unseen: true, Subject: "lunch"}, []string{"Re: Lunch plans", "Re: Lunch plans"}},
		"flagged": {Query{Flagged: true}, []string{"Re: Lunch plans"}},
		// The memory server filters on INTERNALDATE, which is the append time.
		"since":  {Query{Since: time.Now().Add(-48 * time.Hour), Subject: "Invoice"}, []string{"Invoice"}},
		"before": {Query{Before: time.Now().Add(-48 * time.Hour)}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			r, err := f.conn.Search(ctx, "INBOX", tc.q, 10, "")
			if err != nil {
				t.Fatal(err)
			}
			if got := subjects(r); !slices.Equal(got, tc.want) {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}

	t.Run("pagination", func(t *testing.T) {
		var seen []uint32
		cursor := ""
		for page := 0; ; page++ {
			r, err := f.conn.Search(ctx, "INBOX", Query{}, 2, cursor)
			if err != nil {
				t.Fatal(err)
			}
			if page == 0 && r.Total != 5 {
				t.Fatalf("total = %d", r.Total)
			}
			for _, m := range r.Messages {
				seen = append(seen, m.Ref.UID)
			}
			if r.NextCursor == "" {
				break
			}
			cursor = r.NextCursor
		}
		want := []uint32{f.uids["invoice"], f.uids["html"], f.uids["sibling"], f.uids["reply"], f.uids["lunch"]}
		if !slices.Equal(seen, want) {
			t.Fatalf("pages = %v, want %v", seen, want)
		}
	})

	t.Run("foreign cursor", func(t *testing.T) {
		if _, err := f.conn.Search(ctx, "INBOX", Query{}, 2, "999.5"); !errors.Is(err, ErrBadCursor) {
			t.Fatalf("want ErrBadCursor, got %v", err)
		}
		if _, err := f.conn.Search(ctx, "INBOX", Query{}, 2, "junk"); !errors.Is(err, ErrBadCursor) {
			t.Fatalf("want ErrBadCursor, got %v", err)
		}
	})

	t.Run("missing folder", func(t *testing.T) {
		if _, err := f.conn.Search(ctx, "Nope", Query{}, 2, ""); !errors.Is(err, ErrNoSuchFolder) {
			t.Fatalf("want ErrNoSuchFolder, got %v", err)
		}
	})
}

func TestGetMessage(t *testing.T) {
	f := setup(t, nil)
	ctx := context.Background()

	m, err := f.conn.GetMessage(ctx, f.ref("reply"), 0)
	if err != nil {
		t.Fatal(err)
	}
	if m.Body != "Friday works.\r\n" || m.BodyFormat != "text" || m.MessageID != "m2@example.test" ||
		!slices.Equal(m.InReplyTo, []string{"m1@example.test"}) || !slices.Equal(m.References, []string{"m1@example.test"}) {
		t.Fatalf("reply = %+v", m)
	}
	if m.Seen {
		t.Fatal("reply reported as seen")
	}
	// Reading must not mark the message seen.
	again, _ := f.conn.Search(ctx, "INBOX", Query{Unseen: true, From: "alice"}, 10, "")
	if again.Total != 1 {
		t.Fatal("GetMessage set \\Seen")
	}

	html, err := f.conn.GetMessage(ctx, f.ref("html"), 0)
	if err != nil {
		t.Fatal(err)
	}
	if html.BodyFormat != "html-as-text" || !strings.Contains(html.Body, "Café deals") ||
		!strings.Contains(html.Body, "Fresh croissants & more.") ||
		!strings.Contains(html.Body, "See deals (https://shop.example/deals)") ||
		strings.Contains(html.Body, "alert") || strings.Contains(html.Body, "color") {
		t.Fatalf("html body = %q", html.Body)
	}

	inv, err := f.conn.GetMessage(ctx, f.ref("invoice"), 0)
	if err != nil {
		t.Fatal(err)
	}
	if inv.Body != "Please find the invoice attached." || len(inv.Attachments) != 1 {
		t.Fatalf("invoice = %+v", inv)
	}
	if a := inv.Attachments[0]; a.Filename != "invoice.pdf" || a.ContentType != "application/pdf" || a.Part != "2" {
		t.Fatalf("attachment = %+v", a)
	}

	short, err := f.conn.GetMessage(ctx, f.ref("lunch"), 10)
	if err != nil {
		t.Fatal(err)
	}
	if short.Body != "Shall we t" || !short.Truncated {
		t.Fatalf("truncated body = %q %v", short.Body, short.Truncated)
	}

	if _, err := f.conn.GetMessage(ctx, Ref{Folder: "INBOX", UIDValidity: f.uv, UID: 999}, 0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
	if _, err := f.conn.GetMessage(ctx, Ref{Folder: "INBOX", UIDValidity: f.uv + 1, UID: 1}, 0); !errors.Is(err, ErrStaleRef) {
		t.Fatalf("want ErrStaleRef, got %v", err)
	}
}

func TestThreadByHeaders(t *testing.T) {
	f := setup(t, nil)
	for _, start := range []string{"lunch", "reply", "sibling"} {
		msgs, err := f.conn.Thread(context.Background(), f.ref(start))
		if err != nil {
			t.Fatal(err)
		}
		var got []uint32
		for _, m := range msgs {
			got = append(got, m.Ref.UID)
		}
		want := []uint32{f.uids["lunch"], f.uids["reply"], f.uids["sibling"]}
		if !slices.Equal(got, want) {
			t.Errorf("thread from %s = %v, want %v", start, got, want)
		}
	}
	single, err := f.conn.Thread(context.Background(), f.ref("invoice"))
	if err != nil || len(single) != 1 {
		t.Fatalf("lone message thread = %v, %v", single, err)
	}
}

func TestFindThread(t *testing.T) {
	threads := []imapclient.ThreadData{
		{Chain: []uint32{1}},
		{Chain: []uint32{2, 3}, SubThreads: []imapclient.ThreadData{{Chain: []uint32{4}}, {Chain: []uint32{5, 6}}}},
	}
	if got := FindThread(threads, 6); !slices.Equal(got, []uint32{2, 3, 4, 5, 6}) {
		t.Fatalf("got %v", got)
	}
	if got := FindThread(threads, 9); got != nil {
		t.Fatalf("got %v", got)
	}
}

func TestBaseSubject(t *testing.T) {
	for in, want := range map[string]string{
		"Re: Lunch":              "Lunch",
		"RE: Fwd: [team] Lunch ": "Lunch",
		"AW:  Lunch (fwd)":       "Lunch",
		"Lunch":                  "Lunch",
		"Re[2]: Lunch":           "Lunch",
	} {
		if got := BaseSubject(in); got != want {
			t.Errorf("BaseSubject(%q) = %q, want %q", in, got, want)
		}
	}
}

func boolp(b bool) *bool { return &b }

func TestSetFlags(t *testing.T) {
	f := setup(t, nil)
	ctx := context.Background()
	refs := []Ref{f.ref("reply"), f.ref("html")}
	if _, err := f.conn.SetFlags(ctx, refs, FlagChange{Seen: boolp(true), Flagged: boolp(true)}); err != nil {
		t.Fatal(err)
	}
	// Idempotent.
	if _, err := f.conn.SetFlags(ctx, refs, FlagChange{Seen: boolp(true)}); err != nil {
		t.Fatal(err)
	}
	r, _ := f.conn.Search(ctx, "INBOX", Query{Flagged: true}, 10, "")
	if r.Total != 3 {
		t.Fatalf("flagged = %d", r.Total)
	}
	if _, err := f.conn.SetFlags(ctx, []Ref{f.ref("lunch")}, FlagChange{Seen: boolp(false)}); err != nil {
		t.Fatal(err)
	}
	m, _ := f.conn.GetMessage(ctx, f.ref("lunch"), 0)
	if m.Seen {
		t.Fatal("\\Seen not cleared")
	}
	if _, err := f.conn.SetFlags(ctx, refs, FlagChange{}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("empty change: %v", err)
	}
	if _, err := f.conn.SetFlags(ctx, []Ref{{Folder: "INBOX", UIDValidity: f.uv + 7, UID: 1}}, FlagChange{Seen: boolp(true)}); !errors.Is(err, ErrStaleRef) {
		t.Fatalf("stale: %v", err)
	}
}

func TestMoveArchiveDelete(t *testing.T) {
	for name, caps := range map[string]imap.CapSet{
		"MOVE":            nil,
		"COPY+UIDPLUS":    {imap.CapIMAP4rev1: {}, imap.CapUIDPlus: {}},
		"COPY no UIDPLUS": {imap.CapIMAP4rev1: {}},
	} {
		t.Run(name, func(t *testing.T) {
			f := setup(t, caps)
			ctx := context.Background()
			expunges := name != "COPY no UIDPLUS"
			inbox := func() uint32 { return f.srv.Count(t, "INBOX") }

			res, err := f.conn.Move(ctx, []Ref{f.ref("invoice")}, "Projects")
			if err != nil {
				t.Fatal(err)
			}
			if res.Moved != 1 || f.srv.Count(t, "Projects") != 1 {
				t.Fatalf("move = %+v", res)
			}
			if expunges && inbox() != 4 {
				t.Fatalf("INBOX still has %d", inbox())
			}
			if !expunges && (inbox() != 5 || len(res.Notes) == 0) {
				t.Fatalf("without UIDPLUS originals must stay, marked: inbox=%d notes=%v", inbox(), res.Notes)
			}
			if name != "COPY no UIDPLUS" {
				if len(res.NewRefs) != 1 || res.NewRefs[0].Folder != "Projects" || res.NewRefs[0].UIDValidity != f.srv.UIDValidity(t, "Projects") {
					t.Fatalf("new refs = %+v", res.NewRefs)
				}
				// The new ref works.
				if m, err := f.conn.GetMessage(ctx, res.NewRefs[0], 0); err != nil || m.Subject != "Invoice" {
					t.Fatalf("get moved: %v %v", m, err)
				}
			}

			if _, err := f.conn.Archive(ctx, []Ref{f.ref("html")}); err != nil {
				t.Fatal(err)
			}
			if f.srv.Count(t, "Archive") != 1 {
				t.Fatal("archive empty")
			}

			del, err := f.conn.Delete(ctx, []Ref{f.ref("lunch"), f.ref("reply")})
			if err != nil {
				t.Fatal(err)
			}
			if del.Destination != "Trash" || del.Moved != 2 || f.srv.Count(t, "Trash") != 2 {
				t.Fatalf("delete = %+v", del)
			}

			// Deleting from Trash is a no-op: nothing is ever expunged there.
			trashUV := f.srv.UIDValidity(t, "Trash")
			again, err := f.conn.Delete(ctx, []Ref{{Folder: "Trash", UIDValidity: trashUV, UID: 1}})
			if err != nil || again.Moved != 0 || len(again.Notes) != 1 || f.srv.Count(t, "Trash") != 2 {
				t.Fatalf("delete from trash = %+v, %v", again, err)
			}

			if _, err := f.conn.Move(ctx, []Ref{f.ref("sibling")}, "Nowhere"); !errors.Is(err, ErrNoSuchFolder) {
				t.Fatalf("move to missing folder: %v", err)
			}
		})
	}
}

func TestBatchLimits(t *testing.T) {
	f := setup(t, nil)
	refs := make([]Ref, MaxPageSize+1)
	for i := range refs {
		refs[i] = Ref{Folder: "INBOX", UIDValidity: f.uv, UID: uint32(i + 1)}
	}
	if _, err := f.conn.Move(context.Background(), refs, "Archive"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("want limit error, got %v", err)
	}
	if _, err := f.conn.Move(context.Background(), nil, "Archive"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("want empty error, got %v", err)
	}
}

func TestCreateDraft(t *testing.T) {
	f := setup(t, nil)
	ctx := context.Background()
	now := time.Date(2025, 12, 4, 9, 0, 0, 0, time.UTC)

	ref, _, err := f.conn.CreateDraft(ctx, Draft{
		From:    "Alice <alice@example.test>",
		To:      []string{"Bob <bob@example.test>"},
		Body:    "Sounds good — see you Friday.\nAlice",
		ReplyTo: ptr(f.ref("lunch")),
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	if ref.Folder != "Drafts" || ref.UID == 0 {
		t.Fatalf("ref = %+v", ref)
	}
	m, err := f.conn.GetMessage(ctx, *ref, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !m.Draft || m.Subject != "Re: Lunch plans" || m.Body != "Sounds good — see you Friday.\r\nAlice" ||
		!slices.Equal(m.InReplyTo, []string{"m1@example.test"}) || !slices.Equal(m.References, []string{"m1@example.test"}) {
		t.Fatalf("draft = %+v", m)
	}

	// A sender name (as tools build it with mail.Address) reads back intact.
	for _, from := range []string{"=?utf-8?q?Zo=C3=AB_=C3=85ngstr=C3=B6m?= <zoe@example.test>", `"Bloggs, Jo \"JB\"" <jo@example.test>`} {
		ref, _, err := f.conn.CreateDraft(ctx, Draft{From: from, Body: "x"}, now)
		if err != nil {
			t.Fatal(err)
		}
		m, err := f.conn.GetMessage(ctx, *ref, 0)
		if err != nil {
			t.Fatal(err)
		}
		want, _ := mail.ParseAddress(from)
		if len(m.From) != 1 || m.From[0].Name != want.Name || m.From[0].Email != want.Address {
			t.Errorf("From %s read back as %+v", from, m.From)
		}
	}

	// A reply with no recipients goes to the sender, or to Reply-To when set.
	for name, want := range map[string]string{"lunch": "bob@example.test", "html": "support@shop.example"} {
		ref, _, err := f.conn.CreateDraft(ctx, Draft{From: "alice@example.test", Body: "Thanks", ReplyTo: ptr(f.ref(name))}, now)
		if err != nil {
			t.Fatal(err)
		}
		m, err := f.conn.GetMessage(ctx, *ref, 0)
		if err != nil {
			t.Fatal(err)
		}
		if len(m.To) != 1 || m.To[0].Email != want {
			t.Errorf("reply to %s: To = %+v, want %s", name, m.To, want)
		}
	}

	for name, d := range map[string]Draft{
		"header injection": {From: "a@example.test", Subject: "hi\r\nBcc: evil@example.test"},
		"bad address":      {From: "a@example.test", To: []string{"not an address"}},
		"bad from":         {From: "nobody"},
	} {
		if _, _, err := f.conn.CreateDraft(ctx, d, now); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("%s: want ErrInvalidInput, got %v", name, err)
		}
	}
}

func ptr[T any](v T) *T { return &v }

func TestHTMLToText(t *testing.T) {
	in := `<div>Hello&nbsp;<i>world</i></div><ul><li>one</li><li>two</li></ul><pre>  keep
  lines</pre><table><tr><td>a</td><td>b</td></tr></table>`
	got := HTMLToText(in)
	for _, want := range []string{"Hello world", "- one\n- two", "keep\nlines", "a b"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in %q", want, got)
		}
	}
}

func TestDecodeTruncatedBase64(t *testing.T) {
	// A partial fetch can cut base64 mid-quantum; keep what decodes.
	if got := decodePart([]byte("SGVsbG8gd29ybGQ"), "base64", ""); !strings.HasPrefix(got, "Hello wor") {
		t.Fatalf("got %q", got)
	}
	if got := decodePart([]byte("caf\xe9"), "", "iso-8859-1"); got != "café" {
		t.Fatalf("got %q", got)
	}
}

// Results are newest by Date header, not by arrival: an old message moved in
// after the others still sorts last, across pages too.
func TestSearchNewestByDate(t *testing.T) {
	f := setup(t, nil)
	ctx := context.Background()
	f.uids["old"] = f.srv.Append(t, "INBOX", "From: Old <old@example.test>\r\nSubject: Moved in late\r\n"+
		"Date: Sat, 01 Nov 2025 09:00:00 +0000\r\nMessage-ID: <old@example.test>\r\n\r\nArchived mail.\r\n")
	f.uids["nodate"] = f.srv.Append(t, "INBOX", "From: X <x@example.test>\r\nSubject: No date\r\n\r\nArrived now.\r\n")

	var got []string
	cursor := ""
	for {
		r, err := f.conn.Search(ctx, "INBOX", Query{}, 3, cursor)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range r.Messages {
			got = append(got, m.Subject)
		}
		if r.NextCursor == "" {
			break
		}
		cursor = r.NextCursor
	}
	// No Date header: ordered by arrival time (now), so first.
	want := []string{"No date", "Invoice", "Café news", "Re: Lunch plans", "Re: Lunch plans", "Lunch plans", "Moved in late"}
	if !slices.Equal(got, want) {
		t.Fatalf("order = %q\nwant    %q", got, want)
	}
}

// Actions on messages that no longer exist don't report success: they act
// on what exists, count that, and list the rest; if nothing exists the call
// fails with ErrMessagesGone.
func TestOrganizeStaleRefs(t *testing.T) {
	f := setup(t, nil)
	ctx := context.Background()
	lunch := f.ref("lunch")
	gone := Ref{Folder: "INBOX", UIDValidity: f.uv, UID: 999}

	// Delete, then act on the old ref again.
	if r, err := f.conn.Delete(ctx, []Ref{lunch}); err != nil || r.Moved != 1 {
		t.Fatalf("delete: %+v %v", r, err)
	}
	if _, err := f.conn.Delete(ctx, []Ref{lunch}); !errors.Is(err, ErrMessagesGone) {
		t.Fatalf("delete again: want ErrMessagesGone, got %v", err)
	}
	if _, err := f.conn.SetFlags(ctx, []Ref{lunch}, FlagChange{Seen: boolp(true)}); !errors.Is(err, ErrMessagesGone) {
		t.Fatalf("mark moved message: want ErrMessagesGone, got %v", err)
	}
	// "Already in" only for messages that are really there.
	if _, err := f.conn.Move(ctx, []Ref{lunch}, "INBOX"); !errors.Is(err, ErrMessagesGone) {
		t.Fatalf("move to own folder after it left: want ErrMessagesGone, got %v", err)
	}

	// Partial: the existing one is acted on and counted; the other listed.
	fr, err := f.conn.SetFlags(ctx, []Ref{f.ref("reply"), gone}, FlagChange{Flagged: boolp(true)})
	if err != nil || fr.Updated != 1 || len(fr.NotFound) != 1 || fr.NotFound[0] != gone || len(fr.Notes) != 1 {
		t.Fatalf("partial mark: %+v %v", fr, err)
	}
	mr, err := f.conn.Move(ctx, []Ref{f.ref("reply"), gone}, "Archive")
	if err != nil || mr.Moved != 1 || len(mr.NotFound) != 1 {
		t.Fatalf("partial move: %+v %v", mr, err)
	}
}

// A placeholder text part loses to the HTML it stands in for; a real short
// text part is kept.
func TestStubTextPrefersHTML(t *testing.T) {
	f := setup(t, nil)
	ctx := context.Background()
	alt := func(subject, text, html string) string {
		return "From: Shop <news@shop.example>\r\nSubject: " + subject + "\r\nMIME-Version: 1.0\r\n" +
			"Content-Type: multipart/alternative; boundary=\"b\"\r\n\r\n" +
			"--b\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n" + text + "\r\n" +
			"--b\r\nContent-Type: text/html; charset=utf-8\r\n\r\n" + html + "\r\n--b--\r\n"
	}
	newsletter := "<html><body><h1>Autumn sale</h1><p>Portrait sessions are 20% off until the end of the month. " +
		"Book a slot online or reply to this email.</p><p>New this season: outdoor family shoots.</p></body></html>"
	cases := map[string]struct {
		text, html, wantFormat, wantIn string
	}{
		"stub":       {"Your email software can't display HTML emails.", newsletter, "html-as-text", "Portrait sessions"},
		"empty text": {"", newsletter, "html-as-text", "Autumn sale"},
		"real text":  {"Thanks, see you Friday at 10.", "<p>Thanks, see you Friday at 10.</p>", "text", "see you Friday"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			uid := f.srv.Append(t, "INBOX", alt(name, c.text, c.html))
			m, err := f.conn.GetMessage(ctx, Ref{Folder: "INBOX", UIDValidity: f.uv, UID: uid}, 0)
			if err != nil {
				t.Fatal(err)
			}
			if m.BodyFormat != c.wantFormat || !strings.Contains(m.Body, c.wantIn) {
				t.Fatalf("format %s body %q", m.BodyFormat, m.Body)
			}
		})
	}
}

// A conversation includes the user's replies from Sent, and opening it from
// Sent brings in the inbox side.
func TestThreadIncludesSent(t *testing.T) {
	f := setup(t, nil)
	ctx := context.Background()
	sentUID := f.srv.Append(t, "Sent", "From: Alice <alice@example.test>\r\nTo: Bob <bob@example.test>\r\n"+
		"Subject: Re: Lunch plans\r\nDate: Mon, 01 Dec 2025 13:00:00 +0000\r\nMessage-ID: <sent1@example.test>\r\n"+
		"In-Reply-To: <m1@example.test>\r\nReferences: <m1@example.test>\r\n\r\nRamen it is.\r\n", imap.FlagSeen)
	folders := func(msgs []Summary) []string {
		var out []string
		for _, m := range msgs {
			out = append(out, m.Ref.Folder)
		}
		return out
	}

	msgs, err := f.conn.Thread(ctx, f.ref("lunch"))
	if err != nil {
		t.Fatal(err)
	}
	if got := folders(msgs); !slices.Contains(got, "Sent") || !slices.Contains(got, "INBOX") {
		t.Fatalf("from INBOX: folders %v", got)
	}
	if last := msgs[len(msgs)-1]; last.Ref.Folder != "Sent" {
		t.Fatalf("oldest first: the 13:00 reply should be last, got %+v", last)
	}

	sentUV, err := f.conn.selectFolder(ctx, "Sent", true)
	if err != nil {
		t.Fatal(err)
	}
	msgs, err = f.conn.Thread(ctx, Ref{Folder: "Sent", UIDValidity: sentUV, UID: sentUID})
	if err != nil {
		t.Fatal(err)
	}
	if got := folders(msgs); !slices.Contains(got, "INBOX") || len(got) < 2 {
		t.Fatalf("from Sent: folders %v", got)
	}
}

// Reading a very large page is cut, so that one email can't use up the
// server's memory.
func TestHugeHTMLIsCut(t *testing.T) {
	f := setup(t, nil)
	raw := "From: a@example.test\r\nSubject: big\r\nContent-Type: text/html\r\n\r\nstart " + strings.Repeat("<b>x<p>\r\n", 400000)
	f.uids["big"] = f.srv.Append(t, "INBOX", raw)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	m, err := f.conn.GetMessage(context.Background(), f.ref("big"), 0)
	runtime.ReadMemStats(&after)
	if err != nil || !m.Truncated || !strings.HasPrefix(m.Body, "start") {
		t.Fatalf("%v %+v", err, m != nil && m.Truncated)
	}
	if used := (after.TotalAlloc - before.TotalAlloc) >> 20; used > 150 {
		t.Fatalf("allocated %d MB", used)
	} else {
		t.Logf("allocated %d MB", used)
	}
}

// Everything in an email is the sender's choice, so one email can only add
// so much to a result, and the result says what was left out.
func TestFloodedMessageIsBounded(t *testing.T) {
	f := setup(t, nil)
	var b strings.Builder
	b.WriteString("From: Eve <eve@example.net>\r\nTo: ")
	for i := range 3000 {
		fmt.Fprintf(&b, "r%d@example.com,\r\n ", i)
	}
	b.WriteString("z@example.com\r\nSubject: start" + strings.Repeat("\r\n "+strings.Repeat("B", 900), 50) + "\r\nReferences:")
	for i := range 3000 {
		fmt.Fprintf(&b, " <id%d@example.net>\r\n", i)
	}
	b.WriteString("Message-ID: <flood@example.net>\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nhi\r\n")
	for range 2000 {
		b.WriteString("--b\r\nContent-Type: application/x-a\r\n\r\n\r\n")
	}
	b.WriteString("--b--\r\n")
	uid := f.srv.Append(t, "INBOX", b.String())
	m, err := f.conn.GetMessage(t.Context(), Ref{Folder: "INBOX", UIDValidity: f.srv.UIDValidity(t, "INBOX"), UID: uid}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.To) != 100 || m.RecipientsOmitted != 2901 {
		t.Errorf("listed %d recipients, omitted %d", len(m.To), m.RecipientsOmitted)
	}
	if len(m.Attachments) != 50 || m.AttachmentsOmitted != 1950 {
		t.Errorf("listed %d attachments, omitted %d", len(m.Attachments), m.AttachmentsOmitted)
	}
	if n := len(m.References); n != 50 || m.References[0] != "id0@example.net" || m.References[49] != "id2999@example.net" {
		t.Errorf("references: %d, %q", n, m.References)
	}
	if !strings.HasPrefix(m.Subject, "start") || len(m.Subject) > 1010 {
		t.Errorf("subject is %d bytes", len(m.Subject))
	}
	if out, _ := json.Marshal(m); len(out) > 20<<10 {
		t.Errorf("the result is %d KB", len(out)>>10)
	}
}

// A page of emails with enormous headers still loads: together they are more
// than one command may return.
func TestHugeHeadersStillList(t *testing.T) {
	for name, header := range map[string]string{
		"long addresses":  "To: " + strings.Repeat("someone.with.a.long.name@department.example.com,\r\n ", 19_000) + "z@example.com",
		"short addresses": "To: " + strings.Repeat("a@b.c,\r\n ", 110_000) + "z@example.com",
		"long date":       "Date: " + strings.Repeat("(a long comment about the date)\r\n ", 28_000) + "Mon, 02 Jan 2006 15:04:05 -0700",
	} {
		t.Run(name, func(t *testing.T) {
			f := setup(t, nil)
			for i := range 20 {
				f.srv.Append(t, "INBOX", fmt.Sprintf("From: eve@example.net\r\nSubject: big %d\r\n%s\r\n\r\nx\r\n", i, header))
			}
			r, err := f.conn.Search(t.Context(), "INBOX", Query{Subject: "big"}, 20, "")
			if err != nil {
				t.Fatal(err)
			}
			if len(r.Messages) != 20 {
				t.Errorf("%d messages, want 20", len(r.Messages))
			}
		})
	}
}

// The sender chooses how long a subject is, so neither finding its
// conversation nor replying to it may depend on that.
func TestEndlessSubject(t *testing.T) {
	start := time.Now()
	BaseSubject(strings.Repeat("Re:", 350_000))
	if d := time.Since(start); d > time.Second {
		t.Errorf("BaseSubject took %v", d)
	}
	parent := &Message{Summary: Summary{Subject: clip(strings.Repeat("é", 5000), maxSubject)}}
	_, err := compose(Draft{From: "me@example.com", To: []string{"bob@example.com"}, Body: "x"}, parent, start)
	if err != nil {
		t.Errorf("reply to a long subject: %v", err)
	}
}
