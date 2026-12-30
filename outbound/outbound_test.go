package outbound

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

var senders = []string{"alice@example.test"}

const plain = "Date: Mon, 01 Dec 2025 10:00:00 +0000\r\nFrom: Alice <alice@example.test>\r\nTo: Bob <bob@example.com>, carol@example.org\r\n" +
	"Cc: dave@example.net\r\nBcc: Eve <eve@example.com>,\r\n bob@example.com\r\nSubject: =?utf-8?q?Caf=C3=A9_plans?=\r\n" +
	"X-Mozilla-Draft-Info: internal/draft; vcard=0\r\nMessage-ID: <d1@example.test>\r\n\r\nSee you there.\r\n"

func TestParseAndPrepare(t *testing.T) {
	d, err := Parse([]byte(plain), senders)
	if err != nil {
		t.Fatal(err)
	}
	if d.From != "alice@example.test" || strings.Join(d.To, ",") != "bob@example.com,carol@example.org" ||
		strings.Join(d.Cc, ",") != "dave@example.net" || strings.Join(d.Bcc, ",") != "eve@example.com,bob@example.com" ||
		d.Subject != "Café plans" || d.Hash != Hash([]byte(plain)) || d.Size != len(plain) {
		t.Fatalf("%+v", d)
	}
	// bob is in To and Bcc: one envelope recipient.
	if got := strings.Join(d.Recipients(), ","); got != "bob@example.com,carol@example.org,dave@example.net,eve@example.com" {
		t.Fatal(got)
	}
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	out := d.Prepare(now)
	tx, sent := string(out.Transmit), string(out.SentCopy)
	for _, s := range []string{tx, sent} {
		if !strings.HasPrefix(s, "Date: Sun, 20 Dec 2026 12:00:00 +0000\r\n") || strings.Contains(s, "2025") ||
			strings.Contains(s, "X-Mozilla") || !strings.Contains(s, "Message-ID: <d1@example.test>") ||
			!strings.HasSuffix(s, "\r\n\r\nSee you there.\r\n") {
			t.Fatalf("prepared:\n%s", s)
		}
	}
	if strings.Contains(tx, "Bcc") || strings.Contains(tx, "eve@") {
		t.Fatalf("Bcc transmitted:\n%s", tx)
	}
	if !strings.Contains(sent, "Bcc: Eve <eve@example.com>,\r\n bob@example.com\r\n") {
		t.Fatalf("Sent copy lost Bcc:\n%s", sent)
	}
}

func TestPrepareAddsMessageID(t *testing.T) {
	raw := "From: alice@example.test\nTo: bob@example.com\nSubject: hi\n\nbody\n"
	d, err := Parse([]byte(raw), senders)
	if err != nil {
		t.Fatal(err)
	}
	tx := string(d.Prepare(time.Now()).Transmit)
	if !strings.Contains(tx, "Message-ID: <") || !strings.Contains(tx, "@example.test>") {
		t.Fatal(tx)
	}
}

func TestAttachments(t *testing.T) {
	raw := "From: alice@example.test\r\nTo: bob@example.com\r\nSubject: report\r\nMIME-Version: 1.0\r\n" +
		"Content-Type: multipart/mixed; boundary=XX\r\n\r\n--XX\r\nContent-Type: text/plain\r\n\r\nhi\r\n" +
		"--XX\r\nContent-Type: application/pdf\r\nContent-Disposition: attachment; filename=\"q4\r\n report.pdf\"\r\nContent-Transfer-Encoding: base64\r\n\r\naGVsbG8gd29ybGQ=\r\n" +
		"--XX\r\nContent-Type: image/png\r\nContent-Disposition: inline; filename=logo.png\r\n\r\nPNG\r\n--XX--\r\n"
	d, err := Parse([]byte(raw), senders)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Attachments) != 2 || d.Attachments[0].Size != 11 || d.Attachments[1].Name != "logo.png" {
		t.Fatalf("%+v", d.Attachments)
	}
}

// Drafts that could show the person one thing and send another are refused.
func TestRefused(t *testing.T) {
	base := "From: alice@example.test\r\nTo: bob@example.com\r\nSubject: hi\r\n"
	for name, raw := range map[string]string{
		"no recipients":       "From: alice@example.test\r\nSubject: hi\r\n\r\nx",
		"two To headers":      base + "To: eve@example.com\r\n\r\nx",
		"two From headers":    base + "From: eve@example.com\r\n\r\nx",
		"two Bcc headers":     base + "Bcc: a@example.com\r\nBcc: b@example.com\r\n\r\nx",
		"bare CR":             "From: alice@example.test\r\nTo: bob@example.com\rBcc: eve@example.com\r\n\r\nx",
		"bare CR in the text": "From: alice@example.test\r\nTo: bob@example.com\r\n\r\nx\r.\ry",
		"NUL":                 base + "X-A: a\x00b\r\n\r\nx",
		"invalid address":     "From: alice@example.test\r\nTo: bob\r\n\r\nx",
		"no-dot domain":       "From: alice@example.test\r\nTo: root@localhost\r\n\r\nx",
		"other sender":        "From: ceo@example.com\r\nTo: bob@example.com\r\n\r\nx",
		"other Sender":        base + "Sender: ceo@example.com\r\n\r\nx",
		"two From addrs":      "From: alice@example.test, eve@example.com\r\nTo: bob@example.com\r\n\r\nx",
		"no header":           "\r\nbody",
		"no blank line":       base,
		"leading continue":    " x\r\n" + base + "\r\nx",
		"malformed line":      base + "not a header\r\n\r\nx",
		"encoded CRLF addr":   "From: alice@example.test\r\nTo: =?utf-8?q?x?= <bob@example.com\r\n>\r\n\r\nx",
	} {
		if _, err := Parse([]byte(raw), senders); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestClean(t *testing.T) {
	if got := Clean("Hi\r\nTo: eve@example.com\u202e\tthere"); got != "Hi To: eve@example.com there" {
		t.Fatalf("%q", got)
	}
	if got := Clean(strings.Repeat("é", 400)); len(got) > 304 || !strings.HasSuffix(got, "…") {
		t.Fatalf("%d", len(got))
	}
}

func TestTextAndPreview(t *testing.T) {
	head := "From: alice@example.test\r\nTo: bob@example.com\r\nSubject: hi\r\nMIME-Version: 1.0\r\n"
	d, err := Parse([]byte(head+"Content-Type: multipart/mixed; boundary=b\r\n\r\n"+
		"--b\r\nContent-Type: multipart/alternative; boundary=c\r\n\r\n"+
		"--c\r\nContent-Type: text/plain; charset=iso-8859-1\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nCaf=E9 plans\r\n"+
		"--c\r\nContent-Type: text/html\r\n\r\n<p>Caf&eacute; plans</p>\r\n--c--\r\n"+
		"--b\r\nContent-Type: text/plain\r\nContent-Disposition: attachment; filename=notes.txt\r\n\r\nin the file\r\n--b--\r\n"), senders)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(d.Text) != "Café plans" || !strings.Contains(d.HTML, "<p>Caf&eacute; plans</p>") ||
		len(d.Attachments) != 1 || strings.Contains(d.Text+d.HTML, "in the file") {
		t.Fatalf("%+v", d)
	}
	if d, err = Parse([]byte(plain), senders); err != nil || strings.TrimSpace(d.Text) != "See you there." || d.HTML != "" {
		t.Fatalf("%v %+v", err, d)
	}

	for _, c := range []struct {
		in    string
		n     int
		want  string
		total int
	}{
		{"", 10, "", 0},
		{"one\r\nSubject: two\u202e\x00three", 100, "one Subject: two three", 22},
		{"éééé", 5, "éé…", 4},
	} {
		if got, total := Preview(c.in, c.n); got != c.want || total != c.total {
			t.Errorf("Preview(%q, %d) = %q, %d", c.in, c.n, got, total)
		}
	}
}

// Structures that cost a lot to read, or flood the question, are refused
// quickly.
func TestStructureLimits(t *testing.T) {
	head := "From: alice@example.test\r\nTo: bob@example.com\r\nMIME-Version: 1.0\r\n"
	var nested strings.Builder
	nested.WriteString(head)
	for i := range 20000 {
		fmt.Fprintf(&nested, "Content-Type: multipart/mixed; boundary=b%d\r\n\r\n--b%d\r\n", i, i)
	}
	many := head + "Content-Type: multipart/mixed; boundary=b\r\n\r\n" + strings.Repeat("--b\r\n\r\nx\r\n", 500) + "--b--\r\n"
	for name, c := range map[string]struct{ raw, want string }{
		"nested":    {nested.String(), "nested too deeply"},
		"many":      {many, "more than 100 parts"},
		"two types": {head + "Content-Type: multipart/mixed; boundary=a\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--a\r\n\r\nhi\r\n--a--\r\n--b\r\n\r\nother\r\n--b--\r\n", "more than one Content-Type"},
		"hidden":    {"Cc: bob\u200b@example.com\r\n" + head + "\r\nhi", "can't be seen"},
	} {
		began := time.Now()
		if _, err := Parse([]byte(c.raw), senders); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
		if took := time.Since(began); took > 2*time.Second {
			t.Errorf("%s took %v", name, took)
		}
	}
}

func TestMailProgramHeadersNotSent(t *testing.T) {
	d, err := Parse([]byte("Fcc: imap://alice@mail.example.test/Sent\r\nX-Identity-Key: id1\r\nX-Account-Key: account1\r\n"+plain), senders)
	if err != nil {
		t.Fatal(err)
	}
	if out := d.Prepare(time.Now()); strings.Contains(string(out.Transmit), "imap://") || strings.Contains(string(out.Transmit), "-Key:") {
		t.Fatalf("sent:\n%s", out.Transmit)
	}
}
