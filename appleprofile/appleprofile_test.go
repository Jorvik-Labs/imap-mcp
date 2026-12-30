package appleprofile

import (
	"bytes"
	"encoding/xml"
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	imapmcp "github.com/Jorvik-Labs/imap-mcp"
)

var update = flag.Bool("update", false, "rewrite golden files")

func mailbox() imapmcp.Mailbox {
	return imapmcp.Mailbox{
		ID: "mb_0123456789abcdef", Alias: "work", Email: "jo@example.com",
		IMAPHost: "mail.example.com", IMAPPort: 993, IMAPSecurity: "tls", Username: "jo@example.com",
	}
}

func named() imapmcp.Mailbox {
	m := mailbox()
	m.DisplayName = "Jo Bloggs"
	return m
}

func TestGolden(t *testing.T) {
	for golden, m := range map[string]imapmcp.Mailbox{
		"testdata/work.mobileconfig":       mailbox(),
		"testdata/work-named.mobileconfig": named(),
	} {
		got := Build(m)
		if *update {
			if err := os.WriteFile(golden, got, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		want, err := os.ReadFile(golden) //nolint:gosec // G304: fixed testdata paths from the table above
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("profile differs from %s (go test -update to accept):\n%s", golden, got)
		}
	}
}

// The sender name becomes EmailAccountName, escaped; without one the key is
// left out and Mail asks for a name.
func TestAccountName(t *testing.T) {
	if _, mail := plist(t, Build(mailbox())); mail["EmailAccountName"] != "" {
		t.Errorf("EmailAccountName without a name: %q", mail["EmailAccountName"])
	}
	if _, mail := plist(t, Build(named())); mail["EmailAccountName"] != "Jo Bloggs" {
		t.Errorf("EmailAccountName = %q", mail["EmailAccountName"])
	}
	m := mailbox()
	m.DisplayName = `Zoë "Jo" <b>&amp; Bloggs</string><key>IncomingPassword</key>`
	_, mail := plist(t, Build(m))
	if mail["EmailAccountName"] != m.DisplayName {
		t.Errorf("EmailAccountName = %q", mail["EmailAccountName"])
	}
	if _, ok := mail["IncomingPassword"]; ok {
		t.Error("a hostile name injected a key")
	}
}

// plist parses the generated profile's top-level and Mail payload dicts
// into key → raw values, proving it is well-formed XML.
func plist(t *testing.T, data []byte) (top, mail map[string]string) {
	t.Helper()
	dec := xml.NewDecoder(bytes.NewReader(data))
	var dicts []map[string]string
	var stack []map[string]string
	var key string
	var text strings.Builder
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch e := tok.(type) {
		case xml.StartElement:
			text.Reset()
			if e.Name.Local == "dict" {
				d := map[string]string{}
				stack = append(stack, d)
				dicts = append(dicts, d)
			}
		case xml.CharData:
			text.Write(e)
		case xml.EndElement:
			switch e.Name.Local {
			case "dict":
				stack = stack[:len(stack)-1]
			case "key":
				key = text.String()
			case "string", "integer":
				stack[len(stack)-1][key] = text.String()
			case "true", "false":
				stack[len(stack)-1][key] = e.Name.Local
			}
		}
	}
	if len(dicts) != 2 || len(stack) != 0 {
		t.Fatalf("want 2 well-formed dicts, got %d (open %d)", len(dicts), len(stack))
	}
	return dicts[0], dicts[1]
}

func TestSettings(t *testing.T) {
	top, mail := plist(t, Build(mailbox()))
	for k, want := range map[string]string{
		"PayloadType": "Configuration", "PayloadIdentifier": "ai.jorvik.imap.mb_0123456789abcdef",
		"PayloadDisplayName": "Jorvik IMAP: work", "PayloadOrganization": "Jorvik Labs", "PayloadRemovalDisallowed": "false",
	} {
		if top[k] != want {
			t.Errorf("top %s = %q, want %q", k, top[k], want)
		}
	}
	for k, want := range map[string]string{
		"PayloadType": "com.apple.mail.managed", "EmailAccountType": "EmailTypeIMAP", "EmailAddress": "jo@example.com",
		"EmailAccountDescription":    "work (Jorvik)",
		"IncomingMailServerHostName": "mail.example.com", "IncomingMailServerPortNumber": "993", "IncomingMailServerUseSSL": "true",
		"IncomingMailServerUsername": "jo@example.com", "IncomingMailServerAuthentication": "EmailAuthPassword",
		"OutgoingMailServerHostName": "mail.example.com", "OutgoingMailServerPortNumber": "465", "OutgoingMailServerUseSSL": "true",
		"OutgoingMailServerUsername": "jo@example.com", "OutgoingMailServerAuthentication": "EmailAuthPassword",
		"OutgoingPasswordSameAsIncomingPassword": "true",
	} {
		if mail[k] != want {
			t.Errorf("mail %s = %q, want %q", k, mail[k], want)
		}
	}
}

func TestSMTPOverride(t *testing.T) {
	m := mailbox()
	m.IMAPPort, m.IMAPSecurity = 143, "starttls"
	m.SMTPHost, m.SMTPPort, m.SMTPSecurity, m.SMTPUsername, m.SMTPOwnPassword = "smtp.relay.net", 587, "starttls", "relay-user", true
	_, mail := plist(t, Build(m))
	for k, want := range map[string]string{
		"IncomingMailServerPortNumber": "143", "IncomingMailServerUseSSL": "true",
		"OutgoingMailServerHostName": "smtp.relay.net", "OutgoingMailServerPortNumber": "587", "OutgoingMailServerUseSSL": "true",
		"OutgoingMailServerUsername": "relay-user", "OutgoingPasswordSameAsIncomingPassword": "false",
	} {
		if mail[k] != want {
			t.Errorf("mail %s = %q, want %q", k, mail[k], want)
		}
	}
	// A different username with the same password: one password prompt.
	m.SMTPOwnPassword = false
	if _, mail := plist(t, Build(m)); mail["OutgoingPasswordSameAsIncomingPassword"] != "true" || mail["OutgoingMailServerUsername"] != "relay-user" {
		t.Errorf("shared password: %v", mail)
	}
}

func TestEscaping(t *testing.T) {
	m := mailbox()
	hostile := `a<b>&"c'</string><key>IncomingPassword</key><string>x`
	m.Alias, m.Email, m.Username, m.IMAPHost = hostile, hostile, hostile, hostile
	out := Build(m)
	top, mail := plist(t, out)
	if top["PayloadDisplayName"] != "Jorvik IMAP: "+hostile || mail["EmailAddress"] != hostile || mail["IncomingMailServerUsername"] != hostile {
		t.Errorf("values not round-tripped: %q %q", top["PayloadDisplayName"], mail["EmailAddress"])
	}
	if _, ok := mail["IncomingPassword"]; ok {
		t.Error("hostile value injected a key")
	}
	m.Alias = "bad\x00\x1b"
	plist(t, Build(m)) // control characters must not break the XML
}

func TestNoPassword(t *testing.T) {
	for _, m := range []imapmcp.Mailbox{mailbox(), func() imapmcp.Mailbox { m := mailbox(); m.SMTPOwnPassword = true; return m }()} {
		out := string(Build(m))
		for _, k := range []string{"<key>IncomingPassword</key>", "<key>OutgoingPassword</key>", "<key>Password"} {
			if strings.Contains(out, k) {
				t.Errorf("profile contains %s", k)
			}
		}
	}
}

func TestStableUUIDs(t *testing.T) {
	a, b := Build(mailbox()), Build(mailbox())
	if !bytes.Equal(a, b) {
		t.Error("same mailbox, different profiles")
	}
	other := mailbox()
	other.ID = "mb_fedcba9876543210"
	topA, mailA := plist(t, a)
	topB, mailB := plist(t, Build(other))
	if topA["PayloadUUID"] == topB["PayloadUUID"] || mailA["PayloadUUID"] == mailB["PayloadUUID"] || topA["PayloadUUID"] == mailA["PayloadUUID"] {
		t.Error("payload UUIDs collide")
	}
	re := regexp.MustCompile(`^[0-9A-F]{8}-[0-9A-F]{4}-8[0-9A-F]{3}-[89AB][0-9A-F]{3}-[0-9A-F]{12}$`)
	if !re.MatchString(topA["PayloadUUID"]) {
		t.Errorf("not a v8 UUID: %s", topA["PayloadUUID"])
	}
	// RFC 9562 test vector shape check: our namespace is fixed, so the
	// value for a known name must never change.
	if got := UUID("mb_0123456789abcdef"); got != topA["PayloadUUID"] {
		t.Errorf("UUID mismatch %s", got)
	}
}

func TestFileName(t *testing.T) {
	for in, want := range map[string]string{
		"work": "work.mobileconfig", "my.box_1": "my.box_1.mobileconfig", `../"evil";\r\n`: "evil---r-n.mobileconfig",
		"": "mailbox.mobileconfig", "...": "mailbox.mobileconfig", "naïve": "na-ve.mobileconfig",
	} {
		if got := FileName(in); got != want {
			t.Errorf("FileName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPlutil(t *testing.T) {
	plutil, err := exec.LookPath("plutil")
	if err != nil {
		t.Skip("plutil not available")
	}
	m := named()
	m.Alias = `a<b>&"c'`
	m.DisplayName = `Zoë "Jo" <Bloggs> & co`
	f := filepath.Join(t.TempDir(), "p.mobileconfig")
	if err := os.WriteFile(f, Build(m), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(plutil, "-lint", f).CombinedOutput(); err != nil { //nolint:gosec // fixed tool, temp file
		t.Fatalf("plutil -lint: %v\n%s", err, out)
	}
}
