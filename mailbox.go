package imapmcp

import (
	"errors"
	"net"
	"net/mail"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Jorvik-Labs/jorvik-mcpkit/tools"
)

// Mailbox is a connected mailbox's non-secret settings: the account's
// attributes as manifest.yaml declares them. Empty SMTP settings mean the
// same as incoming (SMTP, SMTPLogin). The platform's mailbox store and the
// settings page use the same rules through this type.
type Mailbox struct {
	ID, Alias, Email, DisplayName string
	IMAPHost                      string
	IMAPPort                      int
	IMAPSecurity, Username        string
	SMTPHost                      string
	SMTPPort                      int
	SMTPSecurity, SMTPUsername    string
	// SMTPOwnPassword means outgoing mail signs in with its own password.
	SMTPOwnPassword bool
}

// mailboxOf is the call account's settings.
func mailboxOf(a *tools.Account) Mailbox {
	atoi := func(k string) int { n, _ := strconv.Atoi(a.Attr(k)); return n }
	return Mailbox{ID: a.ID(), Alias: a.Label(), Email: a.Attr("email"), DisplayName: a.Attr("display_name"),
		IMAPHost: a.Attr("imap_host"), IMAPPort: atoi("imap_port"), IMAPSecurity: a.Attr("imap_security"), Username: a.Attr("username"),
		SMTPHost: a.Attr("smtp_host"), SMTPPort: atoi("smtp_port"), SMTPSecurity: a.Attr("smtp_security"), SMTPUsername: a.Attr("smtp_username")}
}

// Outgoing mail defaults: the IMAP host, implicit TLS on 465.
const (
	SMTPPortTLS      = 465
	SMTPPortSTARTTLS = 587
)

// SMTPLogin is the username outgoing mail signs in with.
func (m Mailbox) SMTPLogin() string {
	if m.SMTPUsername != "" {
		return m.SMTPUsername
	}
	return m.Username
}

// SMTP returns the effective outgoing server, filling the defaults.
func (m Mailbox) SMTP() (host string, port int, security string) {
	host, port, security = m.SMTPHost, m.SMTPPort, m.SMTPSecurity
	if host == "" {
		host = m.IMAPHost
	}
	if port == 0 {
		port = SMTPPortTLS
	}
	if security == "" {
		security = "tls"
		if port == SMTPPortSTARTTLS {
			security = "starttls"
		}
	}
	return host, port, security
}

// From is a draft's From: the mailbox's address (or username), with its
// sender name when one is set. mail.Address quotes or RFC 2047-encodes the
// name as needed, and names with control characters are refused when
// saved, so the name can't add or split a header.
func (m Mailbox) From() string {
	addr := m.Email
	if addr == "" {
		addr = m.Username
	}
	if m.DisplayName == "" {
		return addr
	}
	return (&mail.Address{Name: m.DisplayName, Address: addr}).String()
}

// senders are the addresses a mailbox may send as.
func (m Mailbox) senders() []string { return []string{m.Email, m.Username, m.SMTPLogin()} }

// --- the non-secret details of a new mailbox ------------------------------------

// Details are a new mailbox's non-secret settings, as add_mailbox takes
// them and the settings page's Connect a mailbox form is filled in with.
type Details struct {
	Alias, Email, DisplayName string
	Host                      string // incoming (IMAP) server
	Port                      int    // 993 or 143; 0 is the form's default (993)
	Username                  string
	SMTPHost                  string // empty: the same as incoming
	SMTPPort                  int    // 465 or 587; 0 is automatic
	SMTPUsername              string // empty: the same as incoming
}

// Errors from Normalize, worded for the AI agent and the settings page.
var (
	ErrAlias    = errors.New("name must be 1-32 characters: lowercase letters, digits, '.', '_' or '-', e.g. work")
	ErrEmail    = errors.New("email must be a plain email address, e.g. you@example.com")
	ErrHost     = errors.New("server names must be host names like imap.example.com, without a scheme, port or path")
	ErrPort     = errors.New("imapPort must be 993 (TLS) or 143 (STARTTLS)")
	ErrSMTPPort = errors.New("smtpPort must be 465 (TLS) or 587 (STARTTLS)")
	ErrUsername = errors.New("usernames must be one line of at most 255 characters")
	ErrDisplay  = errors.New("displayName must be one line of at most 100 characters, e.g. Jo Bloggs")
)

// Normalize trims, lowercases where it applies and validates d. Empty
// fields stay empty.
func (d Details) Normalize() (Details, error) {
	if d.Alias != "" {
		a, ok := NormalizeAlias(d.Alias)
		if !ok {
			return d, ErrAlias
		}
		d.Alias = a
	}
	d.Email = strings.TrimSpace(d.Email)
	if d.Email != "" && !ValidEmail(d.Email) {
		return d, ErrEmail
	}
	dn, ok := NormalizeDisplayName(d.DisplayName)
	if !ok {
		return d, ErrDisplay
	}
	d.DisplayName = dn
	d.Host, d.SMTPHost = CanonicalHost(d.Host), CanonicalHost(d.SMTPHost)
	if (d.Host != "" && !ValidHost(d.Host)) || (d.SMTPHost != "" && !ValidHost(d.SMTPHost)) {
		return d, ErrHost
	}
	if d.Port != 0 && d.Port != 993 && d.Port != 143 {
		return d, ErrPort
	}
	if d.SMTPPort != 0 && d.SMTPPort != SMTPPortTLS && d.SMTPPort != SMTPPortSTARTTLS {
		return d, ErrSMTPPort
	}
	d.Username, d.SMTPUsername = strings.TrimSpace(d.Username), strings.TrimSpace(d.SMTPUsername)
	if !ValidLogin(d.Username) || !ValidLogin(d.SMTPUsername) {
		return d, ErrUsername
	}
	return d, nil
}

// Prefill is d as the Connect a mailbox form's fields, leaving out empty
// ones: what the account-page link is filled in with.
func (d Details) Prefill() map[string]string {
	p := map[string]string{}
	set := func(k, v string) {
		if v != "" && v != "0" {
			p[k] = v
		}
	}
	set("alias", d.Alias)
	set("email", d.Email)
	set("display_name", d.DisplayName)
	set("host", d.Host)
	set("port", strconv.Itoa(d.Port))
	set("username", d.Username)
	set("smtp_host", d.SMTPHost)
	set("smtp_port", strconv.Itoa(d.SMTPPort))
	set("smtp_username", d.SMTPUsername)
	return p
}

var aliasRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,31}$`)

// NormalizeAlias lowercases and validates an alias. An alias can't look
// like a mailbox ID.
func NormalizeAlias(alias string) (string, bool) {
	a := strings.ToLower(strings.TrimSpace(alias))
	return a, aliasRE.MatchString(a) && !strings.HasPrefix(a, "mb_")
}

// MaxDisplayNameLen is the longest sender name accepted, in characters.
const MaxDisplayNameLen = 100

// NormalizeDisplayName trims and validates a sender name. Empty is allowed
// (no name). Control characters, including CR and LF, are refused so the
// name can never add or split a mail header.
func NormalizeDisplayName(name string) (string, bool) {
	n := strings.TrimSpace(name)
	if !utf8.ValidString(n) || utf8.RuneCountInString(n) > MaxDisplayNameLen {
		return "", false
	}
	for _, r := range n {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
			return "", false
		}
	}
	return n, true
}

// CanonicalHost lowercases a host name and drops a trailing dot; an IP
// address is written in its usual form.
func CanonicalHost(h string) string {
	h = strings.TrimRight(strings.ToLower(strings.TrimSpace(h)), ".")
	if ip := net.ParseIP(h); ip != nil {
		return ip.String()
	}
	return h
}

// ValidHost accepts an IP address or a DNS name made of letters, digits and
// hyphens (no scheme, path, port or spaces).
func ValidHost(h string) bool {
	if net.ParseIP(h) != nil {
		return true
	}
	if h == "" || len(h) > 253 || strings.HasSuffix(h, ".") {
		return false
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	return true
}

// ValidEmail accepts a bare address, as typed into the email field.
func ValidEmail(e string) bool {
	if e == "" || len(e) > 254 || strings.ContainsAny(e, " \t\r\n<>") {
		return false
	}
	a, err := mail.ParseAddress(e)
	return err == nil && a.Address == e
}

// ValidLogin accepts a blank or single-line username of reasonable length.
func ValidLogin(u string) bool {
	return len(u) <= 255 && !strings.ContainsAny(u, "\r\n")
}
