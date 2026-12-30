// Package appleprofile builds an Apple configuration profile (.mobileconfig)
// that adds a connected mailbox to Apple Mail on macOS, iOS and iPadOS.
//
// The profile carries one Mail payload (com.apple.mail.managed) with the
// mailbox's non-secret settings, and its sender name (EmailAccountName) when
// one is set. It never contains a password: Mail asks for
// it when the profile is installed and keeps it in the Keychain. Profiles are
// unsigned for now, so macOS and iOS show them as "Unverified".
//
// Payload keys follow Apple's Device Management reference for the Mail
// payload (developer.apple.com/documentation/devicemanagement/mail).
package appleprofile

import (
	"bytes"
	"crypto/sha256"
	"encoding/xml"
	"fmt"
	"strconv"
	"strings"

	imapmcp "github.com/Jorvik-Labs/imap-mcp"
)

// ContentType is the media type Apple devices install profiles from.
const ContentType = "application/x-apple-aspen-config"

// Organization is shown as the profile's publisher.
const Organization = "Jorvik Labs"

// identifierPrefix starts every payload identifier.
const identifierPrefix = "ai.jorvik.imap."

// namespace is the fixed name-based UUID namespace for Jorvik IMAP profiles. Never
// change it: payload UUIDs derived from it let a reinstalled profile replace
// the earlier one instead of adding a second account.
var namespace = [16]byte{0x5b, 0x0e, 0x8c, 0x41, 0x2f, 0x6d, 0x4a, 0x93, 0x9e, 0x27, 0xc8, 0x1d, 0x64, 0xa0, 0x3b, 0x7f}

// FileName is a safe download name for the mailbox's profile: the alias
// with anything but letters, digits, '.', '_' and '-' replaced.
func FileName(alias string) string {
	var b strings.Builder
	for _, r := range alias {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_', r == '-':
			b.WriteRune(r)
		case r == '.' && b.Len() > 0:
			b.WriteRune(r)
		default:
			b.WriteRune('-')
		}
		if b.Len() >= 64 {
			break
		}
	}
	name := strings.Trim(b.String(), ".-")
	if name == "" {
		name = "mailbox"
	}
	return name + ".mobileconfig"
}

// UUID returns a name-based UUID for name in the Jorvik namespace: RFC 9562
// version 8 with SHA-256 (the RFC's own name-based v8 example, Appendix B.2),
// rather than version 5, which is defined with SHA-1.
func UUID(name string) string {
	h := sha256.New()
	h.Write(namespace[:])
	h.Write([]byte(name))
	u := h.Sum(nil)[:16]
	u[6] = (u[6] & 0x0f) | 0x80 // version 8
	u[8] = (u[8] & 0x3f) | 0x80 // RFC 9562 variant
	return fmt.Sprintf("%X-%X-%X-%X-%X", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])
}

// Build returns the configuration profile for m.
//
// Incoming and outgoing servers use TLS: Jorvik only saves mailboxes whose
// servers use implicit TLS or STARTTLS, and Apple's UseSSL key covers both
// (Mail negotiates STARTTLS on ports such as 143 and 587). Outgoing mail uses
// the effective SMTP settings (imapmcp.Mailbox.SMTP and SMTPLogin), which are
// the incoming server and username unless the mailbox overrides them. Mail
// asks for one password for both directions unless the mailbox has a
// separate outgoing password.
func Build(m imapmcp.Mailbox) []byte {
	smtpHost, smtpPort, _ := m.SMTP()
	description := m.Alias + " (Jorvik)"

	mail := []kv{
		str("PayloadType", "com.apple.mail.managed"),
		integer("PayloadVersion", 1),
		str("PayloadIdentifier", identifierPrefix+m.ID+".mail"),
		str("PayloadUUID", UUID(m.ID+"/mail")),
		str("PayloadDisplayName", "Mail: "+m.Alias),
		str("PayloadDescription", "Adds "+displayAddress(m)+" to Mail."),
		str("PayloadOrganization", Organization),
		str("EmailAccountType", "EmailTypeIMAP"),
		str("EmailAccountDescription", description),
	}
	// The sender name, when set; without it Mail asks for a name on install.
	if m.DisplayName != "" {
		mail = append(mail, str("EmailAccountName", m.DisplayName))
	}
	if m.Email != "" {
		mail = append(mail, str("EmailAddress", m.Email))
	}
	mail = append(mail,
		str("IncomingMailServerHostName", m.IMAPHost),
		integer("IncomingMailServerPortNumber", m.IMAPPort),
		boolean("IncomingMailServerUseSSL", true),
		str("IncomingMailServerUsername", m.Username),
		str("IncomingMailServerAuthentication", "EmailAuthPassword"),
		str("OutgoingMailServerHostName", smtpHost),
		integer("OutgoingMailServerPortNumber", smtpPort),
		boolean("OutgoingMailServerUseSSL", true),
		str("OutgoingMailServerUsername", m.SMTPLogin()),
		str("OutgoingMailServerAuthentication", "EmailAuthPassword"),
		boolean("OutgoingPasswordSameAsIncomingPassword", !m.SMTPOwnPassword),
	)

	top := []kv{
		{key: "PayloadContent", val: array{dict(mail)}},
		str("PayloadType", "Configuration"),
		integer("PayloadVersion", 1),
		str("PayloadIdentifier", identifierPrefix+m.ID),
		str("PayloadUUID", UUID(m.ID)),
		str("PayloadDisplayName", "Jorvik IMAP: "+m.Alias),
		str("PayloadDescription", "Adds the "+displayAddress(m)+" mailbox to Apple Mail. "+
			"Mail asks for the mailbox's password when you install it and keeps it in your Keychain. "+
			"The password isn't part of this profile."),
		str("PayloadOrganization", Organization),
		boolean("PayloadRemovalDisallowed", false),
	}

	var b bytes.Buffer
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	b.WriteString(`<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">` + "\n")
	b.WriteString(`<plist version="1.0">` + "\n")
	dict(top).write(&b, 0)
	b.WriteString("</plist>\n")
	return b.Bytes()
}

// displayAddress names the mailbox in descriptions: its address, else alias.
func displayAddress(m imapmcp.Mailbox) string {
	if m.Email != "" {
		return m.Email
	}
	return m.Alias
}

// --- a minimal plist writer ---------------------------------------------------

type value interface {
	write(b *bytes.Buffer, depth int)
}

type kv struct {
	key string
	val value
}

type (
	plistString string
	plistInt    int
	plistBool   bool
	array       []value
	dict        []kv
)

func str(k, v string) kv          { return kv{k, plistString(v)} }
func integer(k string, v int) kv  { return kv{k, plistInt(v)} }
func boolean(k string, v bool) kv { return kv{k, plistBool(v)} }

func indent(b *bytes.Buffer, depth int) { b.WriteString(strings.Repeat("\t", depth)) }

// escape writes s as XML character data. encoding/xml escapes <, >, &, '
// and " and replaces characters XML can't carry with U+FFFD.
func escape(b *bytes.Buffer, s string) { _ = xml.EscapeText(b, []byte(s)) }

func (s plistString) write(b *bytes.Buffer, depth int) {
	indent(b, depth)
	b.WriteString("<string>")
	escape(b, string(s))
	b.WriteString("</string>\n")
}

func (i plistInt) write(b *bytes.Buffer, depth int) {
	indent(b, depth)
	b.WriteString("<integer>" + strconv.Itoa(int(i)) + "</integer>\n")
}

func (v plistBool) write(b *bytes.Buffer, depth int) {
	indent(b, depth)
	if v {
		b.WriteString("<true/>\n")
	} else {
		b.WriteString("<false/>\n")
	}
}

func (a array) write(b *bytes.Buffer, depth int) {
	indent(b, depth)
	b.WriteString("<array>\n")
	for _, v := range a {
		v.write(b, depth+1)
	}
	indent(b, depth)
	b.WriteString("</array>\n")
}

func (d dict) write(b *bytes.Buffer, depth int) {
	indent(b, depth)
	b.WriteString("<dict>\n")
	for _, e := range d {
		indent(b, depth+1)
		b.WriteString("<key>")
		escape(b, e.key)
		b.WriteString("</key>\n")
		e.val.write(b, depth+1)
	}
	indent(b, depth)
	b.WriteString("</dict>\n")
}
