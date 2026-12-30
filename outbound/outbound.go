// Package outbound turns a saved draft into a message ready to send: it
// reads who it goes to and what it carries (for the person's
// confirmation), refuses drafts that are ambiguous or unsafe (header
// injection, duplicate address headers, invalid addresses), and produces
// the bytes to transmit (Bcc removed) and the copy for the Sent folder.
package outbound

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/mail"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/emersion/go-message"
	"github.com/emersion/go-message/charset"

	"github.com/Jorvik-Labs/imap-mcp/smtpx"
)

// ErrInvalid is a draft that can't be sent as it is. Messages are written
// for the person (no draft content beyond header names).
var ErrInvalid = errors.New("outbound: the draft can't be sent")

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrInvalid}, args...)...)
}

// Attachment is a named part of the draft.
type Attachment struct {
	Name string
	Size int64 // decoded bytes
}

// Draft is a parsed draft.
type Draft struct {
	From        string   // addr-spec of the From header
	To, Cc, Bcc []string // addr-specs, in header order, without duplicates
	ReplyTo     []string // the same; empty if replies go to From
	Subject     string   // decoded, control characters replaced
	MessageID   string   // without angle brackets; empty if absent
	Text        string   // the plain-text body, decoded; empty if it has none
	HTML        string   // the HTML body, decoded; empty if it has none
	TextCut     bool     // Text or HTML is only the first maxText bytes
	Attachments []Attachment
	Size        int    // bytes of the draft as stored
	Hash        string // SHA-256 of the draft as stored, hex
	raw         []byte
	fields      []field
	body        []byte
}

// Recipients is every envelope recipient: To, Cc and Bcc, each once.
func (d *Draft) Recipients() []string {
	out := make([]string, 0, len(d.To)+len(d.Cc)+len(d.Bcc))
	seen := map[string]bool{}
	for _, list := range [][]string{d.To, d.Cc, d.Bcc} {
		for _, a := range list {
			if k := strings.ToLower(a); !seen[k] {
				seen[k] = true
				out = append(out, a)
			}
		}
	}
	return out
}

// AttachmentBytes is the total decoded size of the attachments.
func (d *Draft) AttachmentBytes() int64 {
	var n int64
	for _, a := range d.Attachments {
		n += a.Size
	}
	return n
}

// Hash returns the hash Parse records for raw.
func Hash(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// singleHeaders may appear at most once (RFC 5322 §3.6). A second copy is
// refused: the person could be shown one while the server or the
// recipient's app uses the other.
var singleHeaders = []string{"From", "Sender", "Reply-To", "To", "Cc", "Bcc", "Subject", "Date", "Message-Id", "In-Reply-To", "References"}

// deliveryHeaders are added by the mail server that receives a message, and
// its sender can't stop that (RFC 5321 §4.4). A draft was never delivered, so
// a message with one was written by somebody else. The \Draft flag can't tell
// them apart: some mail programs (Roundcube) save drafts without it.
var deliveryHeaders = []string{"Received", "Return-Path", "Delivered-To", "X-Original-To", "Envelope-To"}

// draftOnly headers are mail apps' draft markers, dropped from what is sent.
var draftOnly = []string{"X-Mozilla-Draft-Info", "X-Uniform-Type-Identifier", "X-Apple-Mail-Remote-Attachments", "X-Apple-Base-Url", "X-Universally-Unique-Identifier",
	"Fcc", "X-Identity-Key", "X-Account-Key"}

// field is one header field as stored: its name and every line of it,
// including continuation lines and line endings.
type field struct {
	name string
	raw  []byte
}

// Parse reads a draft as stored. senders are the addresses the mailbox may
// send as (its email address and outgoing username); the From header must
// be one of them, as must Sender if present.
func Parse(raw []byte, senders []string) (*Draft, error) {
	head, body, ok := splitHeader(raw)
	if !ok {
		return nil, invalid("it has no header")
	}
	fields, err := splitFields(head)
	if err != nil {
		return nil, err
	}
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return nil, invalid("its header couldn't be read")
	}
	h := msg.Header
	for _, k := range singleHeaders {
		if len(h[k]) > 1 {
			return nil, invalid("it has more than one %s header", k)
		}
	}
	for _, k := range deliveryHeaders {
		if len(h[k]) > 0 {
			return nil, invalid("it was delivered to this mailbox, so it isn't a draft the user wrote")
		}
	}
	// Mail servers disagree on whether a bare CR ends a line, which is how
	// one message is made to look like two.
	if bytes.Count(body, []byte("\r")) != bytes.Count(body, []byte("\r\n")) {
		return nil, invalid("its text has a stray carriage return")
	}
	d := &Draft{Size: len(raw), Hash: Hash(raw), raw: raw, fields: fields, body: body}

	from, err := addrs(h, "From")
	if err != nil {
		return nil, err
	}
	if len(from) != 1 {
		return nil, invalid("it needs exactly one From address")
	}
	if !oneOf(from[0], senders) {
		return nil, invalid("its From address isn't this mailbox's address")
	}
	d.From = from[0]
	if sender, err := addrs(h, "Sender"); err != nil {
		return nil, err
	} else if len(sender) > 1 || (len(sender) == 1 && !oneOf(sender[0], senders)) {
		return nil, invalid("its Sender address isn't this mailbox's address")
	}
	if d.To, err = addrs(h, "To"); err != nil {
		return nil, err
	}
	if d.Cc, err = addrs(h, "Cc"); err != nil {
		return nil, err
	}
	if d.Bcc, err = addrs(h, "Bcc"); err != nil {
		return nil, err
	}
	if d.ReplyTo, err = addrs(h, "Reply-To"); err != nil {
		return nil, err
	}
	if len(d.Recipients()) == 0 {
		return nil, invalid("it has no recipients")
	}
	subject, err := (&mime.WordDecoder{CharsetReader: charsetReader}).DecodeHeader(h.Get("Subject"))
	if err != nil {
		subject = h.Get("Subject")
	}
	d.Subject = Clean(subject)
	d.MessageID = messageID(h)
	if err := d.readParts(raw); err != nil {
		return nil, err
	}
	return d, nil
}

// MessageID returns a message's Message-ID without angle brackets, or ""
// if it has none (or its header can't be read).
func MessageID(raw []byte) string {
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return ""
	}
	return messageID(msg.Header)
}

func messageID(h mail.Header) string {
	id := strings.TrimSpace(h.Get("Message-Id"))
	id = strings.TrimSuffix(strings.TrimPrefix(id, "<"), ">")
	if id == "" || len(id) > 250 || strings.ContainsAny(id, "<>\r\n \t") {
		return ""
	}
	return id
}

// Clean makes text safe to show on one line: control characters (including
// line breaks smuggled in by encoded words) become spaces, characters that
// can't be seen are dropped, runs of space collapse, and it is cut at 300
// bytes.
func Clean(s string) string { return cut(oneLine(s), 300) }

// Preview is the start of a message's text as one safe line, cut at n
// bytes, and the number of characters the whole text has as one line.
func Preview(s string, n int) (start string, total int) {
	s = oneLine(s)
	return cut(s, n), utf8.RuneCountInString(s)
}

func oneLine(s string) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case unicode.IsControl(r), r == '\u2028', r == '\u2029', r == '\u2800':
			return ' '
		case invisible(r):
			return -1
		}
		return r
	}, s)
	return strings.Join(strings.Fields(s), " ")
}

// invisible reports characters that show nothing or reorder what is shown:
// zero-width and bidirectional controls, fillers, tags and variation
// selectors.
func invisible(r rune) bool {
	return unicode.In(r, unicode.Cf, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector)
}

func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8Start(s[n]) {
		n--
	}
	return s[:n] + "…"
}

func utf8Start(b byte) bool { return b&0xC0 != 0x80 }

// Outgoing is what to send: the bytes for the server (no Bcc or draft
// markers, a fresh Date) and the copy for Sent (the same, keeping Bcc).
type Outgoing struct {
	Transmit []byte
	SentCopy []byte
}

// Prepare renders the message as sent at now. A missing Message-ID is
// added.
func (d *Draft) Prepare(now time.Time) Outgoing {
	var keep, sent bytes.Buffer
	date := "Date: " + now.UTC().Format(time.RFC1123Z) + "\r\n"
	keep.WriteString(date)
	sent.WriteString(date)
	hasID := false
	for _, f := range d.fields {
		switch {
		case strings.EqualFold(f.name, "Date"):
			continue
		case strings.EqualFold(f.name, "Message-Id"):
			hasID = true
		}
		if oneOf(f.name, draftOnly) {
			continue // draft markers go nowhere
		}
		sent.Write(f.raw)
		if !strings.EqualFold(f.name, "Bcc") {
			keep.Write(f.raw)
		}
	}
	if !hasID {
		id := "Message-ID: <" + newMessageID(d.From) + ">\r\n"
		keep.WriteString(id)
		sent.WriteString(id)
	}
	keep.WriteString("\r\n")
	sent.WriteString("\r\n")
	keep.Write(d.body)
	sent.Write(d.body)
	return Outgoing{Transmit: keep.Bytes(), SentCopy: sent.Bytes()}
}

func newMessageID(from string) string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	domain := "jorvik.ai"
	if i := strings.LastIndexByte(from, '@'); i >= 0 {
		domain = from[i+1:]
	}
	return hex.EncodeToString(b) + "@" + domain
}

// splitHeader returns the header block (with its final line ending) and the
// body after the blank line.
func splitHeader(raw []byte) (head, body []byte, ok bool) {
	for i := 0; i < len(raw); {
		j := bytes.IndexByte(raw[i:], '\n')
		if j < 0 {
			return nil, nil, false
		}
		line := raw[i : i+j+1]
		if len(bytes.TrimRight(line, "\r\n")) == 0 {
			if i == 0 {
				return nil, nil, false
			}
			return raw[:i], raw[i+j+1:], true
		}
		i += j + 1
	}
	return nil, nil, false
}

// splitFields splits a header block into fields, refusing anything that
// could smuggle a header past the parser: NUL, a bare CR, a line that is
// neither a field nor a continuation.
func splitFields(head []byte) ([]field, error) {
	if bytes.IndexByte(head, 0) >= 0 {
		return nil, invalid("its header contains a NUL byte")
	}
	var out []field
	for i := 0; i < len(head); {
		j := bytes.IndexByte(head[i:], '\n')
		line := head[i : i+j+1]
		i += j + 1
		content := bytes.TrimSuffix(bytes.TrimSuffix(line, []byte("\n")), []byte("\r"))
		if bytes.IndexByte(content, '\r') >= 0 {
			return nil, invalid("its header contains a stray line break")
		}
		if content[0] == ' ' || content[0] == '\t' {
			if len(out) == 0 {
				return nil, invalid("its header starts with a continuation line")
			}
			out[len(out)-1].raw = append(out[len(out)-1].raw, line...)
			continue
		}
		colon := bytes.IndexByte(content, ':')
		if colon < 1 {
			return nil, invalid("its header has a malformed line")
		}
		name := string(content[:colon])
		for _, r := range name {
			if r <= ' ' || r > '~' {
				return nil, invalid("its header has a malformed field name")
			}
		}
		out = append(out, field{name: name, raw: append([]byte(nil), line...)})
	}
	return out, nil
}

// addrs reads an address header as plain addr-specs, refusing any that
// isn't safe to use as an SMTP recipient.
func addrs(h mail.Header, key string) ([]string, error) {
	if h.Get(key) == "" {
		return nil, nil
	}
	list, err := (&mail.AddressParser{WordDecoder: &mime.WordDecoder{CharsetReader: charsetReader}}).ParseList(h.Get(key))
	if err != nil {
		return nil, invalid("its %s header has an address that couldn't be read", key)
	}
	out := make([]string, 0, len(list))
	seen := map[string]bool{}
	for _, a := range list {
		if err := smtpx.ValidAddress(a.Address); err != nil {
			return nil, invalid("its %s header has an invalid address", key)
		}
		if strings.ContainsFunc(a.Address, func(r rune) bool { return invisible(r) || !unicode.IsPrint(r) }) {
			return nil, invalid("its %s header has an address with characters that can't be seen", key)
		}
		if k := strings.ToLower(a.Address); !seen[k] {
			seen[k] = true
			out = append(out, a.Address)
		}
	}
	return out, nil
}

func oneOf(addr string, list []string) bool {
	for _, s := range list {
		if s != "" && strings.EqualFold(addr, s) {
			return true
		}
	}
	return false
}

func charsetReader(cs string, input io.Reader) (io.Reader, error) { return charset.Reader(cs, input) }

// lenient errors are unknown charsets or transfer encodings: the part is
// still there, it just can't be decoded.
func lenient(err error) bool { return message.IsUnknownCharset(err) || message.IsUnknownEncoding(err) }

// maxText caps how much of each body is kept for the question, so a very
// large draft doesn't cost seconds of work.
const maxText = 256 << 10

// start keeps the first maxText bytes written to it and drops the rest.
type start struct {
	strings.Builder
	cut bool
}

func (s *start) Write(p []byte) (int, error) {
	keep := p
	if room := maxText - s.Len(); len(p) > room {
		keep, s.cut = p[:room], true
	}
	_, _ = s.Builder.Write(keep)
	return len(p), nil
}

// Limits on a draft's MIME structure. Reading nested parts costs more with
// each level, and every part is named in the question.
const (
	maxDepth = 20
	maxParts = 100
)

// readParts lists the draft's parts and keeps the text of the bodies. A MIME
// structure that can't be read is refused: what the person is shown must be
// what is sent.
func (d *Draft) readParts(raw []byte) error {
	e, err := message.Read(bytes.NewReader(raw))
	if e == nil || (err != nil && !lenient(err)) {
		return errStructure()
	}
	var text, html start
	n := 0
	if err := d.readPart(e, 0, &n, &text, &html); err != nil {
		return err
	}
	d.TextCut = text.cut || html.cut
	d.Text = strings.ToValidUTF8(text.String(), "\uFFFD")
	d.HTML = strings.ToValidUTF8(html.String(), "\uFFFD")
	return nil
}

func errStructure() error { return invalid("its MIME structure couldn't be read") }

func (d *Draft) readPart(e *message.Entity, depth int, n *int, text, html *start) error {
	// Mail programs differ on which copy of these counts.
	for _, k := range []string{"Content-Type", "Content-Transfer-Encoding", "Content-Disposition", "Mime-Version"} {
		if e.Header.FieldsByKey(k).Len() > 1 {
			return invalid("it has more than one %s header in the same part", k)
		}
	}
	if mr := e.MultipartReader(); mr != nil {
		if depth >= maxDepth {
			return invalid("its parts are nested too deeply")
		}
		for {
			p, err := mr.NextPart()
			if errors.Is(err, io.EOF) {
				return nil
			}
			if p == nil || (err != nil && !lenient(err)) {
				return errStructure()
			}
			if err := d.readPart(p, depth+1, n, text, html); err != nil {
				return err
			}
		}
	}
	if *n++; *n > maxParts {
		return invalid("it has more than %d parts", maxParts)
	}
	// Text is a body unless it is marked as an attachment, as mail programs
	// show it. Everything else, and text with a name, is listed, by its type
	// if it has no name.
	kind, ctype, err := e.Header.ContentType()
	if err != nil || kind == "" {
		kind = "text/plain"
	}
	disp, params, _ := e.Header.ContentDisposition()
	name := params["filename"]
	if name == "" {
		name = ctype["name"]
	}
	into := io.Discard
	if depth == 0 || !strings.EqualFold(disp, "attachment") {
		switch strings.ToLower(kind) {
		case "text/plain":
			into = text
		case "text/html":
			into = html
		}
	}
	size, _ := io.Copy(into, e.Body)
	if into == io.Discard || name != "" {
		if name = Clean(name); name == "" {
			name = "unnamed " + Clean(kind) + " part"
		}
		d.Attachments = append(d.Attachments, Attachment{Name: name, Size: size})
	}
	return nil
}
