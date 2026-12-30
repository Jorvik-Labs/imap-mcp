package imapx

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"mime/quotedprintable"
	"net/textproto"
	"strings"
	"unicode/utf8"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-message/charset"
)

// ErrNotFound is returned when a message no longer exists.
var ErrNotFound = errors.New("imapx: message not found (it may have been moved or deleted)")

// DefaultMaxBody is the default body limit in bytes of text.
const DefaultMaxBody = 64 << 10

// maxRawPart caps the bytes fetched for the chosen body part. HTML can be
// many times larger than its text, so this is well above the text limit.
const maxRawPart = 4 << 20

// maxHTML caps how much HTML is turned into text: reading it as a page takes
// about a hundred times its size in memory.
const maxHTML = 512 << 10

// Attachment describes one attachment; its content is not fetched.
type Attachment struct {
	Part        string `json:"part" jsonschema:"MIME part number, e.g. 2 or 1.3"`
	Filename    string `json:"filename,omitempty"`
	ContentType string `json:"contentType"`
	Size        uint32 `json:"size" jsonschema:"encoded size in bytes"`
}

// Message is a full message view.
type Message struct {
	Summary
	ReplyTo     []Address    `json:"replyTo,omitempty"`
	MessageID   string       `json:"messageId,omitempty"`
	InReplyTo   []string     `json:"inReplyTo,omitempty"`
	References  []string     `json:"references,omitempty"`
	Body        string       `json:"body"`
	BodyFormat  string       `json:"bodyFormat" jsonschema:"text, html-as-text, or none"`
	Truncated   bool         `json:"truncated,omitempty" jsonschema:"true if the body was cut at the size limit"`
	Attachments []Attachment `json:"attachments,omitempty"`
	// AttachmentsOmitted is how many attachments aren't listed.
	AttachmentsOmitted int `json:"attachmentsOmitted,omitempty" jsonschema:"how many more attachments the message has than are listed"`
}

// GetMessage fetches headers, a text body and the attachment list. The body
// is cut at maxBody bytes (DefaultMaxBody if <= 0). It does not set \Seen.
func (c *Conn) GetMessage(ctx context.Context, ref Ref, maxBody int) (*Message, error) {
	if maxBody <= 0 {
		maxBody = DefaultMaxBody
	}
	if err := c.own(ref); err != nil {
		return nil, err
	}
	if err := c.selectRef(ctx, ref.Folder, ref.UIDValidity, true); err != nil {
		return nil, err
	}
	refsSection := &imap.FetchItemBodySection{
		Specifier: imap.PartSpecifierHeader, HeaderFields: []string{"References"}, Peek: true,
	}
	opts := *summaryFetch
	opts.BodyStructure = &imap.FetchItemBodyStructure{Extended: true}
	opts.BodySection = []*imap.FetchItemBodySection{refsSection}

	buf, err := c.fetchOne(ctx, imap.UID(ref.UID), &opts)
	if err != nil {
		return nil, err
	}
	m := &Message{Summary: summaryOf(ref.Folder, ref.UIDValidity, buf), BodyFormat: "none"}
	m.Ref.Mailbox = c.mailbox
	if e := buf.Envelope; e != nil {
		m.ReplyTo, _ = addresses(e.ReplyTo)
		m.MessageID = clip(e.MessageID, maxMsgID)
		m.InReplyTo = keepIDs(e.InReplyTo)
	}
	m.References = keepIDs(parseMsgIDs(headerValue(buf.FindBodySection(refsSection), "References")))

	if buf.BodyStructure == nil {
		return m, nil
	}
	textPart, htmlPart, atts := walkParts(buf.BodyStructure)
	if n := len(atts) - maxAttachments; n > 0 {
		atts, m.AttachmentsOmitted = atts[:maxAttachments], n
	}
	m.Attachments = atts
	// Fetch the text part, the HTML part, or both when a short text part
	// might be a stub ("your email software can't display HTML").
	var parts []*partRef
	switch {
	case textPart != nil && htmlPart != nil && textPart.bs.Size < maxStubBytes:
		parts = []*partRef{textPart, htmlPart}
	case textPart != nil:
		parts = []*partRef{textPart}
	case htmlPart != nil:
		parts = []*partRef{htmlPart}
	default:
		return m, nil
	}
	sections := make([]*imap.FetchItemBodySection, len(parts))
	for i, p := range parts {
		sections[i] = &imap.FetchItemBodySection{Part: p.path, Peek: true, Partial: &imap.SectionPartial{Offset: 0, Size: maxRawPart}}
	}
	pbuf, err := c.fetchOne(ctx, imap.UID(ref.UID), &imap.FetchOptions{UID: true, BodySection: sections})
	if err != nil {
		return nil, err
	}
	decoded := make([]string, len(parts))
	rawLen := make([]int, len(parts))
	htmlCut := false
	for i, p := range parts {
		raw := pbuf.FindBodySection(sections[i])
		rawLen[i] = len(raw)
		decoded[i] = decodePart(raw, p.bs.Encoding, p.bs.Params["charset"])
		if p == htmlPart {
			if htmlCut = len(decoded[i]) > maxHTML; htmlCut {
				decoded[i] = strings.ToValidUTF8(decoded[i][:maxHTML], "")
			}
			decoded[i] = HTMLToText(decoded[i])
		}
	}
	chosen := 0
	if len(parts) == 2 && preferHTML(decoded[0], decoded[1]) {
		chosen = 1
	}
	m.BodyFormat = "text"
	if parts[chosen] == htmlPart {
		m.BodyFormat = "html-as-text"
	}
	m.Body, m.Truncated = truncate(decoded[chosen], maxBody)
	if int64(rawLen[chosen]) >= maxRawPart || (htmlCut && parts[chosen] == htmlPart) {
		m.Truncated = true
	}
	return m, nil
}

// maxStubBytes: a text/plain part at least this big is real content, so the
// HTML alternative isn't fetched.
const maxStubBytes = 2048

// stubPhrases are what senders put in a placeholder text part.
var stubPhrases = []string{
	"html", "view this email", "view it in your browser", "view in browser", "view online",
	"web version", "online version", "email client", "email software", "email program",
}

// preferHTML reports whether a short text part is a placeholder for the HTML
// one: it mentions HTML or a browser version, or the HTML says far more.
func preferHTML(text, html string) bool {
	t := strings.TrimSpace(text)
	h := strings.TrimSpace(html)
	if len(h) <= len(t) {
		return false
	}
	if t == "" || len(h) >= 3*len(t) {
		return true
	}
	lower := strings.ToLower(t)
	for _, p := range stubPhrases {
		if strings.Contains(lower, p) {
			return true
		}
	}
	return false
}

// fetchOne fetches a single message by UID from the selected folder.
func (c *Conn) fetchOne(ctx context.Context, uid imap.UID, opts *imap.FetchOptions) (*imapFetchBuffer, error) {
	var bufs []*imapFetchBuffer
	err := c.do(ctx, func() error {
		var err error
		bufs, err = c.c.Fetch(imap.UIDSetNum(uid), opts).Collect()
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("imapx: fetch: %w", err)
	}
	for _, b := range bufs {
		if b.UID == uid {
			return b, nil
		}
	}
	return nil, ErrNotFound
}

type partRef struct {
	path []int
	bs   *imap.BodyStructureSinglePart
}

// walkParts picks the first inline text/plain and text/html parts and lists
// attachments. Attached messages are listed, not descended into.
func walkParts(root imap.BodyStructure) (textPart, htmlPart *partRef, atts []Attachment) {
	root.Walk(func(path []int, part imap.BodyStructure) bool {
		sp, ok := part.(*imap.BodyStructureSinglePart)
		if !ok {
			return true // multipart: descend
		}
		p := &partRef{path: append([]int(nil), path...), bs: sp}
		filename := decodeWord(sp.Filename())
		disp := ""
		if d := sp.Disposition(); d != nil {
			disp = strings.ToLower(d.Value)
		}
		mt := sp.MediaType()
		isInlineText := disp != "attachment" && filename == ""
		switch {
		case mt == "text/plain" && isInlineText && textPart == nil:
			textPart = p
		case mt == "text/html" && isInlineText && htmlPart == nil:
			htmlPart = p
		case mt == "text/plain" || mt == "text/html":
			if !isInlineText {
				atts = append(atts, attachmentOf(p, filename))
			}
		default:
			atts = append(atts, attachmentOf(p, filename))
		}
		return false
	})
	return textPart, htmlPart, atts
}

func attachmentOf(p *partRef, filename string) Attachment {
	parts := make([]string, len(p.path))
	for i, n := range p.path {
		parts[i] = fmt.Sprint(n)
	}
	return Attachment{
		Part:        strings.Join(parts, "."),
		Filename:    clip(filename, maxName),
		ContentType: clip(p.bs.MediaType(), maxName),
		Size:        p.bs.Size,
	}
}

func decodeWord(s string) string {
	if d, err := wordDecoder.DecodeHeader(s); err == nil {
		return d
	}
	return s
}

// decodePart undoes the transfer encoding and converts to UTF-8. Input may
// be truncated mid-encoding, so decoding stops quietly at the first error.
func decodePart(raw []byte, encoding, cs string) string {
	var r io.Reader = bytes.NewReader(raw)
	switch strings.ToLower(encoding) {
	case "base64":
		r = base64.NewDecoder(base64.StdEncoding, r)
	case "quoted-printable":
		r = quotedprintable.NewReader(r)
	}
	if cs != "" && !strings.EqualFold(cs, "utf-8") && !strings.EqualFold(cs, "us-ascii") {
		if cr, err := charset.Reader(cs, r); err == nil {
			r = cr
		}
	}
	var out bytes.Buffer
	_, _ = io.Copy(&out, r) // keep whatever decoded before an error
	return strings.ToValidUTF8(out.String(), "�")
}

// truncate cuts s to at most n bytes on a rune boundary.
func truncate(s string, n int) (string, bool) {
	if len(s) <= n {
		return s, false
	}
	cut := n
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut], true
}

// headerValue extracts one header from a HEADER.FIELDS response.
func headerValue(raw []byte, key string) string {
	if len(raw) == 0 {
		return ""
	}
	h, err := textproto.NewReader(bufio.NewReader(bytes.NewReader(raw))).ReadMIMEHeader()
	if err != nil && len(h) == 0 {
		return ""
	}
	return h.Get(key)
}

// maxMsgID is the longest Message-ID kept: a header line's limit.
const maxMsgID = 998

// keepIDs drops overlong ids and keeps at most maxReferences: the first,
// which started the conversation, and the most recent.
func keepIDs(ids []string) []string {
	var out []string
	for _, id := range ids {
		if len(id) <= maxMsgID {
			out = append(out, id)
		}
	}
	if n := len(out); n > maxReferences {
		out = append(out[:1:1], out[n-maxReferences+1:]...)
	}
	return out
}

// parseMsgIDs extracts <id> tokens, returning them without angle brackets
// (the form go-imap uses for envelope Message-ID and In-Reply-To).
func parseMsgIDs(s string) []string {
	var ids []string
	for {
		start := strings.IndexByte(s, '<')
		if start < 0 {
			return ids
		}
		end := strings.IndexByte(s[start:], '>')
		if end < 0 {
			return ids
		}
		if id := strings.TrimSpace(s[start+1 : start+end]); id != "" {
			ids = append(ids, id)
		}
		s = s[start+end+1:]
	}
}
