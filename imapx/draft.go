package imapx

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net/mail"
	"strings"
	"time"

	"github.com/emersion/go-imap/v2"
)

// Draft limits.
const (
	MaxDraftBody       = 1 << 20
	MaxDraftSubject    = 998
	MaxDraftRecipients = 100
)

// Draft is a plain-text message to save in Drafts.
type Draft struct {
	From    string // "Name <addr>" or "addr"
	To      []string
	Cc      []string
	Bcc     []string
	Subject string
	Body    string
	// ReplyTo, if set, threads the draft under that message. With no To, Cc
	// or Bcc, the draft is addressed to that message's Reply-To, or else its
	// sender.
	ReplyTo *Ref
}

// CreateDraft composes d and APPENDs it to the Drafts folder with \Draft.
// It returns the draft's ref when the server reports it (UIDPLUS); the ref
// has UID 0 otherwise. It also returns the bytes it appended.
func (c *Conn) CreateDraft(ctx context.Context, d Draft, now time.Time) (*Ref, []byte, error) {
	var parent *Message
	if d.ReplyTo != nil {
		if err := c.own(*d.ReplyTo); err != nil {
			return nil, nil, err
		}
		p, err := c.GetMessage(ctx, *d.ReplyTo, 1)
		if err != nil {
			return nil, nil, err
		}
		parent = p
	}
	raw, err := compose(d, parent, now)
	if err != nil {
		return nil, nil, err
	}
	folder, err := c.SpecialFolder(ctx, "drafts")
	if err != nil {
		return nil, nil, err
	}

	data, err := c.appendTo(ctx, folder, raw, []imap.Flag{imap.FlagDraft, imap.FlagSeen}, now)
	if err != nil {
		return nil, nil, fmt.Errorf("imapx: append draft: %w", err)
	}
	ref := &Ref{Folder: folder, Mailbox: c.mailbox}
	if data != nil {
		ref.UIDValidity, ref.UID = data.UIDValidity, uint32(data.UID)
	}
	return ref, raw, nil
}

// compose renders a draft as an RFC 5322 message with a quoted-printable
// UTF-8 text body. Every header value is validated or encoded, so user
// input cannot inject headers.
func compose(d Draft, parent *Message, now time.Time) ([]byte, error) {
	from, err := parseAddrs([]string{d.From})
	if err != nil || len(from) != 1 {
		return nil, fmt.Errorf("%w: invalid from address", ErrInvalidInput)
	}
	to, err := parseAddrs(d.To)
	if err != nil {
		return nil, err
	}
	cc, err := parseAddrs(d.Cc)
	if err != nil {
		return nil, err
	}
	bcc, err := parseAddrs(d.Bcc)
	if err != nil {
		return nil, err
	}
	if parent != nil && len(to)+len(cc)+len(bcc) == 0 {
		to = replyRecipients(parent)
	}
	if n := len(to) + len(cc) + len(bcc); n > MaxDraftRecipients {
		return nil, fmt.Errorf("%w: %d recipients; the limit is %d", ErrInvalidInput, n, MaxDraftRecipients)
	}
	subject := d.Subject
	if parent != nil && subject == "" {
		subject = parent.Subject
		if !strings.HasPrefix(strings.ToLower(subject), "re:") {
			subject = "Re: " + subject
		}
		subject, _ = truncate(subject, MaxDraftSubject) // the sender chose its length
	}
	if strings.ContainsAny(subject, "\r\n") || len(subject) > MaxDraftSubject {
		return nil, fmt.Errorf("%w: subject must be one line of at most %d bytes", ErrInvalidInput, MaxDraftSubject)
	}
	if len(d.Body) > MaxDraftBody {
		return nil, fmt.Errorf("%w: body is %d bytes; the limit is %d", ErrInvalidInput, len(d.Body), MaxDraftBody)
	}

	var b bytes.Buffer
	header := func(k, v string) {
		if v != "" {
			b.WriteString(k + ": " + v + "\r\n")
		}
	}
	header("Date", now.Format(time.RFC1123Z))
	header("From", from[0].String())
	header("To", joinAddrs(to))
	header("Cc", joinAddrs(cc))
	header("Bcc", joinAddrs(bcc))
	header("Subject", mime.QEncoding.Encode("utf-8", subject))
	header("Message-ID", "<"+newMessageID(from[0].Address)+">")
	if parent != nil && parent.MessageID != "" && validMsgID(parent.MessageID) {
		header("In-Reply-To", "<"+parent.MessageID+">")
		refs := make([]string, 0, len(parent.References)+1)
		for _, r := range append(parent.References, parent.MessageID) {
			if validMsgID(r) {
				refs = append(refs, "<"+r+">")
			}
		}
		header("References", strings.Join(refs, "\r\n "))
	}
	header("MIME-Version", "1.0")
	header("Content-Type", "text/plain; charset=utf-8")
	header("Content-Transfer-Encoding", "quoted-printable")
	b.WriteString("\r\n")

	body := strings.ReplaceAll(strings.ReplaceAll(d.Body, "\r\n", "\n"), "\n", "\r\n")
	qp := quotedprintable.NewWriter(&b)
	if _, err := qp.Write([]byte(body)); err != nil {
		return nil, err
	}
	if err := qp.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func parseAddrs(in []string) ([]*mail.Address, error) {
	out := make([]*mail.Address, 0, len(in))
	for _, s := range in {
		if strings.TrimSpace(s) == "" {
			continue
		}
		a, err := mail.ParseAddress(s)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid address %q", ErrInvalidInput, s)
		}
		out = append(out, a)
	}
	return out, nil
}

func joinAddrs(as []*mail.Address) string {
	s := make([]string, len(as))
	for i, a := range as {
		s[i] = a.String()
	}
	return strings.Join(s, ", ")
}

// validMsgID accepts ids that are safe to place in a header.
func validMsgID(id string) bool {
	return id != "" && len(id) < 250 && !strings.ContainsAny(id, "<>\r\n \t")
}

func newMessageID(from string) string {
	buf := make([]byte, 12)
	_, _ = rand.Read(buf)
	domain := "jorvik.ai"
	if i := strings.LastIndexByte(from, '@'); i >= 0 && i < len(from)-1 {
		domain = from[i+1:]
	}
	return hex.EncodeToString(buf) + "@" + domain
}

// replyRecipients is who a reply goes to by default: the message's Reply-To
// addresses when it has any, otherwise its senders.
func replyRecipients(parent *Message) []*mail.Address {
	from := parent.ReplyTo
	if len(from) == 0 {
		from = parent.From
	}
	out := make([]*mail.Address, 0, len(from))
	for _, a := range from {
		if a.Email != "" {
			out = append(out, &mail.Address{Name: a.Name, Address: a.Email})
		}
	}
	return out
}
