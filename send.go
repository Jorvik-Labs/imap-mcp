package imapmcp

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode"

	"golang.org/x/net/idna"

	"github.com/Jorvik-Labs/jorvik-mcpkit/tools"

	"github.com/Jorvik-Labs/imap-mcp/imapx"
	"github.com/Jorvik-Labs/imap-mcp/outbound"
	"github.com/Jorvik-Labs/imap-mcp/smtpx"
)

// Sending. Email content is written by strangers, and an AI
// agent reading it can be talked into sending (exfiltration, spam,
// impersonation). So a send needs three independent gates and the person:
//
//  1. the mailbox's send switch, which the person turns on on the account
//     page (off by default);
//  2. the mail.send scope, which the person ticks when connecting the AI
//     agent (never ticked by default);
//  3. the person's confirmation of every send, in a form the AI agent
//     shows them (tools.Confirm), listing the sender, every recipient, the
//     subject, the attachments and the start of the text. Without form elicitation, or with nobody
//     there to answer (background or scheduled runs), nothing is sent.
//
// Only an existing draft can be sent, from the Drafts folder, exactly as
// saved. Nothing can be moved into Drafts, and one that was delivered by a
// mail server is refused, so a message somebody else wrote can't be passed
// off as the person's draft. The confirmation is bound to the person, the AI agent, the
// mailbox, the draft and its exact bytes, expires after 15 minutes and
// sends once. Every send attempt is recorded as evidence, linked to the
// draft's record and to the confirmation.

// Send limits. Each send is also one tool call against the plan.
const (
	// MaxSendRecipients caps To + Cc + Bcc (distinct addresses).
	MaxSendRecipients = 20
	// MaxSendBytes caps the draft's size as stored.
	MaxSendBytes = 10 << 20
	// DefaultSendsPerHour caps each user's sends across all mailboxes.
	DefaultSendsPerHour = 20
	// DefaultSendsPerMailboxPerDay caps each mailbox's sends per UTC day.
	DefaultSendsPerMailboxPerDay = 50
)

type sendIn struct {
	Account string `json:"account" jsonschema:"mailbox alias or id, as listed for the user's connected mailboxes" jorvik:"account"`
	Draft   Ref    `json:"draft" jsonschema:"ref (folder, uidValidity, uid) of a message in the mailbox's Drafts folder, as returned for a saved draft or in search results"`
}

type sendOut struct {
	Status     string   `json:"status" jsonschema:"sent; cancelled (not confirmed; nothing was sent, the draft stays in Drafts); not_sent (the AI agent can't show the confirmation form; nothing was sent, the draft stays in Drafts)"`
	Recipients int      `json:"recipients,omitempty" jsonschema:"number of distinct recipients the message was sent to"`
	SentFolder string   `json:"sentFolder,omitempty" jsonschema:"folder the sent copy was saved in; empty if it couldn't be saved"`
	DraftMoved bool     `json:"draftMovedToTrash,omitempty" jsonschema:"true when the draft was moved to Trash after sending"`
	Notes      []string `json:"notes,omitempty"`
	Message    string   `json:"message"`
}

// sendConfirmTTL is how long a send question can be answered and used.
const sendConfirmTTL = 15 * time.Minute

// notSent is the result whenever nobody confirmed: the person can't be
// asked (no form, or an unattended run) or didn't say Send.
const notSent = "Not sent. The draft is still in Drafts for you to review and send."

func (h *Handler) hourLimit() error {
	return &limitError{fmt.Sprintf("nothing was sent: the user has reached the sending limit of %d messages an hour. Try again later.", h.SendsPerHour)}
}

func (h *Handler) dayLimit() error {
	return &limitError{fmt.Sprintf("nothing was sent: this mailbox has reached its sending limit of %d messages a day (UTC). Try again tomorrow.", h.SendsPerMailboxPerDay)}
}

func hourKey(userID string) string           { return "send-hour:" + userID }
func dayKey(userID, mailboxID string) string { return "send-day:" + userID + ":" + mailboxID }

func (h *Handler) sendDraft(ctx context.Context, call *tools.Call, in sendIn) (sendOut, error) {
	if err := named(in.Account); err != nil {
		return sendOut{}, err
	}
	if err := checkRef(in.Draft); err != nil {
		return sendOut{}, err
	}
	// Sending needs a person present to answer, on this very request: an
	// AI agent that can't show the form (or a background run) never sends.
	if !call.CanAsk() {
		return sendOut{Status: "not_sent", Message: notSent}, nil
	}
	if h.Limiter == nil {
		return sendOut{}, errors.New("imapmcp: no send limiter")
	}
	conn, cred, err := h.connect(ctx, call)
	if err != nil {
		return sendOut{}, err
	}
	defer func() { _ = conn.Close() }()
	m := mailboxOf(call.Account())
	drafts, err := conn.SpecialFolder(ctx, "drafts")
	if err != nil {
		return sendOut{}, err
	}
	if in.Draft.Folder != drafts {
		return sendOut{}, badInput("only a message in the Drafts folder (%s) can be sent; nothing was sent", drafts)
	}
	raw, err := conn.FetchRaw(ctx, in.Draft, MaxSendBytes)
	if err != nil {
		return sendOut{}, err
	}
	d, err := outbound.Parse(raw, m.senders())
	if errors.Is(err, outbound.ErrInvalid) {
		return sendOut{}, badInput("%s; nothing was sent", strings.TrimPrefix(err.Error(), "outbound: "))
	}
	if err != nil {
		return sendOut{}, err
	}
	if n := len(d.Recipients()); n > MaxSendRecipients {
		return sendOut{}, badInput("the draft has %d recipients; the limit is %d per message. Nothing was sent", n, MaxSendRecipients)
	}
	// Refuse before asking when a limit is already reached, so the person
	// isn't asked to confirm a send that would be refused.
	if spent, err := h.Limiter.Exhausted(ctx, hourKey(call.UserID()), h.SendsPerHour, time.Hour); err != nil || spent {
		return sendOut{}, or(err, h.hourLimit())
	}
	if spent, err := h.Limiter.Exhausted(ctx, dayKey(call.UserID(), m.ID), h.SendsPerMailboxPerDay, 24*time.Hour); err != nil || spent {
		return sendOut{}, or(err, h.dayLimit())
	}

	conf, err := tools.Confirm(ctx, call, tools.Question{
		Action:        "send_draft",
		Object:        strconv.FormatUint(uint64(in.Draft.UIDValidity), 10) + "/" + strconv.FormatUint(uint64(in.Draft.UID), 10) + "/" + in.Draft.Folder,
		ContentSHA256: d.Hash,
		Message:       confirmText(m, d),
		Key:           "send",
		Field:         "choice",
		Title:         "Send this email?",
		Choices:       []tools.Choice{{Value: "send", Title: "Send"}, {Value: "cancel", Title: "Don't send"}},
		Yes:           "send",
		TTL:           sendConfirmTTL,
		ExpiredNote:   "The earlier question expired. ",
		ChangedNote:   "The draft changed after you were asked, so here it is again. ",
	})
	switch {
	case err != nil:
		return sendOut{}, err
	case conf.Status == tools.ConfirmPending:
		return sendOut{}, nil // the question is the call's result
	case conf.Status == tools.ConfirmDeclined:
		return sendOut{Status: "cancelled", Message: notSent}, nil
	}
	return h.deliver(ctx, call, conn, cred, m, in.Draft, d, conf)
}

func or(err, otherwise error) error {
	if err != nil {
		return err
	}
	return otherwise
}

// deliver sends a confirmed draft, files it in Sent, moves the draft to
// Trash and records each attempt.
func (h *Handler) deliver(ctx context.Context, call *tools.Call, conn *imapx.Conn, cred tools.Credential, m Mailbox, ref Ref,
	d *outbound.Draft, conf *tools.Confirmation) (sendOut, error) {
	// Claim the confirmation: one send per confirmation, even if two
	// retries race.
	if err := conf.Use(ctx); err != nil {
		return sendOut{}, err
	}
	rcpts := d.Recipients()
	attempt := func(outcome string) {
		e := tools.Evidence{Action: "send", ObjectID: d.MessageID, ContentSHA256: d.Hash, Confirmation: conf, Outcome: outcome, Count: len(rcpts)}
		if d.MessageID != "" {
			e.Earlier = &tools.EarlierRecord{Action: "draft"}
		}
		_, _ = call.RecordEvidence(context.WithoutCancel(ctx), e)
	}
	if ok, err := h.Limiter.Allow(ctx, hourKey(call.UserID()), h.SendsPerHour, time.Hour); err != nil || !ok {
		attempt("send_limit")
		return sendOut{}, or(err, h.hourLimit())
	}
	if ok, err := h.Limiter.Allow(ctx, dayKey(call.UserID(), m.ID), h.SendsPerMailboxPerDay, 24*time.Hour); err != nil || !ok {
		attempt("send_limit")
		return sendOut{}, or(err, h.dayLimit())
	}
	host, port, security := m.SMTP()
	secret := cred.Field("smtp_password")
	if secret == "" {
		secret = cred.Field("password")
	}
	acct := smtpx.Account{Host: host, Port: port, Security: smtpx.Security(security), Username: m.SMTPLogin(), Password: secret}
	now := h.Now()
	msg := d.Prepare(now)
	if err := smtpx.Send(ctx, acct, h.SMTP, d.From, rcpts, msg.Transmit); err != nil {
		attempt(outcomeOf(describe(err)))
		return sendOut{}, err
	}
	h.Logger.InfoContext(ctx, "mail sent", "user", call.UserID(), "mailbox", m.ID, "recipients", len(rcpts))
	out := sendOut{Status: "sent", Recipients: len(rcpts), Message: fmt.Sprintf("Sent to %s.", plural(len(rcpts), "recipient", "recipients"))}

	// The message is gone; what follows is housekeeping, reported but never
	// turned into a failure (a retry would send it again).
	outcome := "sent"
	if folder, err := conn.AppendSent(ctx, msg.SentCopy, now); err != nil {
		outcome = "sent_not_filed"
		out.Notes = append(out.Notes, "The message was sent, but a copy couldn't be saved in the Sent folder.")
		h.Logger.WarnContext(ctx, "sent copy not saved", "mailbox", m.ID, "err", errClass(err))
	} else {
		out.SentFolder = folder
	}
	attempt(outcome)
	if _, err := conn.Delete(ctx, []Ref{ref}); err != nil {
		out.Notes = append(out.Notes, "The message was sent, but the draft couldn't be moved to Trash; delete it from Drafts so it isn't sent again.")
		h.Logger.WarnContext(ctx, "sent draft not moved", "mailbox", m.ID, "err", errClass(err))
	} else {
		out.DraftMoved = true
	}
	return out, nil
}

// outcomeOf is the name a failed send is recorded under: the server's own
// outcome when it has one (smtp_refused, ...), else the standard class.
func outcomeOf(err error) string {
	var te *tools.Error
	switch {
	case errors.As(err, &te) && te.OutcomeName != "":
		return string(te.OutcomeName)
	case errors.As(err, &te):
		return string(te.Outcome)
	case errors.Is(err, tools.ErrUpstreamAuth):
		return string(tools.OutcomeAuthFailed)
	case errors.Is(err, tools.ErrUpstreamUnreachable):
		return string(tools.OutcomeUnreachable)
	}
	return string(tools.OutcomeInternal)
}

// errClass names an error without its text (which can carry server words).
func errClass(err error) string {
	switch {
	case errors.Is(err, imapx.ErrNoSuchFolder):
		return "no_folder"
	case errors.Is(err, imapx.ErrTimeout):
		return "timeout"
	case errors.Is(err, imapx.ErrConnection):
		return "connection"
	case errors.Is(err, imapx.ErrMessagesGone):
		return "gone"
	}
	return "other"
}

// confirmText is what the person is asked: who it's from and to, exactly,
// where replies go, what it carries and how its text starts. Addresses are
// shown bare (display names can mislead), with a domain in other letters as
// it is really registered, and every value is one clean line.
func confirmText(m Mailbox, d *outbound.Draft) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Send this email from '%s' (%s)?\n", m.Alias, d.From)
	if len(d.To) > 0 {
		fmt.Fprintf(&b, "To: %s\n", addresses(d.To))
	}
	if len(d.Cc) > 0 {
		fmt.Fprintf(&b, "Cc: %s\n", addresses(d.Cc))
	}
	if len(d.Bcc) > 0 {
		fmt.Fprintf(&b, "Bcc (%d, hidden from the others): %s\n", len(d.Bcc), addresses(d.Bcc))
	}
	if len(d.ReplyTo) > 1 || (len(d.ReplyTo) == 1 && !strings.EqualFold(d.ReplyTo[0], d.From)) {
		fmt.Fprintf(&b, "Replies go to: %s\n", addresses(d.ReplyTo))
	}
	subject := d.Subject
	if subject == "" {
		subject = "(no subject)"
	}
	fmt.Fprintf(&b, "Subject: %s\n", subject)
	if n := len(d.Attachments); n > 0 {
		names := make([]string, n)
		for i, a := range d.Attachments {
			names[i] = a.Name
		}
		fmt.Fprintf(&b, "Attachments (%d, %s): %s\n", n, size(d.AttachmentBytes()), strings.Join(names, ", "))
	} else {
		b.WriteString("Attachments: none\n")
	}
	b.WriteString(messageLine(d))
	fmt.Fprintf(&b, "Size: %s. It is sent exactly as saved in Drafts.", size(int64(d.Size)))
	return b.String()
}

// maxPreview caps the message text shown in the question, in bytes.
const maxPreview = 500

// messageLine shows how the message starts, on one line so its text can't
// pass for another line of the question. An HTML body can look different to
// the recipient (styles can hide text, images can carry it), which no text
// preview can rule out, so the question says so. Its plain-text version is
// shown too when it says something else.
func messageLine(d *outbound.Draft) string {
	if d.HTML == "" {
		return textLine("Message", d.Text, d.TextCut)
	}
	text := imapx.HTMLToText(d.HTML)
	line := textLine("Message", text, d.TextCut) +
		"This email has formatting, so the recipient may see something different from the text above. Open the draft to check it.\n"
	if strings.TrimSpace(d.Text) != "" && letters(d.Text) != letters(text) {
		line += textLine("Its plain-text version", d.Text, d.TextCut)
	}
	return line
}

func textLine(label, text string, long bool) string {
	start, total := outbound.Preview(text, maxPreview)
	switch {
	case long && total == 0:
		return label + ": (too large to show here; read the draft before sending it)\n"
	case long:
		return fmt.Sprintf("%s (the start of a very long one): %s\n", label, start)
	case total == 0:
		return label + ": (no text)\n"
	case len(start) > maxPreview:
		return fmt.Sprintf("%s (the start of %d characters): %s\n", label, total, start)
	}
	return fmt.Sprintf("%s: %s\n", label, start)
}

// letters is s without spacing and punctuation, to compare two versions of
// the same text.
func letters(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return unicode.ToLower(r)
		}
		return -1
	}, s)
}

func addresses(list []string) string {
	out := make([]string, len(list))
	for i, a := range list {
		out[i] = shownAddress(a)
	}
	return strings.Join(out, ", ")
}

// shownAddress gives away look-alike letters: a domain with letters outside
// ASCII is shown in its registered (xn--) form, and the domain is named
// apart when the part before the @ has any.
func shownAddress(a string) string {
	at := strings.LastIndexByte(a, '@')
	local, domain := a[:at], strings.ToLower(a[at+1:])
	if !ascii(domain) {
		p, err := idna.Lookup.ToASCII(domain)
		if err != nil {
			p = strconv.QuoteToASCII(domain)
		}
		domain = p
	}
	if !ascii(local) {
		return local + "@" + domain + " (at the domain " + domain + ")"
	}
	return local + "@" + domain
}

func ascii(s string) bool {
	return strings.IndexFunc(s, func(r rune) bool { return r > unicode.MaxASCII }) < 0
}

func size(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.0f KB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d bytes", n)
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}
