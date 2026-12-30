package imapmcp

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/Jorvik-Labs/jorvik-mcpkit/access"
	"github.com/Jorvik-Labs/jorvik-mcpkit/tools"

	"github.com/Jorvik-Labs/imap-mcp/imapx"
	"github.com/Jorvik-Labs/imap-mcp/outbound"
)

// Ref is a message reference as tools accept and return it.
type Ref = imapx.Ref

// --- list_accounts ---

type listAccountsIn struct{}

// Policy is what may be done on a mailbox: its switches (the account's
// settings), or those intersected with the connection's scopes.
type Policy struct {
	Read     bool `json:"read"`
	Organize bool `json:"organize"`
	Draft    bool `json:"draft"`
	Send     bool `json:"send"`
}

type account struct {
	ID          string `json:"id"`
	Alias       string `json:"alias"`
	Email       string `json:"email,omitempty"`
	DisplayName string `json:"displayName,omitempty" jsonschema:"the sender name shown to recipients, when the user has set one"`
	Server      string `json:"server" jsonschema:"IMAP host name"`
	Permissions Policy `json:"permissions" jsonschema:"what this client may do on this mailbox: granted scopes intersected with the mailbox policy"`
	Policy      Policy `json:"mailboxPolicy" jsonschema:"what the mailbox owner allows for any client"`
	Problem     string `json:"problem,omitempty" jsonschema:"set when the last connection attempt failed"`
	Paused      bool   `json:"paused,omitempty" jsonschema:"true when the mailbox is paused: its settings are kept but it can't be used until it is resumed"`
}

type listAccountsOut struct {
	Accounts []account `json:"accounts"`
	Usage    *usageOut `json:"usage,omitempty" jsonschema:"the user's Jorvik IMAP usage against their plan, counted per user across all mailboxes"`
}

type usageOut struct {
	Plan       string `json:"plan" jsonschema:"the user's Jorvik plan, e.g. free or pro"`
	Used       int    `json:"used" jsonschema:"tool calls counted this calendar month (UTC), including this one"`
	Limit      int    `json:"limit" jsonschema:"tool calls included per calendar month on this plan"`
	ResetsAt   string `json:"resetsAt" jsonschema:"when the monthly count resets: the start of next month, UTC (RFC 3339)"`
	Today      int    `json:"today" jsonschema:"tool calls counted today (UTC), including this one"`
	DailyLimit int    `json:"dailyLimit" jsonschema:"tool calls included per day (UTC) on this plan"`
}

func (h *Handler) listAccounts(ctx context.Context, call *tools.Call, _ listAccountsIn) (listAccountsOut, error) {
	all, err := call.Accounts(ctx)
	if err != nil {
		return listAccountsOut{}, err
	}
	var scopes []string
	if c, err := access.CallerFromContext(ctx); err == nil {
		scopes = c.Scopes
	}
	has := func(s string) bool { return slices.Contains(scopes, s) }
	out := listAccountsOut{Accounts: []account{}}
	for _, a := range all {
		m := mailboxOf(a)
		p := Policy{Read: a.Setting("read"), Organize: a.Setting("organize"), Draft: a.Setting("draft"), Send: a.Setting("send")}
		r := account{ID: m.ID, Alias: m.Alias, Email: m.Email, DisplayName: m.DisplayName, Server: m.IMAPHost, Policy: p,
			Permissions: Policy{Read: p.Read && has("mail.read"), Organize: p.Organize && has("mail.organize"),
				Draft: p.Draft && has("mail.draft"), Send: p.Send && has("mail.send")}}
		switch a.State() {
		case tools.StatePaused:
			// Kept, but not usable: no permissions until resumed.
			r.Paused, r.Permissions = true, Policy{}
		case tools.StateRejected:
			r.Problem = "the mail server rejected the stored password; the user needs to update it"
		}
		out.Accounts = append(out.Accounts, r)
	}
	u, err := call.Usage(ctx)
	if err != nil {
		return listAccountsOut{}, err
	}
	out.Usage = &usageOut{Plan: u.Plan, Used: u.Used, Limit: u.Limit, ResetsAt: u.ResetsAt.Format(time.RFC3339),
		Today: u.Today, DailyLimit: u.DailyLimit}
	return out, nil
}

// --- list_folders ---

type accountIn struct {
	Account string `json:"account" jsonschema:"mailbox alias or id, as listed for the user's connected mailboxes" jorvik:"account"`
}

type listFoldersOut struct {
	Folders []imapx.Folder `json:"folders"`
}

func (h *Handler) listFolders(ctx context.Context, call *tools.Call, in accountIn) (listFoldersOut, error) {
	return withMailbox(ctx, h, call, in.Account, func(c *imapx.Conn) (listFoldersOut, error) {
		fs, err := c.ListFolders(ctx)
		return listFoldersOut{Folders: fs}, err
	})
}

// --- search_messages ---

type searchIn struct {
	Account string `json:"account" jsonschema:"mailbox alias or id, as listed for the user's connected mailboxes" jorvik:"account"`
	Folder  string `json:"folder,omitempty" jsonschema:"folder to search; defaults to INBOX"`
	From    string `json:"from,omitempty" jsonschema:"text in the From header"`
	To      string `json:"to,omitempty" jsonschema:"text in the To header"`
	Subject string `json:"subject,omitempty" jsonschema:"text in the subject"`
	Body    string `json:"body,omitempty" jsonschema:"text in the message body"`
	Since   string `json:"since,omitempty" jsonschema:"only messages received on or after this date (YYYY-MM-DD)"`
	Before  string `json:"before,omitempty" jsonschema:"only messages received before this date (YYYY-MM-DD)"`
	Unread  bool   `json:"unread,omitempty" jsonschema:"only unread messages"`
	Flagged bool   `json:"flagged,omitempty" jsonschema:"only flagged (starred) messages"`
	Limit   int    `json:"limit,omitempty" jsonschema:"page size, 1-100; default 20"`
	Cursor  string `json:"cursor,omitempty" jsonschema:"nextCursor from the previous page"`
}

type searchOut struct {
	Messages   []imapx.Summary `json:"messages"`
	Total      int             `json:"total" jsonschema:"matches across all pages"`
	NextCursor string          `json:"nextCursor,omitempty" jsonschema:"pass as cursor to get the next page; absent on the last page"`
	// Always set, even with no matches: other folders were not searched.
	SearchedFolder string `json:"searchedFolder" jsonschema:"the only folder this search covered; a message in another folder is not found"`
	// Set when the default window applied, so the caller knows older mail
	// wasn't searched.
	SearchedSince string `json:"searchedSince,omitempty" jsonschema:"set when no dates were given: only messages received on or after this date were searched"`
}

// defaultSearchWindow bounds a search with no dates. Unindexed IMAP
// searches over tens of thousands of messages can outlast the call budget;
// recent mail is what's usually wanted, and since reaches further back.
const defaultSearchWindow = 90 * 24 * time.Hour

func parseDate(field, v string) (time.Time, error) {
	if v == "" {
		return time.Time{}, nil
	}
	for _, layout := range []string{time.DateOnly, time.RFC3339} {
		if t, err := time.Parse(layout, v); err == nil {
			return t, nil
		}
	}
	return time.Time{}, badInput("%s must be a date like 2025-12-31", field)
}

func (h *Handler) searchMessages(ctx context.Context, call *tools.Call, in searchIn) (searchOut, error) {
	since, err := parseDate("since", in.Since)
	if err != nil {
		return searchOut{}, err
	}
	before, err := parseDate("before", in.Before)
	if err != nil {
		return searchOut{}, err
	}
	if !since.IsZero() && !before.IsZero() && !since.Before(before) {
		return searchOut{}, badInput("since (%s) must be earlier than before (%s)", in.Since, in.Before)
	}
	if in.Limit < 0 || in.Limit > imapx.MaxPageSize {
		return searchOut{}, badInput("limit must be between 1 and %d", imapx.MaxPageSize)
	}
	if in.Limit == 0 {
		in.Limit = 20
	}
	for name, v := range map[string]string{"from": in.From, "to": in.To, "subject": in.Subject, "body": in.Body} {
		if len(v) > 500 || strings.ContainsAny(v, "\r\n") {
			return searchOut{}, badInput("%s must be one line of at most 500 bytes", name)
		}
	}
	folder := in.Folder
	if folder == "" {
		folder = "INBOX"
	}
	var searchedSince string
	if since.IsZero() && before.IsZero() {
		since = h.Now().Add(-defaultSearchWindow).UTC().Truncate(24 * time.Hour)
		searchedSince = since.Format(time.DateOnly)
	}
	q := imapx.Query{From: in.From, To: in.To, Subject: in.Subject, Body: in.Body, Since: since, Before: before, Unseen: in.Unread, Flagged: in.Flagged}
	return withMailbox(ctx, h, call, in.Account, func(c *imapx.Conn) (searchOut, error) {
		r, err := c.Search(ctx, folder, q, in.Limit, in.Cursor)
		if err != nil {
			return searchOut{}, err
		}
		return searchOut{Messages: r.Messages, Total: r.Total, NextCursor: r.NextCursor, SearchedFolder: folder, SearchedSince: searchedSince}, nil
	})
}

// --- get_message, get_thread ---

type getMessageIn struct {
	Account      string `json:"account" jsonschema:"mailbox alias or id, as listed for the user's connected mailboxes" jorvik:"account"`
	Message      Ref    `json:"message" jsonschema:"message ref (folder, uidValidity, uid) exactly as returned in search or conversation results"`
	MaxBodyBytes int    `json:"maxBodyBytes,omitempty" jsonschema:"body size limit in bytes; default 65536, at most 262144"`
}

const maxBodyLimit = 256 << 10

func (h *Handler) getMessage(ctx context.Context, call *tools.Call, in getMessageIn) (*imapx.Message, error) {
	if err := checkRef(in.Message); err != nil {
		return nil, err
	}
	limit := h.MaxBody
	if in.MaxBodyBytes != 0 {
		if in.MaxBodyBytes < 0 || in.MaxBodyBytes > maxBodyLimit {
			return nil, badInput("maxBodyBytes must be between 1 and %d", maxBodyLimit)
		}
		limit = in.MaxBodyBytes
	}
	return withMailbox(ctx, h, call, in.Account, func(c *imapx.Conn) (*imapx.Message, error) {
		return c.GetMessage(ctx, in.Message, limit)
	})
}

type messageIn struct {
	Account string `json:"account" jsonschema:"mailbox alias or id, as listed for the user's connected mailboxes" jorvik:"account"`
	Message Ref    `json:"message" jsonschema:"message ref (folder, uidValidity, uid) exactly as returned in search results"`
}

type threadOut struct {
	Messages []imapx.Summary `json:"messages" jsonschema:"oldest first"`
}

func (h *Handler) getThread(ctx context.Context, call *tools.Call, in messageIn) (threadOut, error) {
	if err := checkRef(in.Message); err != nil {
		return threadOut{}, err
	}
	return withMailbox(ctx, h, call, in.Account, func(c *imapx.Conn) (threadOut, error) {
		msgs, err := c.Thread(ctx, in.Message)
		return threadOut{Messages: msgs}, err
	})
}

// --- mark, move, archive, delete ---

type markIn struct {
	Account  string `json:"account" jsonschema:"mailbox alias or id, as listed for the user's connected mailboxes" jorvik:"account"`
	Messages []Ref  `json:"messages" jsonschema:"message refs, up to 100"`
	Read     *bool  `json:"read,omitempty" jsonschema:"true marks read, false marks unread; omit to leave unchanged"`
	Flagged  *bool  `json:"flagged,omitempty" jsonschema:"true flags, false unflags; omit to leave unchanged"`
}

type moveIn struct {
	Account     string `json:"account" jsonschema:"mailbox alias or id, as listed for the user's connected mailboxes" jorvik:"account"`
	Messages    []Ref  `json:"messages" jsonschema:"message refs, up to 100"`
	Destination string `json:"destination" jsonschema:"destination folder name, as listed in the mailbox's folders"`
}

type messagesIn struct {
	Account  string `json:"account" jsonschema:"mailbox alias or id, as listed for the user's connected mailboxes" jorvik:"account"`
	Messages []Ref  `json:"messages" jsonschema:"message refs, up to 100"`
}

func checkRefs(refs []Ref) error {
	if len(refs) == 0 || len(refs) > imapx.MaxPageSize {
		return badInput("give between 1 and %d messages", imapx.MaxPageSize)
	}
	for _, r := range refs {
		if err := checkRef(r); err != nil {
			return err
		}
	}
	return nil
}

func checkRef(r Ref) error {
	if r.Folder == "" || r.UID == 0 || r.UIDValidity == 0 {
		return badInput("each message ref needs folder, uidValidity and uid, as returned by search_messages")
	}
	return nil
}

func (h *Handler) markMessages(ctx context.Context, call *tools.Call, in markIn) (*imapx.FlagResult, error) {
	if err := checkRefs(in.Messages); err != nil {
		return nil, err
	}
	if in.Read == nil && in.Flagged == nil {
		return nil, badInput("set read and/or flagged")
	}
	return withMailbox(ctx, h, call, in.Account, func(c *imapx.Conn) (*imapx.FlagResult, error) {
		return c.SetFlags(ctx, in.Messages, imapx.FlagChange{Seen: in.Read, Flagged: in.Flagged})
	})
}

func (h *Handler) moveMessages(ctx context.Context, call *tools.Call, in moveIn) (*imapx.MoveResult, error) {
	if err := checkRefs(in.Messages); err != nil {
		return nil, err
	}
	if in.Destination == "" {
		return nil, badInput("destination is required")
	}
	return withMailbox(ctx, h, call, in.Account, func(c *imapx.Conn) (*imapx.MoveResult, error) {
		res, err := c.Move(ctx, in.Messages, in.Destination)
		if errors.Is(err, imapx.ErrIntoDrafts) {
			return nil, badInput("messages can't be moved into %s: only drafts saved there by the user or create_draft belong in it. Nothing was moved", in.Destination)
		}
		return res, err
	})
}

func (h *Handler) archiveMessages(ctx context.Context, call *tools.Call, in messagesIn) (*imapx.MoveResult, error) {
	if err := checkRefs(in.Messages); err != nil {
		return nil, err
	}
	return withMailbox(ctx, h, call, in.Account, func(c *imapx.Conn) (*imapx.MoveResult, error) {
		return c.Archive(ctx, in.Messages)
	})
}

func (h *Handler) deleteMessages(ctx context.Context, call *tools.Call, in messagesIn) (*imapx.MoveResult, error) {
	if err := checkRefs(in.Messages); err != nil {
		return nil, err
	}
	return withMailbox(ctx, h, call, in.Account, func(c *imapx.Conn) (*imapx.MoveResult, error) {
		return c.Delete(ctx, in.Messages)
	})
}

// --- create_draft ---

type draftIn struct {
	Account   string   `json:"account" jsonschema:"mailbox alias or id, as listed for the user's connected mailboxes" jorvik:"account"`
	To        []string `json:"to,omitempty" jsonschema:"recipients, e.g. Name <a@example.com>; when replying with no recipients, the original's Reply-To or sender"`
	Cc        []string `json:"cc,omitempty"`
	Bcc       []string `json:"bcc,omitempty"`
	Subject   string   `json:"subject,omitempty" jsonschema:"subject; when replying, defaults to Re: and the original subject"`
	Body      string   `json:"body" jsonschema:"plain-text body"`
	InReplyTo *Ref     `json:"inReplyTo,omitempty" jsonschema:"message ref to reply to, for threading"`
}

type draftOut struct {
	Draft Ref    `json:"draft" jsonschema:"ref of the saved draft (uid is 0 if the server did not report it)"`
	Note  string `json:"note"`
}

func (h *Handler) createDraft(ctx context.Context, call *tools.Call, in draftIn) (draftOut, error) {
	if in.InReplyTo != nil {
		if err := checkRef(*in.InReplyTo); err != nil {
			return draftOut{}, err
		}
	}
	return withMailbox(ctx, h, call, in.Account, func(c *imapx.Conn) (draftOut, error) {
		ref, raw, err := c.CreateDraft(ctx, imapx.Draft{From: mailboxOf(call.Account()).From(), To: in.To, Cc: in.Cc, Bcc: in.Bcc,
			Subject: in.Subject, Body: in.Body, ReplyTo: in.InReplyTo}, h.Now())
		if err != nil {
			return draftOut{}, err
		}
		// Evidence of the draft (provenance for a later send): its
		// Message-ID and a hash of the bytes as the server stored them, when
		// it says where (UIDPLUS), so a server that rewrites messages on
		// APPEND doesn't look like an edit. Never the content. A failure is
		// logged by mcpkit and doesn't affect the draft.
		if ref.UID != 0 {
			if b, err := c.FetchRaw(ctx, *ref, MaxSendBytes); err == nil {
				raw = b
			}
		}
		if id := outbound.MessageID(raw); id != "" {
			_, _ = call.RecordEvidence(ctx, tools.Evidence{Action: "draft", ObjectID: id, ContentSHA256: outbound.Hash(raw)})
		}
		return draftOut{Draft: *ref, Note: "Saved to " + ref.Folder + ". It has not been sent."}, nil
	})
}
