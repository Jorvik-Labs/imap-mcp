// Package imapmcp is Jorvik IMAP: the MCP tools for a person's own
// mailboxes over IMAP and SMTP. Every check a call needs before its handler
// runs (caller, scope, mailbox, pause, switches, limits, plan, activity
// log) and the credential handling are mcpkit's tools pipeline; everything
// the platform provides comes through a tools.Runtime and the Handler's
// fields. Nothing here imports AWS, Protobuf or the platform (TestServer),
// which wires it up.
package imapmcp

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Jorvik-Labs/jorvik-mcpkit/tools"

	"github.com/Jorvik-Labs/imap-mcp/imapx"
	"github.com/Jorvik-Labs/imap-mcp/smtpx"
)

//go:embed manifest.yaml
var manifestYAML []byte

// Manifest returns Jorvik IMAP's manifest (manifest.yaml).
func Manifest() *tools.Manifest { return tools.MustParseManifest(manifestYAML) }

// Handler holds what the tools use besides the runtime. The zero value
// dials through mcpkit's egress guard; sending and removing a mailbox need
// Limiter and Remove, which mcpkit's runtime doesn't offer yet.
type Handler struct {
	// Dial opens an authenticated IMAP connection; nil dials with
	// imapx.GuardedDialer.
	Dial func(ctx context.Context, acct imapx.Account) (*imapx.Conn, error)
	// SMTP is how outgoing connections are made; zero is
	// smtpx.GuardedDialer.
	SMTP smtpx.Options
	// MaxBody is get_message's default body limit in bytes.
	MaxBody int
	// Limiter counts sends against SendsPerHour (per person) and
	// SendsPerMailboxPerDay; nil refuses every send.
	Limiter                             Limiter
	SendsPerHour, SendsPerMailboxPerDay int
	// Remove deletes a mailbox and its sealed password in Jorvik; nil
	// refuses every removal.
	Remove func(ctx context.Context, userID, mailboxID string) error
	Logger *slog.Logger
	Now    func() time.Time
}

// Limiter is a fixed-window counter shared by every instance.
type Limiter interface {
	// Allow counts one event on key, reporting whether it is within limit.
	Allow(ctx context.Context, key string, limit int, window time.Duration) (bool, error)
	// Exhausted reports whether key is already at limit, counting nothing.
	Exhausted(ctx context.Context, key string, limit int, window time.Duration) (bool, error)
}

// NewServer returns the MCP server with Jorvik IMAP's tools, run through
// rt. version is the build's version.
func NewServer(rt tools.Runtime, h *Handler, version string) *mcp.Server {
	h = h.withDefaults()
	s := tools.NewServer(rt, version)
	t, f := true, false
	// Each tool's Summary is what it does for people, on the public page.
	read := func(name, title, desc, summary string) tools.ToolDef {
		return tools.ToolDef{Name: name, Title: title, Description: desc, Summary: summary, Scope: "mail.read", AccountSetting: "read",
			ReadOnly: true, Idempotent: true, OpenWorld: &t}
	}
	organize := func(name, title, desc, summary string, idempotent bool) tools.ToolDef {
		return tools.ToolDef{Name: name, Title: title, Description: desc, Summary: summary, Scope: "mail.organize", AccountSetting: "organize",
			Idempotent: idempotent, Destructive: &t, OpenWorld: &t}
	}
	manage := func(name, title, desc, summary string, destructive bool) tools.ToolDef {
		return tools.ToolDef{Name: name, Title: title, Description: desc, Summary: summary, Scope: "mail.manage", AccountMayBePaused: true,
			Idempotent: !destructive, Destructive: &destructive, OpenWorld: &f}
	}

	add(s, tools.ToolDef{Name: "list_accounts", Title: "List mail accounts",
		Description: "List the mailboxes the user has connected, with what this client may do on each " +
			"(effective permissions = granted scopes ∩ mailbox policy). Use the alias or id as `account` in other tools.",
		Summary: "Your connected mailboxes and what each allows.",
		Scope:   "mail.read", ReadOnly: true, Idempotent: true, OpenWorld: &f}, h.listAccounts)
	add(s, read("list_folders", "List folders",
		"List the folders of a mailbox with total and unread counts, and special uses (archive, drafts, sent, trash, junk).",
		"Folders with message counts."), h.listFolders)
	add(s, read("search_messages", "Search messages",
		"Search one folder (default INBOX) by sender, recipient, subject, body text, date range and unread/flagged state. "+
			"Messages in other folders, such as archive or sent, are not found (searchedFolder in the result says which folder was searched). "+
			"All given criteria must match. Without a since or before date, only the last 90 days are searched "+
			"(searchedSince in the result says so); give since to search further back. "+
			"Results are newest first by date; pass nextCursor back as cursor for the next page. "+
			"Returns envelope summaries with message refs.",
		"Search by sender, recipient, subject, text, date, unread or flagged, newest first. Without dates it searches the last 90 days, and says so."), h.searchMessages)
	add(s, read("get_message", "Read a message",
		"Fetch one message: headers, the text body (HTML converted to text when there is no plain-text part) "+
			"and the list of attachments. Long bodies are truncated. Does not mark the message as read.",
		"One message's headers, text and attachment list. Reading doesn't mark it as read."), h.getMessage)
	add(s, read("get_thread", "Read a conversation",
		"List the messages in the same conversation as a message, oldest first, including the user's replies in the Sent folder.",
		"A whole conversation, oldest first, including your replies in Sent."), h.getThread)
	add(s, organize("mark_messages", "Mark messages", "Mark messages read or unread, and flag or unflag them. Up to 100 messages per call.",
		"Mark read or unread, flag or unflag.", true), h.markMessages)
	add(s, organize("move_messages", "Move messages",
		"Move messages to another folder. Up to 100 messages per call. Returns the messages' new refs when the server reports them.",
		"Move messages to another folder.", false), h.moveMessages)
	add(s, organize("archive_messages", "Archive messages", "Move messages to the mailbox's archive folder. Up to 100 messages per call.",
		"Move messages to your Archive folder.", false), h.archiveMessages)
	add(s, organize("delete_messages", "Delete messages",
		"Move messages to Trash. Nothing is permanently deleted; messages already in Trash are left alone. "+
			"Up to 100 messages per call.",
		"Move messages to Trash. Nothing is ever permanently erased. Messages that were already moved or deleted are reported as not found, never as done.", false), h.deleteMessages)
	add(s, tools.ToolDef{Name: "create_draft", Title: "Create a draft",
		Description: "Save a plain-text draft in the Drafts folder for the user to review and send. " +
			"Optionally reply to a message (sets the subject and threading headers). Saving a draft never sends it.",
		Summary: "Save a draft in your Drafts folder. A reply is threaded and addressed to the sender (or their Reply-To) unless " +
			"recipients are given. Saving a draft never sends it.",
		Scope: "mail.draft", AccountSetting: "draft", Destructive: &f, OpenWorld: &t}, h.createDraft)
	add(s, tools.ToolDef{Name: "send_draft", Title: "Send a draft",
		Description: "Send an existing draft from the mailbox's Drafts folder, exactly as saved, then save a copy in Sent and move " +
			"the draft to Trash. Needs the mailbox's sending switch and the mail.send permission, and the user confirms every " +
			"send in a form the AI agent shows them, which lists the sender, recipients, subject and attachments. Without that form, " +
			"or with nobody present to answer it (as in background or scheduled runs), nothing is sent and the draft stays in " +
			"Drafts. Limited to " + fmt.Sprint(MaxSendRecipients) + " recipients and 10 MB per message.",
		Summary: "Send a draft from your Drafts folder, exactly as saved, then keep a copy in Sent and move the draft to Trash. " +
			"Only for mailboxes where you've turned sending on, and only after you confirm that email in your AI agent, which " +
			"shows who it goes to. Up to " + fmt.Sprint(MaxSendRecipients) + " recipients and 10 MB.",
		Scope: "mail.send", AccountSetting: "send", RequiresConfirmation: true, Destructive: &t, OpenWorld: &t}, h.sendDraft)
	// The profile holds no secret, so mail.read is enough, and a paused
	// mailbox is fine: Apple Mail doesn't go through Jorvik.
	add(s, tools.ToolDef{Name: "apple_mail_profile", Title: "Add a mailbox to Apple Mail",
		Description: "Return the download address of an Apple configuration profile that adds a connected mailbox to Apple Mail " +
			"on a Mac, iPhone or iPad. The profile holds the mailbox's server settings but no password: Mail asks for the " +
			"password when the profile is installed. Downloading it requires the user to be signed in to their Jorvik account.",
		Summary: "A link to download a profile that adds a mailbox to Apple Mail on a Mac, iPhone or iPad. It has the server " +
			"settings but no password: Mail asks for it when you install the profile. The link only works when you're signed " +
			"in to your account.",
		Scope: "mail.read", AccountMayBePaused: true, ReadOnly: true, Idempotent: true, OpenWorld: &f}, appleMailProfile)
	add(s, tools.ToolDef{Name: "add_mailbox", Title: "Connect a mailbox",
		Description: "Start connecting a new IMAP mailbox. Takes only non-secret details (name, address, servers, usernames), " +
			"checks the plan's mailbox limit, and returns a link to the Jorvik MCP settings page's Connect a mailbox form filled in " +
			"with them, where the user enters the password and the connection is tested. Passwords are never accepted here. " +
			"Nothing is saved until the user submits that form.",
		Summary: "Start connecting a mailbox: returns a link to your settings page's Connect a mailbox form, filled in with the " +
			"server details. You type the password there; it never goes through the chat. Refused at your plan's mailbox limit.",
		Scope: "mail.manage", ReadOnly: true, Idempotent: true, OpenWorld: &f}, addMailbox)
	add(s, manage("pause_mailbox", "Pause a mailbox",
		"Pause a connected mailbox: its settings and stored password are kept, but it can't be used until it is "+
			"resumed. A paused mailbox still counts toward the plan's mailbox limit.",
		"Pause a mailbox. Its settings and password are kept, but no tool can use it until it's resumed.", false), pauseMailbox)
	add(s, manage("resume_mailbox", "Resume a mailbox", "Resume a paused mailbox, so it can be used again with its saved settings.",
		"Resume a paused mailbox.", false), resumeMailbox)
	rm := manage("remove_mailbox", "Remove a mailbox",
		"Remove a connected mailbox from Jorvik, deleting its saved settings and password (the email itself "+
			"isn't touched). The user confirms first: in a form shown by the AI agent, where they can also pause the mailbox "+
			"instead, or else on the mailbox's settings page, which is returned as a link. Nothing is deleted without that confirmation.",
		"Remove a mailbox and delete its saved settings and password. Your email isn't touched. You confirm it yourself, "+
			"in your AI agent or on your settings page, and can pause it instead.", true)
	add(s, rm, h.removeMailbox)
	server := s.MCP()
	server.AddReceivingMiddleware(withRequest)
	return server
}

func (h *Handler) withDefaults() *Handler {
	c := Handler{}
	if h != nil {
		c = *h
	}
	if c.Dial == nil {
		opts := imapx.Options{Dialer: imapx.GuardedDialer()}
		c.Dial = func(ctx context.Context, acct imapx.Account) (*imapx.Conn, error) { return imapx.Dial(ctx, acct, opts) }
	}
	if c.SMTP.Dialer == nil {
		c.SMTP = smtpx.Options{Dialer: smtpx.GuardedDialer()}
	}
	if c.MaxBody <= 0 {
		c.MaxBody = imapx.DefaultMaxBody
	}
	if c.SendsPerHour <= 0 {
		c.SendsPerHour = DefaultSendsPerHour
	}
	if c.SendsPerMailboxPerDay <= 0 {
		c.SendsPerMailboxPerDay = DefaultSendsPerMailboxPerDay
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	return &c
}

// add adds a tool whose errors are worded for the AI agent (describe).
func add[In, Out any](s *tools.Server, def tools.ToolDef, h func(context.Context, *tools.Call, In) (Out, error)) {
	tools.AddTool(s, def, func(ctx context.Context, call *tools.Call, in In) (Out, error) {
		out, err := h(ctx, call, in)
		return out, describe(err)
	})
}

// msgUnknown refuses an account the person doesn't have: the manifest's
// unknown_account refusal, also given for an empty account (the pipeline
// would otherwise pick the only mailbox).
const msgUnknown = "no connected mailbox matches that account; call list_accounts to see the available ones"

func named(account string) error {
	if account == "" {
		return tools.NewError(tools.OutcomeUnknownAccount, msgUnknown)
	}
	return nil
}

// connect opens the call's mailbox: its credential, then an IMAP login,
// reported on the settings page (a rejected password holds it back).
func (h *Handler) connect(ctx context.Context, call *tools.Call) (*imapx.Conn, tools.Credential, error) {
	var cred tools.Credential
	m := mailboxOf(call.Account())
	conn, err := tools.UseCredential(ctx, call, func(c tools.Credential) (*imapx.Conn, error) {
		cred = c
		conn, err := h.Dial(ctx, imapx.Account{Host: m.IMAPHost, Port: m.IMAPPort, Security: imapx.Security(m.IMAPSecurity),
			Username: m.Username, Password: c.Field("password")})
		if errors.Is(err, imapx.ErrAuthFailed) {
			err = tools.Upstream(tools.ErrUpstreamAuth, msgAuthFailed, err)
		}
		return conn, err
	})
	if err != nil {
		return nil, cred, err
	}
	conn.SetMailbox(m.ID)
	return conn, cred, nil
}

// withMailbox runs fn on a connection to the call's mailbox.
func withMailbox[Out any](ctx context.Context, h *Handler, call *tools.Call, account string, fn func(*imapx.Conn) (Out, error)) (Out, error) {
	var zero Out
	if err := named(account); err != nil {
		return zero, err
	}
	conn, _, err := h.connect(ctx, call)
	if err != nil {
		return zero, err
	}
	defer func() { _ = conn.Close() }()
	return fn(conn)
}

// --- the MCP request, for the two tools that answer with their own input
// requests (add_mailbox, remove_mailbox). mcpkit's Go API asks only through
// tools.Confirm, whose stored, re-asking confirmation would change
// remove_mailbox's behaviour; so they keep their own.

type requestKey struct{}

// reply is the call's own result, set by a handler that asks for input.
type reply struct {
	req *mcp.CallToolRequest
	res *mcp.CallToolResult
}

// withRequest gives tools/call handlers the request, and returns the result
// a handler set in place of the one the SDK built from its output.
func withRequest(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
		r, ok := req.(*mcp.CallToolRequest)
		if !ok {
			return next(ctx, method, req)
		}
		rp := &reply{req: r}
		res, err := next(context.WithValue(ctx, requestKey{}, rp), method, req)
		if err == nil && rp.res != nil {
			if out, ok := res.(*mcp.CallToolResult); ok && !out.IsError {
				return rp.res, nil
			}
		}
		return res, err
	}
}

func replyOf(ctx context.Context) *reply {
	if r, ok := ctx.Value(requestKey{}).(*reply); ok {
		return r
	}
	return &reply{}
}

// elicitation reports which kinds of elicitation the AI agent declared on
// this request: in stateless mode, from protocol 2026-07-28 the client sends
// its capabilities with every request. Older protocols never count. An
// empty elicitation capability means form only.
func (r *reply) elicitation() (form, link bool) {
	if r.req == nil || r.req.Params == nil || r.req.ProtocolVersion() < "2026-07-28" {
		return false, false
	}
	caps := r.req.ClientCapabilities()
	if caps == nil || caps.Elicitation == nil {
		return false, false
	}
	e := caps.Elicitation
	return e.Form != nil || e.URL == nil, e.URL != nil
}

// answer is the AI agent's answer to input request id, if this call is a
// retry carrying one.
func (r *reply) answer(id string) (*mcp.ElicitResult, bool) {
	if r.req == nil || r.req.Params == nil || r.req.Params.InputResponses == nil {
		return nil, false
	}
	a, ok := r.req.Params.InputResponses[id].(*mcp.ElicitResult)
	return a, ok && a != nil
}
