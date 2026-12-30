package imapmcp

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Jorvik-Labs/jorvik-mcpkit/access"
	"github.com/Jorvik-Labs/jorvik-mcpkit/fake"
	"github.com/Jorvik-Labs/jorvik-mcpkit/tools"

	"github.com/Jorvik-Labs/imap-mcp/imapx"
	"github.com/Jorvik-Labs/imap-mcp/imapx/imaptest"
	"github.com/Jorvik-Labs/imap-mcp/smtpx"
)

// Every refusal text the IMAP tools return, word for word, so a
// change can't alter what the person or the AI agent reads without a test
// noticing. Refusals that need a mail server or the platform to fail are
// pinned at describe, which every tool error passes through. The plan's daily and monthly quota refusals need the
// platform's meter: they are pinned end to end there.
func TestRefusalTexts(t *testing.T) {
	type env2 = env
	refs := func(r ...map[string]any) map[string]any {
		return map[string]any{"account": "work", "messages": r}
	}
	permDenied := func(scope, allows string) string {
		return `Not allowed: this connection to Jorvik IMAP doesn't have the "` + scope + `" permission, which allows ` + allows + `. ` +
			`To add it, disconnect Jorvik IMAP in your AI agent's connector settings, connect it again and tick "` + scope + `" on the Jorvik permissions screen. ` +
			`If the AI agent still can't use it, start a new conversation: some AI agents keep a conversation's tools from when it began.`
	}
	switchOff := func(setting string) string {
		return `Not allowed: mailbox "work" has ` + setting + ` turned off. ` +
			`You can turn it on for this mailbox on your Jorvik MCP settings page: https://mcp.jorvik.ai/settings/imap. The change applies straight away, with no need to reconnect.`
	}
	const unknown = "no connected mailbox matches that account; call list_accounts to see the available ones"
	const ambiguous = "more than one connected mailbox matches that account; give the mailbox's alias or id, as listed by list_accounts"
	const paused = "Mailbox 'work' is paused. Resume it to use it."
	const sendNote = "Send this email from 'work' (alice@example.test)?"

	type tc struct {
		name string
		opts *options
		got  func(t *testing.T, se *env2) string
		want string
	}
	e2e := func(name, token string, params func(se *env2) *mcp.CallToolParams, want string) tc {
		return tc{name: name, want: want, got: func(t *testing.T, se *env2) string { return told(t, se.session(token), params(se)) }}
	}
	simple := func(name, token, toolName string, args func(se *env2) map[string]any, want string) tc {
		return e2e(name, token, func(se *env2) *mcp.CallToolParams { return tool(toolName, args(se)) }, want)
	}
	acct := func(a string) func(*env2) map[string]any {
		return func(*env2) map[string]any { return map[string]any{"account": a} }
	}
	args := func(m map[string]any) func(*env2) map[string]any { return func(*env2) map[string]any { return m } }
	sendWork := func(raw string) func(se *env2) map[string]any {
		return func(se *env2) map[string]any { return map[string]any{"account": "work", "draft": se.draft(raw)} }
	}
	// formSend asks through a client that shows forms and answers yes.
	formSend := func(name string, opts *options, setup func(se *env2), raw, want string) tc {
		return tc{name: name, opts: opts, want: want, got: func(t *testing.T, se *env2) string {
			if setup != nil {
				setup(se)
			}
			return told(t, se.client("alice-send", se.confirming()), tool("send_draft", sendWork(raw)(se)))
		}}
	}
	described := func(name string, err error, want string) tc {
		return tc{name: name, want: want, got: func(*testing.T, *env2) string {
			var te *tools.Error
			if errors.As(describe(err), &te) {
				return te.Message
			}
			return describe(err).Error()
		}}
	}
	addMailbox := func(extra map[string]any) func(*env2) map[string]any {
		m := map[string]any{"name": "home"}
		for k, v := range extra {
			m[k] = v
		}
		return args(m)
	}
	limited := func(h func(*Handler)) *options { return &options{handler: h} }

	cases := []tc{
		// Permissions: the token layer (the connection lacks the scope).
		simple("token layer: read", "alice-noread", "list_accounts", args(nil), permDenied("mail.read", "reading and searching email")),
		simple("token layer: organise", "alice-read", "mark_messages", func(se *env2) map[string]any {
			return map[string]any{"account": "work", "messages": []any{se.ref("lunch")}, "read": true}
		}, permDenied("mail.organize", "marking, moving and archiving email")),
		simple("token layer: draft", "alice-read", "create_draft", args(map[string]any{"account": "work", "body": "x"}), permDenied("mail.draft", "saving drafts")),
		simple("token layer: send", "alice-all", "send_draft", sendWork(draftMsg), permDenied("mail.send", "sending drafts after you confirm each one")),
		simple("token layer: manage", "alice-all", "pause_mailbox", acct("work"), permDenied("mail.manage", "managing mailboxes (adding, pausing, resuming and removing them)")),
		// Permissions: the mailbox layer (the mailbox's switch is off).
		{name: "mailbox layer: reading", want: switchOff("reading"), got: func(t *testing.T, se *env2) string {
			se.setting("read", false)
			return told(t, se.session("alice-all"), tool("list_folders", map[string]any{"account": "work"}))
		}},
		{name: "mailbox layer: organising", want: switchOff("organising"), got: func(t *testing.T, se *env2) string {
			se.setting("organize", false)
			return told(t, se.session("alice-all"), tool("archive_messages", refs(se.ref("lunch"))))
		}},
		{name: "mailbox layer: drafts", want: switchOff("drafts"), got: func(t *testing.T, se *env2) string {
			se.setting("draft", false)
			return told(t, se.session("alice-all"), tool("create_draft", map[string]any{"account": "work", "body": "x"}))
		}},
		{name: "mailbox layer: sending (sending off)", want: switchOff("sending"), got: func(t *testing.T, se *env2) string {
			se.allowSend(false)
			return told(t, se.client("alice-send", se.confirming()), tool("send_draft", sendWork(draftMsg)(se)))
		}},

		// Which mailbox.
		simple("unknown alias", "alice-all", "list_folders", acct("nope"), unknown),
		simple("no account given", "alice-all", "list_folders", acct(""), unknown),
		simple("unknown id", "alice-all", "list_folders", acct("mb_0123456789abcdef0123456789abcdef"), unknown),
		// More than one mailbox could be meant: none given with two
		// connected, or an address two mailboxes have (connected before
		// one address could only be connected once).
		{name: "no account given, two mailboxes", want: ambiguous, got: func(t *testing.T, se *env2) string {
			se.addMailbox("alice", "home")
			return told(t, se.session("alice-all"), tool("list_folders", map[string]any{"account": ""}))
		}},
		{name: "address of two mailboxes", want: ambiguous, got: func(t *testing.T, se *env2) string {
			se.addAccount("alice", "mb_0000000000000002", "home", "alice@example.test", false)
			return told(t, se.session("alice-all"), tool("list_folders", map[string]any{"account": "Alice@example.test"}))
		}},
		simple("another user's mailbox", "mallory", "list_folders", acct(workID), unknown),
		simple("unknown mailbox: send", "alice-send", "send_draft", func(se *env2) map[string]any {
			return map[string]any{"account": "nope", "draft": se.draft(draftMsg)}
		}, unknown),
		simple("unknown mailbox: manage", "alice-manage", "remove_mailbox", acct("nope"), unknown),
		simple("unknown mailbox: Apple Mail profile", "alice-all", "apple_mail_profile", acct("nope"), unknown),
		{name: "paused mailbox", want: paused, got: func(t *testing.T, se *env2) string {
			_ = se.rt.Accounts.Pause("alice", workID)
			return told(t, se.session("alice-all"), tool("list_folders", map[string]any{"account": "work"}))
		}},
		{name: "paused mailbox: send", want: paused, got: func(t *testing.T, se *env2) string {
			_ = se.rt.Accounts.Pause("alice", workID)
			return told(t, se.client("alice-send", se.confirming()), tool("send_draft", sendWork(draftMsg)(se)))
		}},
		{name: "password rejected recently (backoff)", want: "the mail server rejected this mailbox's password a few minutes ago; to avoid locking the account, " +
			"calls are paused. The user needs to update the mailbox's credentials, or try again later",
			got: func(t *testing.T, se *env2) string {
				_ = se.rt.Accounts.ReportCheck("alice", workID, tools.ClassCredentialRejected)
				return told(t, se.session("alice-all"), tool("list_folders", map[string]any{"account": "work"}))
			}},

		// Sending.
		e2e("sending: no confirmation form", "alice-send", func(se *env2) *mcp.CallToolParams { return tool("send_draft", sendWork(draftMsg)(se)) }, notSent),
		{name: "sending: asked", want: sendNote, got: func(t *testing.T, se *env2) string {
			return told(t, se.manual("alice-send"), tool("send_draft", sendWork(draftMsg)(se)))
		}},
		{name: "sending: declined", want: notSent, got: func(t *testing.T, se *env2) string {
			s, d := se.manual("alice-send"), se.draft(draftMsg)
			return told(t, s, answered(d, se.asked(s, d), &mcp.ElicitResult{Action: "decline"}))
		}},
		{name: "sending: declined, then answered Send", want: notSent, got: func(t *testing.T, se *env2) string {
			s, d := se.manual("alice-send"), se.draft(draftMsg)
			state := se.asked(s, d)
			told(t, s, answered(d, state, &mcp.ElicitResult{Action: "decline"}))
			return told(t, s, answered(d, state, sendAnswer()))
		}},
		{name: "sending: draft changed", want: "The draft changed after you were asked, so here it is again. " + sendNote, got: func(t *testing.T, se *env2) string {
			s, d := se.manual("alice-send"), se.draft(draftMsg)
			state := se.asked(s, d)
			se.changeDraft(strings.Replace(draftMsg, "attached", "enclosed", 1))
			return told(t, s, answered(d, state, sendAnswer()))
		}},
		{name: "sending: confirmation expired", want: "The earlier question expired. " + sendNote, got: func(t *testing.T, se *env2) string {
			s, d := se.manual("alice-send"), se.draft(draftMsg)
			state := se.asked(s, d)
			se.clock.Set(time.Now().Add(sendConfirmTTL + time.Minute))
			return told(t, s, answered(d, state, sendAnswer()))
		}},
		{name: "sending: confirmation reused", want: "nothing was sent: this confirmation was already used to send the draft. Check the Sent folder.",
			got: func(t *testing.T, se *env2) string {
				if err := se.srv.User.Delete("Trash"); err != nil { // the draft stays, so the replay reaches the used question
					t.Fatal(err)
				}
				s, d := se.manual("alice-send"), se.draft(draftMsg)
				state := se.asked(s, d)
				told(t, s, answered(d, state, sendAnswer()))
				return told(t, s, answered(d, state, sendAnswer()))
			}},
		// Unreachable on the platform (confirmations are read under the
		// caller's account); describe pins the guard's text.
		described("sending: confirmed by another account", tools.ErrConfirmedByOther, "this send was confirmed by another account; nothing was sent"),
		{name: "sending: not a draft", want: "only a message in the Drafts folder (Drafts) can be sent; nothing was sent", got: func(t *testing.T, se *env2) string {
			return told(t, se.client("alice-send", se.confirming()), tool("send_draft", map[string]any{"account": "work", "draft": se.ref("lunch")}))
		}},
		formSend("sending: too many recipients", nil, nil, "From: alice@example.test\r\nTo: "+manyRecipients()+"\r\n\r\nx",
			fmt.Sprintf("the draft has %d recipients; the limit is %d per message. Nothing was sent", MaxSendRecipients+1, MaxSendRecipients)),
		formSend("sending: no recipients", nil, nil, "From: alice@example.test\r\nSubject: x\r\n\r\nx", "the draft can't be sent: it has no recipients; nothing was sent"),
		formSend("sending: someone else's From", nil, nil, "From: ceo@example.com\r\nTo: bob@example.com\r\n\r\nx", "the draft can't be sent: its From address isn't this mailbox's address; nothing was sent"),
		formSend("sending: two To headers", nil, nil, "From: alice@example.test\r\nTo: bob@example.com\r\nTo: eve@example.com\r\n\r\nx", "the draft can't be sent: it has more than one To header; nothing was sent"),
		formSend("sending: invalid address", nil, nil, "From: alice@example.test\r\nTo: bob@localhost\r\n\r\nx", "the draft can't be sent: its To header has an invalid address; nothing was sent"),

		// Limits.
		{name: "calls per minute",
			want: "too many tool calls for this user in the last minute; wait a minute and try again. " +
				"Batch work into fewer calls where you can (mark, move, archive and delete take up to 100 messages each)",
			got: func(t *testing.T, se *env2) string {
				se.rt.SlowDown = &fake.SlowDown{} // the platform's per-person limit
				return told(t, se.session("alice-all"), tool("list_accounts", nil))
			}},
		formSend("sends per hour", limited(func(h *Handler) { h.SendsPerHour = 1 }), func(se *env2) {
			told(se.t, se.client("alice-send", se.confirming()), tool("send_draft", sendWork(draftMsg)(se)))
		}, draftMsg, "nothing was sent: the user has reached the sending limit of 1 messages an hour. Try again later."),
		formSend("sends per mailbox per day", limited(func(h *Handler) { h.SendsPerMailboxPerDay = 1 }), func(se *env2) {
			told(se.t, se.client("alice-send", se.confirming()), tool("send_draft", sendWork(draftMsg)(se)))
		}, draftMsg, "nothing was sent: this mailbox has reached its sending limit of 1 messages a day (UTC). Try again tomorrow."),
		{name: "mailboxes on the plan", want: "the user's Free plan includes 3 mailboxes and 3 are connected, so no more can be added. " +
			"Paused mailboxes still count toward the limit; removing a mailbox frees a place.",
			got: func(t *testing.T, se *env2) string {
				se.addMailbox("alice", "two")
				se.addMailbox("alice", "three")
				return told(t, se.session("alice-manage"), tool("add_mailbox", map[string]any{"name": "four"}))
			}},

		// Bad input.
		simple("search: bad date", "alice-all", "search_messages", args(map[string]any{"account": "work", "since": "yesterday"}), "since must be a date like 2025-12-31"),
		simple("search: dates out of order", "alice-all", "search_messages", args(map[string]any{"account": "work", "since": "2025-02-01", "before": "2025-01-01"}),
			"since (2025-02-01) must be earlier than before (2025-01-01)"),
		simple("search: limit", "alice-all", "search_messages", args(map[string]any{"account": "work", "limit": 101}), "limit must be between 1 and 100"),
		simple("search: multi-line text", "alice-all", "search_messages", args(map[string]any{"account": "work", "subject": "a\r\nb"}), "subject must be one line of at most 500 bytes"),
		simple("search: no such folder", "alice-all", "search_messages", args(map[string]any{"account": "work", "folder": "Nope"}), `folder not found: "Nope"`),
		simple("search: bad cursor", "alice-all", "search_messages", args(map[string]any{"account": "work", "cursor": "nonsense"}),
			"the page cursor does not belong to this folder or has expired; search again without a cursor"),
		simple("get_message: body limit", "alice-all", "get_message", func(se *env2) map[string]any {
			return map[string]any{"account": "work", "message": se.ref("lunch"), "maxBodyBytes": 1 << 30}
		}, "maxBodyBytes must be between 1 and 262144"),
		simple("get_message: ref missing fields (schema)", "alice-all", "get_message", args(map[string]any{"account": "work", "message": map[string]any{"folder": "INBOX"}}),
			`validating "arguments": validating root: validating /properties/message: required: missing properties: ["uidValidity" "uid"]`),
		simple("get_message: incomplete ref", "alice-all", "get_message", args(map[string]any{"account": "work", "message": map[string]any{"folder": "INBOX", "uidValidity": 1, "uid": 0}}),
			"each message ref needs folder, uidValidity and uid, as returned by search_messages"),
		simple("get_message: not found", "alice-all", "get_message", func(se *env2) map[string]any {
			return map[string]any{"account": "work", "message": map[string]any{"folder": "INBOX", "uidValidity": se.uv, "uid": 99}}
		}, "message not found (it may have been moved or deleted)"),
		simple("get_message: stale ref", "alice-all", "get_message", func(se *env2) map[string]any {
			return map[string]any{"account": "work", "message": map[string]any{"folder": "INBOX", "uidValidity": se.uv + 1, "uid": 1}}
		}, strings.TrimPrefix(imapx.ErrStaleRef.Error(), "imapx: ")),
		simple("get_message: ref from another mailbox", "alice-all", "get_message", func(se *env2) map[string]any {
			return map[string]any{"account": "work", "message": map[string]any{"folder": "INBOX", "uidValidity": se.uv, "uid": 1, "mailbox": "mb_other"}}
		}, strings.TrimPrefix(imapx.ErrOtherMailbox.Error(), "imapx: ")+" (it is from mailbox mb_other)"),
		simple("mark: no messages", "alice-all", "mark_messages", args(map[string]any{"account": "work", "messages": []any{}, "read": true}), "give between 1 and 100 messages"),
		simple("mark: nothing to change", "alice-all", "mark_messages", func(se *env2) map[string]any {
			return map[string]any{"account": "work", "messages": []any{se.ref("lunch")}}
		}, "set read and/or flagged"),
		simple("mark: messages gone", "alice-all", "mark_messages", func(se *env2) map[string]any {
			return map[string]any{"account": "work", "messages": []any{map[string]any{"folder": "INBOX", "uidValidity": se.uv, "uid": 99}}, "read": true}
		}, strings.TrimPrefix(imapx.ErrMessagesGone.Error(), "imapx: ")),
		simple("move: destination missing (schema)", "alice-all", "move_messages", func(se *env2) map[string]any { return refs(se.ref("lunch")) },
			`validating "arguments": validating root: required: missing properties: ["destination"]`),
		simple("move: no destination", "alice-all", "move_messages", func(se *env2) map[string]any {
			m := refs(se.ref("lunch"))
			m["destination"] = ""
			return m
		}, "destination is required"),
		simple("draft: subject too long", "alice-all", "create_draft", args(map[string]any{"account": "work", "subject": strings.Repeat("x", 1000), "body": "x"}),
			fmt.Sprintf("invalid request: subject must be one line of at most %d bytes", imapx.MaxDraftSubject)),
		simple("add_mailbox: no name", "alice-manage", "add_mailbox", args(map[string]any{"name": ""}), "name is required"),
		simple("add_mailbox: bad name", "alice-manage", "add_mailbox", addMailbox(map[string]any{"name": "Not OK"}), "name must be 1-32 characters: lowercase letters, digits, '.', '_' or '-', e.g. work"),
		simple("add_mailbox: bad email", "alice-manage", "add_mailbox", addMailbox(map[string]any{"email": "nope"}), "email must be a plain email address, e.g. you@example.com"),
		simple("add_mailbox: bad display name", "alice-manage", "add_mailbox", addMailbox(map[string]any{"displayName": "a\nb"}), "displayName must be one line of at most 100 characters, e.g. Jo Bloggs"),
		simple("add_mailbox: bad host", "alice-manage", "add_mailbox", addMailbox(map[string]any{"imapHost": "https://x"}), "server names must be host names like imap.example.com, without a scheme, port or path"),
		simple("add_mailbox: bad port", "alice-manage", "add_mailbox", addMailbox(map[string]any{"imapPort": 25}), "imapPort must be 993 (TLS) or 143 (STARTTLS)"),
		simple("add_mailbox: bad SMTP port", "alice-manage", "add_mailbox", addMailbox(map[string]any{"smtpPort": 25}), "smtpPort must be 465 (TLS) or 587 (STARTTLS)"),
		simple("add_mailbox: bad username", "alice-manage", "add_mailbox", addMailbox(map[string]any{"username": "a\nb"}), "usernames must be one line of at most 255 characters"),
		simple("add_mailbox: name taken", "alice-manage", "add_mailbox", args(map[string]any{"name": "work"}), "a mailbox called 'work' is already connected; choose another name"),
		e2e("add_mailbox: page not opened", "alice-manage", func(*env2) *mcp.CallToolParams {
			return &mcp.CallToolParams{Name: "add_mailbox", Arguments: map[string]any{"name": "home"},
				InputResponses: mcp.InputResponseMap{"connect": &mcp.ElicitResult{Action: "decline"}}}
		}, "The page wasn't opened, and no mailbox was added."),

		// Removing a mailbox.
		e2e("remove: no form", "alice-manage", func(*env2) *mcp.CallToolParams { return tool("remove_mailbox", map[string]any{"account": "work"}) },
			"Nothing was removed. The user can remove mailbox 'work' on its settings page by typing its name to confirm, "+
				"or pause it there instead, which keeps its settings and password."),
		e2e("remove: stale or mismatched confirmation", "alice-manage", func(*env2) *mcp.CallToolParams {
			return &mcp.CallToolParams{Name: "remove_mailbox", Arguments: map[string]any{"account": "work"},
				InputResponses: mcp.InputResponseMap{"confirm": &mcp.ElicitResult{Action: "accept", Content: map[string]any{"choice": "remove"}}}}
		}, "the confirmation didn't match this request or has expired, so nothing was removed. Try again"),
		e2e("remove: cancelled", "alice-manage", func(*env2) *mcp.CallToolParams {
			return &mcp.CallToolParams{Name: "remove_mailbox", Arguments: map[string]any{"account": "work"},
				InputResponses: mcp.InputResponseMap{"confirm": &mcp.ElicitResult{Action: "decline"}},
				RequestState:   removeState{Mailbox: workID, Asked: time.Now().Unix()}.encode()}
		}, "Nothing was changed."),

		// Mail servers and our own failures.
		described("outgoing: may have been sent", &smtpx.Error{Stage: "data", Code: 451, Uncertain: true},
			"the outgoing mail server didn't confirm that it accepted the message, so it may or may not have been sent. "+
				"Check the Sent folder or with the recipients before trying again; the draft is still in Drafts."),
		described("outgoing: refused", &smtpx.Error{Stage: "rcpt", Code: 550, Text: "5.1.1 Recipient address rejected"},
			"the outgoing mail server refused the message, so nothing was sent (550: 5.1.1 Recipient address rejected)."),
		described("outgoing: refused without text", &smtpx.Error{Stage: "mail", Code: 554}, "the outgoing mail server refused the message, so nothing was sent (554)."),
		described("outgoing: password rejected", smtpx.ErrAuthFailed, "the outgoing mail server rejected the stored username or password, so nothing was sent. "+
			"The user can update the outgoing settings on the mailbox's settings page."),
		described("outgoing: no TLS", smtpx.ErrInsecure, "the outgoing mail server didn't offer a secure sign-in, so nothing was sent and no password was given to it."),
		described("outgoing: no sign-in", smtpx.ErrNoAuth, "the outgoing mail server didn't offer a secure sign-in, so nothing was sent and no password was given to it."),
		described("outgoing: timeout", smtpx.ErrTimeout, "the outgoing mail server didn't respond in time, so nothing was sent. Try again later."),
		described("outgoing: unreachable", smtpx.ErrConnection, "couldn't connect to the outgoing mail server, so nothing was sent. Check the mailbox's outgoing settings on the settings page."),
		described("outgoing: bad settings", smtpx.ErrInvalidConf, "couldn't connect to the outgoing mail server, so nothing was sent. Check the mailbox's outgoing settings on the settings page."),
		{name: "incoming: password rejected", want: "the mail server rejected the stored username or password. The user needs to update this mailbox's credentials.",
			got: func(t *testing.T, se *env2) string {
				se.rt.Secrets.Put("alice", workID, map[string]string{"password": "wrong-password-123"})
				return told(t, se.session("alice-all"), tool("list_folders", map[string]any{"account": "work"}))
			}},
		described("incoming: no TLS", imapx.ErrInsecure, "the mail server did not offer a secure (TLS) connection, so no login was attempted."),
		described("incoming: unreachable", imapx.ErrConnection, "couldn't connect to the mail server, or the connection dropped. Check the mailbox's server settings, or try again later."),
		described("incoming: timeout", imapx.ErrTimeout, "the mail server did not respond in time. Try again, or narrow the request: for a search, a shorter date range (since/before) or a more specific folder."),
		{name: "call timeout", opts: &options{manifest: "limits: {tool_timeout_seconds: 1}", handler: func(h *Handler) {
			h.Dial = func(ctx context.Context, _ imapx.Account) (*imapx.Conn, error) {
				<-ctx.Done()
				return nil, ctx.Err()
			}
		}}, want: "the mail server did not respond in time. Try again, or narrow the request: for a search, a shorter date range (since/before) or a more specific folder.",
			got: func(t *testing.T, se *env2) string {
				return told(t, se.session("alice-all"), tool("list_folders", map[string]any{"account": "work"}))
			}},
		described("incoming: refused", &imap.Error{Type: imap.StatusResponseTypeNo, Text: "Mailbox is full"}, "the mail server refused the request: Mailbox is full"),
		described("incoming: bad settings", fmt.Errorf("%w: host and username are required", imapx.ErrInvalidConf), "invalid server settings: host and username are required"),
		{name: "password can't be decrypted", want: "the stored credentials for this mailbox could not be decrypted. The user needs to reconnect the mailbox.",
			got: func(t *testing.T, se *env2) string {
				se.rt.Secrets.Corrupt(workID)
				return told(t, se.session("alice-all"), tool("list_folders", map[string]any{"account": "work"}))
			}},
		described("unauthenticated", access.ErrUnauthenticated, "this request is not authenticated."),
		described("anything else", fmt.Errorf("store: get mailbox: boom"), "something went wrong talking to the mail server. Try again later."),
	}
	seen := map[string]bool{}
	for _, c := range cases {
		if seen[c.name] {
			t.Fatalf("duplicate case %q", c.name)
		}
		seen[c.name] = true
		t.Run(c.name, func(t *testing.T) {
			se := newEnv(t, c.opts)
			if got := c.got(t, se); got != c.want {
				t.Errorf("\n got %q\nwant %q\nlogs: %s", got, c.want, se.allLogs())
			}
		})
	}
}

// changeDraft points the mailbox at a second mail server whose Drafts
// folder holds raw under the same UIDVALIDITY and UID as the first draft:
// the same draft, as far as a ref can tell, with other bytes.
func (e *env) changeDraft(raw string) {
	e.t.Helper()
	other := imaptest.Start(e.t, imaptest.Options{Folders: []string{"Archive", "Drafts", "Trash", "Projects"}})
	if other.UIDValidity(e.t, "Drafts") != e.draftUV {
		e.t.Fatal("the second server's Drafts has another UIDVALIDITY")
	}
	if uid := other.Append(e.t, "Drafts", raw, imap.FlagDraft); uid != 1 {
		e.t.Fatalf("draft uid %d", uid)
	}
	e.imap.Store(&imapx.Options{Dialer: other.Dialer, RootCAs: other.Roots})
}

func manyRecipients() string {
	many := make([]string, MaxSendRecipients+1)
	for i := range many {
		many[i] = fmt.Sprintf("r%d@example.com", i)
	}
	return strings.Join(many, ", ")
}
