package imapmcp

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Jorvik-Labs/jorvik-mcpkit/tools"
)

// Managing mailboxes: account-level, under the mail.manage scope
// alone (mailbox switches don't apply). Two rules shape these tools:
//
//   - Passwords never pass through the chat. add_mailbox only hands out a
//     link to the settings page's Connect a mailbox form, filled in with
//     non-secret details; the person types the password there.
//   - The person, not the AI agent, confirms a removal. remove_mailbox
//     deletes only after the AI agent shows the person a confirmation form
//     (an input request, SEP-2322) and they choose Remove. Without form
//     elicitation it deletes nothing and links to the settings page, where
//     the person confirms by typing the mailbox's name. Input responses
//     travel outside the tool arguments, which are all the model controls.

// --- add_mailbox ---

type addMailboxIn struct {
	Name         string `json:"name" jsonschema:"short name for the mailbox, e.g. work: 1-32 lowercase letters, digits, '.', '_' or '-'"`
	Email        string `json:"email,omitempty" jsonschema:"the mailbox's email address"`
	DisplayName  string `json:"displayName,omitempty" jsonschema:"the sender name shown to recipients, e.g. Jo Bloggs: one line of at most 100 characters"`
	IMAPHost     string `json:"imapHost,omitempty" jsonschema:"incoming (IMAP) server name, e.g. imap.example.com"`
	IMAPPort     int    `json:"imapPort,omitempty" jsonschema:"993 (TLS, the default) or 143 (STARTTLS)"`
	Username     string `json:"username,omitempty" jsonschema:"username for signing in to the mail server, usually the email address"`
	SMTPHost     string `json:"smtpHost,omitempty" jsonschema:"outgoing (SMTP) server name, only when it differs from the incoming server"`
	SMTPPort     int    `json:"smtpPort,omitempty" jsonschema:"outgoing port: 465 (TLS) or 587 (STARTTLS); automatic when omitted"`
	SMTPUsername string `json:"smtpUsername,omitempty" jsonschema:"outgoing username, only when it differs from the incoming one"`
}

type addMailboxOut struct {
	Status  string `json:"status" jsonschema:"link: the user needs to open url; opened: the AI agent opened url for the user; connected: a mailbox with this name is now connected; cancelled: the user chose not to open the page"`
	URL     string `json:"url" jsonschema:"the Connect a mailbox page, filled in with the details given; the password is entered there"`
	Message string `json:"message"`
}

func addMailbox(ctx context.Context, call *tools.Call, in addMailboxIn) (addMailboxOut, error) {
	var out addMailboxOut
	if in.Name == "" {
		return out, badInput("name is required")
	}
	d, err := Details{Alias: in.Name, Email: in.Email, DisplayName: in.DisplayName, Host: in.IMAPHost, Port: in.IMAPPort,
		Username: in.Username, SMTPHost: in.SMTPHost, SMTPPort: in.SMTPPort, SMTPUsername: in.SMTPUsername}.Normalize()
	if err != nil {
		return out, badInput("%s", err.Error())
	}
	if out.URL, err = call.AccountPageLink(ctx, tools.Link{Action: tools.LinkAddAccount, Prefill: d.Prefill()}); err != nil {
		return out, err
	}
	all, err := call.Accounts(ctx)
	if err != nil {
		return out, err
	}
	taken := false
	for _, a := range all {
		taken = taken || a.Label() == d.Alias
	}

	// A retry after the page was opened: say whether it was connected.
	r := replyOf(ctx)
	if a, ok := r.answer("connect"); ok {
		switch {
		case a.Action != "accept":
			out.Status, out.Message = "cancelled", "The page wasn't opened, and no mailbox was added."
		case taken:
			out.Status, out.Message = "connected", fmt.Sprintf("Mailbox '%s' is connected: it was saved on the settings page "+
				"after its password was entered there and the connection test passed.", d.Alias)
		default:
			out.Status, out.Message = "opened", "The Connect a mailbox page was opened. The mailbox is added once the user enters its password there and the connection test passes."
		}
		return out, nil
	}
	if taken {
		return out, badInput("a mailbox called '%s' is already connected; choose another name", d.Alias)
	}
	u, err := call.Usage(ctx)
	if err != nil {
		return out, err
	}
	// Paused mailboxes count: only removing one frees a place.
	if limit, ok := u.AccountLimits["mailbox"]; ok && len(all) >= limit {
		return out, tools.NewError(tools.OutcomeAccountLimit, fmt.Sprintf("the user's %s plan includes %s and %d are connected, so no more can be added. "+
			"Paused mailboxes still count toward the limit; removing a mailbox frees a place.",
			strings.ToUpper(u.Plan[:min(1, len(u.Plan))])+u.Plan[min(1, len(u.Plan)):], plural(limit, "mailbox", "mailboxes"), len(all)))
	}
	if _, canOpen := r.elicitation(); canOpen {
		r.res = &mcp.CallToolResult{InputRequests: mcp.InputRequestMap{"connect": &mcp.ElicitParams{
			Mode: "url", Message: "Open this page to enter the password and connect the mailbox.", URL: out.URL, ElicitationID: randomID(),
		}}}
		return out, nil
	}
	out.Status = "link"
	out.Message = "Open this link to enter the password and connect the mailbox. The connection is tested before it's saved."
	return out, nil
}

func randomID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// --- pause_mailbox, resume_mailbox ---

type manageOut struct {
	ID      string `json:"id"`
	Alias   string `json:"alias"`
	Paused  bool   `json:"paused"`
	Message string `json:"message"`
}

func pauseMailbox(ctx context.Context, call *tools.Call, in accountIn) (manageOut, error) {
	if err := named(in.Account); err != nil {
		return manageOut{}, err
	}
	a, err := call.PauseAccount(ctx)
	if err != nil {
		return manageOut{}, err
	}
	return manageOut{ID: a.ID(), Alias: a.Label(), Paused: true,
		Message: fmt.Sprintf("Mailbox '%s' is paused. Its settings and password are kept.", a.Label())}, nil
}

func resumeMailbox(ctx context.Context, call *tools.Call, in accountIn) (manageOut, error) {
	if err := named(in.Account); err != nil {
		return manageOut{}, err
	}
	a, err := call.ResumeAccount(ctx)
	if err != nil {
		return manageOut{}, err
	}
	return manageOut{ID: a.ID(), Alias: a.Label(), Message: fmt.Sprintf("Mailbox '%s' is active again.", a.Label())}, nil
}

// --- remove_mailbox ---

type removeOut struct {
	Status  string `json:"status" jsonschema:"removed, paused (the user chose to pause instead), cancelled (nothing changed), or confirm_on_page (nothing changed; the user can remove it at url)"`
	ID      string `json:"id"`
	Alias   string `json:"alias"`
	URL     string `json:"url,omitempty" jsonschema:"the mailbox's page in Jorvik MCP settings, where it can be removed or paused"`
	Message string `json:"message"`
}

// removeState is carried through the AI agent between the question and its
// answer. It names the mailbox asked about, so an answer isn't applied to
// another one by mistake. It isn't signed: a dishonest AI agent could make
// one up, as it could make up the yes. What it can't do is reach a mailbox
// that isn't the caller's, which the pipeline checks.
type removeState struct {
	Mailbox string `json:"m"`
	Asked   int64  `json:"t"` // unix seconds
}

func (st removeState) encode() string {
	b, _ := json.Marshal(st)
	return base64.RawURLEncoding.EncodeToString(b)
}

func decodeRemoveState(v string) (removeState, bool) {
	var st removeState
	b, err := base64.RawURLEncoding.DecodeString(v)
	if err != nil || json.Unmarshal(b, &st) != nil || st.Mailbox == "" {
		return removeState{}, false
	}
	return st, true
}

// removeStateTTL bounds how long a removal question can be answered.
const removeStateTTL = 15 * time.Minute

func (h *Handler) removeMailbox(ctx context.Context, call *tools.Call, in accountIn) (removeOut, error) {
	if err := named(in.Account); err != nil {
		return removeOut{}, err
	}
	a := call.Account()
	out := removeOut{ID: a.ID(), Alias: a.Label()}
	r := replyOf(ctx)
	if answer, ok := r.answer("confirm"); ok {
		// The answer must be to a question about this very mailbox, asked
		// recently going by the state. The pipeline resolved it for the caller, so it is theirs.
		st, valid := decodeRemoveState(r.req.Params.RequestState)
		if !valid || st.Mailbox != a.ID() || h.Now().Sub(time.Unix(st.Asked, 0)) > removeStateTTL {
			return removeOut{}, badInput("the confirmation didn't match this request or has expired, so nothing was removed. Try again")
		}
		choice, _ := answer.Content["choice"].(string)
		switch {
		case answer.Action == "accept" && choice == "remove":
			if h.Remove == nil {
				return removeOut{}, errors.New("imapmcp: removing mailboxes isn't wired")
			}
			if err := h.Remove(ctx, call.UserID(), a.ID()); err != nil {
				return removeOut{}, err
			}
			h.Logger.InfoContext(ctx, "mailbox removed", "user", call.UserID(), "mailbox", a.ID())
			out.Status = "removed"
			out.Message = fmt.Sprintf("Mailbox '%s' was removed, with its saved settings and password. The email itself wasn't touched.", a.Label())
		case answer.Action == "accept" && choice == "pause":
			if _, err := call.PauseAccount(ctx); err != nil {
				return removeOut{}, err
			}
			out.Status = "paused"
			out.Message = fmt.Sprintf("Mailbox '%s' was paused instead. Its settings and password are kept.", a.Label())
		default:
			out.Status, out.Message = "cancelled", "Nothing was changed."
		}
		if out.Status != "removed" {
			out.URL, _ = call.AccountPageLink(ctx, tools.Link{Action: tools.LinkRemoveAccount})
		}
		return out, nil
	}

	var err error
	if out.URL, err = call.AccountPageLink(ctx, tools.Link{Action: tools.LinkRemoveAccount}); err != nil {
		return removeOut{}, err
	}
	if form, _ := r.elicitation(); form {
		who := "'" + a.Label() + "'"
		if e := a.Attr("email"); e != "" {
			who += " (" + e + ")"
		}
		r.res = &mcp.CallToolResult{
			InputRequests: mcp.InputRequestMap{"confirm": &mcp.ElicitParams{
				Mode:            "form",
				Message:         fmt.Sprintf("Remove mailbox %s? This deletes its saved settings and password. Pausing keeps them.", who),
				RequestedSchema: confirmSchema,
			}},
			RequestState: removeState{Mailbox: a.ID(), Asked: h.Now().Unix()}.encode(),
		}
		return removeOut{}, nil
	}
	out.Status = "confirm_on_page"
	out.Message = fmt.Sprintf("Nothing was removed. The user can remove mailbox '%s' on its settings page by typing its name to confirm, "+
		"or pause it there instead, which keeps its settings and password.", a.Label())
	return out, nil
}

// confirmSchema is the removal confirmation form: one required choice.
var confirmSchema = map[string]any{
	"type": "object",
	"properties": map[string]any{
		"choice": map[string]any{
			"type":  "string",
			"title": "What should happen to this mailbox?",
			"oneOf": []any{
				map[string]any{"const": "pause", "title": "Pause instead"},
				map[string]any{"const": "remove", "title": "Remove"},
				map[string]any{"const": "cancel", "title": "Cancel"},
			},
		},
	},
	"required": []any{"choice"},
}

// --- apple_mail_profile ---

type appleMailProfileOut struct {
	ID      string `json:"id"`
	Alias   string `json:"alias"`
	URL     string `json:"url" jsonschema:"the profile's download address in Jorvik MCP settings; it opens for the signed-in owner of the mailbox"`
	Message string `json:"message"`
}

func appleMailProfile(ctx context.Context, call *tools.Call, in accountIn) (appleMailProfileOut, error) {
	if err := named(in.Account); err != nil {
		return appleMailProfileOut{}, err
	}
	a := call.Account()
	u, err := call.AccountPageLink(ctx, tools.Link{Action: tools.LinkNamed, Name: "apple_mail_profile"})
	if err != nil {
		return appleMailProfileOut{}, err
	}
	return appleMailProfileOut{ID: a.ID(), Alias: a.Label(), URL: u,
		Message: "Opening this address while signed in to the Jorvik account downloads a profile that adds mailbox '" + a.Label() +
			"' to Apple Mail. Installing it: on a Mac, System Settings → General → Device Management; on iPhone or iPad, " +
			"Settings → Profile Downloaded. Mail then asks for the mailbox's password once."}, nil
}
