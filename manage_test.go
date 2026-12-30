package imapmcp

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Jorvik-Labs/jorvik-mcpkit/fake"
	"github.com/Jorvik-Labs/jorvik-mcpkit/tools"
)

// Every management tool needs mail.manage, which existing grants lack.
func TestManageToolsNeedScope(t *testing.T) {
	e := newEnv(t, nil)
	s := e.session("alice-all")
	for tool, args := range map[string]map[string]any{
		"add_mailbox":    {"name": "home"},
		"pause_mailbox":  {"account": "work"},
		"resume_mailbox": {"account": "work"},
		"remove_mailbox": {"account": "work"},
	} {
		msg := call(t, s, tool, args, nil)
		if !strings.Contains(msg, "permission") || !strings.Contains(msg, "mail.manage") || !strings.Contains(msg, "connect it again") {
			t.Errorf("%s: %q", tool, msg)
		}
	}
	if a, _ := e.account("alice", workID); a.Status != fake.AccountActive || len(e.removed) != 0 {
		t.Fatalf("mailbox changed without the scope: %+v", a)
	}
}

// Without elicitation, add_mailbox returns a pre-filled link and nothing
// else; a password is never part of it.
func TestAddMailboxReturnsLink(t *testing.T) {
	e := newEnv(t, nil)
	s := e.session("alice-manage")
	var out addMailboxOut
	args := map[string]any{"name": "Home", "email": "me@example.com", "imapHost": "IMAP.example.com", "imapPort": 143,
		"username": "me@example.com", "smtpPort": 587, "displayName": " Zoë Bloggs "}
	if msg := call(t, s, "add_mailbox", args, &out); msg != "" {
		t.Fatal(msg)
	}
	u, err := url.Parse(out.URL)
	if err != nil || out.Status != "link" || !strings.HasPrefix(out.URL, fake.DefaultAccountPage+"/servers/imap/accounts/new?") {
		t.Fatalf("out = %+v", out)
	}
	q := u.Query()
	if q.Get("alias") != "home" || q.Get("host") != "imap.example.com" || q.Get("port") != "143" || q.Get("smtp_port") != "587" ||
		q.Get("email") != "me@example.com" || q.Get("username") != "me@example.com" || q.Get("display_name") != "Zoë Bloggs" {
		t.Fatalf("prefill = %v", q)
	}
	if n := len(e.rt.Accounts.List("alice")); n != 1 {
		t.Fatalf("add_mailbox saved something: %d mailboxes", n)
	}

	// A password argument is refused or ignored, never passed on.
	res, err := s.CallTool(context.Background(), &mcp.CallToolParams{Name: "add_mailbox",
		Arguments: map[string]any{"name": "home", "password": "hunter2-secret"}})
	if err != nil {
		t.Fatal(err)
	}
	if raw, _ := json.Marshal(res); strings.Contains(string(raw), "hunter2-secret") {
		t.Fatalf("password echoed: %s", raw)
	}
	if strings.Contains(e.allLogs(), "hunter2-secret") {
		t.Fatal("password logged")
	}

	for name, tc := range map[string]struct {
		args map[string]any
		want string
	}{
		"no name":          {map[string]any{"imapHost": "imap.example.com"}, "name"},
		"bad name":         {map[string]any{"name": "my work!"}, "name must be"},
		"bad host":         {map[string]any{"name": "x", "imapHost": "https://imap.example.com"}, "server names"},
		"bad port":         {map[string]any{"name": "x", "imapPort": 995}, "imapPort must be"},
		"bad display name": {map[string]any{"name": "x", "displayName": "Jo\r\nBcc: x@evil.test"}, "displayName must be"},
		"name used":        {map[string]any{"name": "work"}, "already connected"},
	} {
		if msg := call(t, s, "add_mailbox", tc.args, nil); !strings.Contains(msg, tc.want) {
			t.Errorf("%s: %q", name, msg)
		}
	}
}

// At the plan's limit add_mailbox refuses, naming the plan and the limit;
// paused mailboxes count.
func TestAddMailboxAtLimit(t *testing.T) {
	e := newEnv(t, nil)
	e.addMailbox("alice", "two")
	paused := e.addMailbox("alice", "three")
	if err := e.rt.Accounts.Pause("alice", paused); err != nil {
		t.Fatal(err)
	}
	msg := call(t, e.session("alice-manage"), "add_mailbox", map[string]any{"name": "four"}, nil)
	if !strings.Contains(msg, "Free plan includes 3 mailboxes and 3 are connected") || !strings.Contains(msg, "Paused mailboxes still count") ||
		!strings.Contains(msg, "removing a mailbox frees a place") {
		t.Fatalf("limit: %q", msg)
	}
	got := e.rt.Records()
	if len(got) != 1 || got[0].Outcome != tools.OutcomeAccountLimit {
		t.Fatalf("recorded %+v", got)
	}
}

// An AI agent that can open pages gets the link as a URL elicitation; the
// retry reports what happened.
func TestAddMailboxURLElicitation(t *testing.T) {
	e := newEnv(t, nil)
	el := &elicitor{answer: &mcp.ElicitResult{Action: "accept"}}
	s := e.sessionWith("alice-manage", urlClient(el))
	var out addMailboxOut
	if msg := call(t, s, "add_mailbox", map[string]any{"name": "home", "imapHost": "imap.example.com"}, &out); msg != "" {
		t.Fatal(msg)
	}
	if len(el.asked) != 1 {
		t.Fatalf("asked %d times", len(el.asked))
	}
	p := el.asked[0]
	if p.Mode != "url" || p.ElicitationID == "" || !strings.Contains(p.URL, "/accounts/new?") ||
		!strings.Contains(p.URL, "host=imap.example.com") || !strings.Contains(p.Message, "enter the password") {
		t.Fatalf("elicitation = %+v", p)
	}
	if out.Status != "opened" || out.URL != p.URL {
		t.Fatalf("out = %+v", out)
	}

	el.answer = &mcp.ElicitResult{Action: "decline"}
	if call(t, s, "add_mailbox", map[string]any{"name": "home"}, &out); out.Status != "cancelled" {
		t.Fatalf("declined: %+v", out)
	}

	// Once the mailbox exists, a retry says it's connected.
	e.addMailbox("alice", "home")
	res, err := s.CallTool(context.Background(), &mcp.CallToolParams{Name: "add_mailbox", Arguments: map[string]any{"name": "home"},
		InputResponses: mcp.InputResponseMap{"connect": &mcp.ElicitResult{Action: "accept"}}})
	if err != nil || res.IsError {
		t.Fatalf("retry: %v %+v", err, res)
	}
	raw, _ := json.Marshal(res.StructuredContent)
	if !strings.Contains(string(raw), `"status":"connected"`) || !strings.Contains(string(raw), "password was entered there") {
		t.Fatalf("retry = %s", raw)
	}

	// An AI agent that declares only form elicitation gets the plain link.
	fel := &elicitor{answer: &mcp.ElicitResult{Action: "accept"}}
	if call(t, e.sessionWith("alice-manage", formClient(fel)), "add_mailbox", map[string]any{"name": "other"}, &out); out.Status != "link" || len(fel.asked) != 0 {
		t.Fatalf("form-only client: %+v, asked %d", out, len(fel.asked))
	}
}

// A paused mailbox keeps its settings, is refused by every mail tool with
// its own outcome, shows as paused, and works again once resumed.
func TestPauseResume(t *testing.T) {
	e := newEnv(t, nil)
	s := e.session("alice-manage")
	var out manageOut
	for range 2 { // idempotent
		if msg := call(t, s, "pause_mailbox", map[string]any{"account": "work"}, &out); msg != "" {
			t.Fatal(msg)
		}
	}
	if !out.Paused || out.ID != workID || out.Message != "Mailbox 'work' is paused. Its settings and password are kept." {
		t.Fatalf("pause = %+v", out)
	}
	if a, _ := e.account("alice", workID); a.Status != fake.AccountPaused || a.Attributes["imap_host"] == "" {
		t.Fatalf("stored = %+v", a)
	}

	var accts listAccountsOut
	call(t, s, "list_accounts", nil, &accts)
	if a := accts.Accounts[0]; !a.Paused || a.Permissions != (Policy{}) || !a.Policy.Read {
		t.Fatalf("list_accounts = %+v", a)
	}
	before := len(e.rt.Records())
	for tool, args := range map[string]map[string]any{
		"list_folders":    {"account": "work"},
		"search_messages": {"account": "work"},
		"get_message":     {"account": "work", "message": e.ref("lunch")},
		"mark_messages":   {"account": "work", "messages": []any{e.ref("lunch")}, "read": true},
		"create_draft":    {"account": "work", "body": "x"},
	} {
		if msg := call(t, s, tool, args, nil); msg != "Mailbox 'work' is paused. Resume it to use it." {
			t.Errorf("%s: %q", tool, msg)
		}
	}
	var pausedCalls int
	for _, c := range e.rt.Records()[before:] {
		if c.Outcome == tools.OutcomePaused && c.AccountID == workID {
			pausedCalls++
		}
	}
	if pausedCalls != 5 {
		t.Fatalf("paused refusals recorded: %d of %+v", pausedCalls, e.rt.Records())
	}

	if msg := call(t, s, "resume_mailbox", map[string]any{"account": workID}, &out); msg != "" || out.Paused || out.Message != "Mailbox 'work' is active again." {
		t.Fatalf("resume: %q %+v", msg, out)
	}
	if msg := call(t, s, "list_folders", map[string]any{"account": "work"}, nil); msg != "" {
		t.Fatalf("after resume: %q", msg)
	}
	// Another user can't pause it.
	if msg := call(t, e.session("mallory-manage"), "pause_mailbox", map[string]any{"account": workID}, nil); !strings.Contains(msg, "no connected mailbox") {
		t.Fatalf("cross-tenant pause: %q", msg)
	}
}

// With form elicitation, only an accepted "remove" deletes; "pause" pauses;
// cancel and decline change nothing.
func TestRemoveWithConfirmation(t *testing.T) {
	for name, tc := range map[string]struct {
		answer     *mcp.ElicitResult
		status     string
		gone, paus bool
	}{
		"remove":           {&mcp.ElicitResult{Action: "accept", Content: map[string]any{"choice": "remove"}}, "removed", true, false},
		"pause instead":    {&mcp.ElicitResult{Action: "accept", Content: map[string]any{"choice": "pause"}}, "paused", false, true},
		"cancel":           {&mcp.ElicitResult{Action: "accept", Content: map[string]any{"choice": "cancel"}}, "cancelled", false, false},
		"decline":          {&mcp.ElicitResult{Action: "decline"}, "cancelled", false, false},
		"dismissed":        {&mcp.ElicitResult{Action: "cancel"}, "cancelled", false, false},
		"declined, remove": {&mcp.ElicitResult{Action: "decline", Content: map[string]any{"choice": "remove"}}, "cancelled", false, false},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, nil)
			el := &elicitor{answer: tc.answer}
			var out removeOut
			if msg := call(t, e.sessionWith("alice-manage", formClient(el)), "remove_mailbox", map[string]any{"account": "work"}, &out); msg != "" {
				t.Fatal(msg)
			}
			if len(el.asked) != 1 {
				t.Fatalf("asked %d times", len(el.asked))
			}
			p := el.asked[0]
			if p.Mode != "form" || p.Message != "Remove mailbox 'work' (alice@example.test)? This deletes its saved settings and password. Pausing keeps them." {
				t.Fatalf("asked %+v", p)
			}
			schema, _ := json.Marshal(p.RequestedSchema)
			for _, want := range []string{`"Pause instead"`, `"Remove"`, `"Cancel"`, `"required":["choice"]`} {
				if !strings.Contains(string(schema), want) {
					t.Errorf("schema lacks %s: %s", want, schema)
				}
			}
			a, _ := e.account("alice", workID)
			gone := len(e.removed) == 1 && e.removed[0] == "alice/"+workID
			if out.Status != tc.status || gone != tc.gone || (a.Status == fake.AccountPaused) != tc.paus {
				t.Fatalf("out = %+v, removed = %v, account = %+v", out, e.removed, a)
			}
		})
	}
}

// The answer to a confirmation only acts on the mailbox it was asked about,
// while it is still the caller's and the question is fresh. Responses
// without the server's state never delete.
func TestRemoveConfirmationIsBound(t *testing.T) {
	now := time.Now()
	e := newEnv(t, nil)
	e.clock.Set(now)
	other := e.addMailbox("alice", "other")
	e.addMailbox("mallory", "home")
	el := &elicitor{}
	manual := &mcp.ClientOptions{ElicitationHandler: el.handle, MultiRoundTrip: &mcp.MultiRoundTripOptions{Disabled: true}}
	alice := e.sessionWith("alice-manage", manual)
	ctx := context.Background()

	first, err := alice.CallTool(ctx, &mcp.CallToolParams{Name: "remove_mailbox", Arguments: map[string]any{"account": "work"}})
	if err != nil || first.IsError || first.RequestState == "" || first.InputRequests["confirm"] == nil {
		t.Fatalf("first round: %v %+v", err, first)
	}
	yes := mcp.InputResponseMap{"confirm": &mcp.ElicitResult{Action: "accept", Content: map[string]any{"choice": "remove"}}}
	retry := func(s *mcp.ClientSession, account, state string) string {
		t.Helper()
		res, err := s.CallTool(ctx, &mcp.CallToolParams{Name: "remove_mailbox", Arguments: map[string]any{"account": account},
			InputResponses: yes, RequestState: state})
		if err != nil {
			t.Fatal(err)
		}
		if res.IsError {
			return res.Content[0].(*mcp.TextContent).Text
		}
		return ""
	}
	// The state names work: it can't remove another mailbox.
	if msg := retry(alice, "other", first.RequestState); !strings.Contains(msg, "nothing was removed") {
		t.Fatalf("other mailbox: %q", msg)
	}
	// No state, or a made-up one: nothing happens.
	if msg := retry(alice, "work", ""); !strings.Contains(msg, "nothing was removed") {
		t.Fatalf("no state: %q", msg)
	}
	if msg := retry(alice, "work", removeState{Mailbox: other, Asked: now.Unix()}.encode()); !strings.Contains(msg, "nothing was removed") {
		t.Fatalf("state for another mailbox: %q", msg)
	}
	// Another user replaying alice's answer can't reach her mailbox.
	mallory := e.sessionWith("mallory-manage", manual)
	if msg := retry(mallory, workID, first.RequestState); !strings.Contains(msg, "no connected mailbox") {
		t.Fatalf("cross-tenant: %q", msg)
	}
	if msg := retry(mallory, "home", first.RequestState); !strings.Contains(msg, "nothing was removed") {
		t.Fatalf("alice's state on mallory's mailbox: %q", msg)
	}
	if len(e.removed) != 0 {
		t.Fatalf("removed without a matching confirmation: %v", e.removed)
	}
	// Too late.
	e.clock.Set(now.Add(removeStateTTL + time.Minute))
	if msg := retry(alice, "work", first.RequestState); !strings.Contains(msg, "expired") {
		t.Fatalf("expired: %q", msg)
	}
	// The real answer, in time, removes it.
	fresh := removeState{Mailbox: workID, Asked: e.now().Unix()}.encode()
	if msg := retry(alice, "work", fresh); msg != "" || len(e.removed) != 1 || e.removed[0] != "alice/"+workID {
		t.Fatalf("confirmed removal: %q %v", msg, e.removed)
	}
	if !strings.Contains(e.allLogs(), `"msg":"mailbox removed"`) {
		t.Fatal("removal not logged")
	}
}

// Without elicitation nothing is deleted: the result links to the
// mailbox's page, where the person confirms.
func TestRemoveWithoutElicitation(t *testing.T) {
	e := newEnv(t, nil)
	var out removeOut
	if msg := call(t, e.session("alice-manage"), "remove_mailbox", map[string]any{"account": "work"}, &out); msg != "" {
		t.Fatal(msg)
	}
	if out.Status != "confirm_on_page" || out.URL != fake.DefaultAccountPage+"/servers/imap/accounts/"+workID+"#remove" ||
		!strings.Contains(out.Message, "pause") {
		t.Fatalf("out = %+v", out)
	}
	if a, _ := e.account("alice", workID); a.Status != fake.AccountActive || len(e.removed) != 0 {
		t.Fatalf("mailbox changed: %+v", a)
	}
	if msg := call(t, e.session("alice-manage"), "remove_mailbox", map[string]any{"account": "nope"}, nil); !strings.Contains(msg, "no connected mailbox") {
		t.Fatalf("unknown: %q", msg)
	}
}

func TestAppleMailProfile(t *testing.T) {
	e := newEnv(t, nil)
	s := e.session("alice-read")
	var out appleMailProfileOut
	if msg := call(t, s, "apple_mail_profile", map[string]any{"account": "work"}, &out); msg != "" {
		t.Fatal(msg)
	}
	if out.Alias != "work" || out.ID != workID || out.URL != fake.DefaultAccountPage+"/servers/imap/accounts/"+workID+"/links/apple_mail_profile" ||
		!strings.Contains(out.Message, "adds mailbox 'work' to Apple Mail") {
		t.Fatalf("out = %+v", out)
	}
	if e.rt.Metering.Used("alice") != 1 {
		t.Errorf("the call wasn't counted")
	}

	// Paused mailboxes still get a profile: Apple Mail doesn't use Jorvik.
	if err := e.rt.Accounts.Pause("alice", workID); err != nil {
		t.Fatal(err)
	}
	if msg := call(t, s, "apple_mail_profile", map[string]any{"account": workID}, &out); msg != "" {
		t.Fatalf("paused: %s", msg)
	}

	// Someone else's mailbox is unknown to them.
	if msg := call(t, e.session("mallory"), "apple_mail_profile", map[string]any{"account": workID}, nil); !strings.Contains(msg, "no connected mailbox") {
		t.Fatalf("mallory: %q", msg)
	}

	// mail.read is required.
	if msg := call(t, e.session("alice-manage-only"), "apple_mail_profile", map[string]any{"account": "work"}, nil); !strings.Contains(msg, "mail.read") {
		t.Fatalf("without mail.read: %q", msg)
	}
}
