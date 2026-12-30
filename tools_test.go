package imapmcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Jorvik-Labs/jorvik-mcpkit/fake"
	"github.com/Jorvik-Labs/jorvik-mcpkit/servertest"
	"github.com/Jorvik-Labs/jorvik-mcpkit/tools"

	"github.com/Jorvik-Labs/imap-mcp/imapx"
	"github.com/Jorvik-Labs/imap-mcp/imapx/imaptest"
)

// serverChecks adds options to TestServer. Jorvik's own build sets some.
var serverChecks []servertest.Option

// The server as mcpkit checks every server: tools/list matches
// testdata/tools.golden.json, the
// tools meet the directory rules, and nothing in the module pulls in AWS,
// the platform or Protobuf.
func TestServer(t *testing.T) {
	servertest.Check(t, Manifest(), func(rt tools.Runtime) *mcp.Server { return NewServer(rt, &Handler{}, "test") }, serverChecks...)
}

func TestToolList(t *testing.T) {
	e := newEnv(t, nil)
	res, err := e.session("alice-all").ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]*mcp.Tool{}
	for _, tool := range res.Tools {
		got[tool.Name] = tool
	}
	// add_mailbox changes nothing: it returns a link to the settings page.
	for _, name := range []string{"list_accounts", "list_folders", "search_messages", "get_message", "get_thread", "add_mailbox", "apple_mail_profile"} {
		if a := got[name].Annotations; a == nil || !a.ReadOnlyHint {
			t.Errorf("%s should be read-only", name)
		}
	}
	for name, destructive := range map[string]bool{
		// Anything that changes existing mail is destructive (Directory
		// review criteria); creating a draft only adds.
		"mark_messages": true, "move_messages": true, "archive_messages": true,
		"delete_messages": true, "create_draft": false,
		// Pausing is reversible and keeps everything; removing deletes.
		"pause_mailbox": false, "resume_mailbox": false, "remove_mailbox": true,
	} {
		a := got[name].Annotations
		if a == nil || a.ReadOnlyHint || a.DestructiveHint == nil || *a.DestructiveHint != destructive {
			t.Errorf("%s annotations = %+v", name, a)
		}
	}
	for _, name := range []string{"mark_messages", "pause_mailbox", "resume_mailbox", "apple_mail_profile"} {
		if !got[name].Annotations.IdempotentHint {
			t.Errorf("%s should be idempotent", name)
		}
	}
	if len(got) != 16 {
		t.Errorf("tools = %d, want 16", len(got))
	}
	// add_mailbox never takes a password.
	if raw, _ := json.Marshal(got["add_mailbox"].InputSchema); strings.Contains(strings.ToLower(string(raw)), "password\"") {
		t.Errorf("add_mailbox schema has a password field: %s", raw)
	}
	// The only sending tool sends a saved draft: nothing takes a free-form
	// message to send.
	for name := range got {
		if name != "send_draft" && (strings.Contains(name, "send") || strings.Contains(name, "reply") || strings.Contains(name, "forward")) {
			t.Errorf("unexpected sending tool %s", name)
		}
	}
	if a := got["send_draft"].Annotations; a == nil || a.ReadOnlyHint || a.IdempotentHint || a.DestructiveHint == nil || !*a.DestructiveHint ||
		a.OpenWorldHint == nil || !*a.OpenWorldHint {
		t.Errorf("send_draft annotations = %+v", a)
	}
	if raw, _ := json.Marshal(got["send_draft"].InputSchema); strings.Contains(string(raw), "body") || strings.Contains(string(raw), "\"to\"") {
		t.Errorf("send_draft takes message content: %s", raw)
	}
}

func TestReadTools(t *testing.T) {
	e := newEnv(t, nil)
	e.allowSend(false)
	s := e.session("alice-all")

	var accts listAccountsOut
	if msg := call(t, s, "list_accounts", nil, &accts); msg != "" {
		t.Fatal(msg)
	}
	if len(accts.Accounts) != 1 || accts.Accounts[0].Alias != "work" || accts.Accounts[0].ID != workID ||
		accts.Accounts[0].Permissions != (Policy{Read: true, Organize: true, Draft: true}) {
		t.Fatalf("accounts = %+v", accts)
	}

	var folders listFoldersOut
	if msg := call(t, s, "list_folders", map[string]any{"account": "work"}, &folders); msg != "" {
		t.Fatal(msg)
	}
	if folders.Folders[0].Name != "INBOX" || folders.Folders[0].Messages != 2 || folders.Folders[0].Unseen != 1 {
		t.Fatalf("folders = %+v", folders)
	}

	var found searchOut
	if msg := call(t, s, "search_messages", map[string]any{"account": "work", "subject": "lunch", "limit": 1}, &found); msg != "" {
		t.Fatal(msg)
	}
	if found.Total != 2 || len(found.Messages) != 1 || found.Messages[0].Ref.UID != e.uids["reply"] || found.NextCursor == "" {
		t.Fatalf("search = %+v", found)
	}
	var page2 searchOut
	call(t, s, "search_messages", map[string]any{"account": "work", "subject": "lunch", "limit": 1, "cursor": found.NextCursor}, &page2)
	if len(page2.Messages) != 1 || page2.Messages[0].Ref.UID != e.uids["lunch"] || page2.NextCursor != "" {
		t.Fatalf("page 2 = %+v", page2)
	}

	var msg imapx.Message
	if m := call(t, s, "get_message", map[string]any{"account": "work", "message": e.ref("lunch")}, &msg); m != "" {
		t.Fatal(m)
	}
	if msg.Body != "Ramen on Friday?\r\n" || msg.Subject != "Lunch plans" {
		t.Fatalf("message = %+v", msg)
	}

	var thread threadOut
	if m := call(t, s, "get_thread", map[string]any{"account": "work", "message": e.ref("reply")}, &thread); m != "" {
		t.Fatal(m)
	}
	if len(thread.Messages) != 2 || thread.Messages[0].Subject != "Lunch plans" {
		t.Fatalf("thread = %+v", thread)
	}

	// Mailbox id works as well as the alias, and so does the alias in
	// another case or the email address.
	for _, a := range []string{workID, "Work", "alice@example.test"} {
		if m := call(t, s, "list_folders", map[string]any{"account": a}, nil); m != "" {
			t.Fatalf("%s: %s", a, m)
		}
	}

	for name, tc := range map[string]struct {
		tool string
		args map[string]any
		want string
	}{
		"bad date":        {"search_messages", map[string]any{"account": "work", "since": "yesterday"}, "since must be a date"},
		"bad limit":       {"search_messages", map[string]any{"account": "work", "limit": 500}, "limit must be"},
		"missing ref":     {"get_message", map[string]any{"account": "work", "message": map[string]any{"folder": "INBOX"}}, "uidValidity"},
		"backwards dates": {"search_messages", map[string]any{"account": "work", "since": "2026-12-17", "before": "2026-12-10"}, "must be earlier than before"},
		"stale ref":       {"get_message", map[string]any{"account": "work", "message": map[string]any{"folder": "INBOX", "uidValidity": e.uv + 1, "uid": 1}}, "no longer valid for that folder"},
		"gone":            {"get_message", map[string]any{"account": "work", "message": map[string]any{"folder": "INBOX", "uidValidity": e.uv, "uid": 99}}, "not found"},
		"no folder":       {"search_messages", map[string]any{"account": "work", "folder": "Nope"}, "folder not found"},
		"unknown alias":   {"list_folders", map[string]any{"account": "home"}, "list_accounts"},
	} {
		t.Run(name, func(t *testing.T) {
			if got := call(t, s, tc.tool, tc.args, nil); !strings.Contains(got, tc.want) {
				t.Fatalf("got %q, want it to contain %q", got, tc.want)
			}
		})
	}
}

func TestOrganizeAndDraftTools(t *testing.T) {
	e := newEnv(t, nil)
	s := e.session("alice-all")

	var marked imapx.FlagResult
	if m := call(t, s, "mark_messages", map[string]any{"account": "work", "messages": []any{e.ref("lunch")}, "read": true, "flagged": true}, &marked); m != "" {
		t.Fatal(m)
	}
	var flagged searchOut
	call(t, s, "search_messages", map[string]any{"account": "work", "flagged": true}, &flagged)
	if marked.Updated != 1 || flagged.Total != 1 {
		t.Fatalf("mark = %+v, flagged = %d", marked, flagged.Total)
	}

	var moved imapx.MoveResult
	if m := call(t, s, "move_messages", map[string]any{"account": "work", "messages": []any{e.ref("lunch")}, "destination": "Projects"}, &moved); m != "" {
		t.Fatal(m)
	}
	if moved.Moved != 1 || len(moved.NewRefs) != 1 || e.srv.Count(t, "Projects") != 1 {
		t.Fatalf("moved = %+v", moved)
	}

	var archived imapx.MoveResult
	if m := call(t, s, "archive_messages", map[string]any{"account": "work", "messages": []any{e.ref("reply")}}, &archived); m != "" {
		t.Fatal(m)
	}
	if archived.Destination != "Archive" || e.srv.Count(t, "INBOX") != 0 {
		t.Fatalf("archived = %+v", archived)
	}

	var deleted imapx.MoveResult
	newRef := map[string]any{"folder": moved.NewRefs[0].Folder, "uidValidity": moved.NewRefs[0].UIDValidity, "uid": moved.NewRefs[0].UID}
	if m := call(t, s, "delete_messages", map[string]any{"account": "work", "messages": []any{newRef}}, &deleted); m != "" {
		t.Fatal(m)
	}
	if deleted.Destination != "Trash" || e.srv.Count(t, "Trash") != 1 || e.srv.Count(t, "Projects") != 0 {
		t.Fatalf("deleted = %+v", deleted)
	}

	var draft draftOut
	if m := call(t, s, "create_draft", map[string]any{
		"account": "work", "to": []string{"bob@example.test"}, "subject": "Notes", "body": "Draft body",
	}, &draft); m != "" {
		t.Fatal(m)
	}
	if draft.Draft.Folder != "Drafts" || draft.Draft.UID == 0 || !strings.Contains(draft.Note, "not been sent") {
		t.Fatalf("draft = %+v", draft)
	}
	// The draft is recorded as evidence: its Message-ID and hash, no content.
	if ev := e.rt.Evidence.Records(); len(ev) != 1 || ev[0].Action != "draft" || ev[0].AccountID != workID || ev[0].ObjectID == "" ||
		len(ev[0].ContentSHA256) != 64 || ev[0].ClientID != claudeClient {
		t.Fatalf("evidence %+v", ev)
	}
	// With a sender name, the From carries it (RFC 2047 for non-ASCII), and
	// list_accounts shows it.
	if a := (listAccountsOut{}); call(t, s, "list_accounts", nil, &a) != "" || a.Accounts[0].DisplayName != "" {
		t.Fatalf("display name before setting one: %+v", a)
	}
	e.set("alice", workID, func(a *fake.Account) { a.Attributes["display_name"] = "Zoë Ångström" })
	if m := call(t, s, "create_draft", map[string]any{"account": "work", "to": []string{"bob@example.test"}, "body": "x"}, &draft); m != "" {
		t.Fatal(m)
	}
	var saved imapx.Message
	if m := call(t, s, "get_message", map[string]any{"account": "work", "message": map[string]any{
		"folder": draft.Draft.Folder, "uidValidity": draft.Draft.UIDValidity, "uid": draft.Draft.UID}}, &saved); m != "" {
		t.Fatal(m)
	}
	if len(saved.From) != 1 || saved.From[0].Name != "Zoë Ångström" || saved.From[0].Email != "alice@example.test" {
		t.Fatalf("draft From = %+v", saved.From)
	}
	var named listAccountsOut
	if call(t, s, "list_accounts", nil, &named); named.Accounts[0].DisplayName != "Zoë Ångström" {
		t.Fatalf("list_accounts = %+v", named.Accounts)
	}
	if m := call(t, s, "create_draft", map[string]any{"account": "work", "to": []string{"nope"}, "body": "x"}, nil); !strings.Contains(m, "invalid address") {
		t.Fatalf("bad recipient: %q", m)
	}
}

func TestPermissionLayers(t *testing.T) {
	e := newEnv(t, nil)

	// Token layer: a read-only grant cannot organise or draft.
	ro := e.session("alice-read")
	if m := call(t, ro, "mark_messages", map[string]any{"account": "work", "messages": []any{e.ref("lunch")}, "read": true}, nil); !strings.Contains(m, "doesn't have the") || !strings.Contains(m, "mail.organize") {
		t.Fatalf("token layer: %q", m)
	}
	if m := call(t, ro, "create_draft", map[string]any{"account": "work", "body": "x"}, nil); !strings.Contains(m, "doesn't have the") {
		t.Fatalf("token layer draft: %q", m)
	}
	var accts listAccountsOut
	call(t, ro, "list_accounts", nil, &accts)
	if accts.Accounts[0].Permissions != (Policy{Read: true}) || !accts.Accounts[0].Policy.Organize {
		t.Fatalf("effective permissions = %+v", accts.Accounts[0])
	}

	// Mailbox layer: organising off for one mailbox.
	locked := e.addMailbox("alice", "locked")
	e.set("alice", locked, func(a *fake.Account) { a.Settings = map[string]bool{"read": true} })
	all := e.session("alice-all")
	if m := call(t, all, "archive_messages", map[string]any{"account": "locked", "messages": []any{e.ref("lunch")}}, nil); !strings.Contains(m, "settings page") || !strings.Contains(m, `"locked"`) {
		t.Fatalf("mailbox layer: %q", m)
	}
	if m := call(t, all, "list_folders", map[string]any{"account": "locked"}, nil); m != "" {
		t.Fatalf("read on locked mailbox: %q", m)
	}

	// Tenancy: another user cannot reach alice's mailbox by alias or id.
	other := e.session("mallory")
	for _, acct := range []string{"work", workID} {
		if m := call(t, other, "list_folders", map[string]any{"account": acct}, nil); !strings.Contains(m, "no connected mailbox") {
			t.Fatalf("cross-tenant %s: %q", acct, m)
		}
	}
	var none listAccountsOut
	call(t, other, "list_accounts", nil, &none)
	if len(none.Accounts) != 0 {
		t.Fatalf("mallory sees %+v", none)
	}

	// Unauthenticated requests never reach the tools.
	resp, err := http.Post(e.url, "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no token: %d", resp.StatusCode)
	}
}

// A rejected password is reported on the mailbox, which then holds calls
// back without dialling for a while, and is never logged.
func TestAuthFailureBacksOff(t *testing.T) {
	e := newEnv(t, nil)
	bad := e.addMailbox("alice", "bad")
	e.rt.Secrets.Put("alice", bad, map[string]string{"password": "wrong-password-123"})
	s := e.session("alice-all")

	m := call(t, s, "list_folders", map[string]any{"account": "bad"}, nil)
	if !strings.Contains(m, "rejected the stored username or password") {
		t.Fatalf("first call: %q", m)
	}
	dials := len(e.srv.Dialer.Dialled())
	m = call(t, s, "list_folders", map[string]any{"account": "bad"}, nil)
	if !strings.Contains(m, "paused") || len(e.srv.Dialer.Dialled()) != dials {
		t.Fatalf("second call should back off without dialling: %q", m)
	}
	var accts listAccountsOut
	call(t, s, "list_accounts", nil, &accts)
	for _, a := range accts.Accounts {
		if (a.Alias == "bad") != (a.Problem != "") {
			t.Fatalf("problem flag wrong: %+v", a)
		}
	}
	if strings.Contains(m, "wrong-password-123") || strings.Contains(e.allLogs(), "wrong-password-123") {
		t.Fatal("password leaked")
	}
}

// A call that runs out of time ends with the timeout refusal, promptly.
func TestToolTimeout(t *testing.T) {
	e := newEnv(t, &options{manifest: "limits: {tool_timeout_seconds: 1}", handler: func(h *Handler) {
		h.Dial = func(ctx context.Context, _ imapx.Account) (*imapx.Conn, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		}
	}})
	start := time.Now()
	m := call(t, e.session("alice-all"), "list_folders", map[string]any{"account": "work"}, nil)
	if !strings.Contains(m, "did not respond in time") || time.Since(start) > 5*time.Second {
		t.Fatalf("timeout: %q after %v", m, time.Since(start))
	}
}

func TestLogsCarryNoContentOrSecrets(t *testing.T) {
	e := newEnv(t, nil)
	s := e.session("alice-all")
	call(t, s, "search_messages", map[string]any{"account": "work", "subject": "Lunch"}, nil)
	call(t, s, "get_message", map[string]any{"account": "work", "message": e.ref("lunch")}, nil)
	call(t, s, "get_message", map[string]any{"account": "work", "message": map[string]any{"folder": "INBOX", "uidValidity": e.uv, "uid": 99}}, nil)
	logs := e.allLogs()
	for _, secret := range []string{imaptest.Password, "Lunch", "Ramen", "bob@example.test"} {
		if strings.Contains(logs, secret) {
			t.Fatalf("logs contain %q:\n%s", secret, logs)
		}
	}
	if !strings.Contains(logs, `"tool":"get_message"`) || !strings.Contains(logs, workID) {
		t.Fatalf("logs missing call records:\n%s", logs)
	}
}

// Each person's rate limit, and the backoff after repeated refused calls,
// are the platform's: applied before any other check,
// and the refusal reaches the AI agent in Jorvik IMAP's words.
func TestToolCallsSlowedDownByThePlatform(t *testing.T) {
	e := newEnv(t, nil)
	alice := e.session("alice-all")
	e.rt.SlowDown = &fake.SlowDown{}
	if msg := call(t, alice, "list_folders", map[string]any{"account": "work"}, nil); !strings.Contains(msg, "too many tool calls") {
		t.Fatalf("rate limited: %q", msg)
	}
	e.rt.SlowDown = &fake.SlowDown{Backoff: true, RetryAfter: 30 * time.Second}
	if msg := call(t, alice, "list_folders", map[string]any{"account": "work"}, nil); msg !=
		"Jorvik is slowing down this user's tool calls to this server after repeated refused calls; try again in 30 seconds" {
		t.Fatalf("backed off: %q", msg)
	}
	if !strings.Contains(e.allLogs(), `"outcome":"rate_limited"`) {
		t.Fatal("limited call not logged")
	}
}

// A search with no dates covers the last 90 days and says so; giving a date
// searches exactly that range.
func TestSearchDefaultWindow(t *testing.T) {
	e := newEnv(t, nil)
	s := e.session("alice-all")
	var out searchOut
	call(t, s, "search_messages", map[string]any{"account": "work"}, &out)
	want := time.Now().Add(-defaultSearchWindow).UTC().Format(time.DateOnly)
	if out.SearchedSince != want || out.Total == 0 {
		t.Fatalf("default window: searchedSince=%q total=%d, want %q and the fixtures", out.SearchedSince, out.Total, want)
	}
	out = searchOut{}
	call(t, s, "search_messages", map[string]any{"account": "work", "since": "2000-01-01"}, &out)
	if out.SearchedSince != "" || out.Total == 0 {
		t.Fatalf("explicit since: %+v", out)
	}
}

// Every search names the one folder it covered, even with no matches, so an
// AI agent doesn't take an empty result to mean the message doesn't exist.
func TestSearchNamesItsFolder(t *testing.T) {
	e := newEnv(t, nil)
	s := e.session("alice-all")
	var out searchOut
	call(t, s, "search_messages", map[string]any{"account": "work", "subject": "no message has this subject"}, &out)
	if out.Total != 0 || out.SearchedFolder != "INBOX" {
		t.Fatalf("empty search: %+v", out)
	}
	out = searchOut{}
	call(t, s, "search_messages", map[string]any{"account": "work", "folder": "Archive"}, &out)
	if out.SearchedFolder != "Archive" {
		t.Fatalf("given folder: %+v", out)
	}
}

// Refs carry their mailbox; using one with another mailbox says so, rather
// than blaming a folder reset.
func TestRefFromOtherMailbox(t *testing.T) {
	e := newEnv(t, nil)
	e.addMailbox("alice", "home")
	s := e.session("alice-all")
	var found searchOut
	call(t, s, "search_messages", map[string]any{"account": "work", "subject": "Lunch"}, &found)
	if len(found.Messages) == 0 || found.Messages[0].Ref.Mailbox != workID {
		t.Fatalf("refs should carry the mailbox id: %+v", found.Messages)
	}
	ref := found.Messages[0].Ref
	for tool, args := range map[string]map[string]any{
		"get_message":     {"account": "home", "message": ref},
		"delete_messages": {"account": "home", "messages": []any{ref}},
	} {
		if m := call(t, s, tool, args, nil); !strings.Contains(m, "belongs to a different mailbox") {
			t.Errorf("%s: %q", tool, m)
		}
	}
	// The right mailbox still works with the stamped ref.
	if m := call(t, s, "get_message", map[string]any{"account": "work", "message": ref}, nil); m != "" {
		t.Fatal(m)
	}
}

// What counts: every call that runs, including bad input and mail-server
// errors; not calls refused before running (an unknown mailbox, a missing
// permission) nor ones failing through our fault, which are given back.
func TestWhatIsMetered(t *testing.T) {
	var fail, unreachable atomic.Bool
	e := newEnv(t, &options{handler: func(h *Handler) {
		dial := h.Dial
		h.Dial = func(ctx context.Context, a imapx.Account) (*imapx.Conn, error) {
			if fail.Load() {
				return nil, errors.New("aws: something broke")
			}
			if unreachable.Load() {
				// What imapx returns for a refused connection or a failed
				// TLS handshake.
				return nil, fmt.Errorf("%w: connect: connection refused", imapx.ErrConnection)
			}
			return dial(ctx, a)
		}
	}})
	used := func() int { return e.rt.Metering.Used("alice") }
	s := e.session("alice-all")
	call(t, s, "list_accounts", nil, nil)
	if msg := call(t, s, "search_messages", map[string]any{"account": "work", "since": "yesterday"}, nil); !strings.Contains(msg, "must be a date") {
		t.Fatalf("bad input: %q", msg)
	}
	if msg := call(t, s, "list_folders", map[string]any{"account": "nope"}, nil); !strings.Contains(msg, "no connected mailbox") {
		t.Fatalf("unknown account: %q", msg)
	}
	if got := used(); got != 2 {
		t.Fatalf("after successes and user errors: %d, want 2", got)
	}
	// Our own failure is refunded.
	fail.Store(true)
	if msg := call(t, s, "list_folders", map[string]any{"account": "work"}, nil); !strings.Contains(msg, "something went wrong") {
		t.Fatalf("internal: %q", msg)
	}
	if got := used(); got != 2 || e.rt.Metering.Refunded() != 1 {
		t.Fatalf("internal error was counted: %d", got)
	}
	if !strings.Contains(e.allLogs(), `"outcome":"internal"`) {
		t.Fatal("internal error not logged")
	}
	// A mail server that can't be reached is the mailbox's problem, not
	// ours: it counts, so a dead or hostile server can't buy free calls.
	fail.Store(false)
	unreachable.Store(true)
	if msg := call(t, s, "list_folders", map[string]any{"account": "work"}, nil); !strings.Contains(msg, "couldn't connect to the mail server") {
		t.Fatalf("unreachable: %q", msg)
	}
	if got := used(); got != 3 {
		t.Fatalf("unreachable server not counted: %d, want 3", got)
	}
}

// Every authenticated call is recorded for the activity view: tool,
// mailbox, connection, reported software and outcome; never arguments.
func TestCallsAreRecorded(t *testing.T) {
	e := newEnv(t, nil)
	s := e.session("alice-all")
	call(t, s, "list_accounts", nil, nil)
	call(t, s, "search_messages", map[string]any{"account": "work", "subject": "secret-term"}, nil)
	call(t, s, "list_folders", map[string]any{"account": "nope"}, nil)
	got := e.rt.Records()
	if len(got) != 3 {
		t.Fatalf("%d calls recorded: %+v", len(got), got)
	}
	byTool := map[string]fake.CallRecord{}
	for _, c := range got {
		byTool[c.Tool] = c
		if strings.Contains(fmt.Sprintf("%+v", c), "secret-term") {
			t.Fatal("an argument was recorded")
		}
	}
	if c := byTool["search_messages"]; c.AccountID != workID || c.Outcome != "" || c.UserID != "alice" || c.Server != "imap" {
		t.Errorf("search: %+v", c)
	}
	if c := byTool["list_folders"]; c.Outcome != tools.OutcomeUnknownAccount {
		t.Errorf("unknown account: %+v", c)
	}
	if c := byTool["list_accounts"]; c.ClientID != claudeClient {
		t.Errorf("connection: %+v", c)
	}
}
