package imapmcp

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Jorvik-Labs/jorvik-mcpkit/fake"
	"github.com/Jorvik-Labs/jorvik-mcpkit/tools"

	"github.com/Jorvik-Labs/imap-mcp/imapx"
	"github.com/Jorvik-Labs/imap-mcp/imapx/imaptest"
	"github.com/Jorvik-Labs/imap-mcp/smtpx"
	"github.com/Jorvik-Labs/imap-mcp/smtpx/smtptest"
)

// The tests serve the tools over HTTP on mcpkit's fake runtime, with a
// test IMAP server and a test SMTP server behind the mailboxes.

const (
	msgLunch = "From: Bob <bob@example.test>\r\nTo: alice@example.test\r\nSubject: Lunch plans\r\n" +
		"Message-ID: <m1@example.test>\r\nDate: Mon, 01 Dec 2025 10:00:00 +0000\r\n\r\nRamen on Friday?\r\n"
	msgReply = "From: Alice <alice@example.test>\r\nTo: bob@example.test\r\nSubject: Re: Lunch plans\r\n" +
		"Message-ID: <m2@example.test>\r\nIn-Reply-To: <m1@example.test>\r\nReferences: <m1@example.test>\r\n" +
		"Date: Mon, 01 Dec 2025 11:00:00 +0000\r\n\r\nFriday works.\r\n"

	secretSubject = "Quarterly numbers"
	draftMsg      = "From: Alice <alice@example.test>\r\nTo: Bob <bob@example.com>\r\nCc: carol@example.org\r\nBcc: eve@example.net\r\n" +
		"Subject: " + secretSubject + "\r\nDate: Mon, 01 Dec 2025 10:00:00 +0000\r\nMessage-ID: <draft1@example.test>\r\n\r\nThe numbers are attached.\r\n"

	claudeClient = "https://claude.ai/oauth/mcp-oauth-client-metadata"
	workID       = "mb_0000000000000001"
)

const (
	scopeRead, scopeOrganize, scopeDraft, scopeSend, scopeManage = "mail.read", "mail.organize", "mail.draft", "mail.send", "mail.manage"
)

// token is who a bearer token signs in as.
type token struct {
	user   string
	scopes []string
	client string
	email  string
}

var (
	everyday = []string{scopeRead, scopeOrganize, scopeDraft}
	withSend = []string{scopeRead, scopeOrganize, scopeDraft, scopeSend}
	manage   = []string{scopeRead, scopeOrganize, scopeDraft, scopeManage}
)

var tokens = map[string]token{
	"alice-all":            {user: "alice", scopes: everyday, client: claudeClient},
	"alice-read":           {user: "alice", scopes: []string{scopeRead}},
	"alice-noread":         {user: "alice", scopes: []string{scopeManage}},
	"alice-manage-only":    {user: "alice", scopes: []string{scopeManage}},
	"alice-send":           {user: "alice", scopes: withSend, client: claudeClient, email: "owner@example.test"},
	"alice-send-other-app": {user: "alice", scopes: withSend, client: "https://other.example/app", email: "owner@example.test"},
	"alice-manage":         {user: "alice", scopes: manage},
	"mallory":              {user: "mallory", scopes: everyday},
	"mallory-send":         {user: "mallory", scopes: withSend},
	"mallory-manage":       {user: "mallory", scopes: manage},
}

func (tk token) identity() *fake.Identity {
	id := fake.Caller(tk.user, tk.scopes...)
	if tk.client != "" {
		id.ClientID = tk.client
	}
	if tk.email != "" {
		id.Email = tk.email
	}
	return id
}

type env struct {
	t     *testing.T
	rt    *fake.Runtime
	h     *Handler
	srv   *imaptest.Server
	smtp  *smtptest.Server
	url   string
	logs  *syncBuffer
	uv    uint32
	uids  map[string]uint32
	clock *clock

	draftUV uint32
	removed []string
	// mu serves one request at a time, and keeps the fake's state still
	// while one is served.
	mu sync.Mutex
	// imap is where the mailboxes' IMAP connections go.
	imap atomic.Pointer[imapx.Options]
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// clock is the time the runtime and the handlers go by.
type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.now.IsZero() {
		return time.Now()
	}
	return c.now
}

func (c *clock) Set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = t
}

// options change an env before it starts serving.
type options struct {
	smtp     smtptest.Options
	manifest string // overlay on the manifest
	handler  func(*Handler)
}

// newEnv serves the tools for alice, who has one mailbox, work: reading,
// organising and drafts on, sending on (with the mail.send scope it still
// needs), its outgoing server the test SMTP server.
func newEnv(t *testing.T, o *options) *env {
	t.Helper()
	if o == nil {
		o = &options{}
	}
	srv := imaptest.Start(t, imaptest.Options{Folders: []string{"Archive", "Drafts", "Trash", "Projects"}})
	e := &env{t: t, srv: srv, smtp: smtptest.Start(t, o.smtp), uids: map[string]uint32{}, logs: &syncBuffer{}, clock: &clock{}}
	if err := srv.User.Create("Sent", nil); err != nil {
		t.Fatal(err)
	}
	e.uids["lunch"] = srv.Append(t, "INBOX", msgLunch)
	e.uids["reply"] = srv.Append(t, "INBOX", msgReply, imap.FlagSeen)
	e.uv = srv.UIDValidity(t, "INBOX")
	e.draftUV = srv.UIDValidity(t, "Drafts")

	m := Manifest()
	if o.manifest != "" {
		m = m.MustWith([]byte(o.manifest))
	}
	e.rt = fake.NewRuntime(m)
	e.rt.Clock = e.clock.Now
	e.rt.Limiter.Now = e.clock.Now
	e.rt.Usage.Accounts = []fake.AccountUse{{Kind: "mailbox", Allowed: 3}}
	e.addAccount("alice", workID, "work", "alice@example.test", true)

	e.imap.Store(&imapx.Options{Dialer: srv.Dialer, RootCAs: srv.Roots})
	e.h = &Handler{
		Dial: func(ctx context.Context, a imapx.Account) (*imapx.Conn, error) {
			return imapx.Dial(ctx, a, *e.imap.Load())
		},
		SMTP:    smtpx.Options{Dialer: e.smtp.Dialer, RootCAs: e.smtp.Roots},
		Limiter: &memLimiter{now: e.clock.Now},
		Remove: func(_ context.Context, user, id string) error {
			e.removed = append(e.removed, user+"/"+id)
			return nil
		},
		Logger: slog.New(slog.NewJSONHandler(e.logs, nil)),
		Now:    e.clock.Now,
	}
	if o.handler != nil {
		o.handler(e.h)
	}
	server := NewServer(e.rt, e.h, "test")
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server },
		&mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true})
	verify := func(_ context.Context, tok string, _ *http.Request) (*auth.TokenInfo, error) {
		tk, ok := tokens[tok]
		if !ok {
			return nil, auth.ErrInvalidToken
		}
		extra := map[string]any{}
		if tk.email != "" {
			extra["email"] = tk.email
		}
		return &auth.TokenInfo{UserID: tk.user, Scopes: tk.scopes, Expiration: time.Now().Add(time.Hour), Extra: extra}, nil
	}
	hs := httptest.NewServer(auth.RequireBearerToken(verify, nil)(e.signIn(handler)))
	t.Cleanup(hs.Close)
	e.url = hs.URL
	return e
}

// signIn makes each request's bearer the fake runtime's caller. Requests
// are served one at a time, so the caller can't change under a call.
func (e *env) signIn(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.rt.SignedIn = tokens[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")].identity()
		next.ServeHTTP(w, r)
	})
}

// addAccount connects a mailbox for user on the test servers.
func (e *env) addAccount(user, id, alias, email string, send bool) {
	e.t.Helper()
	e.rt.Accounts.Add(user, fake.Account{ID: id, Kind: "mailbox", Label: alias, Status: fake.AccountActive,
		Settings: map[string]bool{"read": true, "organize": true, "draft": true, "send": send},
		Attributes: map[string]string{"alias": alias, "email": email, "imap_host": imaptest.Hostname, "imap_port": "993",
			"imap_security": "tls", "username": imaptest.Username, "smtp_host": smtptest.Hostname}})
	e.rt.Secrets.Put(user, id, map[string]string{"password": imaptest.Password})
}

// addMailbox connects another mailbox for user, its id made from alias.
func (e *env) addMailbox(user, alias string) string {
	id := fmt.Sprintf("mb_%016x", fnv64(user+"/"+alias))
	e.addAccount(user, id, alias, alias+"@example.test", false)
	return id
}

func fnv64(s string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(s))
	return h.Sum64()
}

// account is a mailbox as the platform holds it.
func (e *env) account(user, id string) (fake.Account, bool) { return e.rt.Accounts.Get(user, id) }

// set changes one of a mailbox's settings or attributes. The fake keeps
// accounts in a list it only appends to, so the accounts are copied into
// a new one, between requests.
func (e *env) set(user, id string, change func(*fake.Account)) {
	e.t.Helper()
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, ok := e.rt.Accounts.Get(user, id); !ok {
		e.t.Fatalf("no account %s", id)
	}
	next := &fake.Accounts{}
	for _, u := range []string{"alice", "mallory"} {
		for _, a := range e.rt.Accounts.List(u) {
			if u == user && a.ID == id {
				change(&a)
			}
			next.Add(u, a)
		}
	}
	e.rt.Accounts, e.rt.Secrets.Accounts, e.rt.Evidence.Accounts, e.rt.Links.Accounts = next, next, next, next
}

func (e *env) setting(name string, on bool) {
	e.set("alice", workID, func(a *fake.Account) { a.Settings[name] = on })
}

func (e *env) allowSend(on bool) { e.setting("send", on) }

func (e *env) now() time.Time { return e.clock.Now() }

func (e *env) ref(name string) map[string]any {
	return map[string]any{"folder": "INBOX", "uidValidity": e.uv, "uid": e.uids[name]}
}

func (e *env) draft(raw string) map[string]any {
	e.t.Helper()
	uid := e.srv.Append(e.t, "Drafts", raw, imap.FlagDraft)
	return map[string]any{"folder": "Drafts", "uidValidity": e.draftUV, "uid": uid}
}

// allLogs is everything logged: the pipeline's lines and the tools' own.
func (e *env) allLogs() string { return e.rt.Logs() + e.logs.String() }

type bearer struct {
	token string
	next  http.RoundTripper
}

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	return b.next.RoundTrip(r)
}

func (e *env) session(token string) *mcp.ClientSession { return e.sessionWith(token, nil) }

// sessionWith connects a client with opts, e.g. one that declares
// elicitation.
func (e *env) sessionWith(token string, opts *mcp.ClientOptions) *mcp.ClientSession {
	e.t.Helper()
	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0"}, opts)
	s, err := client.Connect(context.Background(), &mcp.StreamableClientTransport{
		Endpoint:   e.url,
		HTTPClient: &http.Client{Transport: bearer{token, http.DefaultTransport}},
		MaxRetries: -1,
	}, nil)
	if err != nil {
		e.t.Fatalf("connect: %v", err)
	}
	e.t.Cleanup(func() { _ = s.Close() })
	return s
}

// elicitor is a client-side elicitation handler that records what it was
// asked and answers as told.
type elicitor struct {
	mu     sync.Mutex
	asked  []*mcp.ElicitParams
	answer *mcp.ElicitResult
}

func (el *elicitor) handle(_ context.Context, req *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
	el.mu.Lock()
	defer el.mu.Unlock()
	el.asked = append(el.asked, req.Params)
	return el.answer, nil
}

func formClient(el *elicitor) *mcp.ClientOptions {
	return &mcp.ClientOptions{ElicitationHandler: el.handle}
}

func urlClient(el *elicitor) *mcp.ClientOptions {
	return &mcp.ClientOptions{ElicitationHandler: el.handle, Capabilities: &mcp.ClientCapabilities{
		Elicitation: &mcp.ElicitationCapabilities{URL: &mcp.URLElicitationCapabilities{}},
	}}
}

// sendAnswer is the person choosing Send in the form.
func sendAnswer() *mcp.ElicitResult {
	return &mcp.ElicitResult{Action: "accept", Content: map[string]any{"choice": "send"}}
}

// confirming is the person, who chooses Send whenever asked.
func (e *env) confirming() *elicitor { return &elicitor{answer: sendAnswer()} }

// client is an AI agent that shows forms, with el answering them.
func (e *env) client(token string, el *elicitor) *mcp.ClientSession {
	return e.sessionWith(token, formClient(el))
}

// manual is an AI agent that shows forms but leaves the retry to the test.
func (e *env) manual(token string) *mcp.ClientSession {
	return e.sessionWith(token, &mcp.ClientOptions{ElicitationHandler: (&elicitor{}).handle,
		MultiRoundTrip: &mcp.MultiRoundTripOptions{Disabled: true}})
}

func yes() mcp.InputResponseMap { return mcp.InputResponseMap{"send": sendAnswer()} }

func (e *env) noneSent() {
	e.t.Helper()
	if n := len(e.smtp.Messages()); n != 0 {
		e.t.Fatalf("%d messages sent", n)
	}
}

// noDial checks the outgoing server was never contacted.
func (e *env) noDial() {
	e.t.Helper()
	if d := e.smtp.Dialer.Dialled(); len(d) != 0 {
		e.t.Fatalf("SMTP dialled: %v", d)
	}
}

// call runs a tool and decodes its structured output into out. It returns
// the tool error text, or "" on success.
func call(t *testing.T, s *mcp.ClientSession, name string, args map[string]any, out any) string {
	t.Helper()
	res, err := s.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("%s: protocol error: %v", name, err)
	}
	if res.IsError {
		var texts []string
		for _, c := range res.Content {
			if tc, ok := c.(*mcp.TextContent); ok {
				texts = append(texts, tc.Text)
			}
		}
		return strings.Join(texts, " ")
	}
	if out != nil {
		raw, _ := json.Marshal(res.StructuredContent)
		if err := json.Unmarshal(raw, out); err != nil {
			t.Fatalf("%s: decode: %v", name, err)
		}
	}
	return ""
}

// told runs a tool once, without answering any question, and returns
// what the AI agent is told: the error text, the question asked (its
// first line), or the result's message.
func told(t *testing.T, s *mcp.ClientSession, params *mcp.CallToolParams) string {
	t.Helper()
	res, err := s.CallTool(context.Background(), params)
	if err != nil {
		t.Fatalf("%s: protocol error: %v", params.Name, err)
	}
	if res.IsError {
		return res.Content[0].(*mcp.TextContent).Text
	}
	for _, r := range res.InputRequests {
		if p, ok := r.(*mcp.ElicitParams); ok {
			first, _, _ := strings.Cut(p.Message, "\n")
			return first
		}
	}
	var out struct {
		Message string `json:"message"`
	}
	raw, _ := json.Marshal(res.StructuredContent)
	_ = json.Unmarshal(raw, &out)
	return out.Message
}

func tool(name string, args map[string]any) *mcp.CallToolParams {
	return &mcp.CallToolParams{Name: name, Arguments: args}
}

// asked returns the request state of a send question, asked and left
// unanswered.
func (e *env) asked(s *mcp.ClientSession, draft map[string]any) string {
	e.t.Helper()
	res, err := s.CallTool(context.Background(), tool("send_draft", map[string]any{"account": "work", "draft": draft}))
	if err != nil || res.RequestState == "" {
		e.t.Fatalf("not asked: %v %+v", err, res)
	}
	return res.RequestState
}

func answered(draft map[string]any, state string, answer *mcp.ElicitResult) *mcp.CallToolParams {
	return &mcp.CallToolParams{Name: "send_draft", Arguments: map[string]any{"account": "work", "draft": draft},
		InputResponses: mcp.InputResponseMap{"send": answer}, RequestState: state}
}

// confirmation is the platform's record of the send question asked with
// state.
func (e *env) confirmation(state string) fake.Confirmation {
	e.t.Helper()
	c, ok := e.rt.Confirm.Get(confirmID(state))
	if !ok {
		e.t.Fatalf("no confirmation for state %q", state)
	}
	return c
}

// confirmID is the confirmation a question's request state names, or a
// state naming id.
func confirmID(state string) string {
	var st struct {
		Confirmation string `json:"c"`
	}
	b, _ := base64.RawURLEncoding.DecodeString(state)
	_ = json.Unmarshal(b, &st)
	return st.Confirmation
}

func stateFor(id string) string {
	b, _ := json.Marshal(map[string]string{"c": id})
	return base64.RawURLEncoding.EncodeToString(b)
}

// sends are the send attempts recorded as evidence.
func (e *env) sends() []fake.EvidenceRecord {
	var out []fake.EvidenceRecord
	for _, r := range e.rt.Evidence.Records() {
		if r.Action == "send" {
			out = append(out, r)
		}
	}
	return out
}

// memLimiter is an in-memory send limiter.
type memLimiter struct {
	mu     sync.Mutex
	now    func() time.Time
	counts map[string]int
}

func (l *memLimiter) key(key string, window time.Duration) string {
	return key + "@" + l.now().Truncate(window).String()
}

func (l *memLimiter) Allow(_ context.Context, key string, limit int, window time.Duration) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.counts == nil {
		l.counts = map[string]int{}
	}
	k := l.key(key, window)
	if l.counts[k] >= limit {
		return false, nil
	}
	l.counts[k]++
	return true, nil
}

func (l *memLimiter) Exhausted(_ context.Context, key string, limit int, window time.Duration) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.counts[l.key(key, window)] >= limit, nil
}

var _ tools.Runtime = (*fake.Runtime)(nil)
