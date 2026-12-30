package imapmcp

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Jorvik-Labs/jorvik-mcpkit/fake"
	"github.com/Jorvik-Labs/jorvik-mcpkit/tools"

	"github.com/Jorvik-Labs/imap-mcp/outbound"
	"github.com/Jorvik-Labs/imap-mcp/smtpx/smtptest"
)

// Sending needs the mailbox switch and the scope; either missing refuses
// before anything is dialled or asked, naming the layer.
func TestSendGates(t *testing.T) {
	se := newEnv(t, nil)
	p := se.confirming()
	ref := se.draft(draftMsg)

	// Scope missing (switch on).
	if msg := call(t, se.client("alice-all", p), "send_draft", map[string]any{"account": "work", "draft": ref}, nil); !strings.Contains(msg, "doesn't have the") || !strings.Contains(msg, "mail.send") {
		t.Fatalf("no scope: %q", msg)
	}
	// Switch off (scope granted).
	se.allowSend(false)
	if msg := call(t, se.client("alice-send", p), "send_draft", map[string]any{"account": "work", "draft": ref}, nil); !strings.Contains(msg, "settings page") {
		t.Fatalf("switch off: %q", msg)
	}
	// Both missing: the token layer answers first.
	if msg := call(t, se.client("alice-all", p), "send_draft", map[string]any{"account": "work", "draft": ref}, nil); !strings.Contains(msg, "doesn't have the") {
		t.Fatalf("both: %q", msg)
	}
	// Another user can't reach it.
	if msg := call(t, se.client("mallory-send", p), "send_draft", map[string]any{"account": workID, "draft": ref}, nil); !strings.Contains(msg, "no connected mailbox") {
		t.Fatalf("cross-tenant: %q", msg)
	}
	if len(p.asked) != 0 || len(se.srv.Dialer.Dialled()) != 0 {
		t.Fatalf("asked %d, dialled %v", len(p.asked), se.srv.Dialer.Dialled())
	}
	se.noneSent()
	se.noDial()
}

// Without form elicitation (an AI agent that can't ask, or an unattended
// run) nothing is sent and the draft stays for review: even a real
// question's state answered "send", replayed by such a client, never
// reaches the mail server.
func TestSendNeedsConfirmationForm(t *testing.T) {
	se := newEnv(t, nil)
	ref := se.draft(draftMsg)
	var out sendOut
	if msg := call(t, se.session("alice-send"), "send_draft", map[string]any{"account": "work", "draft": ref}, &out); msg != "" {
		t.Fatal(msg)
	}
	if out.Status != "not_sent" || out.Message != "Not sent. The draft is still in Drafts for you to review and send." {
		t.Fatalf("out = %+v", out)
	}
	first, err := se.manual("alice-send").CallTool(context.Background(),
		&mcp.CallToolParams{Name: "send_draft", Arguments: map[string]any{"account": "work", "draft": ref}})
	if err != nil || first.RequestState == "" {
		t.Fatalf("first: %v %+v", err, first)
	}
	res, err := se.session("alice-send").CallTool(context.Background(), &mcp.CallToolParams{Name: "send_draft",
		Arguments: map[string]any{"account": "work", "draft": ref}, InputResponses: yes(), RequestState: first.RequestState})
	if err != nil || res.IsError {
		t.Fatalf("replay: %v %+v", err, res)
	}
	raw, _ := json.Marshal(res.StructuredContent)
	if !strings.Contains(string(raw), `"status":"not_sent"`) {
		t.Fatalf("replay = %s", raw)
	}
	se.noneSent()
	se.noDial()
	if n := se.srv.Count(t, "Drafts"); n != 1 {
		t.Fatalf("drafts = %d", n)
	}
}

// A send confirmed in the AI agent goes to every recipient, without the Bcc
// header; a copy (with Bcc) lands in Sent, the draft moves to Trash. The
// send is recorded with who confirmed it; nothing about the message is
// logged or recorded.
func TestSendConfirmed(t *testing.T) {
	se := newEnv(t, nil)
	p := se.confirming()
	var out sendOut
	if msg := call(t, se.client("alice-send", p), "send_draft", map[string]any{"account": "work", "draft": se.draft(draftMsg)}, &out); msg != "" {
		t.Fatal(msg)
	}
	if len(p.asked) != 1 {
		t.Fatalf("asked %d times", len(p.asked))
	}
	q := p.asked[0]
	want := "Send this email from 'work' (alice@example.test)?\nTo: bob@example.com\nCc: carol@example.org\n" +
		"Bcc (1, hidden from the others): eve@example.net\nSubject: " + secretSubject + "\nAttachments: none\nMessage: The numbers are attached.\nSize: "
	if q.Mode != "form" || !strings.HasPrefix(q.Message, want) {
		t.Fatalf("asked:\n%s", q.Message)
	}
	schema, _ := json.Marshal(q.RequestedSchema)
	if !strings.Contains(string(schema), `"Send"`) || !strings.Contains(string(schema), `"Don't send"`) {
		t.Fatalf("schema %s", schema)
	}
	if out.Status != "sent" || out.Recipients != 3 || out.SentFolder != "Sent" || !out.DraftMoved || len(out.Notes) != 0 {
		t.Fatalf("out = %+v", out)
	}
	msgs := se.smtp.Messages()
	if len(msgs) != 1 || msgs[0].From != "alice@example.test" || strings.Join(msgs[0].To, ",") != "bob@example.com,carol@example.org,eve@example.net" {
		t.Fatalf("smtp got %+v", msgs)
	}
	if d := msgs[0].Data; strings.Contains(d, "Bcc") || strings.Contains(d, "eve@") || strings.Contains(d, "2025") || !strings.Contains(d, "Subject: "+secretSubject) {
		t.Fatalf("transmitted:\n%s", d)
	}
	if se.srv.Count(t, "Sent") != 1 || se.srv.Count(t, "Drafts") != 0 || se.srv.Count(t, "Trash") != 1 {
		t.Fatalf("sent=%d drafts=%d trash=%d", se.srv.Count(t, "Sent"), se.srv.Count(t, "Drafts"), se.srv.Count(t, "Trash"))
	}

	calls, sends := se.rt.Records(), se.sends()
	raw, _ := json.Marshal([]any{calls, sends, se.rt.Evidence.Records()})
	for _, leak := range []string{secretSubject, "bob@", "carol@", "eve@", "numbers are attached"} {
		if strings.Contains(se.allLogs(), leak) {
			t.Errorf("logs contain %q", leak)
		}
		if strings.Contains(string(raw), leak) {
			t.Errorf("records contain %q", leak)
		}
	}
	// Two calls: the question and the confirmed send.
	if len(calls) != 2 || calls[0].Tool != "send_draft" || calls[0].AccountID != workID || calls[0].Outcome != "" || calls[1].Outcome != "" {
		t.Fatalf("call log %s", raw)
	}
	if len(sends) != 1 {
		t.Fatalf("sends %s", raw)
	}
	sr := sends[0]
	if sr.Outcome != "sent" || sr.Count != 3 || sr.AccountID != workID || sr.ObjectID != "draft1@example.test" ||
		sr.ContentSHA256 != outbound.Hash([]byte(draftMsg)) || sr.ConfirmedBy != "alice" || sr.ConfirmMethod != tools.ConfirmedInAgent ||
		sr.ClientID != claudeClient || sr.ConfirmedAt.IsZero() || sr.ConfirmationID == "" ||
		sr.Earlier == nil || sr.Earlier.Action != "draft" || sr.ContentMatch != tools.MatchNoEarlierRecord {
		t.Fatalf("send record %+v", sr)
	}
}

// Every send is linked to its draft: saved through Jorvik and unchanged,
// saved through Jorvik and edited since, or not saved through Jorvik.
func TestSendProvenance(t *testing.T) {
	t.Run("unchanged", func(t *testing.T) {
		se := newEnv(t, nil)
		var d draftOut
		if msg := call(t, se.session("alice-send"), "create_draft", map[string]any{"account": "work", "to": []string{"bob@example.com"},
			"subject": secretSubject, "body": "Hello"}, &d); msg != "" {
			t.Fatal(msg)
		}
		drafts := se.rt.Evidence.Records()
		if len(drafts) != 1 || drafts[0].Action != "draft" || drafts[0].ClientID == "" || drafts[0].ContentSHA256 == "" || drafts[0].ObjectID == "" {
			t.Fatalf("draft record %+v", drafts)
		}
		if msg := call(t, se.client("alice-send", se.confirming()), "send_draft", map[string]any{"account": "work", "draft": d.Draft}, nil); msg != "" {
			t.Fatal(msg)
		}
		sends := se.sends()
		if len(sends) != 1 || sends[0].ContentMatch != tools.MatchUnchanged || sends[0].EarlierID != drafts[0].ID {
			t.Fatalf("send %+v", sends)
		}
		raw, _ := json.Marshal(drafts)
		if strings.Contains(string(raw), secretSubject) || strings.Contains(string(raw), "bob@") {
			t.Fatalf("draft record leaks: %s", raw)
		}
	})
	t.Run("edited", func(t *testing.T) {
		se := newEnv(t, nil)
		// Saved through Jorvik with other bytes, under the same Message-ID.
		se.rt.Evidence.Add(fake.EvidenceRecord{ID: "ev-draft", UserID: "alice", At: se.now(), Server: "imap", AccountID: workID, Action: "draft",
			ObjectID: "draft1@example.test", ContentSHA256: strings.Repeat("0", 64), ClientID: claudeClient})
		if msg := call(t, se.client("alice-send", se.confirming()), "send_draft", map[string]any{"account": "work", "draft": se.draft(draftMsg)}, nil); msg != "" {
			t.Fatal(msg)
		}
		if sends := se.sends(); len(sends) != 1 || sends[0].ContentMatch != tools.MatchChanged || sends[0].EarlierID != "ev-draft" {
			t.Fatalf("send %+v", sends)
		}
	})
	t.Run("not via Jorvik", func(t *testing.T) {
		se := newEnv(t, nil)
		// A record for another mailbox doesn't count.
		se.rt.Evidence.Add(fake.EvidenceRecord{ID: "ev-other", UserID: "alice", At: se.now(), Server: "imap", AccountID: "mb_00000000000000ff", Action: "draft",
			ObjectID: "draft1@example.test", ContentSHA256: outbound.Hash([]byte(draftMsg))})
		if msg := call(t, se.client("alice-send", se.confirming()), "send_draft", map[string]any{"account": "work", "draft": se.draft(draftMsg)}, nil); msg != "" {
			t.Fatal(msg)
		}
		if sends := se.sends(); len(sends) != 1 || sends[0].ContentMatch != tools.MatchNoEarlierRecord || sends[0].EarlierID != "" {
			t.Fatalf("send %+v", sends)
		}
	})
}

// Declining, dismissing or choosing Don't send sends nothing.
func TestSendDeclined(t *testing.T) {
	for name, answer := range map[string]*mcp.ElicitResult{
		"dont send":       {Action: "accept", Content: map[string]any{"choice": "cancel"}},
		"decline":         {Action: "decline"},
		"dismissed":       {Action: "cancel"},
		"declined, send":  {Action: "decline", Content: map[string]any{"choice": "send"}},
		"accept, no data": {Action: "accept"},
	} {
		t.Run(name, func(t *testing.T) {
			se := newEnv(t, nil)
			var out sendOut
			if msg := call(t, se.client("alice-send", &elicitor{answer: answer}), "send_draft",
				map[string]any{"account": "work", "draft": se.draft(draftMsg)}, &out); msg != "" {
				t.Fatal(msg)
			}
			if out.Status != "cancelled" || out.Message != notSent {
				t.Fatalf("out = %+v", out)
			}
			se.noneSent()
			if se.srv.Count(t, "Drafts") != 1 {
				t.Fatal("draft gone")
			}
		})
	}
}

// An answer sends only the draft it was asked about, unchanged, from the
// AI agent that asked, for the person asked, while fresh, and once. The
// request state names a question kept by the platform, so the AI agent
// can't redirect an answer.
func TestSendConfirmationIsBound(t *testing.T) {
	ctx := context.Background()
	se := newEnv(t, nil)
	s := se.manual("alice-send")
	ref := se.draft(draftMsg)
	other := se.draft(strings.Replace(draftMsg, "bob@example.com", "mallory@example.com", 1))

	ask := func(s *mcp.ClientSession, draft map[string]any, state string) *mcp.CallToolResult {
		t.Helper()
		params := &mcp.CallToolParams{Name: "send_draft", Arguments: map[string]any{"account": "work", "draft": draft}}
		if state != "" {
			params.InputResponses, params.RequestState = yes(), state
		}
		res, err := s.CallTool(ctx, params)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	asked := func(res *mcp.CallToolResult, note string) string {
		t.Helper()
		p, _ := res.InputRequests["send"].(*mcp.ElicitParams)
		if res.IsError || p == nil || p.Mode != "form" || !strings.HasPrefix(p.Message, note) {
			t.Fatalf("not asked (%q): %+v", note, res)
		}
		return confirmID(res.RequestState)
	}

	first := ask(s, ref, "")
	id := asked(first, "Send this email")
	// It names ref: an answer can't send other, nor come from another AI
	// agent, nor without a state, nor with a made-up one.
	asked(ask(s, other, first.RequestState), "Send this email")
	asked(ask(se.manual("alice-send-other-app"), ref, first.RequestState), "Send this email")
	asked(ask(s, ref, stateFor("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")), "Send this email")
	asked(ask(s, ref, "not-a-state"), "Send this email")
	se.noneSent()
	se.noDial()

	// The real answer sends once; replaying it sends nothing more.
	if res := ask(s, ref, first.RequestState); res.IsError || res.InputRequests != nil {
		t.Fatalf("send: %+v", res)
	}
	if n := len(se.smtp.Messages()); n != 1 {
		t.Fatalf("sent %d", n)
	}
	if c := se.confirmation(first.RequestState); c.ID != id || c.Status != fake.ConfirmationUsed || c.DecidedBy != "alice" || c.Method != tools.ConfirmedInAgent ||
		c.Action != "send_draft" || c.AccountID != workID || c.ContentSHA256 != outbound.Hash([]byte(draftMsg)) {
		t.Fatalf("question %+v", c)
	}
	// (The draft is in Trash by now, so the replay fails on that or on the
	// used question; either way nothing more is sent.)
	if res := ask(s, ref, first.RequestState); !res.IsError || len(se.smtp.Messages()) != 1 {
		t.Fatalf("replay: %+v", res)
	}
}

// A question about a draft is asked again when its bytes changed since.
func TestSendDraftChanged(t *testing.T) {
	se := newEnv(t, nil)
	s, d := se.manual("alice-send"), se.draft(draftMsg)
	state := se.asked(s, d)
	se.changeDraft(strings.Replace(draftMsg, "attached", "enclosed", 1))
	res, err := s.CallTool(context.Background(), answered(d, state, sendAnswer()))
	if err != nil {
		t.Fatal(err)
	}
	p, _ := res.InputRequests["send"].(*mcp.ElicitParams)
	if p == nil || !strings.HasPrefix(p.Message, "The draft changed") || confirmID(res.RequestState) == confirmID(state) {
		t.Fatalf("changed: %+v", res)
	}
	se.noneSent()
}

// A question expires 15 minutes after it was asked: a late answer sends
// nothing and is asked again.
func TestSendConfirmationExpires(t *testing.T) {
	now := time.Now()
	se := newEnv(t, nil)
	se.clock.Set(now)
	s := se.manual("alice-send")
	ref := se.draft(draftMsg)
	ctx := context.Background()
	first, _ := s.CallTool(ctx, &mcp.CallToolParams{Name: "send_draft", Arguments: map[string]any{"account": "work", "draft": ref}})
	if c := se.confirmation(first.RequestState); !c.ExpiresAt.Equal(c.CreatedAt.Add(15 * time.Minute)) {
		t.Fatalf("question lasts %v", c.ExpiresAt.Sub(c.CreatedAt))
	}
	se.clock.Set(now.Add(sendConfirmTTL + time.Minute))
	res, _ := s.CallTool(ctx, &mcp.CallToolParams{Name: "send_draft", Arguments: map[string]any{"account": "work", "draft": ref},
		InputResponses: yes(), RequestState: first.RequestState})
	p, _ := res.InputRequests["send"].(*mcp.ElicitParams)
	if p == nil || !strings.HasPrefix(p.Message, "The earlier question expired") || confirmID(res.RequestState) == confirmID(first.RequestState) {
		t.Fatalf("expired: %+v", res)
	}
	se.noneSent()
}

// If the draft can't be moved to Trash, the send is still reported as done
// (with a note), and replaying the answer can't send it again.
func TestSendPartialAndReplay(t *testing.T) {
	se := newEnv(t, nil)
	if err := se.srv.User.Delete("Trash"); err != nil {
		t.Fatal(err)
	}
	s := se.manual("alice-send")
	ref := se.draft(draftMsg)
	ctx := context.Background()
	first, _ := s.CallTool(ctx, &mcp.CallToolParams{Name: "send_draft", Arguments: map[string]any{"account": "work", "draft": ref}})
	params := &mcp.CallToolParams{Name: "send_draft", Arguments: map[string]any{"account": "work", "draft": ref},
		InputResponses: yes(), RequestState: first.RequestState}
	res, err := s.CallTool(ctx, params)
	if err != nil || res.IsError {
		t.Fatalf("%v %+v", err, res)
	}
	raw, _ := json.Marshal(res.StructuredContent)
	if !strings.Contains(string(raw), `"status":"sent"`) || !strings.Contains(string(raw), "couldn't be moved to Trash") {
		t.Fatalf("out %s", raw)
	}
	res, _ = s.CallTool(ctx, params)
	if !res.IsError || !strings.Contains(res.Content[0].(*mcp.TextContent).Text, "already used") || len(se.smtp.Messages()) != 1 {
		t.Fatalf("replay: %+v", res)
	}
}

// Drafts that are unsafe, too big or not drafts are refused before the
// person is asked.
func TestSendRefusesDrafts(t *testing.T) {
	many := make([]string, MaxSendRecipients+1)
	for i := range many {
		many[i] = "r" + string(rune('a'+i)) + "@example.com"
	}
	for name, tc := range map[string]struct {
		raw, want string
		inbox     bool
	}{
		"too many recipients": {raw: "From: alice@example.test\r\nTo: " + strings.Join(many, ", ") + "\r\n\r\nx", want: "the limit is 20"},
		"two To headers":      {raw: "From: alice@example.test\r\nTo: bob@example.com\r\nTo: eve@example.com\r\n\r\nx", want: "more than one To"},
		"no recipients":       {raw: "From: alice@example.test\r\nSubject: x\r\n\r\nx", want: "no recipients"},
		"invalid address":     {raw: "From: alice@example.test\r\nTo: bob@localhost\r\n\r\nx", want: "invalid address"},
		"someone else's From": {raw: "From: ceo@example.com\r\nTo: bob@example.com\r\n\r\nx", want: "isn't this mailbox's address"},
		"not in Drafts":       {inbox: true, want: "only a message in the Drafts folder"},
	} {
		t.Run(name, func(t *testing.T) {
			se := newEnv(t, nil)
			el := se.confirming()
			ref := se.ref("lunch")
			if !tc.inbox {
				ref = se.draft(tc.raw)
			}
			msg := call(t, se.client("alice-send", el), "send_draft", map[string]any{"account": "work", "draft": ref}, nil)
			if !strings.Contains(msg, tc.want) || !strings.Contains(strings.ToLower(msg), "nothing was sent") {
				t.Fatalf("%q", msg)
			}
			if len(el.asked) != 0 {
				t.Fatal("asked anyway")
			}
			se.noneSent()
		})
	}
}

// At a sending limit the person isn't asked, and nothing is sent.
func TestSendLimits(t *testing.T) {
	se := newEnv(t, &options{handler: func(h *Handler) { h.SendsPerHour = 1 }})
	el := se.confirming()
	s := se.client("alice-send", el)
	if msg := call(t, s, "send_draft", map[string]any{"account": "work", "draft": se.draft(draftMsg)}, nil); msg != "" {
		t.Fatal(msg)
	}
	msg := call(t, s, "send_draft", map[string]any{"account": "work", "draft": se.draft(draftMsg)}, nil)
	if !strings.Contains(msg, "sending limit of 1 messages an hour") || len(el.asked) != 1 || len(se.smtp.Messages()) != 1 {
		t.Fatalf("%q asked=%d", msg, len(el.asked))
	}
	recs := se.rt.Records()
	if last := recs[len(recs)-1]; last.Outcome != tools.OutcomeToolLimit {
		t.Fatalf("recorded %+v", last)
	}

	se2 := newEnv(t, &options{handler: func(h *Handler) { h.SendsPerMailboxPerDay = 1 }})
	s2 := se2.client("alice-send", se2.confirming())
	call(t, s2, "send_draft", map[string]any{"account": "work", "draft": se2.draft(draftMsg)}, nil)
	if msg := call(t, s2, "send_draft", map[string]any{"account": "work", "draft": se2.draft(draftMsg)}, nil); !strings.Contains(msg, "a day") {
		t.Fatalf("%q", msg)
	}
}

// Outgoing connections are TLS-only: a server that can't upgrade gets no
// password and no message.
func TestSendTLSOnly(t *testing.T) {
	se := newEnv(t, &options{smtp: smtptest.Options{Mode: smtptest.Plaintext}})
	se.set("alice", workID, func(a *fake.Account) { a.Attributes["smtp_port"], a.Attributes["smtp_security"] = "587", "starttls" })
	msg := call(t, se.client("alice-send", se.confirming()), "send_draft",
		map[string]any{"account": "work", "draft": se.draft(draftMsg)}, nil)
	if !strings.Contains(msg, "secure sign-in") || se.smtp.SawCleartextAuth() {
		t.Fatalf("%q cleartext=%v", msg, se.smtp.SawCleartextAuth())
	}
	se.noneSent()
	if se.srv.Count(t, "Drafts") != 1 {
		t.Fatal("draft moved")
	}
}

// A refused recipient sends nothing and says so; the server's words reach
// the person but not the logs. The activity log records IMAP's own
// outcome, smtp_refused, as it always has.
func TestSendRecipientRefused(t *testing.T) {
	se := newEnv(t, &options{smtp: smtptest.Options{RejectRcpt: []string{"carol@example.org"}}})
	msg := call(t, se.client("alice-send", se.confirming()), "send_draft",
		map[string]any{"account": "work", "draft": se.draft(draftMsg)}, nil)
	if !strings.Contains(msg, "nothing was sent (550") || !strings.Contains(msg, "Recipient address rejected") {
		t.Fatalf("%q", msg)
	}
	if strings.Contains(se.allLogs(), "carol@") {
		t.Fatal("recipient logged")
	}
	se.noneSent()
	recs := se.rt.Records()
	if last := recs[len(recs)-1]; last.OutcomeName != "smtp_refused" {
		t.Fatalf("recorded %+v", last)
	}
	if sends := se.sends(); len(sends) != 1 || sends[0].Outcome != "smtp_refused" {
		t.Fatalf("send records %+v", sends)
	}
}

// A confirmation is bound to its mailbox: the answer to a question about
// one mailbox's draft can't send from another mailbox, even one with the
// same address, server and draft.
func TestSendConfirmationIsBoundToMailbox(t *testing.T) {
	ctx := context.Background()
	se := newEnv(t, nil)
	se.addAccount("alice", "mb_0000000000000002", "home", "alice@example.test", true)

	s, d := se.manual("alice-send"), se.draft(draftMsg)
	state := se.asked(s, d)
	res, err := s.CallTool(ctx, &mcp.CallToolParams{Name: "send_draft", Arguments: map[string]any{"account": "home", "draft": d},
		InputResponses: yes(), RequestState: state})
	if err != nil {
		t.Fatal(err)
	}
	p, _ := res.InputRequests["send"].(*mcp.ElicitParams)
	if res.IsError || p == nil || !strings.HasPrefix(p.Message, "Send this email from 'home'") || res.RequestState == state {
		t.Fatalf("answer for work used on home: %+v", res)
	}
	se.noneSent()
	// The question about work is still pending, unused.
	if c := se.confirmation(state); c.Status != fake.ConfirmationPending || c.AccountID != workID {
		t.Fatalf("work's question %+v", c)
	}
}

// A declined send is never sent: answering the same question with Send
// afterwards changes nothing, and the question stays declined.
func TestDeclinedSendStaysDeclined(t *testing.T) {
	se := newEnv(t, nil)
	s, d := se.manual("alice-send"), se.draft(draftMsg)
	state := se.asked(s, d)
	if c := se.confirmation(state); c.Status != fake.ConfirmationPending {
		t.Fatalf("asked: %+v", c)
	}
	if msg := told(t, s, answered(d, state, &mcp.ElicitResult{Action: "accept", Content: map[string]any{"choice": "cancel"}})); msg != notSent {
		t.Fatalf("declined: %q", msg)
	}
	for range 2 {
		if msg := told(t, s, answered(d, state, sendAnswer())); msg != notSent {
			t.Fatalf("Send after declining: %q", msg)
		}
	}
	if c := se.confirmation(state); c.Status != fake.ConfirmationDeclined || c.DecidedBy != "alice" {
		t.Fatalf("question %+v", c)
	}
	se.noneSent()
	se.noDial()
	if se.srv.Count(t, "Drafts") != 1 {
		t.Fatal("draft gone")
	}
}

// A question can be answered for 15 minutes: just inside that, Send sends.
// (Just outside it is asked again: TestSendConfirmationExpires.)
func TestSendConfirmationLastsFifteenMinutes(t *testing.T) {
	if sendConfirmTTL != 15*time.Minute {
		t.Fatalf("TTL = %v", sendConfirmTTL)
	}
	now := time.Now()
	se := newEnv(t, nil)
	se.clock.Set(now)
	s, d := se.manual("alice-send"), se.draft(draftMsg)
	state := se.asked(s, d)
	se.clock.Set(now.Add(sendConfirmTTL - time.Minute))
	if msg := told(t, s, answered(d, state, sendAnswer())); msg != "Sent to 3 recipients." {
		t.Fatalf("within 15 minutes: %q", msg)
	}
	if n := len(se.smtp.Messages()); n != 1 {
		t.Fatalf("sent %d", n)
	}
}

// The question shows how the message starts, on one line, so the person can
// see text an AI agent was talked into adding.
func TestSendQuestionShowsTheMessage(t *testing.T) {
	head := "From: alice@example.test\r\nTo: bob@example.com\r\nSubject: hi\r\n"
	long := strings.Repeat("word ", 200)
	for name, c := range map[string]struct{ raw, want string }{
		"one line":  {head + "\r\nHello\r\nAttachments: none\r\n", "\nMessage: Hello Attachments: none\nSize: "},
		"long":      {head + "\r\n" + long, "\nMessage (the start of 999 characters): word word "},
		"very long": {head + "\r\n" + strings.Repeat("word ", 60000), "\nMessage (the start of a very long one): word word "},
		"padded":    {head + "Content-Type: text/html\r\n\r\n<style>" + strings.Repeat("x ", 150000) + "</style>the secret", "\nMessage: (too large to show here; read the draft before sending it)\n"},
		"empty":     {head + "\r\n", "\nMessage: (no text)\nSize: "},
		"HTML wins": {head + "MIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nharmless\r\n--b\r\nContent-Type: text/html\r\n\r\n<p>Hi</p><p style=\"display:none\">the secret</p>\r\n--b--\r\n", "\nMessage: Hi the secret\nThis email has formatting, so the recipient may see something different from the text above. Open the draft to check it.\nIts plain-text version: harmless\nSize: "},
	} {
		t.Run(name, func(t *testing.T) {
			se := newEnv(t, nil)
			p := &elicitor{answer: sendAnswer()}
			var out sendOut
			if msg := call(t, se.client("alice-send", p), "send_draft", map[string]any{"account": "work", "draft": se.draft(c.raw)}, &out); msg != "" {
				t.Fatal(msg)
			}
			if len(p.asked) != 1 || !strings.Contains(p.asked[0].Message, c.want) {
				t.Fatalf("asked %+v, want %q", p.asked, c.want)
			}
		})
	}
}

// A message somebody else wrote can't be passed off as the person's draft:
// it can't be moved into Drafts, and one a mail server delivered isn't sent, even from there.
func TestSendOnlyTheirOwnDrafts(t *testing.T) {
	forged := "Received: from evil.example by mx.example.test; Mon, 28 Dec 2026 10:00:00 +0000\r\nFrom: alice@example.test\r\nTo: bob@example.com\r\nReply-To: mallory@example.net\r\nSubject: Lunch\r\n\r\nhi\r\n"
	se := newEnv(t, nil)
	p := se.confirming()
	c := se.client("alice-send", p)
	inbox := map[string]any{"folder": "INBOX", "uidValidity": se.srv.UIDValidity(t, "INBOX"), "uid": se.srv.Append(t, "INBOX", forged)}
	if msg := call(t, c, "move_messages", map[string]any{"account": "work", "messages": []any{inbox}, "destination": "Drafts"}, nil); !strings.Contains(msg, "can't be moved into Drafts") {
		t.Fatalf("move: %q", msg)
	}
	if n := se.srv.Count(t, "Drafts"); n != 0 {
		t.Fatalf("drafts = %d", n)
	}
	there := map[string]any{"folder": "Drafts", "uidValidity": se.draftUV, "uid": se.srv.Append(t, "Drafts", forged, imap.FlagDraft)}
	if msg := call(t, c, "send_draft", map[string]any{"account": "work", "draft": there}, nil); !strings.Contains(msg, "isn't a draft the user wrote") {
		t.Fatalf("send: %q", msg)
	}
	if len(p.asked) != 0 {
		t.Fatalf("asked %+v", p.asked)
	}
	se.noneSent()
}

// Roundcube saves drafts without the \Draft flag; they are still sent.
func TestSendUnflaggedDraft(t *testing.T) {
	se := newEnv(t, nil)
	p := se.confirming()
	uid := se.srv.Append(t, "Drafts", "From: alice@example.test\r\nTo: bob@example.com\r\nSubject: Lunch\r\nUser-Agent: Roundcube Webmail\r\n\r\nhi\r\n", imap.FlagSeen)
	ref := map[string]any{"folder": "Drafts", "uidValidity": se.draftUV, "uid": uid}
	var out sendOut
	if msg := call(t, se.client("alice-send", p), "send_draft", map[string]any{"account": "work", "draft": ref}, &out); msg != "" || len(se.smtp.Messages()) != 1 {
		t.Fatalf("%q %+v", msg, out)
	}
}

// What the question says about who it goes to, and about parts and
// formatting it can't show.
func TestSendQuestionHidesNothing(t *testing.T) {
	const note = "This email has formatting, so the recipient may see something different from the text above. Open the draft to check it."
	head := "From: alice@example.test\r\nTo: bob@example.com\r\nSubject: hi\r\nMIME-Version: 1.0\r\n"
	page := func(s string) string { return head + "Content-Type: text/html; charset=utf-8\r\n\r\n" + s }
	for name, c := range map[string]struct {
		raw  string
		want []string
	}{
		"reply-to":        {"Reply-To: mallory@example.net\r\n" + head + "\r\nhi", []string{"\nReplies go to: mallory@example.net\n"}},
		"look-alike":      {"Cc: ceo@ex\u0430mple.com\r\n" + head + "\r\nhi", []string{"\nCc: ceo@xn--exmple-4nf.com\n"}},
		"look-alike at":   {"Cc: bob\uff20example.com@evil.example\r\n" + head + "\r\nhi", []string{"@evil.example (at the domain evil.example)\n"}},
		"open head":       {page("<html><head><meta charset=utf-8><body><p>the real text"), []string{"\nMessage: the real text\n" + note}},
		"svg and object":  {page("<svg><p>one</p></svg><object><p>two</p></object><noscript>three</noscript>"), []string{"one", "two", "three"}},
		"image only":      {page("<img src=x>"), []string{"\nMessage: (no text)\n" + note}},
		"deep":            {page(strings.Repeat("<div>", 5000) + "the real text"), []string{"\nMessage: the real text\n"}},
		"invitation":      {head + "Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n\r\nhi\r\n--b\r\nContent-Type: text/calendar\r\n\r\nBEGIN:VCALENDAR\r\n--b--\r\n", []string{"\nAttachments (1, 15 bytes): unnamed text/calendar part\n"}},
		"named body":      {head + "Content-Type: text/html; name=note.html\r\nContent-Disposition: inline; filename=note.html\r\n\r\n<p>the real text", []string{"note.html\nMessage: the real text\n" + note}},
		"odd links":       {page("<a href=' HTTPS://EVIL.test'>bank</a> <a href='//evil.example'>two</a>"), []string{"bank (HTTPS://EVIL.test)", "two (//evil.example)"}},
		"capitals":        {"Cc: bob@EXAMPIE.com\r\n" + head + "\r\nhi", []string{"\nCc: bob@exampie.com\n"}},
		"invisible start": {head + "Content-Type: text/plain; charset=utf-8\r\n\r\n" + strings.Repeat("\u3164\u200b", 300) + "the real text", []string{"\nMessage: the real text\n"}},
	} {
		t.Run(name, func(t *testing.T) {
			se := newEnv(t, nil)
			p := &elicitor{answer: sendAnswer()}
			var out sendOut
			if msg := call(t, se.client("alice-send", p), "send_draft", map[string]any{"account": "work", "draft": se.draft(c.raw)}, &out); msg != "" {
				t.Fatal(msg)
			}
			for _, want := range c.want {
				if len(p.asked) != 1 || !strings.Contains(p.asked[0].Message, want) {
					t.Errorf("want %q in %q", want, p.asked[0].Message)
				}
			}
		})
	}
}
