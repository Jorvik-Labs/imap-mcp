package imapx

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapclient"
)

// maxThreadIDs bounds the Message-IDs used to search for related messages.
const maxThreadIDs = 40

// Thread returns the conversation containing ref, oldest first, at most
// MaxPageSize messages (the newest are kept). In ref's folder it uses server
// THREAD=REFERENCES when advertised, otherwise it follows Message-ID,
// In-Reply-To and References headers. It then adds the conversation's
// messages from the Sent folder and the inbox (whichever ref isn't in), so
// the user's own replies appear.
func (c *Conn) Thread(ctx context.Context, ref Ref) ([]Summary, error) {
	if err := c.own(ref); err != nil {
		return nil, err
	}
	if err := c.selectRef(ctx, ref.Folder, ref.UIDValidity, true); err != nil {
		return nil, err
	}
	refsSection := &imap.FetchItemBodySection{
		Specifier: imap.PartSpecifierHeader, HeaderFields: []string{"References"}, Peek: true,
	}
	root, err := c.fetchOne(ctx, imap.UID(ref.UID), &imap.FetchOptions{
		UID: true, Envelope: true, BodySection: []*imap.FetchItemBodySection{refsSection},
	})
	if err != nil {
		return nil, err
	}

	var uids []imap.UID
	subject := ""
	if root.Envelope != nil {
		subject = BaseSubject(root.Envelope.Subject)
	}
	if slices.Contains(c.c.Caps().ThreadAlgorithms(), imap.ThreadReferences) && subject != "" {
		// Narrow the server-side threading to the base subject; REFERENCES
		// threading groups by subject as well, so the thread is inside it.
		var threads []imapclient.ThreadData
		err := c.do(ctx, func() error {
			var err error
			threads, err = c.c.UIDThread(&imapclient.ThreadOptions{
				Algorithm:      imap.ThreadReferences,
				SearchCriteria: &imap.SearchCriteria{Header: []imap.SearchCriteriaHeaderField{{Key: "Subject", Value: subject}}},
			}).Wait()
			return err
		})
		if err != nil {
			return nil, fmt.Errorf("imapx: thread: %w", err)
		}
		for _, u := range FindThread(threads, ref.UID) {
			uids = append(uids, imap.UID(u))
		}
	}
	if len(uids) == 0 {
		ids := map[string]bool{}
		addIDs(ids, root)
		uids, err = c.threadByHeaders(ctx, ids)
		if err != nil {
			return nil, err
		}
	}
	if !slices.Contains(uids, imap.UID(ref.UID)) {
		uids = append(uids, imap.UID(ref.UID))
	}
	// Keep the newest when the thread is long.
	slices.Sort(uids)
	if len(uids) > MaxPageSize {
		uids = uids[len(uids)-MaxPageSize:]
	}

	msgs, err := c.summaries(ctx, ref.Folder, ref.UIDValidity, uids)
	if err != nil {
		return nil, err
	}

	// The conversation's Message-IDs, to find it in the other folders.
	ids := map[string]bool{}
	addIDs(ids, root)
	if err := c.addThreadIDs(ctx, ids, uids); err != nil {
		return nil, err
	}
	for _, folder := range c.relatedFolders(ctx, ref.Folder) {
		uv, err := c.selectFolder(ctx, folder, true)
		if err != nil {
			continue // a folder we can't open just isn't searched
		}
		more, err := c.threadByHeaders(ctx, ids)
		if err != nil {
			return nil, err
		}
		extra, err := c.summaries(ctx, folder, uv, more)
		if err != nil {
			return nil, err
		}
		msgs = append(msgs, extra...)
	}

	sort.SliceStable(msgs, func(i, j int) bool { return msgs[i].Date.Before(msgs[j].Date) })
	if len(msgs) > MaxPageSize {
		msgs = msgs[len(msgs)-MaxPageSize:]
	}
	return msgs, nil
}

// relatedFolders are where the rest of a conversation lives: Sent and the
// inbox, minus the folder already searched.
func (c *Conn) relatedFolders(ctx context.Context, searched string) []string {
	var out []string
	if sent, err := c.SpecialFolder(ctx, "sent"); err == nil && sent != searched {
		out = append(out, sent)
	}
	if !strings.EqualFold(searched, "INBOX") {
		out = append(out, "INBOX")
	}
	return out
}

// addThreadIDs adds the Message-IDs and references of uids (in the selected
// folder) to ids.
func (c *Conn) addThreadIDs(ctx context.Context, ids map[string]bool, uids []imap.UID) error {
	if len(uids) == 0 || len(ids) >= maxThreadIDs {
		return nil
	}
	bufs, err := c.fetchMany(ctx, uids, &imap.FetchOptions{
		UID: true, Envelope: true, BodySection: []*imap.FetchItemBodySection{{
			Specifier: imap.PartSpecifierHeader, HeaderFields: []string{"References"}, Peek: true,
		}},
	})
	if err != nil {
		return fmt.Errorf("imapx: thread fetch: %w", err)
	}
	for _, b := range bufs {
		addIDs(ids, b)
	}
	return nil
}

func addIDs(ids map[string]bool, b *imapFetchBuffer) {
	add := func(id string) {
		if validMsgID(id) && len(ids) < maxThreadIDs {
			ids[id] = true
		}
	}
	if e := b.Envelope; e != nil {
		add(e.MessageID)
		for _, id := range e.InReplyTo {
			add(id)
		}
	}
	for _, id := range parseMsgIDs(headerValue(b.FindBodySection(&imap.FetchItemBodySection{
		Specifier: imap.PartSpecifierHeader, HeaderFields: []string{"References"}, Peek: true,
	}), "References")) {
		add(id)
	}
}

// threadByHeaders finds messages whose Message-ID, In-Reply-To or References
// mention any known id, then repeats once with ids learned from the matches
// (to pick up siblings that reference only the root).
func (c *Conn) threadByHeaders(ctx context.Context, ids map[string]bool) ([]imap.UID, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	found := map[imap.UID]bool{}
	for round := 0; round < 2; round++ {
		before := len(ids)
		var leaves []imap.SearchCriteria
		for id := range ids {
			for _, h := range []string{"Message-ID", "In-Reply-To", "References"} {
				leaves = append(leaves, imap.SearchCriteria{Header: []imap.SearchCriteriaHeaderField{{Key: h, Value: id}}})
			}
		}
		matches, err := c.uidSearch(ctx, orAll(leaves))
		if err != nil {
			return nil, fmt.Errorf("imapx: thread search: %w", err)
		}
		var fresh []imap.UID
		for _, u := range matches {
			if !found[u] {
				found[u] = true
				fresh = append(fresh, u)
			}
		}
		if round == 1 || len(fresh) == 0 || len(ids) >= maxThreadIDs {
			break
		}
		if len(fresh) > MaxPageSize {
			fresh = fresh[len(fresh)-MaxPageSize:]
		}
		bufs, err := c.fetchMany(ctx, fresh, &imap.FetchOptions{
			UID: true, Envelope: true, BodySection: []*imap.FetchItemBodySection{{
				Specifier: imap.PartSpecifierHeader, HeaderFields: []string{"References"}, Peek: true,
			}},
		})
		if err != nil {
			return nil, fmt.Errorf("imapx: thread fetch: %w", err)
		}
		for _, b := range bufs {
			addIDs(ids, b)
		}
		if len(ids) == before {
			break
		}
	}
	out := make([]imap.UID, 0, len(found))
	for u := range found {
		out = append(out, u)
	}
	return out, nil
}

// orAll combines criteria with OR as a balanced tree.
func orAll(cs []imap.SearchCriteria) *imap.SearchCriteria {
	switch len(cs) {
	case 0:
		return &imap.SearchCriteria{}
	case 1:
		return &cs[0]
	}
	mid := len(cs) / 2
	return &imap.SearchCriteria{Or: [][2]imap.SearchCriteria{{*orAll(cs[:mid]), *orAll(cs[mid:])}}}
}

// FindThread returns every UID in the top-level thread containing uid.
func FindThread(threads []imapclient.ThreadData, uid uint32) []uint32 {
	for _, t := range threads {
		all := flatten(t, nil)
		if slices.Contains(all, uid) {
			return all
		}
	}
	return nil
}

func flatten(t imapclient.ThreadData, out []uint32) []uint32 {
	out = append(out, t.Chain...)
	for _, s := range t.SubThreads {
		out = flatten(s, out)
	}
	return out
}

var subjectPrefix = regexp.MustCompile(`(?i)^\s*((re|fwd?|aw|wg|sv|vs)\s*(\[\d+\])?\s*:|\[[^\]]*\])\s*`)

// BaseSubject strips reply/forward prefixes and list tags (RFC 5256 style,
// simplified). It looks at the first maxSubject bytes only: a sender could
// otherwise make it strip a megabyte of "Re:" one at a time.
func BaseSubject(s string) string {
	s, _ = truncate(s, maxSubject)
	s = strings.TrimSpace(s)
	for {
		t := subjectPrefix.ReplaceAllString(s, "")
		if t == s {
			break
		}
		s = t
	}
	s = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(s), "(fwd)"))
	return s
}
