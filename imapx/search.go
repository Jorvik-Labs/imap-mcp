package imapx

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/mail"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/emersion/go-imap/v2"
)

// Ref identifies a message stably: UIDs are only meaningful together with
// the folder's UIDVALIDITY.
type Ref struct {
	Folder      string `json:"folder"`
	UIDValidity uint32 `json:"uidValidity"`
	UID         uint32 `json:"uid"`
	// Mailbox is the ID of the connected mailbox the message is in, when the
	// Conn was told (SetMailbox). A ref used against another mailbox is
	// refused with ErrOtherMailbox instead of a misleading "folder reset".
	Mailbox string `json:"mailbox,omitempty"`
}

// Address is one sender or recipient.
type Address struct {
	Name  string `json:"name,omitempty"`
	Email string `json:"email"`
}

// Summary is the envelope-level view of a message.
type Summary struct {
	Ref     Ref       `json:"ref"`
	Date    time.Time `json:"date"`
	From    []Address `json:"from,omitempty"`
	To      []Address `json:"to,omitempty"`
	Cc      []Address `json:"cc,omitempty"`
	Subject string    `json:"subject"`
	// RecipientsOmitted is how many To and Cc addresses aren't listed.
	RecipientsOmitted int   `json:"recipientsOmitted,omitempty" jsonschema:"how many more To and Cc addresses the message has than are listed"`
	Seen              bool  `json:"seen"`
	Flagged           bool  `json:"flagged"`
	Answered          bool  `json:"answered,omitempty"`
	Draft             bool  `json:"draft,omitempty"`
	Size              int64 `json:"size"`
}

// Query is a message search. Empty fields do not filter; all set fields must
// match.
type Query struct {
	From    string
	To      string
	Subject string
	Body    string
	Since   time.Time // on or after this date
	Before  time.Time // strictly before this date
	Unseen  bool
	Flagged bool
}

// SearchResult is one page of matches, newest first.
type SearchResult struct {
	Messages   []Summary
	Total      int    // matches across all pages
	NextCursor string // empty on the last page
}

// ErrBadCursor is returned for a cursor from another folder or a reset one.
var ErrBadCursor = errors.New("imapx: the page cursor does not belong to this folder or has expired; search again without a cursor")

// MaxPageSize caps search pages and batch operations.
const MaxPageSize = 100

func (q Query) criteria() *imap.SearchCriteria {
	c := &imap.SearchCriteria{}
	if q.From != "" {
		c.Header = append(c.Header, imap.SearchCriteriaHeaderField{Key: "From", Value: q.From})
	}
	if q.To != "" {
		c.Header = append(c.Header, imap.SearchCriteriaHeaderField{Key: "To", Value: q.To})
	}
	if q.Subject != "" {
		c.Header = append(c.Header, imap.SearchCriteriaHeaderField{Key: "Subject", Value: q.Subject})
	}
	if q.Body != "" {
		c.Body = append(c.Body, q.Body)
	}
	c.Since, c.Before = q.Since, q.Before
	if q.Unseen {
		c.NotFlag = append(c.NotFlag, imap.FlagSeen)
	}
	if q.Flagged {
		c.Flag = append(c.Flag, imap.FlagFlagged)
	}
	return c
}

// maxDateSort bounds how many matches are ordered by their Date header. A
// larger match set orders its newest arrivals (highest UIDs) by date and
// leaves older arrivals in arrival order after them.
const maxDateSort = 5000

// Search runs q in folder and returns up to limit summaries, newest (by the
// Date header) first. cursor continues a previous search.
func (c *Conn) Search(ctx context.Context, folder string, q Query, limit int, cursor string) (*SearchResult, error) {
	if limit <= 0 || limit > MaxPageSize {
		limit = MaxPageSize
	}
	uidValidity, err := c.selectFolder(ctx, folder, true)
	if err != nil {
		return nil, err
	}
	offset := 0
	if cursor != "" {
		cv, off, err := parseCursor(cursor)
		if err != nil || cv != uidValidity {
			return nil, ErrBadCursor
		}
		offset = int(off)
	}

	uids, err := c.uidSearch(ctx, q.criteria())
	if err != nil {
		return nil, fmt.Errorf("imapx: search: %w", err)
	}
	uids, err = c.newestFirst(ctx, uids)
	if err != nil {
		return nil, err
	}

	res := &SearchResult{Total: len(uids)}
	if offset >= len(uids) {
		res.Messages = []Summary{}
		return res, nil
	}
	page := uids[offset:]
	if len(page) > limit {
		page = page[:limit]
		res.NextCursor = formatCursor(uidValidity, uint32(offset+limit))
	}
	res.Messages, err = c.summaries(ctx, folder, uidValidity, page)
	if err != nil {
		return nil, err
	}
	return res, nil
}

// maxMatches is how many matches a search may have. A server can claim
// billions in a few bytes ("1:4000000000"), and each costs memory once listed.
const maxMatches = 1_000_000

// uidSearch returns the UIDs that match criteria in the selected folder.
func (c *Conn) uidSearch(ctx context.Context, criteria *imap.SearchCriteria) ([]imap.UID, error) {
	var data *imap.SearchData
	err := c.do(ctx, func() error {
		var err error
		data, err = c.c.UIDSearch(criteria, nil).Wait()
		return err
	})
	if err != nil {
		return nil, err
	}
	set, ok := data.All.(imap.UIDSet)
	if !ok {
		return nil, nil
	}
	uids, ok := listUIDs(set, maxMatches)
	if !ok {
		return nil, fmt.Errorf("%w: more than %d emails match; narrow the search", ErrInvalidInput, maxMatches)
	}
	return uids, nil
}

// listUIDs lists the UIDs in a set the server sent, or reports false when
// there are more than limit or the set is open-ended. Use it instead of
// UIDSet.Nums, which lists whatever the server claims and never returns for a
// range that ends at the highest UID.
func listUIDs(set imap.UIDSet, limit uint64) ([]imap.UID, bool) {
	var n uint64
	for _, r := range set {
		if r.Start == 0 || r.Stop < r.Start {
			return nil, false
		}
		n += uint64(r.Stop) - uint64(r.Start) + 1
	}
	if n > limit {
		return nil, false
	}
	uids := make([]imap.UID, 0, n)
	for _, r := range set {
		for u := r.Start; ; u++ {
			uids = append(uids, u)
			if u == r.Stop { // checked here: the highest UID has no next
				break
			}
		}
	}
	return uids, true
}

// dateSection is the start of the Date header: a real one is far shorter, and
// the sender chooses its length.
var dateSection = &imap.FetchItemBodySection{
	Specifier: imap.PartSpecifierHeader, HeaderFields: []string{"Date"}, Peek: true,
	Partial: &imap.SectionPartial{Size: 200},
}

// newestFirst orders uids (in the selected folder) by their Date header,
// newest first, falling back to the arrival time when a message has no
// usable Date. UIDs only reflect arrival order in this folder, so mail
// moved in later would otherwise jump ahead. One FETCH of the Date header
// covers the newest maxDateSort matches; servers without SORT are handled
// alike.
func (c *Conn) newestFirst(ctx context.Context, uids []imap.UID) ([]imap.UID, error) {
	slices.SortFunc(uids, func(a, b imap.UID) int { return cmp.Compare(b, a) })
	head := uids[:min(len(uids), maxDateSort)]
	if len(head) < 2 {
		return uids, nil
	}
	var bufs []*imapFetchBuffer
	err := c.do(ctx, func() error {
		var err error
		bufs, err = c.c.Fetch(imap.UIDSetNum(head...), &imap.FetchOptions{
			UID: true, InternalDate: true, BodySection: []*imap.FetchItemBodySection{dateSection},
		}).Collect()
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("imapx: fetch dates: %w", err)
	}
	dates := make(map[imap.UID]time.Time, len(bufs))
	for _, b := range bufs {
		dates[b.UID] = headerDate(b.FindBodySection(dateSection), b.InternalDate)
	}
	slices.SortStableFunc(head, func(a, b imap.UID) int {
		if c := dates[b].Compare(dates[a]); c != 0 {
			return c
		}
		return cmp.Compare(b, a)
	})
	return uids, nil
}

// headerDate parses a Date header block, or returns fallback.
func headerDate(raw []byte, fallback time.Time) time.Time {
	if len(raw) == 0 {
		return fallback
	}
	m, err := mail.ReadMessage(bytes.NewReader(append(raw, '\r', '\n')))
	if err != nil {
		return fallback
	}
	if d, err := m.Header.Date(); err == nil {
		return d
	}
	return fallback
}

func formatCursor(uidValidity, offset uint32) string {
	return fmt.Sprintf("%d.%d", uidValidity, offset)
}

func parseCursor(s string) (uidValidity, offset uint32, err error) {
	a, b, ok := strings.Cut(s, ".")
	if !ok {
		return 0, 0, ErrBadCursor
	}
	v, err1 := strconv.ParseUint(a, 10, 32)
	u, err2 := strconv.ParseUint(b, 10, 32)
	if err1 != nil || err2 != nil {
		return 0, 0, ErrBadCursor
	}
	return uint32(v), uint32(u), nil
}

var summaryFetch = &imap.FetchOptions{
	UID: true, Envelope: true, Flags: true, InternalDate: true, RFC822Size: true,
}

// fetchBatch is how many messages' headers one command asks for. The senders
// choose how long headers are, and an address list more than doubles in size
// on its way here, so a few megabyte headers must not use up maxResponse.
const fetchBatch = 4

// fetchMany fetches opts for uids in the selected folder, in batches.
func (c *Conn) fetchMany(ctx context.Context, uids []imap.UID, opts *imap.FetchOptions) ([]*imapFetchBuffer, error) {
	var out []*imapFetchBuffer
	for batch := range slices.Chunk(uids, fetchBatch) {
		err := c.do(ctx, func() error {
			bufs, err := c.c.Fetch(imap.UIDSetNum(batch...), opts).Collect()
			out = append(out, bufs...)
			return err
		})
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// summaries fetches envelopes for uids in the selected folder, keeping the
// order of uids. Messages expunged meanwhile are skipped.
func (c *Conn) summaries(ctx context.Context, folder string, uidValidity uint32, uids []imap.UID) ([]Summary, error) {
	if len(uids) == 0 {
		return []Summary{}, nil
	}
	bufs, err := c.fetchMany(ctx, uids, summaryFetch)
	if err != nil {
		return nil, fmt.Errorf("imapx: fetch: %w", err)
	}
	byUID := make(map[imap.UID]*imapFetchBuffer, len(bufs))
	for _, b := range bufs {
		byUID[b.UID] = b
	}
	out := make([]Summary, 0, len(uids))
	for _, uid := range uids {
		if b, ok := byUID[uid]; ok {
			s := summaryOf(folder, uidValidity, b)
			s.Ref.Mailbox = c.mailbox
			out = append(out, s)
		}
	}
	return out, nil
}

func summaryOf(folder string, uidValidity uint32, b *imapFetchBuffer) Summary {
	s := Summary{
		Ref:  Ref{Folder: folder, UIDValidity: uidValidity, UID: uint32(b.UID)},
		Date: b.InternalDate.UTC(),
		Size: b.RFC822Size,
	}
	if e := b.Envelope; e != nil {
		if !e.Date.IsZero() {
			s.Date = e.Date.UTC()
		}
		s.Subject = clip(e.Subject, maxSubject)
		var to, cc int
		s.From, _ = addresses(e.From)
		s.To, to = addresses(e.To)
		s.Cc, cc = addresses(e.Cc)
		s.RecipientsOmitted = to + cc
	}
	for _, f := range b.Flags {
		switch strings.ToLower(string(f)) {
		case `\seen`:
			s.Seen = true
		case `\flagged`:
			s.Flagged = true
		case `\answered`:
			s.Answered = true
		case `\draft`:
			s.Draft = true
		}
	}
	return s
}

// What one message may add to a result. The sender chooses all of it, so
// without limits a single email could flood the AI agent.
const (
	maxSubject     = 1000 // bytes
	maxName        = 200  // bytes, of a person or a file
	maxAddress     = 320  // bytes; longer isn't a valid address
	maxAddresses   = 100  // in each of From, To, Cc and Reply-To
	maxAttachments = 50
	maxReferences  = 50
)

// addresses converts in, keeping the first maxAddresses, and reports how
// many it left out.
func addresses(in []imap.Address) (out []Address, omitted int) {
	for _, a := range in {
		addr := a.Addr()
		switch {
		case addr == "":
		case len(out) == maxAddresses || len(addr) > maxAddress:
			omitted++
		default:
			out = append(out, Address{Name: clip(a.Name, maxName), Email: addr})
		}
	}
	return out, omitted
}

// clip cuts s to n bytes, marking the cut.
func clip(s string, n int) string {
	if cut, was := truncate(s, n); was {
		return cut + "…"
	}
	return s
}
