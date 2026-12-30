package imapx

import (
	"context"
	"errors"
	"fmt"
	"sort"

	"github.com/emersion/go-imap/v2"
)

// group is a set of UIDs in one folder.
type group struct {
	folder      string
	uidValidity uint32
	uids        []imap.UID
}

// groupRefs splits refs by folder, keeping first-seen folder order. Refs in
// one folder with different UIDVALIDITY values cannot all be current.
func groupRefs(refs []Ref) ([]*group, error) {
	if len(refs) == 0 {
		return nil, fmt.Errorf("%w: no messages given", ErrInvalidInput)
	}
	if len(refs) > MaxPageSize {
		return nil, fmt.Errorf("%w: at most %d messages per call", ErrInvalidInput, MaxPageSize)
	}
	byFolder := map[string]*group{}
	var out []*group
	for _, r := range refs {
		if r.UID == 0 {
			return nil, fmt.Errorf("%w: uid must be positive", ErrInvalidInput)
		}
		g, ok := byFolder[r.Folder]
		if !ok {
			g = &group{folder: r.Folder, uidValidity: r.UIDValidity}
			byFolder[r.Folder] = g
			out = append(out, g)
		}
		if g.uidValidity != r.UIDValidity {
			return nil, ErrStaleRef
		}
		g.uids = append(g.uids, imap.UID(r.UID))
	}
	return out, nil
}

// present returns which of uids exist in the selected folder, so actions
// report what the server really did rather than what was asked.
func (c *Conn) present(ctx context.Context, uids []imap.UID) (have, missing []imap.UID, err error) {
	matches, err := c.uidSearch(ctx, &imap.SearchCriteria{UID: []imap.UIDSet{imap.UIDSetNum(uids...)}})
	if err != nil {
		return nil, nil, fmt.Errorf("imapx: search: %w", err)
	}
	found := map[imap.UID]bool{}
	for _, u := range matches {
		found[u] = true
	}
	for _, u := range uids {
		if found[u] {
			have = append(have, u)
		} else {
			missing = append(missing, u)
		}
	}
	return have, missing, nil
}

func (g *group) refs(uids []imap.UID) []Ref {
	out := make([]Ref, 0, len(uids))
	for _, u := range uids {
		out = append(out, Ref{Folder: g.folder, UIDValidity: g.uidValidity, UID: uint32(u)})
	}
	return out
}

// notFoundNote explains refs that no longer exist.
func notFoundNote(n int) string {
	return fmt.Sprintf("%d message(s) weren't found (they may have been moved or deleted) and were left alone; search again for current references", n)
}

// FlagResult reports a flag change.
type FlagResult struct {
	Updated  int      `json:"updated" jsonschema:"messages that exist and were updated"`
	NotFound []Ref    `json:"notFound,omitempty" jsonschema:"references to messages that no longer exist; nothing was done to them"`
	Notes    []string `json:"notes,omitempty"`
}

// FlagChange sets (true) or clears (false) a flag; nil leaves it alone.
type FlagChange struct {
	Seen    *bool
	Flagged *bool
}

// SetFlags applies a flag change to the refs that still exist. It is
// idempotent. ErrMessagesGone means none did.
func (c *Conn) SetFlags(ctx context.Context, refs []Ref, change FlagChange) (*FlagResult, error) {
	if err := c.own(refs...); err != nil {
		return nil, err
	}
	groups, err := groupRefs(refs)
	if err != nil {
		return nil, err
	}
	var add, del []imap.Flag
	for _, fc := range []struct {
		v    *bool
		flag imap.Flag
	}{{change.Seen, imap.FlagSeen}, {change.Flagged, imap.FlagFlagged}} {
		switch {
		case fc.v == nil:
		case *fc.v:
			add = append(add, fc.flag)
		default:
			del = append(del, fc.flag)
		}
	}
	if len(add) == 0 && len(del) == 0 {
		return nil, fmt.Errorf("%w: no flag change requested", ErrInvalidInput)
	}
	res := &FlagResult{}
	for _, g := range groups {
		if err := c.selectRef(ctx, g.folder, g.uidValidity, false); err != nil {
			return nil, err
		}
		have, missing, err := c.present(ctx, g.uids)
		if err != nil {
			return nil, err
		}
		res.NotFound = append(res.NotFound, g.refs(missing)...)
		if len(have) == 0 {
			continue
		}
		set := imap.UIDSetNum(have...)
		err = c.do(ctx, func() error {
			if len(add) > 0 {
				if err := c.c.Store(set, &imap.StoreFlags{Op: imap.StoreFlagsAdd, Silent: true, Flags: add}, nil).Close(); err != nil {
					return err
				}
			}
			if len(del) > 0 {
				return c.c.Store(set, &imap.StoreFlags{Op: imap.StoreFlagsDel, Silent: true, Flags: del}, nil).Close()
			}
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("imapx: store flags: %w", err)
		}
		res.Updated += len(have)
	}
	if res.Updated == 0 {
		return nil, ErrMessagesGone
	}
	if len(res.NotFound) > 0 {
		res.Notes = append(res.Notes, notFoundNote(len(res.NotFound)))
	}
	c.stamp(res.NotFound)
	return res, nil
}

// MoveResult reports a move.
type MoveResult struct {
	Destination string   `json:"destination"`
	Moved       int      `json:"moved" jsonschema:"messages that existed and were moved"`
	NewRefs     []Ref    `json:"newRefs,omitempty" jsonschema:"references in the destination folder, when the server reports them"`
	NotFound    []Ref    `json:"notFound,omitempty" jsonschema:"references to messages that no longer exist; nothing was done to them"`
	Notes       []string `json:"notes,omitempty"`
}

// ErrIntoDrafts is a move into the Drafts folder, which would put a message
// somebody else wrote among the person's own.
var ErrIntoDrafts = errors.New("imapx: messages can't be moved into the drafts folder")

// Move moves refs to dest, using MOVE when the server has it. Without MOVE
// it copies, marks the originals \Deleted and expunges exactly those UIDs
// (UIDPLUS); without UIDPLUS it leaves them marked rather than risk
// expunging other messages.
func (c *Conn) Move(ctx context.Context, refs []Ref, dest string) (*MoveResult, error) {
	if err := c.own(refs...); err != nil {
		return nil, err
	}
	groups, err := groupRefs(refs)
	if err != nil {
		return nil, err
	}
	ok, err := c.folderExists(ctx, dest)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrNoSuchFolder, dest)
	}
	drafts, err := c.SpecialFolder(ctx, "drafts")
	if err != nil && !errors.Is(err, ErrNoSuchFolder) {
		return nil, err
	}
	if dest == drafts {
		return nil, ErrIntoDrafts
	}
	res := &MoveResult{Destination: dest}
	already := 0
	for _, g := range groups {
		if err := c.selectRef(ctx, g.folder, g.uidValidity, false); err != nil {
			return nil, err
		}
		have, missing, err := c.present(ctx, g.uids)
		if err != nil {
			return nil, err
		}
		res.NotFound = append(res.NotFound, g.refs(missing)...)
		switch {
		case len(have) == 0:
			continue
		case g.folder == dest:
			already += len(have)
			res.Notes = append(res.Notes, fmt.Sprintf("%d message(s) already in %s", len(have), dest))
			continue
		}
		g.uids = have
		if err := c.moveGroup(ctx, g, dest, res); err != nil {
			return nil, err
		}
	}
	if res.Moved == 0 && already == 0 {
		return nil, ErrMessagesGone
	}
	if len(res.NotFound) > 0 {
		res.Notes = append(res.Notes, notFoundNote(len(res.NotFound)))
	}
	c.stamp(res.NotFound)
	c.stamp(res.NewRefs)
	return res, nil
}

func (c *Conn) moveGroup(ctx context.Context, g *group, dest string, res *MoveResult) error {
	set := imap.UIDSetNum(g.uids...)
	caps := c.c.Caps()
	if caps.Has(imap.CapMove) {
		var data *imapMoveData
		err := c.do(ctx, func() error {
			var err error
			data, err = c.c.Move(set, dest).Wait()
			return err
		})
		if err != nil {
			return fmt.Errorf("imapx: move: %w", err)
		}
		src, _ := data.SourceUIDs.(imap.UIDSet)
		dst, _ := data.DestUIDs.(imap.UIDSet)
		res.record(g, src, dst, data.UIDValidity, dest)
		return nil
	}

	// Fallback: each step runs only after the previous one succeeded. (The
	// library's own fallback pipelines them, so a failed COPY would still
	// delete the originals.)
	var data *imap.CopyData
	err := c.do(ctx, func() error {
		var err error
		if data, err = c.c.Copy(set, dest).Wait(); err != nil {
			return err
		}
		return c.c.Store(set, &imap.StoreFlags{Op: imap.StoreFlagsAdd, Silent: true, Flags: []imap.Flag{imap.FlagDeleted}}, nil).Close()
	})
	if err != nil {
		return fmt.Errorf("imapx: copy: %w", err)
	}
	if caps.Has(imap.CapUIDPlus) {
		if err := c.do(ctx, func() error { return c.c.UIDExpunge(set).Close() }); err != nil {
			return fmt.Errorf("imapx: expunge: %w", err)
		}
	} else {
		res.Notes = append(res.Notes, fmt.Sprintf(
			"the server cannot move messages directly; copies are in %s and the originals in %s are marked deleted but still present", dest, g.folder))
	}
	res.record(g, data.SourceUIDs, data.DestUIDs, data.UIDValidity, dest)
	return nil
}

func (r *MoveResult) record(g *group, src, dst imap.UIDSet, uidValidity uint32, dest string) {
	// No more can have moved than was asked for.
	srcUIDs, ok1 := listUIDs(src, uint64(len(g.uids)))
	dstUIDs, ok2 := listUIDs(dst, uint64(len(g.uids)))
	if !ok1 || !ok2 || len(srcUIDs) == 0 || len(srcUIDs) != len(dstUIDs) || uidValidity == 0 {
		r.Moved += len(g.uids)
		return
	}
	r.Moved += len(srcUIDs)
	// COPYUID lists both sets in matching order.
	for i := range srcUIDs {
		r.NewRefs = append(r.NewRefs, Ref{Folder: dest, UIDValidity: uidValidity, UID: uint32(dstUIDs[i])})
	}
	sort.Slice(r.NewRefs, func(i, j int) bool { return r.NewRefs[i].UID < r.NewRefs[j].UID })
}

// Archive moves refs to the account's archive folder.
func (c *Conn) Archive(ctx context.Context, refs []Ref) (*MoveResult, error) {
	dest, err := c.SpecialFolder(ctx, "archive")
	if err != nil {
		return nil, err
	}
	return c.Move(ctx, refs, dest)
}

// Delete moves refs to Trash. Nothing is ever expunged from Trash itself.
func (c *Conn) Delete(ctx context.Context, refs []Ref) (*MoveResult, error) {
	dest, err := c.SpecialFolder(ctx, "trash")
	if err != nil {
		return nil, err
	}
	return c.Move(ctx, refs, dest)
}
