package imapx

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/emersion/go-imap/v2"
)

// maxFolders bounds how many folders are listed and STATUSed per call.
const maxFolders = 500

// Folder is one mailbox folder with its counts.
type Folder struct {
	Name        string `json:"name"`
	SpecialUse  string `json:"specialUse,omitempty" jsonschema:"archive, drafts, sent, trash, junk or all, when the server marks the folder"`
	Messages    uint32 `json:"messages"`
	Unseen      uint32 `json:"unseen"`
	UIDValidity uint32 `json:"uidValidity,omitempty"`
	NoSelect    bool   `json:"noSelect,omitempty" jsonschema:"true for container folders that cannot hold messages"`
}

// specialUses maps RFC 6154 attributes to the names used in tool output.
var specialUses = map[imap.MailboxAttr]string{
	imap.MailboxAttrArchive: "archive",
	imap.MailboxAttrDrafts:  "drafts",
	imap.MailboxAttrSent:    "sent",
	imap.MailboxAttrTrash:   "trash",
	imap.MailboxAttrJunk:    "junk",
	imap.MailboxAttrAll:     "all",
}

// wellKnownNames are fallbacks for servers without SPECIAL-USE, in order of
// preference. Matching is case-insensitive on the full folder name.
var wellKnownNames = map[string][]string{
	"archive": {"Archive", "Archives", "INBOX.Archive", "INBOX/Archive", "[Gmail]/All Mail"},
	"drafts":  {"Drafts", "INBOX.Drafts", "INBOX/Drafts", "Draft", "[Gmail]/Drafts"},
	"trash":   {"Trash", "INBOX.Trash", "INBOX/Trash", "Deleted Items", "Deleted Messages", "Bin", "[Gmail]/Trash", "[Gmail]/Bin"},
	"sent":    {"Sent", "INBOX.Sent", "INBOX/Sent", "Sent Items", "Sent Messages", "[Gmail]/Sent Mail"},
	"junk":    {"Junk", "INBOX.Junk", "INBOX/Junk", "Spam", "Junk E-mail", "[Gmail]/Spam"},
}

// listFolders runs LIST (and STATUS when wanted). Results are cached on the
// Conn because special-use lookups need them repeatedly.
func (c *Conn) listFolders(ctx context.Context, withStatus bool) ([]Folder, error) {
	if c.folderCached && !withStatus {
		return c.folderCache, nil
	}
	caps := c.c.Caps()
	opts := &imap.ListOptions{}
	if caps.Has(imap.CapSpecialUse) && caps.Has(imap.CapListExtended) {
		opts.ReturnSpecialUse = true
	}
	statusOpts := &imap.StatusOptions{NumMessages: true, NumUnseen: true, UIDValidity: true}
	listStatus := withStatus && caps.Has(imap.CapListStatus)
	if listStatus {
		opts.ReturnStatus = statusOpts
	}

	var list []*imap.ListData
	err := c.do(ctx, func() error {
		// Read them all, keep the first maxFolders.
		cmd := c.c.List("", "*", opts)
		for l := cmd.Next(); l != nil; l = cmd.Next() {
			if len(list) < maxFolders {
				list = append(list, l)
			}
		}
		return cmd.Close()
	})
	if err != nil {
		return nil, fmt.Errorf("imapx: list folders: %w", err)
	}

	folders := make([]Folder, 0, len(list))
	for _, l := range list {
		f := Folder{Name: l.Mailbox}
		for _, a := range l.Attrs {
			if su, ok := specialUses[imap.MailboxAttr(strings.ToLower(string(a)))]; ok && f.SpecialUse == "" {
				f.SpecialUse = su
			}
			if strings.EqualFold(string(a), string(imap.MailboxAttrNoSelect)) ||
				strings.EqualFold(string(a), string(imap.MailboxAttrNonExistent)) {
				f.NoSelect = true
			}
		}
		if l.Status != nil {
			applyStatus(&f, l.Status)
		}
		folders = append(folders, f)
	}

	if withStatus && !listStatus {
		// Pipeline one STATUS per selectable folder.
		err := c.do(ctx, func() error {
			type pending struct {
				i   int
				cmd interface {
					Wait() (*imap.StatusData, error)
				}
			}
			var cmds []pending
			for i, f := range folders {
				if !f.NoSelect {
					cmds = append(cmds, pending{i, c.c.Status(f.Name, statusOpts)})
				}
			}
			for _, p := range cmds {
				sd, err := p.cmd.Wait()
				if err != nil {
					continue // one unreadable folder should not hide the rest
				}
				applyStatus(&folders[p.i], sd)
			}
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("imapx: folder status: %w", err)
		}
	}

	sort.SliceStable(folders, func(i, j int) bool {
		// INBOX first, then by name.
		if ii, ij := strings.EqualFold(folders[i].Name, "INBOX"), strings.EqualFold(folders[j].Name, "INBOX"); ii != ij {
			return ii
		}
		return folders[i].Name < folders[j].Name
	})
	c.folderCache, c.folderCached = folders, true
	return folders, nil
}

// lowercase attribute keys so lookups tolerate servers that vary case.
func init() {
	for k, v := range specialUses {
		specialUses[imap.MailboxAttr(strings.ToLower(string(k)))] = v
	}
}

func applyStatus(f *Folder, sd *imap.StatusData) {
	if sd.NumMessages != nil {
		f.Messages = *sd.NumMessages
	}
	if sd.NumUnseen != nil {
		f.Unseen = *sd.NumUnseen
	}
	f.UIDValidity = sd.UIDValidity
}

// ListFolders returns every folder with message and unseen counts.
func (c *Conn) ListFolders(ctx context.Context) ([]Folder, error) {
	return c.listFolders(ctx, true)
}

// SpecialFolder finds the folder for a special use ("archive", "trash",
// "drafts", ...): the SPECIAL-USE attribute wins, then well-known names.
func (c *Conn) SpecialFolder(ctx context.Context, use string) (string, error) {
	folders, err := c.listFolders(ctx, false)
	if err != nil {
		return "", err
	}
	if name, ok := ResolveSpecial(folders, use); ok {
		return name, nil
	}
	return "", fmt.Errorf("%w: no %s folder on this account", ErrNoSuchFolder, use)
}

// ResolveSpecial picks the folder for use from a folder list.
func ResolveSpecial(folders []Folder, use string) (string, bool) {
	for _, f := range folders {
		if f.SpecialUse == use && !f.NoSelect {
			return f.Name, true
		}
	}
	for _, want := range wellKnownNames[use] {
		for _, f := range folders {
			if strings.EqualFold(f.Name, want) && !f.NoSelect {
				return f.Name, true
			}
		}
	}
	return "", false
}

// folderExists reports whether name is a selectable folder.
func (c *Conn) folderExists(ctx context.Context, name string) (bool, error) {
	folders, err := c.listFolders(ctx, false)
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(folders, func(f Folder) bool { return f.Name == name && !f.NoSelect }), nil
}

// selectFolder SELECTs (or EXAMINEs, when readOnly) a folder and returns its
// UIDVALIDITY. A folder already selected in a compatible mode is reused.
func (c *Conn) selectFolder(ctx context.Context, name string, readOnly bool) (uint32, error) {
	if name == "" {
		return 0, fmt.Errorf("%w: empty folder name", ErrNoSuchFolder)
	}
	if c.selected == name && (readOnly || !c.selectedRO) {
		return c.uidValidity, nil
	}
	var data *imap.SelectData
	err := c.do(ctx, func() error {
		var err error
		data, err = c.c.Select(name, &imap.SelectOptions{ReadOnly: readOnly}).Wait()
		return err
	})
	if err != nil {
		c.selected = ""
		if isNo(err) {
			return 0, fmt.Errorf("%w: %q", ErrNoSuchFolder, name)
		}
		return 0, fmt.Errorf("imapx: select: %w", err)
	}
	c.selected, c.selectedRO, c.uidValidity = name, readOnly, data.UIDValidity
	return data.UIDValidity, nil
}

// selectRef selects ref's folder and checks its UIDVALIDITY.
func (c *Conn) selectRef(ctx context.Context, folder string, uidValidity uint32, readOnly bool) error {
	got, err := c.selectFolder(ctx, folder, readOnly)
	if err != nil {
		return err
	}
	if uidValidity != got {
		return ErrStaleRef
	}
	return nil
}

func isNo(err error) bool {
	var imapErr *imap.Error
	return errors.As(err, &imapErr) && imapErr.Type == imap.StatusResponseTypeNo
}
