package imapx

import (
	"context"
	"fmt"
	"time"

	"github.com/emersion/go-imap/v2"
)

// FetchRaw returns the complete RFC 5322 bytes of ref, as stored, without
// marking it read. A message the server says is larger than maxBytes
// is refused before its content is fetched; one that turns out larger is
// refused afterwards, and maxResponse bounds what is read.
func (c *Conn) FetchRaw(ctx context.Context, ref Ref, maxBytes int64) ([]byte, error) {
	if err := c.own(ref); err != nil {
		return nil, err
	}
	if err := c.selectRef(ctx, ref.Folder, ref.UIDValidity, true); err != nil {
		return nil, err
	}
	sized, err := c.fetchOne(ctx, imap.UID(ref.UID), &imap.FetchOptions{UID: true, RFC822Size: true})
	if err != nil {
		return nil, err
	}
	if sized.RFC822Size > maxBytes {
		return nil, fmt.Errorf("%w: the message is %d bytes; the limit is %d", ErrInvalidInput, sized.RFC822Size, maxBytes)
	}
	whole := &imap.FetchItemBodySection{Peek: true}
	buf, err := c.fetchOne(ctx, imap.UID(ref.UID), &imap.FetchOptions{UID: true, BodySection: []*imap.FetchItemBodySection{whole}})
	if err != nil {
		return nil, err
	}
	raw := buf.FindBodySection(whole)
	if raw == nil {
		return nil, ErrNotFound
	}
	if int64(len(raw)) > maxBytes {
		return nil, fmt.Errorf("%w: the message is %d bytes; the limit is %d", ErrInvalidInput, len(raw), maxBytes)
	}
	return raw, nil
}

// AppendSent saves raw in the Sent folder, marked read, and returns the
// folder's name.
func (c *Conn) AppendSent(ctx context.Context, raw []byte, now time.Time) (string, error) {
	folder, err := c.SpecialFolder(ctx, "sent")
	if err != nil {
		return "", err
	}
	if _, err := c.appendTo(ctx, folder, raw, []imap.Flag{imap.FlagSeen}, now); err != nil {
		return "", fmt.Errorf("imapx: append sent: %w", err)
	}
	return folder, nil
}

// appendTo APPENDs raw to folder with flags.
func (c *Conn) appendTo(ctx context.Context, folder string, raw []byte, flags []imap.Flag, now time.Time) (*imap.AppendData, error) {
	var data *imap.AppendData
	err := c.do(ctx, func() error {
		cmd := c.c.Append(folder, int64(len(raw)), &imap.AppendOptions{Flags: flags, Time: now})
		if _, err := cmd.Write(raw); err != nil {
			_ = cmd.Close()
			return err
		}
		if err := cmd.Close(); err != nil {
			return err
		}
		var err error
		data, err = cmd.Wait()
		return err
	})
	return data, err
}
