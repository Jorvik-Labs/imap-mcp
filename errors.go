package imapmcp

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/emersion/go-imap/v2"

	"github.com/Jorvik-Labs/jorvik-mcpkit/access"
	"github.com/Jorvik-Labs/jorvik-mcpkit/tools"

	"github.com/Jorvik-Labs/imap-mcp/imapx"
	"github.com/Jorvik-Labs/imap-mcp/smtpx"
)

// What the AI agent is told when something fails, and the outcome the
// activity log records. Messages explain what happened without internals or
// a mail server's words (except a refusal's text, which is the person's own
// server talking to them).

const msgAuthFailed = "the mail server rejected the stored username or password. The user needs to update this mailbox's credentials."

// inputError is an argument a handler found invalid.
type inputError struct{ msg string }

func (e *inputError) Error() string { return e.msg }

func badInput(format string, args ...any) error {
	return &inputError{msg: fmt.Sprintf(format, args...)}
}

// limitError refuses an action at one of the tool's own limits.
type limitError struct{ msg string }

func (e *limitError) Error() string { return e.msg }

// failed records outcome name under the standard outcome class.
func failed(class tools.Outcome, name, msg string) *tools.Error {
	return &tools.Error{Outcome: class, OutcomeName: tools.Outcome(name), Message: msg}
}

// describe turns a handler's error into what the AI agent is told; mcpkit's
// own errors pass through.
func describe(err error) error {
	var te *tools.Error
	var in *inputError
	var lim *limitError
	var imapErr *imap.Error
	var smtpErr *smtpx.Error
	switch {
	case err == nil:
		return nil
	case errors.Is(err, tools.ErrConfirmationUsed):
		return tools.NewError(tools.OutcomeToolLimit, "nothing was sent: this confirmation was already used to send the draft. Check the Sent folder.")
	case errors.Is(err, tools.ErrConfirmedByOther):
		return tools.BadInput("this send was confirmed by another account; nothing was sent")
	case errors.As(err, &te), errors.Is(err, tools.ErrUpstreamAuth):
		return err
	case errors.As(err, &in):
		return tools.BadInput(in.msg)
	case errors.As(err, &lim):
		return tools.NewError(tools.OutcomeToolLimit, lim.msg)
	case errors.As(err, &smtpErr) && smtpErr.Uncertain:
		return failed(tools.OutcomeUnreachable, "smtp_uncertain", "the outgoing mail server didn't confirm that it accepted the message, so it may or may not have been sent. "+
			"Check the Sent folder or with the recipients before trying again; the draft is still in Drafts.")
	case errors.As(err, &smtpErr):
		msg := fmt.Sprintf("the outgoing mail server refused the message, so nothing was sent (%d", smtpErr.Code)
		if smtpErr.Text != "" {
			msg += ": " + smtpErr.Text
		}
		return failed(tools.OutcomeServerRefused, "smtp_refused", msg+").")
	case errors.Is(err, smtpx.ErrAuthFailed):
		return failed(tools.OutcomeAuthFailed, "smtp_auth_failed", "the outgoing mail server rejected the stored username or password, so nothing was sent. "+
			"The user can update the outgoing settings on the mailbox's settings page.")
	case errors.Is(err, smtpx.ErrInsecure), errors.Is(err, smtpx.ErrNoAuth):
		return failed(tools.OutcomeUnreachable, "smtp_insecure", "the outgoing mail server didn't offer a secure sign-in, so nothing was sent and no password was given to it.")
	case errors.Is(err, smtpx.ErrTimeout):
		return failed(tools.OutcomeTimeout, "smtp_timeout", "the outgoing mail server didn't respond in time, so nothing was sent. Try again later.")
	case errors.Is(err, smtpx.ErrConnection), errors.Is(err, smtpx.ErrInvalidConf), errors.Is(err, smtpx.ErrInvalidInput):
		return failed(tools.OutcomeUnreachable, "smtp_unreachable", "couldn't connect to the outgoing mail server, so nothing was sent. Check the mailbox's outgoing settings on the settings page.")
	case errors.Is(err, imapx.ErrAuthFailed):
		return tools.Upstream(tools.ErrUpstreamAuth, msgAuthFailed, err)
	case errors.Is(err, imapx.ErrInsecure):
		return failed(tools.OutcomeUnreachable, "insecure", "the mail server did not offer a secure (TLS) connection, so no login was attempted.")
	case errors.Is(err, imapx.ErrConnection):
		return tools.Upstream(tools.ErrUpstreamUnreachable, "couldn't connect to the mail server, or the connection dropped. Check the mailbox's server settings, or try again later.", err)
	case errors.Is(err, imapx.ErrTimeout), errors.Is(err, context.DeadlineExceeded):
		return tools.NewError(tools.OutcomeTimeout, "the mail server did not respond in time. Try again, or narrow the request: for a search, a shorter date range (since/before) or a more specific folder.")
	case errors.Is(err, imapx.ErrStaleRef), errors.Is(err, imapx.ErrNotFound), errors.Is(err, imapx.ErrMessagesGone), errors.Is(err, imapx.ErrOtherMailbox),
		errors.Is(err, imapx.ErrNoSuchFolder), errors.Is(err, imapx.ErrBadCursor), errors.Is(err, imapx.ErrInvalidInput), errors.Is(err, imapx.ErrInvalidConf):
		return tools.NewError(tools.OutcomeBadRequest, strings.TrimPrefix(err.Error(), "imapx: "))
	case errors.As(err, &imapErr) && imapErr.Text != "":
		return tools.NewError(tools.OutcomeServerRefused, "the mail server refused the request: "+imapErr.Text)
	case errors.Is(err, access.ErrUnauthenticated):
		return &tools.Error{Outcome: tools.OutcomeInternal, Message: "this request is not authenticated.", Err: err}
	}
	return &tools.Error{Outcome: tools.OutcomeInternal, Message: "something went wrong talking to the mail server. Try again later.", Err: err}
}
