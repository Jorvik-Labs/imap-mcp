# Jorvik IMAP

The code of [Jorvik IMAP](https://mcp.jorvik.ai/servers/imap.html), an [MCP](https://modelcontextprotocol.io) server that lets your AI agent work with any IMAP mailbox. It can search, organise and draft. It can't send unless you turn that on, and then you confirm every email.

We publish it so you can read how your mailbox is handled. To use it, connect your AI agent to the hosted server: [setup guide](https://mcp.jorvik.ai/connect/imap.html).

## Tools

| Tool | What it does |
|---|---|
| `list_accounts` | the connected mailboxes, their aliases and what this AI agent may do on each |
| `list_folders` | a mailbox's folders, with total and unread counts and special uses |
| `search_messages` | search one folder by sender, recipient, subject, body text, dates and flags |
| `get_message` | one message: headers, the text body and the list of attachments |
| `get_thread` | the messages in the same conversation, including the person's replies in Sent |
| `mark_messages` | mark read or unread, flag or unflag |
| `move_messages`, `archive_messages` | move messages to another folder or the archive |
| `delete_messages` | move messages to Trash (nothing is permanently deleted) |
| `create_draft` | save a plain-text draft in Drafts (saving never sends) |
| `send_draft` | send a saved draft, only with the mailbox's sending switch on, `mail.send` granted and the person's confirmation in their AI agent |
| `add_mailbox` | a link to the settings page to connect a mailbox (passwords are never passed to a tool) |
| `remove_mailbox` | remove a mailbox from Jorvik, after the person confirms |
| `pause_mailbox`, `resume_mailbox` | pause or resume a mailbox in Jorvik only |
| `apple_mail_profile` | the address of an Apple Mail configuration profile for a mailbox (no password in it) |

## Where to look

- **Sending:** [`send.go`](send.go). A send needs the mailbox's sending switch, the `mail.send` permission and the person's confirmation, which is tied to the exact draft, works once and expires after 15 minutes. If the AI agent can't show the confirmation, nothing is sent. The question shows every recipient, where replies go, the attachments and the start of the text. Nothing can be moved into Drafts, and a message that a mail server delivered is never sent, so a stranger's email can't be passed off as yours. Your AI agent shows the question and passes your answer back, so you are trusting it to do that honestly.
- **Connections:** [`imapx`](imapx) and [`smtpx`](smtpx). TLS is required, certificates are checked, and private network addresses are refused before connecting.
- **Passwords:** no tool accepts or returns one. `add_mailbox` only returns a link to the settings page, where the person types it.
- **Permissions, limits and wording:** [`manifest.yaml`](manifest.yaml).
- **Checks before each tool runs** (who is calling, permissions, paused mailboxes, rate limits) and the logging rules are in [mcpkit](https://github.com/Jorvik-Labs/jorvik-mcpkit), the SDK this server is built on.

## What isn't here

- **The hosting.** Sign-in, the settings page, password storage and the activity log belong to Jorvik's platform, which isn't published. So do the records that make a confirmation work once and expire, and the counters behind the sending limits. The server reaches them through mcpkit's interfaces and two of its own, `Limiter` (the send counters) and `Remove` (deleting a mailbox), both in [`server.go`](server.go).
- **A ready-to-run server.** This is a Go package. To run it for real people you'd implement mcpkit's `platform.Runtime`, `Limiter` and `Remove` yourself. Without the last two, sending and removing a mailbox are refused. The tests run it on an in-memory one.

An AI agent reads email written by strangers, and that text can try to steer it. The confirmation and the switches limit what a steered agent can do, but nothing here makes prompt injection go away.

## Licence

[AGPL-3.0-only](LICENSE): version 3 of the GNU Affero General Public License, and no other. If you host a changed version for other people, you have to offer them your source code. mcpkit is Apache-2.0.

Issues are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md). Report security problems privately: [SECURITY.md](SECURITY.md).
