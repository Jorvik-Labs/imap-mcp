# Contributing

Bug reports, questions and ideas are welcome as issues. Please leave out real email addresses, passwords and message content.

**We don't merge pull requests.** This repository is a copy of each release. Development, review and testing happen in a private repository, and nothing is copied back from here, so that outside code can't reach the systems that handle people's mailboxes.

If you open a pull request, we'll close it with thanks. If the idea is good, we'll write the change ourselves and credit you in [the changelog](CHANGELOG.md).

For a security problem, see [SECURITY.md](SECURITY.md).

## Building and testing

You need Go 1.27.5 or later:

```sh
go build ./...
go test ./...
```

The tests use in-memory mail servers, so they need no mailbox and no network.

There are no checks on this repository: tests, linters and scanners run on the private one before each release.
