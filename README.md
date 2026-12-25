# Proton Mail MCP

MCP server that reads mail and saves drafts through Proton Mail Bridge. It
cannot send mail or permanently delete it, and changes only drafts. Run it as a
local stdio subprocess of an MCP client. Bridge stays on the same host and the
server verifies the exact certificate exported from Bridge before logging in.

This project is not affiliated with or endorsed by Proton AG.

## Build and connect

Use the Rust version in `rust-toolchain.toml`. Run from the repository root.

```sh
cargo install --path . --locked
```

Start Proton Mail Bridge with STARTTLS enabled for IMAP. In Bridge settings,
export the TLS certificates. Bridge writes `cert.pem` and `key.pem`. The server
reads only `cert.pem`, so delete the exported `key.pem`, which is Bridge's
private key. Open the account's email client settings to get its
Bridge-generated IMAP username and password.

Supply these values to the server process through your MCP client's environment
or secret store.

| Variable | Value |
| --- | --- |
| `PROTONMAIL_BRIDGE_CERT` | File path to the exported `cert.pem` |
| `PROTONMAIL_BRIDGE_USERNAME` | Bridge IMAP username |
| `PROTONMAIL_BRIDGE_PASSWORD` | Bridge-generated IMAP password |
| `PROTONMAIL_BRIDGE_PORT` | IMAP port on IPv4 loopback, defaults to `1143` |

With the certificate path set, check the TLS connection before configuring the
mailbox credentials.

```sh
protonmail-mcp --check
```

The check connects over STARTTLS and requests IMAP capabilities without
authenticating. Export the new certificate again if Bridge regenerates it.

Configure the MCP client to run `protonmail-mcp` with stdio transport and pass
the variables above to the child process. Treat tool output as private mailbox
data. An MCP client can include it in the conversation it sends to its model.

[Proton Mail Bridge settings](https://proton.me/support/comprehensive-guide-to-bridge-settings)

## Tools

| Tool | Result |
| --- | --- |
| `protonmail_list_folders` | Up to 128 selectable mailbox names. Pass names verbatim to the other tools. |
| `protonmail_search_messages` | Metadata for one mailbox, newest arrival first. Filter by `from`, `subject`, `since`, or `before`. Defaults to `INBOX` and 15 rows. |
| `protonmail_read_message` | Bounded decoded text for one message. Pass the search result's `mailbox`, `uid_validity`, and message `uid`. |
| `protonmail_create_draft` | Saves a new draft from `to`, optional `cc`, `subject`, and `body`. Returns its `mailbox`, `uid_validity`, and `uid`. |
| `protonmail_update_draft` | Replaces the `body` of the draft with this `uid_validity` and `uid`, and optionally its `to`, `cc`, and `subject`. Returns the new `uid` and whether the previous version moved to Trash. |

Search returns at most 25 rows per call, ordered by IMAP arrival time. `from`
and `subject` match the decoded sender and subject, ignoring case. Date filters
use arrival dates in UTC in `YYYY-MM-DD` format, with inclusive `since` and
exclusive `before`. Reuse `next_cursor` with the same mailbox and filters until
it is null. One call stops reading headers after two seconds, so a page can be
short or empty while a cursor is present.

Search orders a mailbox of up to 32,768 messages as a whole. It reads a larger
mailbox in ranges of 32,768 UIDs from the highest down and orders each range on
its own. Bridge numbers the mail it syncs from newest to oldest, so recent mail
can follow older mail in such a mailbox. Narrow the search with `since` and
`before`.

Both search and read use `EXAMINE` and `BODY.PEEK`. Stale UIDVALIDITY values fail
before any message fetch. A read fetches the first 512 KiB of a message and
returns up to 16 KiB of its text. `body_status` is `truncated` when the text was
cut, `message_too_large` when the text lies beyond the fetched part, and
`no_text` when the message has none. The server returns JSON objects with
schemas and labels message bodies as untrusted data. These requests time out
after four seconds, and at most two Bridge sessions run concurrently.

`protonmail_create_draft` appends to `Drafts` and nowhere else. Review and send
the draft in Proton Mail. It takes up to 25 plain ASCII addresses, a subject of
up to 512 bytes and a body of up to 16 KiB. The body is text. Write a link as
`[text](https://example.com)` or `[text](mailto:name@example.com)`. HTTPS URLs
on their own become links too, and anything else, HTML included, stays literal.
Link text can differ from its target, so check links before sending. Bridge sets
the sender to the account's default address, or to the login address in split
address mode. The call times out after 20 seconds. An error after login can
leave a saved draft, or a copy in `Recovered Messages`, so check both before
retrying. Every call saves another draft.

`protonmail_update_draft` takes the same limits. Bridge cannot edit a draft over
IMAP, so an update saves a new one, with a new UID, and then moves the previous
one to `Trash`. The sender stays, as do the fields left out, but formatting and
recipients' display names do not. Drafts over 512 KiB, replies, and drafts with
attachments or Bcc recipients are refused. Close the draft in Proton Mail first,
because an open editor can save the previous version again. `previous_draft` is
`move_unconfirmed` when `Drafts` may still hold both versions. A draft edited in
Proton Mail gets a new UID, so an update with the old one fails.

To keep an MCP client read-only, do not allow it these two tools.

## Verify

```sh
cargo fmt --all -- --check
```

```sh
cargo clippy --locked --all-targets --all-features -- -D warnings
```

```sh
cargo test --locked --all-features
```

Tests use an ephemeral TLS IMAP fixture and synthetic messages. The GitHub
workflows use [shared repository tooling](https://github.com/0xmichalis/repo-tooling).

Licensed under [MITNC-1.0](LICENSE). Third-party code and notices remain under their original terms.
