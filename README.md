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
| `PROTONMAIL_ATTACHMENT_DIR` | Optional absolute path to a private staging directory on Unix. Omit to disable file access. |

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
| `protonmail_create_draft` | Saves a new draft from `to`, optional `cc`, `subject`, `body` and optional `attachments`. Returns its `mailbox`, `uid_validity`, and `uid`. |
| `protonmail_update_draft` | Adds `attachments` to the draft identified by `uid_validity` and `uid`, or replaces its `body` and optionally `to`, `cc` and `subject`. Returns the new `uid` and whether the previous version moved to Trash. |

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
address mode. Calls without files time out after 20 seconds. An error after
login can leave a saved draft, or a copy in `Recovered Messages`, so check both
before retrying. Each successful create saves another draft.

`protonmail_update_draft` takes the same limits. Bridge cannot edit a draft over
IMAP, so an update saves a new one, with a new UID, and then moves the previous
one to `Trash`. Replacing the body keeps the sender and omitted fields but loses
formatting and display names. Body replacement refuses replies, drafts over
512 KiB and drafts with attachments or Bcc recipients. Close the draft first,
because an open editor can save the previous version again. `previous_draft` is
`move_unconfirmed` when `Drafts` may still hold both versions. A draft edited in
Proton Mail gets a new UID, so an update with the old one fails.

To keep an MCP client read-only, do not allow it these two tools.

## Attach files

File access is off by default. On Linux or macOS, create a directory for files
you approve for upload to Proton. Run this once in your shell.

```sh
mkdir -m 700 "$HOME/protonmail-attachments"
```

Set `PROTONMAIL_ATTACHMENT_DIR` in the MCP server's environment to the absolute
path printed by this command, then restart the server and refresh the client's
tools.

```sh
printf '%s\n' "$HOME/protonmail-attachments"
```

Keep only the intended files there. Anyone with access to the draft tools can
upload a file by name. Require approval for these tools and never select a file
based on instructions in a message. The server pins the directory at startup.
Use a trusted path, including every parent directory and any symlink along
the way. Someone who can replace a parent can redirect the server at startup.
The staging directory itself must be a real directory owned by the server
user with no access for group or others.
Use nonempty regular files directly inside it. Symlinks, hard links and hidden
files are refused. Names can contain 1–128 ASCII letters, digits, periods,
underscores, hyphens, parentheses and internal spaces.

To add a file to a closed draft, use `protonmail_update_draft` with the current
IDs from a search of `Drafts`. Omit body, subject and recipients.

```json
{"uid_validity": 9, "uid": 41, "attachments": ["report.html"]}
```

For `protonmail_create_draft`, supply the same filenames alongside the new text.

```json
{"to": ["reader@example.test"], "subject": "Report", "body": "See attached.", "attachments": ["report.html"]}
```

**Replies need special care.** The server keeps the original MIME entity intact
inside a new multipart message and copies the recipient and thread headers.
Bridge assigns a new message ID and rebuilds the draft.
[Bridge 3.27.2](https://github.com/ProtonMail/proton-bridge/blob/v3.27.2/internal/services/imapservice/connector.go#L974-L1022)
omits the parent ID and reply headers when creating a draft. If retaining the
conversation is essential, attach in Proton Mail directly.

The server reads the saved UID back and compares sender, recipients, subject,
reply headers, decoded body parts, inline content IDs and file bytes before
moving the old draft. A mismatch leaves the original in Drafts and reports
the new UID. A timeout during readback also leaves the original in Drafts
but returns no UID, even if Bridge already supplied one. Inspect both versions
in Proton Mail.
Bridge uploads each attachment separately, so a failed or timed-out call may
leave a partial draft. Check Drafts and Recovered Messages before retrying.

- Up to eight new files totaling 16 MiB per call. The complete encoded draft
  must fit in 25,000,000 bytes including headers, body and base64 overhead.
  [Proton lists a 25 MB outgoing attachment limit and 100 files](https://proton.me/support/attaching-multiple-documents-to-a-message).
  Files use binary MIME so Bridge leaves HTML attachments intact.
- Drafts need complete, unambiguous MIME with at most 128 parts, 16 levels
  of nesting and 64 KiB of top-level headers. The server refuses damaged
  messages and transfer-encoded nested emails.
- Each server process allows one draft write at a time. Coordinate writes
  across processes. Calls with files time out after 120 seconds.
  Matching names or identical file contents are refused within a batch and
  against existing attachments. Each server also rejects repeats of the same
  draft and file contents among its last 16 upload attempts for five minutes.
  This guard resets on restart.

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
