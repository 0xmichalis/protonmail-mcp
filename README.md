# Proton Mail MCP

Read-only MCP server for Proton Mail Bridge. Run it as a local stdio subprocess
of an MCP client. Bridge stays on the same host and the server verifies the
exact certificate exported from Bridge before logging in.

## Build and connect

Use the Rust version in `rust-toolchain.toml`. Run from the repository root.

```sh
cargo install --path . --locked
```

Start Proton Mail Bridge with STARTTLS enabled for IMAP. In Bridge settings,
export the public TLS certificate. Open the account's email client settings to
get its Bridge-generated IMAP username and password.

Supply these values to the server process through your MCP client's environment
or secret store.

| Variable | Value |
| --- | --- |
| `PROTONMAIL_BRIDGE_CERT` | File path to the exported public Bridge certificate PEM |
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
| `protonmail_search_messages` | Metadata for one mailbox. Filter by `from`, `subject`, `since`, or `before`. Defaults to `INBOX` and 15 rows. |
| `protonmail_read_message` | Bounded decoded text for one message. Pass the search result's `mailbox`, `uid_validity`, and message `uid`. |

Search inspects at most 1,024 UIDs per call and returns at most 25 matching
rows, newest UID first. Reuse `next_cursor` with the same mailbox and filters.
Continue when a page is empty and a cursor is present. Date filters use IMAP
arrival dates in `YYYY-MM-DD` format, with inclusive `since` and exclusive
`before`.

Both search and read use `EXAMINE` and `BODY.PEEK`. Stale UIDVALIDITY values fail
before any message fetch. Reads return up to 16 KiB of text from messages up to
512 KiB on the wire. The result reports when text was truncated, omitted for
size, or unavailable. The server returns JSON objects with schemas and labels
message bodies as untrusted data. Requests time out after four seconds and at
most two Bridge sessions run concurrently.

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

Licensed under [MIT](LICENSE).
