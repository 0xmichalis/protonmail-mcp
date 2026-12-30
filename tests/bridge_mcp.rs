use std::io::Write;
use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
use rmcp::ServiceExt;
use rmcp::model::{CallToolRequestParams, CallToolResult};
use rmcp::service::{RoleClient, RunningService};
use rmcp::transport::TokioChildProcess;
use serde_json::{Value, json};
use tempfile::NamedTempFile;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::{ChildStderr, Command};
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::crypto::ring;
use tokio_rustls::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio_rustls::server::TlsStream;

const USER: &str = "sentinel-bridge-user@example.test";
const PASSWORD: &str = "sentinel-bridge-password";
// A Greek folder name and the modified UTF-7 that Bridge uses for it.
const MAILBOX: &str = "Folders/Εργασία";
const WIRE_MAILBOX: &str = "Folders/&A5UDwQOzA7EDwwOvA7E-";
// Bridge encodes a whole header value once it holds one non-ASCII character.
const RECEIPT_HEADERS: &str = "From: =?utf-8?q?Ren=C3=A9e_Dupont?= <sender@example.test>\r\nSubject: =?utf-8?q?Caf=C3=A9_receipt_=E2=80=93_December?=\r\nMessage-ID: <receipt@example.test>\r\n\r\n";
const NEWS_HEADERS: &str = "From: Newsletter <news@example.test>\r\nSubject: Weekly news\r\nMessage-ID: <news@example.test>\r\n\r\n";
const MESSAGE: &str = "From: Accounting <sender@example.test>\r\nSubject: Receipt\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nCaf=C3=A9 total: CHF 20.00\r\n";
// Bridge numbers synced mail from newest to oldest. UID 5 arrived after the
// sync, and UID 4 is older than UID 2 despite its later local time.
const ARRIVALS: [(u32, &str); 4] = [
    (1, "08-Dec-2026 09:30:00 +0000"),
    (2, "07-Dec-2026 12:00:00 +0000"),
    (4, "07-Dec-2026 13:00:00 +0200"),
    (5, "09-Dec-2026 10:00:00 +0000"),
];
const SCAN_FIELDS: &str = "(UID INTERNALDATE RFC822.SIZE)";
const META_FIELDS: &str = "(UID INTERNALDATE FLAGS RFC822.SIZE BODY.PEEK[HEADER.FIELDS (FROM SUBJECT MESSAGE-ID)]<0.8193>)";
// One byte more than the longest message the server reads whole.
const BODY_FIELDS: &str = "(UID BODY.PEEK[]<0.524289>)";
const FETCHED_BYTES: usize = 524_289;
const TIME_LIMIT: Duration = Duration::from_secs(15);

enum Session {
    /// The client must refuse the certificate of this session.
    RefuseTls,
    /// Rejects LOGIN and echoes the credentials, as a careless server might.
    RefuseLogin,
    /// Accepts LOGIN, answers these commands in turn, then expects the client to hang up.
    Commands(Vec<Exchange>),
}

struct Exchange {
    command: String,
    /// Data the client sends once the server asks for it.
    literal: Literal,
    delay: Duration,
    untagged: String,
    status: &'static str,
}

enum Literal {
    None,
    Exact(String),
    Capture(fn(&str)),
    ReadBack(fn(String) -> String),
}

fn exchange(
    command: impl Into<String>,
    untagged: impl Into<String>,
    status: &'static str,
) -> Exchange {
    Exchange {
        command: command.into(),
        literal: Literal::None,
        delay: Duration::ZERO,
        untagged: untagged.into(),
        status,
    }
}

fn examine(validity: u32, exists: u32, next_uid: u32) -> Exchange {
    exchange(
        format!("EXAMINE {WIRE_MAILBOX}"),
        format!(
            "* FLAGS (\\Seen)\r\n* {exists} EXISTS\r\n* OK [UIDVALIDITY {validity}] valid\r\n* OK [UIDNEXT {next_uid}] next\r\n"
        ),
        "OK [READ-ONLY] examined",
    )
}

fn arrival(uid: u32) -> &'static str {
    let (_, arrived) = ARRIVALS.iter().find(|(listed, _)| *listed == uid).unwrap();
    arrived
}

fn scan_row(uid: u32, arrived: &str) -> String {
    format!("* {uid} FETCH (UID {uid} INTERNALDATE \"{arrived}\" RFC822.SIZE 2048)\r\n")
}

fn summary_row(uid: u32, arrived: &str, size: usize, headers: &str) -> String {
    format!(
        "* {uid} FETCH (UID {uid} INTERNALDATE \"{arrived}\" FLAGS () RFC822.SIZE {size} BODY[HEADER.FIELDS (FROM SUBJECT MESSAGE-ID)]<0> {{{}}}\r\n{headers})\r\n",
        headers.len()
    )
}

fn body_row(uid: u32, body: &str) -> String {
    format!(
        "* {uid} FETCH (UID {uid} BODY[]<0> {{{}}}\r\n{body})\r\n",
        body.len()
    )
}

/// Scans the four messages. Bridge answers a fetch in no particular order and
/// may add a flag update for another message.
fn scan() -> Exchange {
    let rows: String = [2, 5, 4, 1].map(|uid| scan_row(uid, arrival(uid))).concat();
    exchange(
        format!("UID FETCH 1:5 {SCAN_FIELDS}"),
        format!("{rows}* 3 FETCH (FLAGS (\\Seen))\r\n"),
        "OK scanned",
    )
}

fn read(uid: u32, message: &str) -> Vec<Exchange> {
    let fetched = &message[..message.len().min(FETCHED_BYTES)];
    vec![
        examine(77, 4, 6),
        exchange(
            format!("UID FETCH {uid} {META_FIELDS}"),
            summary_row(uid, arrival(uid), message.len(), RECEIPT_HEADERS),
            "OK metadata fetched",
        ),
        exchange(
            format!("UID FETCH {uid} {BODY_FIELDS}"),
            body_row(uid, fetched),
            "OK body fetched",
        ),
    ]
}

struct MockBridge {
    cert: NamedTempFile,
    port: u16,
    task: JoinHandle<()>,
}

impl MockBridge {
    async fn start(sessions: Vec<Session>) -> Self {
        // Bridge uses an exported, self-signed CA certificate as its TLS leaf.
        let (cert, acceptor) = test_certificate();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            timeout(TIME_LIMIT, async {
                for session in sessions {
                    let (stream, _) = listener.accept().await.unwrap();
                    serve_connection(stream, &acceptor, session).await;
                }
            })
            .await
            .expect("mock Bridge handled every expected request");
        });
        Self { cert, port, task }
    }

    async fn connect(&self) -> (RunningService<RoleClient, ()>, ChildStderr) {
        self.connect_with_files(None).await
    }

    async fn connect_with_files(
        &self,
        directory: Option<&Path>,
    ) -> (RunningService<RoleClient, ()>, ChildStderr) {
        let mut command = Command::new(env!("CARGO_BIN_EXE_protonmail-mcp"));
        command.env_remove("PROTONMAIL_ATTACHMENT_DIR");
        if let Some(directory) = directory {
            command.env("PROTONMAIL_ATTACHMENT_DIR", directory);
        }
        command
            .env("PROTONMAIL_BRIDGE_PORT", self.port.to_string())
            .env("PROTONMAIL_BRIDGE_CERT", self.cert.path())
            .env("PROTONMAIL_BRIDGE_USERNAME", USER)
            .env("PROTONMAIL_BRIDGE_PASSWORD", PASSWORD);
        let (transport, stderr) = TokioChildProcess::builder(command)
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let client = timeout(TIME_LIMIT, ().serve(transport))
            .await
            .unwrap()
            .unwrap();
        (client, stderr.unwrap())
    }
}

fn test_certificate() -> (NamedTempFile, TlsAcceptor) {
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec!["127.0.0.1".to_owned()]).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let certificate = params.self_signed(&key).unwrap();
    let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
    let config = ServerConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certificate.der().clone()], private_key)
        .unwrap();
    let mut pem = NamedTempFile::new().unwrap();
    pem.write_all(certificate.pem().as_bytes()).unwrap();
    (pem, TlsAcceptor::from(Arc::new(config)))
}

async fn serve_connection(stream: TcpStream, acceptor: &TlsAcceptor, session: Session) {
    let mut plain = BufReader::new(stream);
    write(&mut plain, "* OK synthetic Bridge\r\n").await;
    let tag = expect_command(&mut plain, "STARTTLS").await;
    write(&mut plain, &format!("{tag} OK begin TLS\r\n")).await;
    let tls = acceptor.accept(plain.into_inner()).await;
    if matches!(session, Session::RefuseTls) {
        assert!(
            tls.is_err(),
            "client accepted a different Bridge certificate"
        );
        return;
    }
    let mut tls = BufReader::new(tls.unwrap());
    let login = format!("LOGIN {USER} {PASSWORD}");
    let tag = expect_command(&mut tls, &login).await;
    let Session::Commands(exchanges) = session else {
        write(
            &mut tls,
            &format!("{tag} NO rejected {USER} {PASSWORD}\r\n"),
        )
        .await;
        expect_closed(&mut tls).await;
        return;
    };
    write(&mut tls, &format!("{tag} OK authenticated\r\n")).await;

    let mut captured = String::new();
    for exchange in exchanges {
        let (tag, command) = read_command(&mut tls).await;
        if let Literal::Capture(check) = exchange.literal {
            let count: usize = command
                .strip_prefix("APPEND Drafts {")
                .unwrap()
                .strip_suffix('}')
                .unwrap()
                .parse()
                .unwrap();
            assert!(count <= 25_000_000);
            write(&mut tls, "+ ready\r\n").await;
            let mut sent = vec![0; count + 2];
            tls.read_exact(&mut sent).await.unwrap();
            assert!(sent.ends_with(b"\r\n"));
            sent.truncate(count);
            captured = String::from_utf8(sent).unwrap();
            check(&captured);
        } else {
            assert_eq!(command, exchange.command);
        }
        if let Literal::Exact(literal) = &exchange.literal {
            write(&mut tls, "+ ready\r\n").await;
            let mut sent = vec![0; literal.len() + 2];
            tls.read_exact(&mut sent).await.unwrap();
            assert_eq!(String::from_utf8(sent).unwrap(), format!("{literal}\r\n"));
        }
        if let Literal::ReadBack(transform) = exchange.literal {
            let stored = transform(std::mem::take(&mut captured));
            let size = stored.len();
            write(
                &mut tls,
                &format!("* 2 FETCH (UID 42 RFC822.SIZE {size} BODY[]<0> {{{size}}}\r\n"),
            )
            .await;
            write(&mut tls, &stored).await;
            write(&mut tls, ")\r\n").await;
        }
        sleep(exchange.delay).await;
        let reply = format!("{}{tag} {}\r\n", exchange.untagged, exchange.status);
        write(&mut tls, &reply).await;
    }
    expect_closed(&mut tls).await;
}

async fn write<S: AsyncWriteExt + Unpin>(stream: &mut S, data: &str) {
    stream.write_all(data.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();
}

async fn expect_command<S: AsyncBufReadExt + Unpin>(stream: &mut S, expected: &str) -> String {
    let (tag, command) = read_command(stream).await;
    assert_eq!(command, expected);
    tag
}

async fn read_command<S: AsyncBufReadExt + Unpin>(stream: &mut S) -> (String, String) {
    let mut line = String::new();
    stream.read_line(&mut line).await.unwrap();
    let (tag, command) = line.trim_end_matches("\r\n").split_once(' ').unwrap();
    (tag.to_owned(), command.to_owned())
}

async fn expect_closed(stream: &mut BufReader<TlsStream<TcpStream>>) {
    let mut line = String::new();
    match stream.read_line(&mut line).await {
        Ok(0) => {}
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {}
        other => panic!("expected the client to hang up after its last command: {other:?}"),
    }
}

async fn call(
    client: &RunningService<RoleClient, ()>,
    tool: &'static str,
    args: Value,
) -> CallToolResult {
    let args = args.as_object().unwrap().clone();
    timeout(
        TIME_LIMIT,
        client.call_tool(CallToolRequestParams::new(tool).with_arguments(args)),
    )
    .await
    .unwrap()
    .unwrap()
}

fn structured(result: CallToolResult) -> Value {
    assert_ne!(result.is_error, Some(true), "{result:?}");
    result.structured_content.unwrap()
}

#[tokio::test]
async fn stdio_lists_searches_and_reads_mail_with_readonly_imap_commands() {
    let list = exchange(
        "LIST \"\" *",
        format!(
            "* LIST (\\Noselect) \"/\" Folders\r\n* LIST () \"/\" INBOX\r\n* LIST () \"/\" \"{WIRE_MAILBOX}\"\r\n"
        ),
        "OK listed",
    );
    // The newest message is not a receipt, so the first page holds UID 1.
    let first_page = exchange(
        format!("UID FETCH 1:2,4:5 {META_FIELDS}"),
        [
            summary_row(4, arrival(4), 2048, RECEIPT_HEADERS),
            summary_row(1, arrival(1), 2048, RECEIPT_HEADERS),
            summary_row(2, arrival(2), 2048, RECEIPT_HEADERS),
            summary_row(5, arrival(5), 2048, NEWS_HEADERS),
        ]
        .concat(),
        "OK metadata fetched",
    );
    // UID 2 was expunged after the scan, so Bridge leaves it out.
    let second_page = exchange(
        format!("UID FETCH 2,4 {META_FIELDS}"),
        summary_row(4, arrival(4), 2048, RECEIPT_HEADERS),
        "OK metadata fetched",
    );
    // Without a sender or subject filter a search reads only the rows it returns.
    let dated_page = exchange(
        format!("UID FETCH 2 {META_FIELDS}"),
        summary_row(2, arrival(2), 2048, NEWS_HEADERS),
        "OK metadata fetched",
    );
    let bridge = MockBridge::start(vec![
        Session::Commands(vec![list]),
        Session::Commands(vec![examine(77, 4, 6), scan(), first_page]),
        Session::Commands(vec![examine(77, 4, 6), scan(), second_page]),
        Session::Commands(vec![examine(77, 4, 6), scan(), dated_page]),
        Session::Commands(read(1, MESSAGE)),
    ])
    .await;
    let (client, _) = bridge.connect().await;
    let tools = client.list_all_tools().await.unwrap();
    assert_eq!(tools.len(), 5);
    for tool in tools {
        assert!(tool.output_schema.is_some());
        let annotations = tool.annotations.unwrap();
        let read_only = !tool.name.ends_with("_draft");
        let destructive = tool.name == "protonmail_update_draft";
        assert_eq!(annotations.read_only_hint, Some(read_only));
        assert_eq!(annotations.destructive_hint, Some(destructive));
        if !read_only {
            let schema = &tool.input_schema;
            assert_eq!(schema["properties"]["attachments"]["type"], "array");
            let required = schema["required"].as_array().unwrap();
            assert!(!required.contains(&json!("attachments")));
            assert_eq!(required.contains(&json!("body")), !destructive);
        }
    }

    let folders = structured(call(&client, "protonmail_list_folders", json!({})).await);
    assert_eq!(
        folders,
        json!({"folders":[MAILBOX,"INBOX"],"truncated":false})
    );

    let filters = json!({
        "mailbox": MAILBOX,
        "from": "RENÉE dupont <sender@",
        "subject": "café receipt –",
        "limit": 1,
    });
    let search = structured(call(&client, "protonmail_search_messages", filters.clone()).await);
    assert_eq!(search["mailbox"], MAILBOX);
    assert_eq!(search["uid_validity"], 77);
    assert_eq!(search["messages"].as_array().unwrap().len(), 1);
    let summary = &search["messages"][0];
    assert_eq!(summary["uid"], 1);
    assert_eq!(summary["subject"], "Café receipt – December");
    assert_eq!(summary["from"][0]["name"], "Renée Dupont");
    assert_eq!(summary["from"][0]["address"], "sender@example.test");
    assert_eq!(summary["seen"], false);
    assert_eq!(summary["received_at"], "2026-12-08T09:30:00+00:00");
    // The cursor names the scanned UIDs and the next message: UID 2 and its arrival time.
    assert_eq!(search["next_cursor"], "77:1:5:1796644800:2");

    let mut continued = filters;
    continued["cursor"] = search["next_cursor"].clone();
    let rest = structured(call(&client, "protonmail_search_messages", continued).await);
    assert_eq!(rest["messages"].as_array().unwrap().len(), 1);
    assert_eq!(rest["messages"][0]["uid"], 4);
    assert_eq!(
        rest["messages"][0]["received_at"],
        "2026-12-07T13:00:00+02:00"
    );
    assert_eq!(rest["next_cursor"], Value::Null);

    // UIDs 2 and 4 arrived before that day in UTC, and UID 2 is the newer one.
    let dated = structured(
        call(
            &client,
            "protonmail_search_messages",
            json!({"mailbox":MAILBOX,"before":"2026-12-08","limit":1}),
        )
        .await,
    );
    assert_eq!(dated["messages"].as_array().unwrap().len(), 1);
    assert_eq!(dated["messages"][0]["uid"], 2);
    assert_eq!(dated["next_cursor"], "77:1:5:1796641200:4");

    let read = structured(
        call(
            &client,
            "protonmail_read_message",
            json!({"mailbox":MAILBOX,"uid_validity":77,"uid":1}),
        )
        .await,
    );
    assert_eq!(read["body_status"], "complete");
    assert_eq!(read["untrusted_body_text"], "Café total: CHF 20.00\n");
    assert_eq!(read["message"]["seen"], false);
    bridge.task.await.unwrap();
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn reads_the_text_of_a_message_longer_than_the_fetch_limit() {
    let message = format!(
        "MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\nInvoice attached.\r\n--b\r\nContent-Type: application/pdf\r\nContent-Transfer-Encoding: base64\r\n\r\n{}\r\n--b--\r\n",
        "QUJD".repeat(150 * 1024)
    );
    assert!(message.len() > FETCHED_BYTES);
    let bridge = MockBridge::start(vec![Session::Commands(read(1, &message))]).await;
    let (client, _) = bridge.connect().await;
    let read = structured(
        call(
            &client,
            "protonmail_read_message",
            json!({"mailbox":MAILBOX,"uid_validity":77,"uid":1}),
        )
        .await,
    );
    assert_eq!(read["message"]["size_bytes"], message.len());
    assert_eq!(read["body_status"], "complete");
    assert_eq!(read["untrusted_body_text"], "Invoice attached.");
    bridge.task.await.unwrap();
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn search_reads_headers_in_batches_until_its_time_is_up() {
    // 257 messages, newest first by UID: one more than a search reads at a time.
    let arrived = |uid: u32| {
        let minute = 300 - uid;
        format!("08-Dec-2026 {:02}:{:02}:00 +0000", minute / 60, minute % 60)
    };
    let open = || {
        let scanned: String = (1..=257).map(|uid| scan_row(uid, &arrived(uid))).collect();
        let scan = exchange(
            format!("UID FETCH 1:257 {SCAN_FIELDS}"),
            scanned,
            "OK scanned",
        );
        let rows: String = (1..=256)
            .map(|uid| summary_row(uid, &arrived(uid), 2048, NEWS_HEADERS))
            .collect();
        let first_read = exchange(
            format!("UID FETCH 1:256 {META_FIELDS}"),
            rows,
            "OK metadata fetched",
        );
        (examine(77, 257, 258), scan, first_read)
    };
    let (examined, scan, first_read) = open();
    let second_read = exchange(
        format!("UID FETCH 257 {META_FIELDS}"),
        summary_row(257, &arrived(257), 2048, RECEIPT_HEADERS),
        "OK metadata fetched",
    );
    let (slow_examined, slow_scan, slow_read) = open();
    let slow_read = Exchange {
        // Longer than the two seconds after which a search stops reading headers.
        delay: Duration::from_millis(2100),
        ..slow_read
    };
    let bridge = MockBridge::start(vec![
        Session::Commands(vec![examined, scan, first_read, second_read]),
        Session::Commands(vec![slow_examined, slow_scan, slow_read]),
    ])
    .await;
    let (client, _) = bridge.connect().await;
    let search = || {
        let args = json!({"mailbox":MAILBOX,"from":"renée"});
        call(&client, "protonmail_search_messages", args)
    };

    let found = structured(search().await);
    assert_eq!(found["messages"].as_array().unwrap().len(), 1);
    assert_eq!(found["messages"][0]["uid"], 257);
    assert_eq!(found["next_cursor"], Value::Null);

    let slow = structured(search().await);
    assert_eq!(slow["messages"], json!([]));
    // UID 257 arrived at 00:43 UTC and is the first message left unread.
    assert_eq!(slow["next_cursor"], "77:1:257:1796690580:257");
    bridge.task.await.unwrap();
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn stale_outgrown_missing_and_read_write_mailboxes_fail_before_any_fetch() {
    let writable = Exchange {
        status: "OK [READ-WRITE] examined",
        ..examine(77, 4, 6)
    };
    let missing = exchange(format!("EXAMINE {WIRE_MAILBOX}"), "", "NO no such mailbox");
    let bridge = MockBridge::start(vec![
        Session::Commands(vec![examine(78, 4, 6)]),
        Session::Commands(vec![writable]),
        Session::Commands(vec![examine(78, 4, 6)]),
        Session::Commands(vec![examine(77, 32_769, 900_001)]),
        Session::Commands(vec![missing]),
    ])
    .await;
    let (client, _) = bridge.connect().await;
    let args = json!({"mailbox":MAILBOX,"uid_validity":77,"uid":5});
    let stale = call(&client, "protonmail_read_message", args.clone()).await;
    assert_eq!(stale.is_error, Some(true));
    assert!(format!("{stale:?}").contains("UIDVALIDITY changed"));
    let writable = call(&client, "protonmail_read_message", args).await;
    assert_eq!(writable.is_error, Some(true));
    assert!(format!("{writable:?}").contains("read-only"));

    let search = |cursor: &'static str| {
        let args = json!({"mailbox":MAILBOX,"cursor":cursor});
        call(&client, "protonmail_search_messages", args)
    };
    let stale = search("77:1:5").await;
    assert_eq!(stale.is_error, Some(true));
    assert!(format!("{stale:?}").contains("UIDVALIDITY changed"));
    // This cursor scanned a whole mailbox that has since passed the scan limit.
    let outgrown = search("77:1:900000").await;
    assert_eq!(outgrown.is_error, Some(true));
    assert!(format!("{outgrown:?}").contains("outgrew this cursor"));
    let missing = call(
        &client,
        "protonmail_search_messages",
        json!({"mailbox":MAILBOX}),
    )
    .await;
    assert_eq!(missing.is_error, Some(true));
    assert!(format!("{missing:?}").contains("could not open this mailbox"));
    bridge.task.await.unwrap();
    client.cancel().await.unwrap();
}

fn append(headers: &str, html: &str, status: &'static str) -> Exchange {
    let literal = format!(
        "{headers}MIME-Version: 1.0\r\nContent-Type: text/html; charset=\"utf-8\"\r\nContent-Transfer-Encoding: 7bit\r\n\r\n{html}"
    );
    Exchange {
        command: format!("APPEND Drafts {{{}}}", literal.len()),
        literal: Literal::Exact(literal),
        ..exchange("", "", status)
    }
}

#[tokio::test]
async fn draft_is_appended_to_drafts_and_failures_warn_against_a_blind_retry() {
    let headers = "To: <a@example.test>, <b@example.test>\r\nCc: <c@example.test>\r\nSubject: Weekly notes\r\n";
    let html = "<div>Hi,<br><br>See <a href=\"https://example.test\">the notes</a>.</div>";
    let append = |status| append(headers, html, status);
    let saved = Exchange {
        // Longer than a read may take, because Bridge calls Proton's API here.
        delay: Duration::from_millis(4500),
        ..append("OK [APPENDUID 9 41] APPEND")
    };
    let bridge = MockBridge::start(vec![
        Session::Commands(vec![saved]),
        Session::Commands(vec![append("NO sentinel-server-detail")]),
        Session::Commands(vec![Exchange {
            untagged: "* OK [APPENDUID 9 44] unrelated\r\n".to_owned(),
            ..append("OK no UID")
        }]),
    ])
    .await;
    let (client, _) = bridge.connect().await;
    let draft = json!({
        "to": ["a@example.test", "b@example.test"],
        "cc": ["c@example.test"],
        "subject": "Weekly notes",
        "body": "Hi,\n\nSee [the notes](https://example.test).",
    });
    // A refused draft must not reach Bridge, which expects exactly three sessions.
    let mut injected = draft.clone();
    injected["subject"] = json!("Notes\r\nBcc: x@example.test");
    let refused = call(&client, "protonmail_create_draft", injected).await;
    assert_eq!(refused.is_error, Some(true));

    let saved = structured(call(&client, "protonmail_create_draft", draft.clone()).await);
    assert_eq!(saved, json!({"mailbox":"Drafts","uid_validity":9,"uid":41}));
    for _ in 0..2 {
        let failed = call(&client, "protonmail_create_draft", draft.clone()).await;
        assert_eq!(failed.is_error, Some(true));
        let failed = format!("{failed:?}");
        assert!(failed.contains("Check Drafts and Recovered Messages before retrying"));
        assert!(!failed.contains("sentinel"));
    }
    bridge.task.await.unwrap();
    client.cancel().await.unwrap();
}

fn open_drafts(command: &str, access: &str) -> Exchange {
    exchange(
        format!("{command} Drafts"),
        "* 1 EXISTS\r\n* OK [UIDVALIDITY 9] valid\r\n* OK [UIDNEXT 42] next\r\n",
        if access == "READ-ONLY" {
            "OK [READ-ONLY] opened"
        } else {
            "OK [READ-WRITE] opened"
        },
    )
}

#[tokio::test]
async fn update_saves_the_new_version_before_it_trashes_the_previous_one() {
    let current = "From: <me@example.test>\r\nTo: <a@example.test>\r\nSubject: Notes\r\nReferences: <x@protonmail.internalid>\r\nContent-Type: text/plain\r\n\r\nold";
    let open = || {
        let fetched = body_row(41, current);
        vec![
            open_drafts("EXAMINE", "READ-ONLY"),
            exchange(format!("UID FETCH 41 {BODY_FIELDS}"), fetched, "OK fetched"),
        ]
    };
    let headers = "From: <me@example.test>\r\nTo: <a@example.test>\r\nSubject: Notes\r\n";
    let append = |status| append(headers, "<div>new</div>", status);
    let replace = |moved: &str, status| {
        let mut commands = open();
        commands.push(append("OK [APPENDUID 9 42] APPEND"));
        commands.push(open_drafts("SELECT", "READ-WRITE"));
        commands.push(exchange("UID MOVE 41 Trash", moved, status));
        Session::Commands(commands)
    };
    let mut readonly = open();
    readonly.push(append("OK [APPENDUID 9 42] APPEND"));
    readonly.push(open_drafts("SELECT", "READ-ONLY"));
    let mut unsaved = open();
    unsaved.push(append("NO failed"));
    let bridge = MockBridge::start(vec![
        replace("* OK [COPYUID 5 41 7]\r\n* 1 EXPUNGE\r\n", "OK moved"),
        replace("* OK [COPYUID 5 41:41 7]\r\n* 1 EXPUNGE\r\n", "OK moved"),
        replace("* OK [COPYUID 5 41:42 7:8] unrelated\r\n", "OK moved"),
        // The draft was edited after the read, so its UID matches nothing.
        replace("", "OK moved"),
        replace("", "NO failed"),
        replace("* OK [COPYUID 5 40 7] unrelated\r\n", "OK moved"),
        Session::Commands(readonly),
        // The previous version stays when the new one is not confirmed.
        Session::Commands(unsaved),
        // Another UIDVALIDITY, and then a UID that is gone.
        Session::Commands(vec![open_drafts("EXAMINE", "READ-ONLY")]),
        Session::Commands(vec![
            open_drafts("EXAMINE", "READ-ONLY"),
            exchange(format!("UID FETCH 40 {BODY_FIELDS}"), "", "OK fetched"),
        ]),
    ])
    .await;
    let (client, _) = bridge.connect().await;
    let update = |validity: u32, uid: u32| {
        let args = json!({"uid_validity": validity, "uid": uid, "body": "new"});
        call(&client, "protonmail_update_draft", args)
    };
    for previous in [
        "moved_to_trash",
        "moved_to_trash",
        "move_unconfirmed",
        "move_unconfirmed",
        "move_unconfirmed",
        "move_unconfirmed",
        "move_unconfirmed",
    ] {
        assert_eq!(
            structured(update(9, 41).await),
            json!({"mailbox":"Drafts","uid_validity":9,"uid":42,"previous_draft":previous})
        );
    }
    for (validity, uid, reason) in [
        (9, 41, "did not confirm the draft"),
        (8, 41, "UIDVALIDITY changed"),
        (9, 40, "no longer exists"),
    ] {
        let failed = update(validity, uid).await;
        assert_eq!(failed.is_error, Some(true));
        assert!(format!("{failed:?}").contains(reason), "{failed:?}");
    }
    bridge.task.await.unwrap();
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn rejected_login_keeps_echoed_credentials_out_of_mcp_and_stderr() {
    let bridge = MockBridge::start(vec![Session::RefuseLogin]).await;
    let (client, mut stderr) = bridge.connect().await;
    let result = call(&client, "protonmail_list_folders", json!({})).await;
    assert_eq!(result.is_error, Some(true));
    let response = format!("{result:?}");
    assert!(response.contains("Bridge login failed"));
    assert!(!response.contains(PASSWORD));
    assert!(!response.contains(USER));

    bridge.task.await.unwrap();
    client.cancel().await.unwrap();
    let mut errors = String::new();
    timeout(TIME_LIMIT, stderr.read_to_string(&mut errors))
        .await
        .unwrap()
        .unwrap();
    assert!(!errors.contains(PASSWORD));
    assert!(!errors.contains(USER));
}

#[tokio::test]
async fn wrong_certificate_is_rejected_during_starttls() {
    let bridge = MockBridge::start(vec![Session::RefuseTls]).await;
    let (unrelated, _) = test_certificate();
    let result = timeout(
        TIME_LIMIT,
        Command::new(env!("CARGO_BIN_EXE_protonmail-mcp"))
            .arg("--check")
            .env("PROTONMAIL_BRIDGE_PORT", bridge.port.to_string())
            .env("PROTONMAIL_BRIDGE_CERT", unrelated.path())
            .env_remove("PROTONMAIL_BRIDGE_USERNAME")
            .env_remove("PROTONMAIL_BRIDGE_PASSWORD")
            .output(),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("Bridge TLS verification failed"));
    bridge.task.await.unwrap();
}

const DRAFT_FIELDS: &str = "(UID RFC822.SIZE BODY.PEEK[]<0.25000001>)";

fn original_draft(raw: &str) -> Vec<Exchange> {
    let size = raw.len();
    vec![
        open_drafts("EXAMINE", "READ-ONLY"),
        exchange(
            format!("UID FETCH 41 {DRAFT_FIELDS}"),
            format!("* 1 FETCH (UID 41 RFC822.SIZE {size} BODY[]<0> {{{size}}}\r\n{raw})\r\n"),
            "OK fetched",
        ),
    ]
}

fn upload(check: fn(&str), status: &'static str) -> Exchange {
    Exchange {
        literal: Literal::Capture(check),
        ..exchange("", "", status)
    }
}

fn read_back(transform: fn(String) -> String) -> [Exchange; 2] {
    [
        exchange(
            "EXAMINE Drafts",
            "* 2 EXISTS\r\n* OK [UIDVALIDITY 9] valid\r\n* OK [UIDNEXT 43] next\r\n",
            "OK [READ-ONLY] examined",
        ),
        Exchange {
            literal: Literal::ReadBack(transform),
            ..exchange(format!("UID FETCH 42 {DRAFT_FIELDS}"), "", "OK fetched")
        },
    ]
}

#[cfg(unix)]
fn staging() -> tempfile::TempDir {
    use std::os::unix::fs::PermissionsExt;
    tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap()
}

#[cfg(unix)]
#[tokio::test]
async fn create_with_files_verifies_the_saved_parts_and_blocks_a_blind_retry() {
    let dir = staging();
    std::fs::write(dir.path().join("notes.txt"), b"a\nb\r\n").unwrap();
    std::fs::write(dir.path().join("sample.bin"), [0, 0xff, 42]).unwrap();
    let mut commands = vec![upload(
        |raw| {
            let parsed = mail_parser::MessageParser::new().parse(raw).unwrap();
            assert_eq!(parsed.subject(), Some("Report"));
            assert_eq!(
                parsed.body_html(0).as_deref(),
                Some("<div>See attached.</div>")
            );
            let mut files = parsed.attachments();
            assert_eq!(files.len(), 2);
            let notes = files.next().unwrap();
            assert_eq!(notes.attachment_name(), Some("notes.txt"));
            assert_eq!(notes.decoded().as_ref(), b"a\nb\r\n");
            assert_eq!(files.next().unwrap().decoded().as_ref(), [0, 0xff, 42]);
        },
        "OK [APPENDUID 9 42] saved",
    )];
    commands.extend(read_back(|raw| format!("From: <me@example.test>\r\nX-Pm-Internal-Id: new\r\nReferences: <new@protonmail.internalid>\r\n{raw}")));
    let bridge =
        MockBridge::start(vec![Session::Commands(commands), Session::Commands(vec![])]).await;
    let (client, _) = bridge.connect_with_files(Some(dir.path())).await;
    let args = json!({"to":["a@example.test"],"subject":"Report","body":"See attached.","attachments":["notes.txt","sample.bin"]});
    let saved = structured(call(&client, "protonmail_create_draft", args.clone()).await);
    assert_eq!(saved, json!({"mailbox":"Drafts","uid_validity":9,"uid":42}));
    let mut reordered = args;
    reordered["attachments"] = json!(["sample.bin", "notes.txt"]);
    let refused = call(&client, "protonmail_create_draft", reordered).await;
    assert_eq!(refused.is_error, Some(true));
    assert!(format!("{refused:?}").contains("duplicate upload"));
    bridge.task.await.unwrap();
    client.cancel().await.unwrap();
}

const REPLY: &str = concat!(
    "From: Me <author@example.test>\r\nTo: Alex Smith <reader@example.test>,\r\n <second@example.test>\r\n",
    "Cc: Team <cc@example.test>\r\nBcc: <private@example.test>\r\nSubject: Re: Report\r\n",
    "In-Reply-To: <parent@example.test>\r\nReferences: <first@example.test>\r\n <parent@example.test>\r\n",
    "MIME-Version: 1.0\r\nContent-Type: multipart/mixed;\r\n boundary=original\r\n\r\n",
    "--original\r\nContent-Type: multipart/related; boundary=related\r\n\r\n",
    "--related\r\nContent-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n",
    "<div><b>Caf=C3=A9</b><img src=3D\"cid:logo\"></div>\r\n",
    "--related\r\nContent-Type: image/png\r\nContent-ID: <logo>\r\nContent-Disposition: inline; filename=logo.png\r\n",
    "Content-Transfer-Encoding: base64\r\n\r\niVBORw==\r\n--related--\r\n",
    "--original\r\nContent-Type: application/pdf\r\nContent-Disposition: attachment; filename=old.pdf\r\n",
    "Content-Transfer-Encoding: base64\r\n\r\nJVBERi0=\r\n--original--\r\n",
);

#[cfg(unix)]
#[tokio::test]
async fn add_large_html_to_a_reply_without_rewriting_its_mime() {
    const SIZE: usize = 13 * 1024 * 1024;
    fn html() -> Vec<u8> {
        let mut data = b"<!doctype html><meta charset=utf-8><p>".to_vec();
        data.resize(SIZE - 4, b'a');
        data.extend_from_slice(b"</p>");
        data
    }
    let dir = staging();
    std::fs::write(dir.path().join("report.html"), html()).unwrap();
    // Existing attachments can take the original beyond the normal read cap.
    let current = REPLY.replace("JVBERi0=", &"QUJD".repeat(150 * 1024));
    let mut commands = original_draft(&current);
    commands.push(upload(
        |raw| {
            let (headers, original) = REPLY.split_once("Content-Type:").unwrap();
            assert!(raw.starts_with(headers));
            let parsed = mail_parser::MessageParser::new().parse(raw).unwrap();
            let mut children = parsed.root_part().children();
            assert_eq!(children.len(), 2);
            let preserved = children.next().unwrap();
            let expected =
                format!("Content-Type:{original}").replace("JVBERi0=", &"QUJD".repeat(150 * 1024));
            assert!(preserved.raw() == expected.as_bytes());
            let attached = children.next().unwrap();
            assert_eq!(attached.attachment_name(), Some("report.html"));
            assert!(attached.is_content_type("application", "octet-stream"));
            assert!(attached.decoded().as_ref() == html());
        },
        "OK [APPENDUID 9 42] saved",
    ));
    commands.extend(read_back(std::convert::identity));
    commands.push(open_drafts("SELECT", "READ-WRITE"));
    commands.push(exchange(
        "UID MOVE 41 Trash",
        "* OK [COPYUID 5 41 7]\r\n* 1 EXPUNGE\r\n",
        "OK moved",
    ));
    let bridge = MockBridge::start(vec![Session::Commands(commands)]).await;
    let (client, _) = bridge.connect_with_files(Some(dir.path())).await;
    let args = json!({"uid_validity":9,"uid":41,"attachments":["report.html"]});
    let saved = structured(call(&client, "protonmail_update_draft", args).await);
    assert_eq!(
        saved,
        json!({"mailbox":"Drafts","uid_validity":9,"uid":42,"previous_draft":"moved_to_trash"})
    );
    bridge.task.await.unwrap();
    client.cancel().await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn attachment_failures_leave_the_original_in_drafts() {
    let dir = staging();
    let mut sessions = vec![];
    for status in [
        "NO sentinel",
        "OK [APPENDUID 9 41] reused",
        "OK [APPENDUID 10 42] stale",
    ] {
        let mut commands = original_draft(REPLY);
        commands.push(upload(|_| {}, status));
        sessions.push(Session::Commands(commands));
    }
    let mut changed = original_draft(REPLY);
    changed.push(upload(|_| {}, "OK [APPENDUID 9 42] saved"));
    changed.extend(read_back(|raw| {
        raw.replace("In-Reply-To: <parent@example.test>\r\n", "")
    }));
    sessions.push(Session::Commands(changed));
    let mut missing = original_draft(REPLY);
    missing.push(upload(|_| {}, "OK [APPENDUID 9 42] saved"));
    let [examine, _] = read_back(std::convert::identity);
    missing.push(examine);
    missing.push(exchange(
        format!("UID FETCH 42 {DRAFT_FIELDS}"),
        "",
        "OK fetched",
    ));
    sessions.push(Session::Commands(missing));
    sessions.push(Session::Commands(original_draft(REPLY)));
    sessions.push(Session::Commands(vec![open_drafts("EXAMINE", "READ-ONLY")]));
    for size in [25_000_001, 123] {
        sessions.push(Session::Commands(vec![
            open_drafts("EXAMINE", "READ-ONLY"),
            exchange(
                format!("UID FETCH 41 {DRAFT_FIELDS}"),
                format!("* 1 FETCH (UID 41 RFC822.SIZE {size} BODY[]<0> {{4}}\r\nbody)\r\n"),
                "OK fetched",
            ),
        ]));
    }
    let bridge = MockBridge::start(sessions).await;
    let (client, mut stderr) = bridge.connect_with_files(Some(dir.path())).await;
    let path = dir.path().join("sentinel-file.bin");
    for (bytes, validity, reason) in [
        ("sentinel-data", 9, "did not confirm"),
        ("second", 9, "did not confirm"),
        ("third", 9, "did not confirm"),
        ("fourth", 9, "changed the reply headers"),
        ("missing", 9, "could not be verified"),
        ("%PDF-", 9, "duplicate"),
        ("stale", 10, "UIDVALIDITY changed"),
        ("oversize", 9, "exceeds 25 MB"),
        ("truncated", 9, "unexpected IMAP response"),
    ] {
        std::fs::write(&path, bytes).unwrap();
        let args = json!({"uid_validity":validity,"uid":41,"attachments":["sentinel-file.bin"]});
        let failed = call(&client, "protonmail_update_draft", args).await;
        assert_eq!(failed.is_error, Some(true));
        let text = format!("{failed:?}");
        assert!(text.contains(reason), "{text}");
        assert!(!text.contains("sentinel"));
    }
    bridge.task.await.unwrap();
    client.cancel().await.unwrap();
    let mut errors = String::new();
    timeout(TIME_LIMIT, stderr.read_to_string(&mut errors))
        .await
        .unwrap()
        .unwrap();
    assert!(!errors.contains("sentinel"));
}

#[tokio::test]
async fn attachments_require_opt_in_and_cannot_be_mixed_with_edits() {
    // No Bridge command, even LOGIN, is expected for an invalid request.
    let bridge = MockBridge::start(vec![]).await;
    let (client, _) = bridge.connect().await;
    let update = "protonmail_update_draft";
    for (args, reason) in [
        (
            json!({"uid_validity":9,"uid":41,"attachments":["sentinel.bin"]}),
            "PROTONMAIL_ATTACHMENT_DIR",
        ),
        (
            json!({"uid_validity":9,"uid":41,"attachments":[]}),
            "Provide a body",
        ),
        (
            json!({"uid_validity":9,"uid":41,"body":"new","attachments":["sentinel.bin"]}),
            "omit body",
        ),
        (
            json!({"uid_validity":9,"uid":41,"to":[],"attachments":["sentinel.bin"]}),
            "omit body",
        ),
    ] {
        let failed = call(&client, update, args).await;
        assert_eq!(failed.is_error, Some(true));
        let text = format!("{failed:?}");
        assert!(text.contains(reason), "{text}");
        assert!(!text.contains("sentinel"));
    }
    bridge.task.await.unwrap();
    client.cancel().await.unwrap();
}
