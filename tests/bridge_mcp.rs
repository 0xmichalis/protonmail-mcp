use std::io::Write;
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
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::crypto::ring;
use tokio_rustls::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio_rustls::server::TlsStream;

const USER: &str = "sentinel-bridge-user@example.test";
const PASSWORD: &str = "sentinel-bridge-password";
const HEADERS: &str = "From: Accounting <sender@example.test>\r\nSubject: =?UTF-8?Q?Caf=C3=A9_receipt?=\r\nMessage-ID: <receipt@example.test>\r\n\r\n";
const MESSAGE: &str = "From: Accounting <sender@example.test>\r\nSubject: Receipt\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nCaf=C3=A9 total: CHF 20.00\r\n";
const META_FIELDS: &str = "(UID INTERNALDATE FLAGS RFC822.SIZE BODY.PEEK[HEADER.FIELDS (FROM SUBJECT MESSAGE-ID)]<0.8193>)";
const TIME_LIMIT: Duration = Duration::from_secs(15);

#[derive(Clone, Copy)]
enum Script {
    List,
    Search,
    Read,
    Stale,
    RefuseReadOnly,
    RefuseLogin,
    RefuseTls,
}

struct MockBridge {
    cert: NamedTempFile,
    port: u16,
    task: JoinHandle<()>,
}

impl MockBridge {
    async fn start(scripts: Vec<Script>) -> Self {
        // Bridge uses an exported, self-signed CA certificate as its TLS leaf.
        let (cert, acceptor) = test_certificate();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            timeout(TIME_LIMIT, async {
                for script in scripts {
                    let (stream, _) = listener.accept().await.unwrap();
                    serve_connection(stream, &acceptor, script).await;
                }
            })
            .await
            .expect("mock Bridge handled every expected request");
        });
        Self { cert, port, task }
    }

    async fn connect(&self) -> (RunningService<RoleClient, ()>, ChildStderr) {
        let mut command = Command::new(env!("CARGO_BIN_EXE_protonmail-mcp"));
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

async fn serve_connection(stream: TcpStream, acceptor: &TlsAcceptor, script: Script) {
    let mut plain = BufReader::new(stream);
    write(&mut plain, "* OK synthetic Bridge\r\n").await;
    let tag = expect_command(&mut plain, "STARTTLS").await;
    write(&mut plain, &format!("{tag} OK begin TLS\r\n")).await;
    let tls = acceptor.accept(plain.into_inner()).await;
    if matches!(script, Script::RefuseTls) {
        assert!(
            tls.is_err(),
            "client accepted a different Bridge certificate"
        );
        return;
    }
    let mut tls = BufReader::new(tls.unwrap());
    let login = format!("LOGIN {USER} {PASSWORD}");
    let tag = expect_command(&mut tls, &login).await;
    if matches!(script, Script::RefuseLogin) {
        write(
            &mut tls,
            &format!("{tag} NO rejected {USER} {PASSWORD}\r\n"),
        )
        .await;
        expect_closed(&mut tls).await;
        return;
    }
    write(&mut tls, &format!("{tag} OK authenticated\r\n")).await;
    if matches!(script, Script::List) {
        let tag = expect_command(&mut tls, "LIST \"\" *").await;
        write(
            &mut tls,
            &format!(
                "* LIST (\\Noselect) \"/\" Folders\r\n* LIST () \"/\" INBOX\r\n* LIST () \"/\" Folders/Finance\r\n{tag} OK listed\r\n"
            ),
        )
        .await;
        expect_closed(&mut tls).await;
        return;
    }

    let tag = expect_command(&mut tls, "EXAMINE INBOX").await;
    let validity = if matches!(script, Script::Stale) {
        78
    } else {
        77
    };
    let mode = if matches!(script, Script::RefuseReadOnly) {
        "READ-WRITE"
    } else {
        "READ-ONLY"
    };
    write(
        &mut tls,
        &format!(
            "* FLAGS (\\Seen)\r\n* 4 EXISTS\r\n* OK [UIDVALIDITY {validity}] valid\r\n* OK [UIDNEXT 6] next\r\n{tag} OK [{mode}] examined\r\n"
        ),
    )
    .await;
    if matches!(script, Script::Stale | Script::RefuseReadOnly) {
        expect_closed(&mut tls).await;
        return;
    }

    if matches!(script, Script::Search) {
        let tag = expect_command(
            &mut tls,
            "UID SEARCH CHARSET UTF-8 UID 1:5 FROM sender@example.test",
        )
        .await;
        write(&mut tls, &format!("* SEARCH 4 5\r\n{tag} OK found\r\n")).await;
    }

    let tag = expect_command(&mut tls, &format!("UID FETCH 5 {META_FIELDS}")).await;
    write(
        &mut tls,
        &format!(
            "* 4 FETCH (UID 5 INTERNALDATE \"08-Dec-2026 09:30:00 +0000\" FLAGS () RFC822.SIZE {} BODY[HEADER.FIELDS (FROM SUBJECT MESSAGE-ID)]<0> {{{}}}\r\n{HEADERS})\r\n{tag} OK metadata fetched\r\n",
            MESSAGE.len(),
            HEADERS.len()
        ),
    )
    .await;
    if matches!(script, Script::Read) {
        let tag = expect_command(&mut tls, "UID FETCH 5 (UID BODY.PEEK[]<0.524289>)").await;
        write(
            &mut tls,
            &format!(
                "* 4 FETCH (UID 5 BODY[]<0> {{{}}}\r\n{MESSAGE})\r\n{tag} OK body fetched\r\n",
                MESSAGE.len()
            ),
        )
        .await;
    }
    expect_closed(&mut tls).await;
}

async fn write<S: AsyncWriteExt + Unpin>(stream: &mut S, data: &str) {
    stream.write_all(data.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();
}

async fn expect_command<S: AsyncBufReadExt + Unpin>(stream: &mut S, expected: &str) -> String {
    let mut line = String::new();
    stream.read_line(&mut line).await.unwrap();
    let (tag, command) = line.trim_end_matches("\r\n").split_once(' ').unwrap();
    assert_eq!(command, expected);
    tag.to_owned()
}

async fn expect_closed(stream: &mut BufReader<TlsStream<TcpStream>>) {
    let mut line = String::new();
    match stream.read_line(&mut line).await {
        Ok(0) => {}
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {}
        other => panic!("expected TLS connection to close after read-only exchange: {other:?}"),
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
    let bridge = MockBridge::start(vec![Script::List, Script::Search, Script::Read]).await;
    let (client, _) = bridge.connect().await;
    let tools = client.list_all_tools().await.unwrap();
    assert_eq!(tools.len(), 3);
    for tool in tools {
        assert!(tool.output_schema.is_some());
        let annotations = tool.annotations.unwrap();
        assert_eq!(annotations.read_only_hint, Some(true));
        assert_eq!(annotations.destructive_hint, Some(false));
    }

    let folders = structured(call(&client, "protonmail_list_folders", json!({})).await);
    assert_eq!(
        folders,
        json!({"folders":["Folders/Finance","INBOX"],"truncated":false})
    );

    let search = structured(
        call(
            &client,
            "protonmail_search_messages",
            json!({"from":"sender@example.test","limit":1}),
        )
        .await,
    );
    assert_eq!(search["uid_validity"], 77);
    assert_eq!(search["next_cursor"], "77:4");
    let summary = &search["messages"][0];
    assert_eq!(summary["uid"], 5);
    assert_eq!(summary["subject"], "Café receipt");
    assert_eq!(summary["from"][0]["address"], "sender@example.test");
    assert_eq!(summary["seen"], false);
    assert_eq!(summary["received_at"], "2026-12-08T09:30:00+00:00");

    let read = structured(
        call(
            &client,
            "protonmail_read_message",
            json!({"mailbox":"INBOX","uid_validity":77,"uid":5}),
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
async fn stale_and_read_write_mailboxes_fail_before_fetch() {
    let bridge = MockBridge::start(vec![Script::Stale, Script::RefuseReadOnly]).await;
    let (client, _) = bridge.connect().await;
    let args = json!({"mailbox":"INBOX","uid_validity":77,"uid":5});
    let stale = call(&client, "protonmail_read_message", args.clone()).await;
    assert_eq!(stale.is_error, Some(true));
    assert!(format!("{stale:?}").contains("UIDVALIDITY changed"));
    let writable = call(&client, "protonmail_read_message", args).await;
    assert_eq!(writable.is_error, Some(true));
    assert!(format!("{writable:?}").contains("read-only"));
    bridge.task.await.unwrap();
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn rejected_login_keeps_echoed_credentials_out_of_mcp_and_stderr() {
    let bridge = MockBridge::start(vec![Script::RefuseLogin]).await;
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
    let bridge = MockBridge::start(vec![Script::RefuseTls]).await;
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
