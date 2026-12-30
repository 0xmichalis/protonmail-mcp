use imap_next::client::{Client, Event, Options};
use imap_next::imap_types::command::{Command, CommandBody};
use imap_next::imap_types::core::Tag;
use imap_next::imap_types::response::{Code, Data, GreetingKind, Status, StatusKind};
use imap_next::stream::Stream;
use thiserror::Error;
use tokio::net::TcpStream;
use tokio_rustls::rustls::pki_types::ServerName;

use crate::attachments::MAX_WIRE_BYTES;
use crate::config::{BridgeEndpoint, Credentials};

const MAX_RESPONSE_BYTES: u32 = 600 * 1024;
/// Events one command may produce, unless it asks for more data than that.
pub const MAX_COMMAND_EVENTS: usize = 512;

#[derive(Clone, Copy, Debug, Error)]
pub enum BridgeError {
    #[error("Could not connect to Proton Mail Bridge on loopback")]
    Connect,
    #[error("Proton Mail Bridge did not accept STARTTLS")]
    StartTls,
    #[error("Bridge TLS verification failed. Check the exported Bridge certificate")]
    Tls,
    #[error("Bridge login failed. Check the Bridge-generated IMAP credentials")]
    Login,
    #[error("Bridge rejected the IMAP command")]
    Rejected,
    #[error("Bridge returned an unexpected IMAP response")]
    Protocol,
    #[error("Bridge returned too many IMAP responses")]
    ResponseLimit,
    #[error("Bridge could not open this mailbox. Use a mailbox name from protonmail_list_folders")]
    MailboxUnavailable,
    #[error("Bridge did not open this mailbox read-only")]
    ReadOnlyRequired,
    #[error("Mailbox UIDVALIDITY changed. Search again for current message IDs")]
    StaleUidValidity,
    #[error("The requested message no longer exists in this mailbox")]
    MessageMissing,
    #[error("Bridge request timed out")]
    TimedOut,
    #[error(
        "Bridge did not confirm the draft, which may still have been saved. Check Drafts and Recovered Messages before retrying"
    )]
    DraftUnconfirmed,
    #[error(
        "Bridge reported Drafts UID {uid} (UIDVALIDITY {validity}), but {reason}. No previous draft was moved. Review Drafts in Proton Mail. Do not retry the upload"
    )]
    Verification {
        uid: u32,
        validity: u32,
        reason: &'static str,
    },
    #[error("{0}")]
    InvalidInput(&'static str),
}

pub enum Reply {
    Data(Data<'static>),
    Code(Code<'static>),
}

pub struct Bridge {
    stream: Stream,
    client: Client,
    next_tag: u32,
}

impl Bridge {
    async fn connect(endpoint: &BridgeEndpoint, attachments: bool) -> Result<Self, BridgeError> {
        let tcp = TcpStream::connect(endpoint.address)
            .await
            .map_err(|_| BridgeError::Connect)?;
        // Nagle's algorithm delays these small command writes by about 40 ms each.
        tcp.set_nodelay(true).map_err(|_| BridgeError::Connect)?;
        let mut initial = Self::new(Stream::insecure(tcp), false, MAX_RESPONSE_BYTES);
        match initial.stream.next(&mut initial.client).await {
            Ok(Event::GreetingReceived { greeting }) if greeting.kind == GreetingKind::Ok => {}
            _ => return Err(BridgeError::StartTls),
        }
        initial
            .command(CommandBody::StartTLS, MAX_COMMAND_EVENTS, |_| Ok(()))
            .await
            .map_err(|_| BridgeError::StartTls)?;

        let tcp: TcpStream = initial.stream.into();
        let name = ServerName::IpAddress((*endpoint.address.ip()).into());
        let mut tls = endpoint
            .tls
            .connect(name, tcp)
            .await
            .map_err(|_| BridgeError::Tls)?;
        let mut limit = MAX_RESPONSE_BYTES;
        if attachments {
            // imap-next queues the entire literal before draining rustls.
            // Allow one draft plus IMAP framing in either direction.
            limit += MAX_WIRE_BYTES;
            tls.get_mut().1.set_buffer_limit(Some(limit as usize));
        }
        Ok(Self::new(Stream::tls(tls.into()), true, limit))
    }

    pub async fn login(
        endpoint: &BridgeEndpoint,
        credentials: &Credentials,
        attachments: bool,
    ) -> Result<Self, BridgeError> {
        let mut bridge = Self::connect(endpoint, attachments).await?;
        let command =
            CommandBody::login(credentials.username.clone(), credentials.password.clone())
                .map_err(|_| BridgeError::Login)?;
        bridge
            .command(command, MAX_COMMAND_EVENTS, |_| Ok(()))
            .await
            .map_err(|_| BridgeError::Login)?;
        Ok(bridge)
    }

    fn new(stream: Stream, discard_greeting: bool, max_response_size: u32) -> Self {
        let mut options = Options::default();
        options.discard_greeting = discard_greeting;
        options.max_response_size = max_response_size;
        Self {
            stream,
            client: Client::new(options),
            next_tag: 1,
        }
    }

    pub async fn command(
        &mut self,
        body: CommandBody<'static>,
        max_events: usize,
        mut on_reply: impl FnMut(Reply) -> Result<(), BridgeError>,
    ) -> Result<(), BridgeError> {
        let tag = Tag::try_from(format!("M{}", self.next_tag)).expect("numeric IMAP tag");
        self.next_tag += 1;
        self.client.enqueue_command(Command {
            tag: tag.clone(),
            body,
        });

        for _ in 0..max_events {
            let event = self
                .stream
                .next(&mut self.client)
                .await
                .map_err(|_| BridgeError::Protocol)?;
            match event {
                Event::CommandSent { .. } => {}
                Event::DataReceived { data } => on_reply(Reply::Data(data))?,
                Event::StatusReceived {
                    status: Status::Untagged(body),
                } => {
                    // Only the tagged OK can identify our newly appended draft.
                    if let Some(code) = body.code
                        && !matches!(code, Code::AppendUid { .. })
                    {
                        on_reply(Reply::Code(code))?;
                    }
                }
                Event::StatusReceived {
                    status: Status::Tagged(reply),
                } if reply.tag == tag => {
                    if reply.body.kind != StatusKind::Ok {
                        return Err(BridgeError::Rejected);
                    }
                    if let Some(code) = reply.body.code {
                        on_reply(Reply::Code(code))?;
                    }
                    return Ok(());
                }
                Event::CommandRejected { .. } => return Err(BridgeError::Rejected),
                _ => return Err(BridgeError::Protocol),
            }
        }
        Err(BridgeError::ResponseLimit)
    }
}

pub async fn check(endpoint: &BridgeEndpoint) -> Result<(), BridgeError> {
    Bridge::connect(endpoint, false)
        .await?
        .command(CommandBody::Capability, MAX_COMMAND_EVENTS, |_| Ok(()))
        .await
}
