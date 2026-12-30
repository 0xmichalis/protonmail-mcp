use std::cmp::Reverse;
use std::fmt;
use std::num::NonZeroU32;
use std::ops::{Range, RangeInclusive};

use chrono::{NaiveDate, NaiveTime};
use imap_next::imap_types::command::CommandBody;
use imap_next::imap_types::core::{AString, Vec1};
use imap_next::imap_types::fetch::{MessageDataItem, MessageDataItemName, Section};
use imap_next::imap_types::flag::{Flag, FlagFetch, FlagNameAttribute};
use imap_next::imap_types::mailbox::Mailbox;
use imap_next::imap_types::response::{Code, Data};
use imap_next::imap_types::sequence::SequenceSet;
use mail_parser::MessageParser;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use tokio::time::Instant;

use crate::attachments::MAX_WIRE_BYTES;
use crate::bridge::{Bridge, BridgeError, MAX_COMMAND_EVENTS, Reply};
use crate::utf7;

const MAX_FOLDERS: usize = 128;
const MAX_MAILBOX_BYTES: usize = 1024;
const MAX_FILTER_BYTES: usize = 256;
const MAX_CURSOR_BYTES: usize = 64;
// A search asks Bridge to scan arrival times from its metadata database, then
// to load and decrypt each whole message whose headers it reads. With Bridge
// on one core the scan took 0.7 s and one read under 0.1 s at these limits, so
// a search that checks its time between reads stays within the timeout.
const SCAN_UIDS: u32 = 32 * 1024;
const MAX_FETCH_MESSAGES: usize = 256;
const MAX_FETCH_BYTES: u64 = 64 * 1024 * 1024;
// One read fits a command's events, with as many again for unsolicited updates.
const _: () = assert!(MAX_FETCH_MESSAGES <= MAX_COMMAND_EVENTS / 2);
const MAX_MATCHES: u8 = 25;
const DEFAULT_MATCHES: u8 = 15;
const MAX_HEADER_BYTES: u32 = 8 * 1024;
const MAX_ATTRIBUTE_BYTES: usize = 512;
const MAX_SENDERS: usize = 8;
pub const MAX_MESSAGE_BYTES: u32 = 512 * 1024;
const MAX_TEXT_BYTES: usize = 16 * 1024;

#[derive(Serialize, JsonSchema)]
pub struct Folders {
    folders: Vec<String>,
    truncated: bool,
}

pub async fn list_folders(mut bridge: Bridge) -> Result<Folders, BridgeError> {
    let command = CommandBody::list("", "*").expect("fixed LIST arguments");
    let mut folders = Vec::new();
    let mut truncated = false;
    bridge
        .command(command, MAX_COMMAND_EVENTS, |reply| {
            if let Reply::Data(Data::List { mailbox, items, .. }) = reply
                && !items.contains(&FlagNameAttribute::Noselect)
            {
                match folder_name(&mailbox) {
                    Some(name) if folders.len() < MAX_FOLDERS => folders.push(name),
                    _ => truncated = true,
                }
            }
            Ok(())
        })
        .await?;
    folders.sort_unstable();
    folders.dedup();
    Ok(Folders { folders, truncated })
}

/// Returns the name of a listed mailbox as the other tools accept it, or
/// nothing for a name they could not take back.
fn folder_name(mailbox: &Mailbox) -> Option<String> {
    let name = match mailbox {
        Mailbox::Inbox => "INBOX".to_owned(),
        Mailbox::Other(name) => utf7::decode(str::from_utf8(name.as_ref()).ok()?)?,
    };
    valid_text(&name, MAX_MAILBOX_BYTES).then_some(name)
}

#[derive(Deserialize, JsonSchema)]
pub struct SearchArgs {
    /// Exact mailbox name from protonmail_list_folders. Defaults to INBOX.
    mailbox: Option<String>,
    /// Text to find in the sender's name or address, ignoring case.
    from: Option<String>,
    /// Text to find in the subject, ignoring case.
    subject: Option<String>,
    /// Include messages that arrived on or after YYYY-MM-DD in UTC.
    since: Option<String>,
    /// Include messages that arrived before YYYY-MM-DD in UTC.
    before: Option<String>,
    /// Maximum number of metadata rows. Defaults to 15 and accepts 1–25.
    limit: Option<u8>,
    /// Copy next_cursor from a previous result with the same mailbox and filters.
    cursor: Option<String>,
}

pub struct Search {
    name: String,
    mailbox: Mailbox<'static>,
    filter: Filter,
    limit: usize,
    cursor: Option<Cursor>,
}

struct Filter {
    /// Lowercase text to find in a sender.
    from: Option<String>,
    /// Lowercase text to find in the subject.
    subject: Option<String>,
    /// Arrival times to include, in Unix seconds.
    arrived: Range<i64>,
}

impl SearchArgs {
    pub fn validate(self) -> Result<Search, BridgeError> {
        let name = self.mailbox.unwrap_or_else(|| "INBOX".to_owned());
        let mailbox = mailbox(&name)?;
        let limit = self.limit.unwrap_or(DEFAULT_MATCHES);
        if !(1..=MAX_MATCHES).contains(&limit) {
            return Err(BridgeError::InvalidInput("limit must be between 1 and 25"));
        }

        let since = self.since.as_deref().map(day_start).transpose()?;
        let before = self.before.as_deref().map(day_start).transpose()?;
        let arrived = since.unwrap_or(i64::MIN)..before.unwrap_or(i64::MAX);
        if arrived.is_empty() {
            return Err(BridgeError::InvalidInput("since must precede before"));
        }

        Ok(Search {
            name,
            mailbox,
            filter: Filter {
                from: self.from.map(needle).transpose()?,
                subject: self.subject.map(needle).transpose()?,
                arrived,
            },
            limit: usize::from(limit),
            cursor: self.cursor.as_deref().map(Cursor::parse).transpose()?,
        })
    }
}

/// Arrival time in Unix seconds, then UID: the order of search results.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Arrival {
    time: i64,
    uid: NonZeroU32,
}

/// Where a search continues: a scan window and the place reached in it.
#[derive(Debug, PartialEq, Eq)]
struct Cursor {
    validity: NonZeroU32,
    /// UIDs the scan covers. Later pages keep them, so the order holds.
    window: RangeInclusive<NonZeroU32>,
    /// Newest message of the window that earlier pages did not reach.
    resume: Option<Arrival>,
}

impl Cursor {
    fn parse(value: &str) -> Result<Self, BridgeError> {
        let error = BridgeError::InvalidInput("Use next_cursor from a previous search result");
        if value.len() > MAX_CURSOR_BYTES {
            return Err(error);
        }
        let fields: Vec<&str> = value.split(':').collect();
        let (validity, low, high, resume) = match fields[..] {
            [validity, low, high] => (validity, low, high, None),
            [validity, low, high, time, uid] => (validity, low, high, Some((time, uid))),
            _ => return Err(error),
        };
        let resume = match resume {
            Some((time, uid)) => Some(Arrival {
                time: time.parse().map_err(|_| error)?,
                uid: uid.parse().map_err(|_| error)?,
            }),
            None => None,
        };
        let low: NonZeroU32 = low.parse().map_err(|_| error)?;
        let high: NonZeroU32 = high.parse().map_err(|_| error)?;
        if low > high {
            return Err(error);
        }
        Ok(Self {
            validity: validity.parse().map_err(|_| error)?,
            window: low..=high,
            resume,
        })
    }
}

impl fmt::Display for Cursor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (low, high) = (self.window.start(), self.window.end());
        write!(formatter, "{}:{low}:{high}", self.validity)?;
        match self.resume {
            Some(arrival) => write!(formatter, ":{}:{}", arrival.time, arrival.uid),
            None => Ok(()),
        }
    }
}

pub fn valid_text(value: &str, max_bytes: usize) -> bool {
    !value.is_empty() && value.len() <= max_bytes && !value.chars().any(char::is_control)
}

fn mailbox(name: &str) -> Result<Mailbox<'static>, BridgeError> {
    let error = BridgeError::InvalidInput("Use a mailbox name from protonmail_list_folders");
    if !valid_text(name, MAX_MAILBOX_BYTES) {
        return Err(error);
    }
    Mailbox::try_from(utf7::encode(name)).map_err(|_| error)
}

fn needle(value: String) -> Result<String, BridgeError> {
    if !valid_text(&value, MAX_FILTER_BYTES) || value.trim().is_empty() {
        return Err(BridgeError::InvalidInput(
            "Sender and subject filters must be 1–256 bytes of text",
        ));
    }
    Ok(value.to_lowercase())
}

fn day_start(value: &str) -> Result<i64, BridgeError> {
    let error = BridgeError::InvalidInput("Use a valid date in YYYY-MM-DD format");
    if value.len() != 10 {
        return Err(error);
    }
    let date = NaiveDate::parse_from_str(value, "%Y-%m-%d").map_err(|_| error)?;
    if date.format("%Y-%m-%d").to_string() != value {
        return Err(error);
    }
    Ok(date.and_time(NaiveTime::MIN).and_utc().timestamp())
}

pub struct MailboxState {
    pub validity: NonZeroU32,
    pub next_uid: NonZeroU32,
    exists: u32,
}

pub async fn examine(
    bridge: &mut Bridge,
    mailbox: Mailbox<'static>,
) -> Result<MailboxState, BridgeError> {
    let mut validity = None;
    let mut next_uid = None;
    let mut exists = None;
    let mut read_only = false;
    let command = CommandBody::examine(mailbox).expect("validated mailbox");
    bridge
        .command(command, MAX_COMMAND_EVENTS, |reply| {
            match reply {
                Reply::Code(Code::ReadOnly) => read_only = true,
                Reply::Code(Code::ReadWrite) => return Err(BridgeError::ReadOnlyRequired),
                Reply::Code(Code::UidValidity(value)) => validity = Some(value),
                Reply::Code(Code::UidNext(value)) => next_uid = Some(value),
                Reply::Data(Data::Exists(value)) => exists = Some(value),
                _ => {}
            }
            Ok(())
        })
        .await
        .map_err(|error| match error {
            BridgeError::Rejected => BridgeError::MailboxUnavailable,
            other => other,
        })?;
    if !read_only {
        return Err(BridgeError::ReadOnlyRequired);
    }
    Ok(MailboxState {
        validity: validity.ok_or(BridgeError::Protocol)?,
        next_uid: next_uid.ok_or(BridgeError::Protocol)?,
        exists: exists.ok_or(BridgeError::Protocol)?,
    })
}

#[derive(Serialize, JsonSchema)]
pub struct SearchResult {
    mailbox: String,
    uid_validity: NonZeroU32,
    messages: Vec<MessageSummary>,
    next_cursor: Option<String>,
}

/// One scanned message: its place in the result order and its size.
struct Scanned {
    arrival: Arrival,
    size: u32,
}

/// Returns the UIDs to scan up to `high`: all of them in a mailbox within the
/// scan limit, however sparse its UIDs, and the highest `SCAN_UIDS` otherwise.
fn scan_window(high: NonZeroU32, exists: u32) -> RangeInclusive<NonZeroU32> {
    let low = if exists <= SCAN_UIDS {
        1
    } else {
        high.get().saturating_sub(SCAN_UIDS - 1).max(1)
    };
    NonZeroU32::new(low).expect("positive lower UID")..=high
}

/// Whether `window` holds at most `SCAN_UIDS` messages.
fn within_scan_limit(window: &RangeInclusive<NonZeroU32>, exists: u32) -> bool {
    exists <= SCAN_UIDS || window.end().get() - window.start().get() < SCAN_UIDS
}

async fn scan(
    bridge: &mut Bridge,
    window: &RangeInclusive<NonZeroU32>,
) -> Result<Vec<Scanned>, BridgeError> {
    let items = vec![
        MessageDataItemName::Uid,
        MessageDataItemName::InternalDate,
        MessageDataItemName::Rfc822Size,
    ];
    let command = CommandBody::fetch(SequenceSet::from(window.clone()), items, true)
        .expect("validated UID window");
    let mut scanned = Vec::new();
    bridge
        .command(command, SCAN_UIDS as usize + MAX_COMMAND_EVENTS, |reply| {
            if let Reply::Data(Data::Fetch { items, .. }) = reply
                && let Some(message) = parse_scanned(items, window)?
            {
                scanned.push(message);
            }
            Ok(())
        })
        .await?;
    Ok(scanned)
}

fn parse_scanned(
    items: Vec1<MessageDataItem<'static>>,
    window: &RangeInclusive<NonZeroU32>,
) -> Result<Option<Scanned>, BridgeError> {
    let mut uid = None;
    let mut time = None;
    let mut size = None;
    for item in items.into_inner() {
        match item {
            MessageDataItem::Uid(value) => uid = Some(value),
            MessageDataItem::InternalDate(value) => time = Some(value.as_ref().timestamp()),
            MessageDataItem::Rfc822Size(value) => size = Some(value),
            _ => {}
        }
    }
    // A unilateral FETCH updating flags can arrive in the same command.
    let Some(size) = size else {
        return Ok(None);
    };
    let uid = uid
        .filter(|uid| window.contains(uid))
        .ok_or(BridgeError::Protocol)?;
    let time = time.ok_or(BridgeError::Protocol)?;
    Ok(Some(Scanned {
        arrival: Arrival { time, uid },
        size,
    }))
}

impl Filter {
    fn needs_headers(&self) -> bool {
        self.from.is_some() || self.subject.is_some()
    }

    /// Orders the scanned messages from `resume` on, newest first.
    fn candidates(
        &self,
        mut scanned: Vec<Scanned>,
        resume: Option<Arrival>,
    ) -> Result<Vec<Scanned>, BridgeError> {
        scanned.retain(|message| {
            self.arrived.contains(&message.arrival.time)
                && resume.is_none_or(|next| message.arrival <= next)
        });
        scanned.sort_unstable_by_key(|message| Reverse(message.arrival));
        if scanned
            .windows(2)
            .any(|pair| pair[0].arrival == pair[1].arrival)
        {
            return Err(BridgeError::Protocol);
        }
        Ok(scanned)
    }

    fn matches(&self, row: &MessageSummary) -> bool {
        let subject = self.subject.as_deref().is_none_or(|needle| {
            row.subject
                .as_deref()
                .is_some_and(|subject| subject.to_lowercase().contains(needle))
        });
        let from = self.from.as_deref().is_none_or(|needle| {
            row.from
                .iter()
                .any(|sender| displayed(sender).to_lowercase().contains(needle))
        });
        subject && from
    }
}

/// A sender as mail clients show it, so a filter can match either part or both.
fn displayed(sender: &Sender) -> String {
    format!(
        "{} <{}>",
        sender.name.as_deref().unwrap_or_default(),
        sender.address.as_deref().unwrap_or_default()
    )
}

/// Counts the leading candidates one read fetches: at most `most` within the
/// byte limit, and at least one, so that every read moves the cursor.
fn fetchable(candidates: &[Scanned], most: usize) -> usize {
    let mut bytes = 0;
    let within_limits = candidates
        .iter()
        .take(most)
        .take_while(|message| {
            bytes += u64::from(message.size);
            bytes <= MAX_FETCH_BYTES
        })
        .count();
    within_limits.max(1).min(candidates.len())
}

/// Returns one page of `search`. Past `finish_by` it reads no more headers
/// and leaves the rest to the cursor.
pub async fn search(
    mut bridge: Bridge,
    search: Search,
    finish_by: Instant,
) -> Result<SearchResult, BridgeError> {
    let state = examine(&mut bridge, search.mailbox).await?;
    let mut result = SearchResult {
        mailbox: search.name,
        uid_validity: state.validity,
        messages: Vec::new(),
        next_cursor: None,
    };
    let (window, resume) = match search.cursor {
        Some(cursor) if cursor.validity != state.validity => {
            return Err(BridgeError::StaleUidValidity);
        }
        Some(cursor) if !within_scan_limit(&cursor.window, state.exists) => {
            return Err(BridgeError::InvalidInput(
                "The mailbox outgrew this cursor. Search again without it",
            ));
        }
        Some(cursor) => (cursor.window, cursor.resume),
        None => match NonZeroU32::new(state.next_uid.get() - 1) {
            Some(newest) => (scan_window(newest, state.exists), None),
            None => return Ok(result),
        },
    };

    let scanned = scan(&mut bridge, &window).await?;
    let candidates = search.filter.candidates(scanned, resume)?;
    let mut examined = 0;
    while examined < candidates.len() && result.messages.len() < search.limit {
        // The first read always runs, so that every page moves the cursor.
        if examined > 0 && Instant::now() >= finish_by {
            break;
        }
        // Without a header filter every candidate matches, so a read asks for
        // no more than the page still needs.
        let most = if search.filter.needs_headers() {
            MAX_FETCH_MESSAGES
        } else {
            search.limit - result.messages.len()
        };
        let unread = &candidates[examined..];
        let batch = &unread[..fetchable(unread, most)];
        let uids: Vec<NonZeroU32> = batch.iter().map(|message| message.arrival.uid).collect();
        for row in fetch_summaries(&mut bridge, &uids).await? {
            examined += 1;
            if let Some(row) = row.filter(|row| search.filter.matches(row)) {
                result.messages.push(row);
                if result.messages.len() == search.limit {
                    break;
                }
            }
        }
    }

    let next = match candidates.get(examined) {
        Some(next) => Some(Cursor {
            validity: state.validity,
            window,
            resume: Some(next.arrival),
        }),
        None => NonZeroU32::new(window.start().get() - 1).map(|high| Cursor {
            validity: state.validity,
            window: scan_window(high, state.exists),
            resume: None,
        }),
    };
    result.next_cursor = next.map(|cursor| cursor.to_string());
    Ok(result)
}

#[derive(Serialize, JsonSchema)]
struct Sender {
    name: Option<String>,
    address: Option<String>,
}

#[derive(Serialize, JsonSchema)]
struct MessageSummary {
    uid: NonZeroU32,
    received_at: String,
    seen: bool,
    size_bytes: u32,
    subject: Option<String>,
    from: Vec<Sender>,
    message_id: Option<String>,
    headers_truncated: bool,
}

/// Returns one entry per requested UID, empty where Bridge no longer has the message.
async fn fetch_summaries(
    bridge: &mut Bridge,
    uids: &[NonZeroU32],
) -> Result<Vec<Option<MessageSummary>>, BridgeError> {
    let set = SequenceSet::try_from(uids).expect("requested at least one UID");
    let fields = ["FROM", "SUBJECT", "MESSAGE-ID"]
        .map(|header| AString::try_from(header).expect("fixed header name"));
    let items = vec![
        MessageDataItemName::Uid,
        MessageDataItemName::InternalDate,
        MessageDataItemName::Flags,
        MessageDataItemName::Rfc822Size,
        MessageDataItemName::BodyExt {
            section: Some(Section::HeaderFields(
                None,
                Vec1::try_from(fields.to_vec()).expect("fixed header names"),
            )),
            partial: Some((0, NonZeroU32::new(MAX_HEADER_BYTES + 1).unwrap())),
            peek: true,
        },
    ];
    let command = CommandBody::fetch(set, items, true).expect("validated UID set");
    let mut rows: Vec<Option<MessageSummary>> = uids.iter().map(|_| None).collect();
    bridge
        .command(command, MAX_COMMAND_EVENTS, |reply| {
            if let Reply::Data(Data::Fetch { items, .. }) = reply
                && let Some(row) = parse_summary(items)?
            {
                let requested = uids.iter().position(|uid| *uid == row.uid);
                let slot = &mut rows[requested.ok_or(BridgeError::Protocol)?];
                if slot.replace(row).is_some() {
                    return Err(BridgeError::Protocol);
                }
            }
            Ok(())
        })
        .await?;
    Ok(rows)
}

fn parse_summary(
    items: Vec1<MessageDataItem<'static>>,
) -> Result<Option<MessageSummary>, BridgeError> {
    let mut uid = None;
    let mut size = None;
    let mut received = None;
    let mut seen = None;
    let mut header = None;
    for item in items.into_inner() {
        match item {
            MessageDataItem::Uid(value) => uid = Some(value),
            MessageDataItem::Rfc822Size(value) => size = Some(value),
            MessageDataItem::InternalDate(value) => received = Some(value.as_ref().to_rfc3339()),
            MessageDataItem::Flags(flags) => {
                seen = Some(flags.contains(&FlagFetch::Flag(Flag::Seen)))
            }
            MessageDataItem::BodyExt {
                section: Some(Section::HeaderFields(None, _)),
                origin: Some(0),
                data,
            } => header = data.into_option(),
            _ => {}
        }
    }
    // A unilateral FETCH updating flags can arrive in the same command.
    let Some(size_bytes) = size else {
        return Ok(None);
    };
    let header = header.ok_or(BridgeError::Protocol)?;
    let headers_truncated = header.len() > MAX_HEADER_BYTES as usize;
    let parsed = (!headers_truncated)
        .then(|| MessageParser::new().parse_headers(header.as_ref()))
        .flatten();
    let from = parsed
        .as_ref()
        .and_then(|message| message.from())
        .map(|addresses| {
            addresses
                .mailboxes()
                .take(MAX_SENDERS)
                .map(|mailbox| Sender {
                    name: mailbox.name().map(attribute),
                    address: mailbox.address().map(attribute),
                })
                .collect()
        })
        .unwrap_or_default();

    Ok(Some(MessageSummary {
        uid: uid.ok_or(BridgeError::Protocol)?,
        received_at: received.ok_or(BridgeError::Protocol)?,
        seen: seen.ok_or(BridgeError::Protocol)?,
        size_bytes,
        subject: parsed
            .as_ref()
            .and_then(|message| message.subject())
            .map(attribute),
        from,
        message_id: parsed
            .as_ref()
            .and_then(|message| message.message_id())
            .map(attribute),
        headers_truncated,
    }))
}

fn attribute(text: &str) -> String {
    bounded_text(text, MAX_ATTRIBUTE_BYTES)
}

fn bounded_text(text: &str, max_bytes: usize) -> String {
    let end = text.floor_char_boundary(max_bytes.min(text.len()));
    text[..end]
        .chars()
        .filter(|character| !character.is_control() || matches!(character, '\n' | '\t'))
        .collect()
}

#[derive(Deserialize, JsonSchema)]
pub struct ReadArgs {
    /// Exact mailbox name returned by protonmail_search_messages.
    mailbox: String,
    /// UIDVALIDITY returned by protonmail_search_messages for this mailbox.
    uid_validity: NonZeroU32,
    /// UID of the message returned by protonmail_search_messages.
    uid: NonZeroU32,
}

pub struct ReadMessage {
    name: String,
    mailbox: Mailbox<'static>,
    validity: NonZeroU32,
    uid: NonZeroU32,
}

impl ReadArgs {
    pub fn validate(self) -> Result<ReadMessage, BridgeError> {
        Ok(ReadMessage {
            mailbox: mailbox(&self.mailbox)?,
            name: self.mailbox,
            validity: self.uid_validity,
            uid: self.uid,
        })
    }
}

#[derive(Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
enum BodyStatus {
    Complete,
    Truncated,
    MessageTooLarge,
    NoText,
}

#[derive(Serialize, JsonSchema)]
pub struct Message {
    mailbox: String,
    uid_validity: NonZeroU32,
    message: MessageSummary,
    body_status: BodyStatus,
    untrusted_body_text: Option<String>,
}

pub async fn read_message(mut bridge: Bridge, query: ReadMessage) -> Result<Message, BridgeError> {
    let state = examine(&mut bridge, query.mailbox).await?;
    if state.validity != query.validity {
        return Err(BridgeError::StaleUidValidity);
    }
    let mut rows = fetch_summaries(&mut bridge, &[query.uid]).await?;
    let message = rows.pop().flatten().ok_or(BridgeError::MessageMissing)?;
    let raw = fetch_body(&mut bridge, query.uid).await?;
    let (body_status, untrusted_body_text) = message_text(&raw);
    Ok(Message {
        mailbox: query.name,
        uid_validity: state.validity,
        message,
        body_status,
        untrusted_body_text,
    })
}

/// Fetches at most one byte more than `MAX_MESSAGE_BYTES`.
pub async fn fetch_body(bridge: &mut Bridge, uid: NonZeroU32) -> Result<Vec<u8>, BridgeError> {
    fetch_message(bridge, uid, false).await
}

/// One PEEK per draft. Gluon loads the entire literal even for a partial read.
pub async fn fetch_draft(bridge: &mut Bridge, uid: NonZeroU32) -> Result<Vec<u8>, BridgeError> {
    fetch_message(bridge, uid, true).await
}

async fn fetch_message(
    bridge: &mut Bridge,
    uid: NonZeroU32,
    complete: bool,
) -> Result<Vec<u8>, BridgeError> {
    let mut items = vec![MessageDataItemName::Uid];
    let limit = if complete {
        items.push(MessageDataItemName::Rfc822Size);
        MAX_WIRE_BYTES
    } else {
        MAX_MESSAGE_BYTES
    };
    items.push(MessageDataItemName::BodyExt {
        section: None,
        partial: Some((0, NonZeroU32::new(limit + 1).unwrap())),
        peek: true,
    });
    let command = CommandBody::fetch(uid, items, true).expect("nonzero message UID");
    let mut body = None;
    bridge
        .command(command, MAX_COMMAND_EVENTS, |reply| {
            if let Reply::Data(Data::Fetch { items, .. }) = reply {
                let mut response_uid = None;
                let mut response_body = None;
                let mut size = None;
                for item in items.into_inner() {
                    match item {
                        MessageDataItem::Uid(value) => response_uid = Some(value),
                        MessageDataItem::Rfc822Size(value) => size = Some(value),
                        MessageDataItem::BodyExt {
                            section: None,
                            origin: Some(0),
                            data,
                        } => response_body = data.into_option(),
                        _ => {}
                    }
                }
                if let Some(raw) = response_body {
                    if response_uid != Some(uid) || body.is_some() {
                        return Err(BridgeError::Protocol);
                    }
                    if complete {
                        if size.is_some_and(|size| size > limit) {
                            return Err(BridgeError::InvalidInput("Draft exceeds 25 MB"));
                        }
                        if size != Some(raw.as_ref().len() as u32) {
                            return Err(BridgeError::Protocol);
                        }
                    }
                    body = Some(raw.into_owned());
                }
            }
            Ok(())
        })
        .await?;
    body.ok_or(BridgeError::MessageMissing)
}

fn message_text(raw: &[u8]) -> (BodyStatus, Option<String>) {
    // The fetch asks for one byte past the limit, so only a cut message is longer.
    let cut = raw.len() > MAX_MESSAGE_BYTES as usize;
    let parsed = MessageParser::new().max_depth(16).max_parts(128).parse(raw);
    let body = parsed.as_ref().and_then(|message| {
        let end = message.text_body().next()?.offset_end() as usize;
        Some((message.body_text(0)?, end))
    });
    let Some((text, end)) = body else {
        let status = if cut {
            BodyStatus::MessageTooLarge
        } else {
            BodyStatus::NoText
        };
        return (status, None);
    };
    // A text part that reaches the end of a cut message continues past it.
    let status = if text.len() > MAX_TEXT_BYTES || (cut && end == raw.len()) {
        BodyStatus::Truncated
    } else {
        BodyStatus::Complete
    };
    (status, Some(bounded_text(&text, MAX_TEXT_BYTES)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn uid(value: u32) -> NonZeroU32 {
        NonZeroU32::new(value).unwrap()
    }

    fn scanned(uid_value: u32, time: i64, size: u32) -> Scanned {
        Scanned {
            arrival: Arrival {
                time,
                uid: uid(uid_value),
            },
            size,
        }
    }

    fn uids(messages: &[Scanned]) -> Vec<u32> {
        messages
            .iter()
            .map(|message| message.arrival.uid.get())
            .collect()
    }

    fn filter(from: Option<&str>, subject: Option<&str>, arrived: Range<i64>) -> Filter {
        Filter {
            from: from.map(|text| needle(text.to_owned()).unwrap()),
            subject: subject.map(|text| needle(text.to_owned()).unwrap()),
            arrived,
        }
    }

    fn summary(subject: Option<&str>, name: Option<&str>, address: Option<&str>) -> MessageSummary {
        MessageSummary {
            uid: uid(1),
            received_at: String::new(),
            seen: false,
            size_bytes: 0,
            subject: subject.map(str::to_owned),
            from: vec![Sender {
                name: name.map(str::to_owned),
                address: address.map(str::to_owned),
            }],
            message_id: None,
            headers_truncated: false,
        }
    }

    #[test]
    fn listed_folders_are_decoded_and_unusable_names_are_left_out() {
        let listed = |wire: &str| folder_name(&Mailbox::try_from(wire.to_owned()).unwrap());
        assert_eq!(listed("inbox").as_deref(), Some("INBOX"));
        assert_eq!(
            listed("Folders/&A5UDwQOzA7EDwwOvA7E-").as_deref(),
            Some("Folders/Εργασία")
        );
        assert_eq!(listed("Folders/&A5U"), None);
        assert_eq!(listed("Folders/Εργασία"), None);
        assert_eq!(listed("Folders/a\tb"), None);
        assert!(listed(&"a".repeat(MAX_MAILBOX_BYTES)).is_some());
        assert_eq!(listed(&"a".repeat(MAX_MAILBOX_BYTES + 1)), None);
    }

    #[test]
    fn search_arguments_default_and_reject_values_past_their_limits() {
        let args = |since: Option<&str>, before: Option<&str>, limit| SearchArgs {
            mailbox: None,
            from: None,
            subject: None,
            since: since.map(str::to_owned),
            before: before.map(str::to_owned),
            limit,
            cursor: None,
        };
        let search = args(None, None, None).validate().unwrap();
        assert_eq!(search.name, "INBOX");
        assert_eq!(search.limit, usize::from(DEFAULT_MATCHES));
        assert_eq!(search.filter.arrived, i64::MIN..i64::MAX);

        let most = args(None, None, Some(MAX_MATCHES)).validate().unwrap();
        assert_eq!(most.limit, usize::from(MAX_MATCHES));
        assert!(args(None, None, Some(MAX_MATCHES + 1)).validate().is_err());
        assert!(args(None, None, Some(0)).validate().is_err());

        let day = args(Some("1970-01-02"), Some("1970-01-03"), None);
        assert_eq!(day.validate().unwrap().filter.arrived, 86_400..172_800);
        let no_days = args(Some("1970-01-02"), Some("1970-01-02"), None);
        assert!(no_days.validate().is_err());
    }

    #[test]
    fn scan_covers_a_small_mailbox_whole_and_a_large_one_by_uid_window() {
        let whole = scan_window(uid(900_000), SCAN_UIDS);
        assert_eq!(whole, uid(1)..=uid(900_000));
        let highest = scan_window(uid(900_000), SCAN_UIDS + 1);
        assert_eq!(highest, uid(900_000 - SCAN_UIDS + 1)..=uid(900_000));
        assert_eq!(scan_window(uid(12), SCAN_UIDS + 1), uid(1)..=uid(12));

        // A cursor keeps its window while the mailbox changes around it.
        assert!(within_scan_limit(&whole, SCAN_UIDS));
        assert!(!within_scan_limit(&whole, SCAN_UIDS + 1));
        assert!(within_scan_limit(&highest, u32::MAX));
        let wider = uid(900_000 - SCAN_UIDS)..=uid(900_000);
        assert!(!within_scan_limit(&wider, SCAN_UIDS + 1));
    }

    #[test]
    fn candidates_follow_arrival_time_not_uid_and_resume_after_the_cursor() {
        // Bridge numbers a synced mailbox from its newest message to its oldest.
        let mailbox = || {
            vec![
                scanned(1, 500, 0),
                scanned(2, 400, 0),
                scanned(3, 400, 0),
                scanned(4, 100, 0),
                scanned(5, 600, 0),
            ]
        };
        let everything = filter(None, None, i64::MIN..i64::MAX);
        let ordered = everything.candidates(mailbox(), None).unwrap();
        assert_eq!(uids(&ordered), [5, 1, 3, 2, 4]);

        let resume = Some(ordered[3].arrival);
        let rest = everything.candidates(mailbox(), resume).unwrap();
        assert_eq!(uids(&rest), [2, 4]);

        // `since` is inclusive and `before` is exclusive.
        let dated = filter(None, None, 400..500);
        assert_eq!(uids(&dated.candidates(mailbox(), None).unwrap()), [3, 2]);

        let repeated = vec![scanned(7, 100, 0), scanned(7, 100, 0)];
        assert!(matches!(
            everything.candidates(repeated, None),
            Err(BridgeError::Protocol)
        ));
    }

    #[test]
    fn one_read_stops_at_the_count_and_byte_limits_but_always_advances() {
        assert_eq!(fetchable(&[], MAX_FETCH_MESSAGES), 0);

        let small: Vec<Scanned> = (1..=MAX_FETCH_MESSAGES as u32 + 1)
            .map(|id| scanned(id, 0, 1))
            .collect();
        assert_eq!(fetchable(&small, MAX_FETCH_MESSAGES), MAX_FETCH_MESSAGES);
        assert_eq!(fetchable(&small, 25), 25);
        assert_eq!(fetchable(&small[..3], 25), 3);

        let half = u32::try_from(MAX_FETCH_BYTES / 2).unwrap();
        let large = [scanned(1, 0, half), scanned(2, 0, half), scanned(3, 0, 1)];
        assert_eq!(fetchable(&large, MAX_FETCH_MESSAGES), 2);
        let oversized = [scanned(1, 0, u32::MAX), scanned(2, 0, 1)];
        assert_eq!(fetchable(&oversized, MAX_FETCH_MESSAGES), 1);
    }

    #[test]
    fn filters_match_decoded_text_without_regard_to_case() {
        let row = summary(
            Some("Τιμολόγιο – Café receipt"),
            Some("Ελένη Παππά"),
            Some("Billing@Example.test"),
        );
        let matches = |from, subject| filter(from, subject, 0..1).matches(&row);
        assert!(matches(None, None));
        assert!(matches(None, Some("τιμολόγιο – CAFÉ")));
        assert!(matches(Some("ελένη"), None));
        assert!(matches(Some("billing@example"), None));
        assert!(matches(Some("Παππά <billing@"), Some("receipt")));
        assert!(!matches(Some("billing"), Some("invoice")));
        assert!(!matches(Some("accounting"), None));

        let bare = summary(None, None, None);
        assert!(!filter(None, Some("receipt"), 0..1).matches(&bare));
        assert!(!filter(Some("billing"), None, 0..1).matches(&bare));
    }

    #[test]
    fn validates_filter_date_and_cursor_boundaries() {
        assert!(needle("a".repeat(MAX_FILTER_BYTES)).is_ok());
        assert!(needle("a".repeat(MAX_FILTER_BYTES + 1)).is_err());
        assert!(needle("injected\r\nNOOP".to_owned()).is_err());
        assert!(needle(" ".to_owned()).is_err());
        assert_eq!(needle("Καφές".to_owned()).unwrap(), "καφές");

        assert_eq!(day_start("1970-01-02").unwrap(), 86_400);
        assert!(day_start("2024-02-29").is_ok());
        assert!(day_start("2026-02-29").is_err());
        assert!(day_start("2026-1-001").is_err());

        let window = Cursor {
            validity: uid(77),
            window: uid(1)..=uid(u32::MAX),
            resume: None,
        };
        assert_eq!(window.to_string(), "77:1:4294967295");
        assert_eq!(Cursor::parse("77:1:4294967295").unwrap(), window);
        let resumed = Cursor {
            validity: uid(u32::MAX),
            window: uid(u32::MAX)..=uid(u32::MAX),
            resume: Some(Arrival {
                time: i64::MIN,
                uid: uid(u32::MAX),
            }),
        };
        assert_eq!(resumed.to_string().len(), MAX_CURSOR_BYTES);
        assert_eq!(Cursor::parse(&resumed.to_string()).unwrap(), resumed);
        for invalid in [
            "",
            "77:1",
            "77:1:5:9",
            "77:1:5:9:2:0",
            "0:1:5",
            "77:0:5",
            "77:6:5",
            "77:1:4294967296",
            "77:1:5:9:0",
            "77:1:5:x:2",
            "77:1:5:9223372036854775808:2",
        ] {
            assert!(Cursor::parse(invalid).is_err(), "{invalid}");
        }
        assert!(Cursor::parse(&"1".repeat(MAX_CURSOR_BYTES + 1)).is_err());
    }

    #[test]
    fn mailbox_names_are_sent_in_modified_utf7() {
        assert_eq!(mailbox("inbox").unwrap(), Mailbox::Inbox);
        let Mailbox::Other(name) = mailbox("Folders/Εργασία & R&D").unwrap() else {
            panic!("expected a named mailbox");
        };
        assert_eq!(
            name.as_ref(),
            b"Folders/&A5UDwQOzA7EDwwOvA7E- &- R&-D".as_slice()
        );
        assert!(mailbox("").is_err());
        assert!(mailbox("a\r\nb").is_err());
        assert!(mailbox(&"a".repeat(MAX_MAILBOX_BYTES)).is_ok());
        assert!(mailbox(&"a".repeat(MAX_MAILBOX_BYTES + 1)).is_err());
    }

    fn multipart(parts: &[&str]) -> Vec<u8> {
        let mut message =
            "MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n".to_owned();
        for part in parts {
            message.push_str("--b\r\n");
            message.push_str(part);
            message.push_str("\r\n");
        }
        message.push_str("--b--\r\n");
        message.into_bytes()
    }

    fn cut(mut message: Vec<u8>) -> Vec<u8> {
        assert!(message.len() > MAX_MESSAGE_BYTES as usize);
        message.truncate(MAX_MESSAGE_BYTES as usize + 1);
        message
    }

    #[test]
    fn body_text_reports_what_the_fetched_prefix_holds() {
        let text = "Content-Type: text/plain\r\n\r\nInvoice attached.";
        let attachment = format!(
            "Content-Type: application/pdf\r\n\r\n{}",
            "A".repeat(MAX_MESSAGE_BYTES as usize)
        );
        let long_text = format!(
            "Content-Type: text/plain\r\n\r\n{}",
            "long ".repeat(MAX_MESSAGE_BYTES as usize / 4)
        );

        assert!(matches!(
            message_text(&multipart(&[text])),
            (BodyStatus::Complete, Some(body)) if body == "Invoice attached."
        ));
        assert!(matches!(
            message_text(&cut(multipart(&[text, &attachment]))),
            (BodyStatus::Complete, Some(body)) if body == "Invoice attached."
        ));
        assert!(matches!(
            message_text(&cut(multipart(&[&attachment, text]))),
            (BodyStatus::MessageTooLarge, None)
        ));
        assert!(matches!(
            message_text(&multipart(&[&attachment[..64]])),
            (BodyStatus::NoText, None)
        ));
        assert!(matches!(
            message_text(&cut(multipart(&[&long_text]))),
            (BodyStatus::Truncated, Some(body)) if body.len() == MAX_TEXT_BYTES
        ));

        // The text part starts inside the prefix and runs past its end.
        let padding = MAX_MESSAGE_BYTES as usize - 256;
        let filler = format!(
            "Content-Type: application/pdf\r\n\r\n{}",
            "A".repeat(padding)
        );
        let tail = format!("Content-Type: text/plain\r\n\r\n{}", "tail ".repeat(200));
        let (status, body) = message_text(&cut(multipart(&[&filler, &tail])));
        assert!(matches!(status, BodyStatus::Truncated));
        assert!(body.is_some_and(|body| body.starts_with("tail tail") && body.len() < 256));
    }

    #[test]
    fn bounded_text_respects_utf8_and_drops_terminal_controls() {
        assert_eq!(bounded_text("a€b", 3), "a");
        assert_eq!(bounded_text("a€b", 4), "a€");
        assert_eq!(bounded_text("a\x1b\rb\n", 10), "ab\n");
    }
}
