use std::cmp::Reverse;
use std::num::NonZeroU32;
use std::ops::RangeInclusive;

use chrono::NaiveDate;
use imap_next::imap_types::command::CommandBody;
use imap_next::imap_types::core::{AString, Vec1};
use imap_next::imap_types::datetime::NaiveDate as ImapDate;
use imap_next::imap_types::fetch::{MessageDataItem, MessageDataItemName, Section};
use imap_next::imap_types::flag::{Flag, FlagFetch, FlagNameAttribute};
use imap_next::imap_types::mailbox::Mailbox;
use imap_next::imap_types::response::{Code, Data};
use imap_next::imap_types::search::SearchKey;
use imap_next::imap_types::sequence::SequenceSet;
use mail_parser::MessageParser;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::bridge::{Bridge, BridgeError, Reply};

const MAX_FOLDERS: usize = 128;
const MAX_MAILBOX_BYTES: usize = 1024;
const MAX_FILTER_BYTES: usize = 256;
const SEARCH_UIDS: u32 = 1024;
const MAX_MATCHES: u8 = 25;
const DEFAULT_MATCHES: u8 = 15;
const MAX_HEADER_BYTES: u32 = 8 * 1024;
const MAX_ATTRIBUTE_BYTES: usize = 512;
const MAX_SENDERS: usize = 8;
const MAX_MESSAGE_BYTES: u32 = 512 * 1024;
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
        .command(command, |reply| {
            if let Reply::Data(Data::List { mailbox, items, .. }) = reply
                && !items.contains(&FlagNameAttribute::Noselect)
            {
                let name = match &mailbox {
                    Mailbox::Inbox => "INBOX",
                    Mailbox::Other(name) => {
                        std::str::from_utf8(name.as_ref()).map_err(|_| BridgeError::Protocol)?
                    }
                };
                if folders.len() == MAX_FOLDERS || !valid_text(name, MAX_MAILBOX_BYTES) {
                    truncated = true;
                } else {
                    folders.push(name.to_owned());
                }
            }
            Ok(())
        })
        .await?;
    folders.sort_unstable();
    folders.dedup();
    Ok(Folders { folders, truncated })
}

#[derive(Deserialize, JsonSchema)]
pub struct SearchArgs {
    /// Exact mailbox name from protonmail_list_folders. Defaults to INBOX.
    mailbox: Option<String>,
    /// Sender substring, matched by Bridge.
    from: Option<String>,
    /// Subject substring, matched by Bridge.
    subject: Option<String>,
    /// Include messages with an IMAP arrival date on or after YYYY-MM-DD.
    since: Option<String>,
    /// Include messages with an IMAP arrival date before YYYY-MM-DD.
    before: Option<String>,
    /// Maximum number of metadata rows. Defaults to 15 and accepts 1–25.
    limit: Option<u8>,
    /// Copy next_cursor from a previous result with the same mailbox and filters.
    cursor: Option<String>,
}

pub struct Search {
    name: String,
    mailbox: Mailbox<'static>,
    criteria: Vec<SearchKey<'static>>,
    limit: usize,
    cursor: Option<Cursor>,
}

impl SearchArgs {
    pub fn validate(self) -> Result<Search, BridgeError> {
        let name = self.mailbox.unwrap_or_else(|| "INBOX".to_owned());
        let mailbox = mailbox(&name)?;
        let limit = self.limit.unwrap_or(DEFAULT_MATCHES);
        if !(1..=MAX_MATCHES).contains(&limit) {
            return Err(BridgeError::InvalidInput("limit must be between 1 and 25"));
        }

        let mut criteria = Vec::new();
        if let Some(from) = self.from {
            criteria.push(SearchKey::From(filter(from)?));
        }
        if let Some(subject) = self.subject {
            criteria.push(SearchKey::Subject(filter(subject)?));
        }

        let since = self.since.as_deref().map(date).transpose()?;
        let before = self.before.as_deref().map(date).transpose()?;
        if let (Some(since), Some(before)) = (&since, &before)
            && since.as_ref() >= before.as_ref()
        {
            return Err(BridgeError::InvalidInput("since must precede before"));
        }
        if let Some(since) = since {
            criteria.push(SearchKey::Since(since));
        }
        if let Some(before) = before {
            criteria.push(SearchKey::Before(before));
        }

        Ok(Search {
            name,
            mailbox,
            criteria,
            limit: usize::from(limit),
            cursor: self.cursor.as_deref().map(Cursor::parse).transpose()?,
        })
    }
}

#[derive(Clone, Copy)]
struct Cursor {
    validity: NonZeroU32,
    through: NonZeroU32,
}

impl Cursor {
    fn parse(value: &str) -> Result<Self, BridgeError> {
        let error = BridgeError::InvalidInput("Use next_cursor from a previous search result");
        if value.len() > 21 {
            return Err(error);
        }
        let (validity, through) = value.split_once(':').ok_or(error)?;
        let invalid_cursor =
            |_| BridgeError::InvalidInput("Use next_cursor from a previous search result");
        Ok(Self {
            validity: validity.parse().map_err(invalid_cursor)?,
            through: through.parse().map_err(invalid_cursor)?,
        })
    }
}

fn valid_text(value: &str, max_bytes: usize) -> bool {
    !value.is_empty() && value.len() <= max_bytes && !value.chars().any(char::is_control)
}

fn mailbox(name: &str) -> Result<Mailbox<'static>, BridgeError> {
    let error = BridgeError::InvalidInput("Use a mailbox name from protonmail_list_folders");
    if !valid_text(name, MAX_MAILBOX_BYTES) {
        return Err(error);
    }
    Mailbox::try_from(name.to_owned()).map_err(|_| error)
}

fn filter(value: String) -> Result<AString<'static>, BridgeError> {
    let error = BridgeError::InvalidInput("Sender and subject filters must be 1–256 bytes of text");
    if !valid_text(&value, MAX_FILTER_BYTES) || value.trim().is_empty() {
        return Err(error);
    }
    AString::try_from(value).map_err(|_| error)
}

fn date(value: &str) -> Result<ImapDate, BridgeError> {
    let error = BridgeError::InvalidInput("Use a valid date in YYYY-MM-DD format");
    if value.len() != 10 {
        return Err(error);
    }
    let date = NaiveDate::parse_from_str(value, "%Y-%m-%d").map_err(|_| error)?;
    if date.format("%Y-%m-%d").to_string() != value {
        return Err(error);
    }
    ImapDate::try_from(date).map_err(|_| error)
}

struct MailboxState {
    validity: NonZeroU32,
    next_uid: NonZeroU32,
    exists: u32,
}

async fn examine(
    bridge: &mut Bridge,
    mailbox: Mailbox<'static>,
) -> Result<MailboxState, BridgeError> {
    let mut validity = None;
    let mut next_uid = None;
    let mut exists = None;
    let mut read_only = false;
    let command = CommandBody::examine(mailbox).expect("validated mailbox");
    bridge
        .command(command, |reply| {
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
        .await?;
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

fn search_window(high: NonZeroU32) -> RangeInclusive<NonZeroU32> {
    let low = high.get().saturating_sub(SEARCH_UIDS - 1).max(1);
    NonZeroU32::new(low).expect("positive lower UID")..=high
}

fn newest_page(ids: &mut Vec<NonZeroU32>, limit: usize, low: NonZeroU32) -> Option<NonZeroU32> {
    ids.sort_unstable_by_key(|id| Reverse(*id));
    ids.dedup();
    let next_exclusive = if ids.len() > limit {
        ids.truncate(limit);
        ids.last().copied().expect("nonempty page")
    } else {
        low
    };
    NonZeroU32::new(next_exclusive.get() - 1)
}

pub async fn search(mut bridge: Bridge, mut search: Search) -> Result<SearchResult, BridgeError> {
    let state = examine(&mut bridge, search.mailbox).await?;
    let newest = state.next_uid.get() - 1;
    let through = match search.cursor {
        Some(cursor) if cursor.validity != state.validity => {
            return Err(BridgeError::StaleUidValidity);
        }
        Some(cursor) => newest.min(cursor.through.get()),
        None => newest,
    };
    let mut result = SearchResult {
        mailbox: search.name,
        uid_validity: state.validity,
        messages: Vec::new(),
        next_cursor: None,
    };
    let Some(high) = NonZeroU32::new(through).filter(|_| state.exists > 0) else {
        return Ok(result);
    };
    let window = search_window(high);
    search
        .criteria
        .insert(0, SearchKey::Uid(SequenceSet::from(window.clone())));
    let criteria = Vec1::try_from(search.criteria).expect("UID criterion present");
    let utf8 = "UTF-8".try_into().expect("valid IMAP charset");
    let command = CommandBody::search(Some(utf8), criteria, true);
    let mut search_ids = None;
    bridge
        .command(command, |reply| {
            if let Reply::Data(Data::Search(ids)) = reply {
                if search_ids.is_some()
                    || ids.len() > SEARCH_UIDS as usize
                    || ids.iter().any(|id| !window.contains(id))
                {
                    return Err(BridgeError::Protocol);
                }
                search_ids = Some(ids);
            }
            Ok(())
        })
        .await?;

    let mut ids = search_ids.ok_or(BridgeError::Protocol)?;
    result.next_cursor = newest_page(&mut ids, search.limit, *window.start())
        .map(|next| format!("{}:{next}", state.validity));
    if !ids.is_empty() {
        result.messages = fetch_summaries(&mut bridge, &ids).await?;
    }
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

async fn fetch_summaries(
    bridge: &mut Bridge,
    uids: &[NonZeroU32],
) -> Result<Vec<MessageSummary>, BridgeError> {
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
    let mut rows: Vec<MessageSummary> = Vec::new();
    bridge
        .command(command, |reply| {
            if let Reply::Data(Data::Fetch { items, .. }) = reply
                && let Some(row) = parse_summary(items, uids)?
            {
                if rows.iter().any(|previous| previous.uid == row.uid) {
                    return Err(BridgeError::Protocol);
                }
                rows.push(row);
            }
            Ok(())
        })
        .await?;
    rows.sort_unstable_by_key(|row| Reverse(row.uid));
    Ok(rows)
}

fn parse_summary(
    items: Vec1<MessageDataItem<'static>>,
    uids: &[NonZeroU32],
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
    let uid = uid
        .filter(|uid| uids.contains(uid))
        .ok_or(BridgeError::Protocol)?;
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
        uid,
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
    let message = rows.pop().ok_or(BridgeError::MessageMissing)?;
    let (body_status, untrusted_body_text) = if message.size_bytes > MAX_MESSAGE_BYTES {
        (BodyStatus::MessageTooLarge, None)
    } else {
        let raw = fetch_body(&mut bridge, query.uid).await?;
        message_text(&raw)
    };
    Ok(Message {
        mailbox: query.name,
        uid_validity: state.validity,
        message,
        body_status,
        untrusted_body_text,
    })
}

async fn fetch_body(bridge: &mut Bridge, uid: NonZeroU32) -> Result<Vec<u8>, BridgeError> {
    let items = vec![
        MessageDataItemName::Uid,
        MessageDataItemName::BodyExt {
            section: None,
            partial: Some((0, NonZeroU32::new(MAX_MESSAGE_BYTES + 1).unwrap())),
            peek: true,
        },
    ];
    let command = CommandBody::fetch(uid, items, true).expect("nonzero message UID");
    let mut body = None;
    bridge
        .command(command, |reply| {
            if let Reply::Data(Data::Fetch { items, .. }) = reply {
                let mut response_uid = None;
                let mut response_body = None;
                for item in items.into_inner() {
                    match item {
                        MessageDataItem::Uid(value) => response_uid = Some(value),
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
                    body = Some(raw.into_owned());
                }
            }
            Ok(())
        })
        .await?;
    body.ok_or(BridgeError::MessageMissing)
}

fn message_text(raw: &[u8]) -> (BodyStatus, Option<String>) {
    if raw.len() > MAX_MESSAGE_BYTES as usize {
        return (BodyStatus::MessageTooLarge, None);
    }
    let parsed = MessageParser::new().max_depth(16).max_parts(128).parse(raw);
    let Some(text) = parsed.as_ref().and_then(|message| message.body_text(0)) else {
        return (BodyStatus::NoText, None);
    };
    let status = if text.len() > MAX_TEXT_BYTES {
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

    #[test]
    fn pagination_skips_exhausted_windows_and_resumes_inside_full_pages() {
        let window = search_window(uid(2048));
        assert_eq!(window, uid(1025)..=uid(2048));
        assert_eq!(search_window(uid(12)), uid(1)..=uid(12));

        let mut uids = vec![uid(2005), uid(1984), uid(2007)];
        assert_eq!(newest_page(&mut uids, 2, *window.start()), Some(uid(2004)));
        assert_eq!(uids, [uid(2007), uid(2005)]);
        assert_eq!(
            newest_page(&mut vec![], 2, *window.start()),
            Some(uid(1024))
        );
        assert_eq!(newest_page(&mut vec![uid(1)], 2, uid(1)), None);
    }

    #[test]
    fn validates_filter_date_and_cursor_boundaries() {
        assert!(filter("a".repeat(MAX_FILTER_BYTES)).is_ok());
        assert!(filter("a".repeat(MAX_FILTER_BYTES + 1)).is_err());
        assert!(filter("injected\r\nNOOP".to_owned()).is_err());
        assert!(date("2024-02-29").is_ok());
        assert!(date("2026-02-29").is_err());
        assert!(date("2026-1-001").is_err());
        assert!(Cursor::parse("4294967295:4294967295").is_ok());
        assert!(Cursor::parse("4294967296:1").is_err());
        assert!(Cursor::parse("1:0").is_err());
    }

    #[test]
    fn body_size_utf8_and_terminal_control_boundaries() {
        assert!(matches!(
            message_text(&vec![b'x'; MAX_MESSAGE_BYTES as usize + 1]),
            (BodyStatus::MessageTooLarge, None)
        ));
        assert_eq!(bounded_text("a€b", 3), "a");
        assert_eq!(bounded_text("a€b", 4), "a€");
        assert_eq!(bounded_text("a\x1b\rb\n", 10), "ab\n");
    }
}
