use std::num::NonZeroU32;

use imap_next::imap_types::command::CommandBody;
use imap_next::imap_types::mailbox::Mailbox;
use imap_next::imap_types::response::Code;
use mail_builder::headers::Header;
use mail_builder::headers::address::Address;
use mail_builder::headers::text::Text;
use mail_builder::mime::MimePart;
use mail_parser::{AddressList, MessageParser};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::MAX_REQUEST_BYTES;
use crate::bridge::{Bridge, BridgeError, MAX_COMMAND_EVENTS, Reply};
use crate::mail::{self, MAX_MESSAGE_BYTES, valid_text};
use crate::markup;

/// The only mailbox this server appends to. Bridge turns a message appended here
/// into a Proton draft and has no way to send one over IMAP.
const DRAFTS: &str = "Drafts";
const TRASH: &str = "Trash";
const MAX_RECIPIENTS: usize = 25;
const MAX_ADDRESS_BYTES: usize = 254;
const MAX_SUBJECT_BYTES: usize = 512;
const MAX_BODY_BYTES: usize = 16 * 1024;
/// Domain of the reference that Bridge itself adds to every message.
const BRIDGE_ID_DOMAIN: &str = "@protonmail.internalid";
// A client may escape any character as JSON `\uXXXX`, six bytes for one. The last
// term covers the request around these values.
const _: () = assert!(
    6 * (MAX_SUBJECT_BYTES + MAX_BODY_BYTES + MAX_RECIPIENTS * MAX_ADDRESS_BYTES) + 1024
        <= MAX_REQUEST_BYTES
);

#[derive(Deserialize, JsonSchema)]
pub struct DraftArgs {
    /// Recipient addresses such as name@example.com, without display names. May be empty.
    to: Vec<String>,
    /// Copied addresses in the same form. To and cc hold at most 25 together.
    cc: Option<Vec<String>>,
    /// Subject line of 1–512 bytes.
    subject: String,
    /// Body of 1 byte to 16 KiB: plain text, with [text](https://…) or [text](mailto:…) for links.
    body: String,
}

impl DraftArgs {
    /// Validates the draft and returns it as an RFC 5322 message.
    pub fn into_message(self) -> Result<Vec<u8>, BridgeError> {
        self.compose(None)
    }

    /// Composes the message from `sender`, or else from the account's default
    /// address, which Bridge uses when there is no From header.
    fn compose(self, sender: Option<String>) -> Result<Vec<u8>, BridgeError> {
        let cc = self.cc.unwrap_or_default();
        if self.to.len() + cc.len() > MAX_RECIPIENTS {
            return Err(BridgeError::InvalidInput(
                "A draft can have at most 25 recipients",
            ));
        }
        if !self.to.iter().chain(&cc).all(|address| is_address(address)) {
            return Err(BridgeError::InvalidInput(
                "Recipients must be plain addresses such as name@example.com",
            ));
        }
        // `=?` starts an encoded word, which mail clients would show decoded.
        if !valid_text(&self.subject, MAX_SUBJECT_BYTES)
            || self.subject.trim().is_empty()
            || self.subject.contains("=?")
        {
            return Err(BridgeError::InvalidInput(
                "subject must be 1–512 bytes of text on one line without \"=?\"",
            ));
        }
        let body = self.body.replace("\r\n", "\n");
        if self.body.len() > MAX_BODY_BYTES
            || body.trim().is_empty()
            || body
                .chars()
                .any(|character| character.is_control() && !matches!(character, '\n' | '\t'))
        {
            return Err(BridgeError::InvalidInput(
                "body must be 1 byte to 16 KiB of text",
            ));
        }

        // Proton assigns the Message-ID.
        let mut message = Vec::new();
        write_addresses(&mut message, "From: ", sender.into_iter().collect());
        write_addresses(&mut message, "To: ", self.to);
        write_addresses(&mut message, "Cc: ", cc);
        write_header(&mut message, "Subject: ", &Text::new(self.subject));
        message.extend_from_slice(b"MIME-Version: 1.0\r\n");
        MimePart::new("text/html", markup::to_html(&body)).write_part(&mut message);
        Ok(message)
    }
}

fn write_addresses(message: &mut Vec<u8>, name: &str, addresses: Vec<String>) {
    if !addresses.is_empty() {
        write_header(message, name, &Address::from(addresses));
    }
}

fn write_header(message: &mut Vec<u8>, name: &str, value: &impl Header) {
    message.extend_from_slice(name.as_bytes());
    value.write_header(message, name.len());
}

/// Accepts an ASCII dot-atom address. Bridge saves a draft without its
/// recipients when it cannot parse them, so anything unusual is refused here.
pub fn is_address(value: &str) -> bool {
    let dot_atom = |part: &str| {
        part.split('.').all(|atom| {
            !atom.is_empty()
                && atom.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&byte)
                })
        })
    };
    value.len() <= MAX_ADDRESS_BYTES
        && value
            .split_once('@')
            .is_some_and(|(local, domain)| dot_atom(local) && dot_atom(domain))
}

/// Where Bridge saved the draft, in the form protonmail_read_message takes.
#[derive(Serialize, JsonSchema)]
pub struct SavedDraft {
    mailbox: &'static str,
    uid_validity: NonZeroU32,
    uid: NonZeroU32,
}

pub async fn save(mut bridge: Bridge, message: Vec<u8>) -> Result<SavedDraft, BridgeError> {
    append(&mut bridge, message).await
}

async fn append(bridge: &mut Bridge, message: Vec<u8>) -> Result<SavedDraft, BridgeError> {
    let command = CommandBody::append(DRAFTS, vec![], None, message)
        .expect("fixed mailbox and a message without NUL");
    let mut saved = None;
    // Bridge can also reject the command after Proton created the draft, so no
    // failure from here on proves that nothing was saved.
    bridge
        .command(command, MAX_COMMAND_EVENTS, |reply| {
            if let Reply::Code(Code::AppendUid { uid_validity, uid }) = reply {
                saved = Some(SavedDraft {
                    mailbox: DRAFTS,
                    uid_validity,
                    uid,
                });
            }
            Ok(())
        })
        .await
        .map_err(|_| BridgeError::DraftUnconfirmed)?;
    saved.ok_or(BridgeError::DraftUnconfirmed)
}

#[derive(Deserialize, JsonSchema)]
pub struct UpdateArgs {
    /// UIDVALIDITY of Drafts, from a search or an earlier create or update.
    uid_validity: NonZeroU32,
    /// UID of the draft to replace.
    uid: NonZeroU32,
    /// New recipients, replacing the current ones. Leave out to keep them.
    to: Option<Vec<String>>,
    /// New copied addresses, replacing the current ones. Leave out to keep them.
    cc: Option<Vec<String>>,
    /// New subject line. Leave out to keep it.
    subject: Option<String>,
    /// Complete new body, in the form protonmail_create_draft takes.
    body: String,
}

/// The draft that replaced the previous one, under a new UID.
#[derive(Serialize, JsonSchema)]
pub struct UpdatedDraft {
    #[serde(flatten)]
    draft: SavedDraft,
    previous_draft: PreviousDraft,
}

#[derive(Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
enum PreviousDraft {
    MovedToTrash,
    /// Bridge did not confirm the move, so Drafts may hold both versions.
    MoveUnconfirmed,
}

/// Replaces a draft. Bridge cannot edit one over IMAP, so this saves the new
/// version first and only then moves the previous one to Trash.
pub async fn update(mut bridge: Bridge, args: UpdateArgs) -> Result<UpdatedDraft, BridgeError> {
    let (validity, uid) = (args.uid_validity, args.uid);
    let mailbox = Mailbox::try_from(DRAFTS).expect("fixed mailbox");
    if mail::examine(&mut bridge, mailbox).await?.validity != validity {
        return Err(BridgeError::StaleUidValidity);
    }
    let current = mail::fetch_body(&mut bridge, uid).await?;
    let message = revise(&current, args)?;

    let draft = append(&mut bridge, message).await?;
    let previous_draft = match move_to_trash(&mut bridge, validity, uid).await {
        Ok(true) => PreviousDraft::MovedToTrash,
        Ok(false) | Err(_) => PreviousDraft::MoveUnconfirmed,
    };
    Ok(UpdatedDraft {
        draft,
        previous_draft,
    })
}

/// Composes the new version, keeping the sender and every field left out.
fn revise(current: &[u8], args: UpdateArgs) -> Result<Vec<u8>, BridgeError> {
    let refused = BridgeError::InvalidInput(
        "This draft is a reply, is over 512 KiB, or has attachments or Bcc recipients, which an update would lose. Edit it in Proton Mail",
    );
    if current.len() > MAX_MESSAGE_BYTES as usize {
        return Err(refused);
    }
    let parsed = MessageParser::new()
        .max_depth(16)
        .max_parts(128)
        .parse(current)
        .ok_or(BridgeError::Protocol)?;
    let is_reply = parsed.in_reply_to().is_some()
        || parsed
            .references()
            .is_some_and(|list| list.iter().any(|id| !id.ends_with(BRIDGE_ID_DOMAIN)));
    if is_reply || parsed.bcc().is_some() || parsed.attachments().len() > 0 {
        return Err(refused);
    }

    let addresses = |list: Option<AddressList>| -> Vec<String> {
        list.into_iter()
            .flat_map(|list| list.mailboxes())
            // An entry without an address becomes one that validation refuses.
            .map(|mailbox| mailbox.address().unwrap_or_default().to_owned())
            .collect()
    };
    let sender = addresses(parsed.from()).into_iter().next();
    DraftArgs {
        to: args.to.unwrap_or_else(|| addresses(parsed.to())),
        cc: Some(args.cc.unwrap_or_else(|| addresses(parsed.cc()))),
        subject: args
            .subject
            .unwrap_or_else(|| parsed.subject().unwrap_or_default().to_owned()),
        body: args.body,
    }
    .compose(sender)
}

/// Moves one draft to Trash and returns whether Bridge confirmed it. A draft
/// edited in the meantime has a new UID, so the move leaves that edit alone.
async fn move_to_trash(
    bridge: &mut Bridge,
    validity: NonZeroU32,
    uid: NonZeroU32,
) -> Result<bool, BridgeError> {
    let select = CommandBody::select(DRAFTS).expect("fixed mailbox");
    let mut selected = None;
    bridge
        .command(select, MAX_COMMAND_EVENTS, |reply| {
            if let Reply::Code(Code::UidValidity(value)) = reply {
                selected = Some(value);
            }
            Ok(())
        })
        .await?;
    if selected != Some(validity) {
        return Err(BridgeError::StaleUidValidity);
    }

    let command = CommandBody::Move {
        sequence_set: uid.into(),
        mailbox: Mailbox::try_from(TRASH).expect("fixed mailbox"),
        uid: true,
    };
    let mut moved = false;
    bridge
        .command(command, MAX_COMMAND_EVENTS, |reply| {
            // Bridge accepts a move that matches no message but reports no UIDs.
            moved |= matches!(reply, Reply::Code(Code::CopyUid { .. }));
            Ok(())
        })
        .await?;
    Ok(moved)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(to: &[&str], cc: &[&str], subject: &str, body: &str) -> DraftArgs {
        let owned = |list: &[&str]| list.iter().map(|&value| value.to_owned()).collect();
        DraftArgs {
            to: owned(to),
            cc: Some(owned(cc)),
            subject: subject.to_owned(),
            body: body.to_owned(),
        }
    }

    fn addresses(list: Option<AddressList>) -> Vec<String> {
        list.into_iter()
            .flat_map(|list| list.mailboxes())
            .map(|entry| entry.address().unwrap().to_owned())
            .collect()
    }

    #[test]
    fn longest_draft_survives_encoding() {
        let to: Vec<String> = (0..MAX_RECIPIENTS - 1)
            .map(|index| format!("reader+{index}@example.test"))
            .collect();
        let to: Vec<&str> = to.iter().map(String::as_str).collect();
        let subject = "é".repeat(MAX_SUBJECT_BYTES / 2);
        let line = "Café – 20 % = ok.\n.\nFrom here\n\n";
        let mut body = line.repeat(MAX_BODY_BYTES / line.len());
        body.push_str(&"x".repeat(MAX_BODY_BYTES - body.len()));

        let raw = args(&to, &["copy@example.test"], &subject, &body)
            .into_message()
            .unwrap();
        assert!(raw.is_ascii());
        assert!(
            raw.split(|byte| *byte == b'\n')
                .all(|line| line.len() < 998)
        );
        let parsed = MessageParser::new().parse(&raw).unwrap();
        assert_eq!(addresses(parsed.to()), to);
        assert_eq!(addresses(parsed.cc()), ["copy@example.test"]);
        assert_eq!(parsed.subject(), Some(subject.as_str()));
        assert_eq!(parsed.body_text(0).unwrap().trim_end(), body);
        assert_eq!(parsed.attachments().len(), 0);
    }

    #[test]
    fn recipients_are_optional_and_windows_line_ends_are_accepted() {
        let raw = args(&[], &[], "Note", "one\r\ntwo").into_message().unwrap();
        let parsed = MessageParser::new().parse(&raw).unwrap();
        assert!(parsed.to().is_none() && parsed.cc().is_none());
        let body = parsed.body_text(0).unwrap();
        assert_eq!(body.lines().collect::<Vec<_>>(), ["one", "two"]);
    }

    #[test]
    fn drafts_past_a_limit_or_with_control_characters_are_refused() {
        let refused = |draft: DraftArgs| draft.into_message().is_err();
        assert!(refused(args(
            &["a@example.test"; MAX_RECIPIENTS],
            &["b@example.test"],
            "s",
            "b"
        )));
        for subject in [
            "",
            " ",
            "a\r\nBcc: x@example.test",
            "a\nb",
            "=?UTF-8?Q?Hello_world?=",
        ] {
            assert!(refused(args(&[], &[], subject, "b")), "{subject:?}");
        }
        assert!(refused(args(
            &[],
            &[],
            &"s".repeat(MAX_SUBJECT_BYTES + 1),
            "b"
        )));
        for body in ["", "\r\n", "a\0b", "a\rb", "a\u{1b}[0m"] {
            assert!(refused(args(&[], &[], "s", body)), "{body:?}");
        }
        assert!(refused(args(
            &[],
            &[],
            "s",
            &"b".repeat(MAX_BODY_BYTES + 1)
        )));
    }

    #[test]
    fn only_plain_addresses_are_accepted() {
        let longest = format!("{}@example.test", "a".repeat(MAX_ADDRESS_BYTES - 13));
        for address in [
            "first.last+tag@mail.example.test",
            "o'neil@x.test",
            &longest,
        ] {
            assert!(is_address(address), "{address:?}");
        }
        for address in [
            "",
            "name",
            "@example.test",
            "name@",
            "a@b@example.test",
            ".name@example.test",
            "name@example..test",
            "Name <name@example.test>",
            "a@example.test, b@example.test",
            "a@example.test\r\nBcc: b@example.test",
            "\"quoted\"@example.test",
            "rené@example.test",
            &format!("a{longest}"),
        ] {
            assert!(!is_address(address), "{address:?}");
        }
    }

    const CURRENT: &str = "From: Me <alias@example.test>\r\nTo: Ann <a@example.test>, <b@example.test>\r\nCc: <c@example.test>\r\nSubject: =?utf-8?q?Caf=C3=A9?=\r\nReferences: <x@protonmail.internalid>\r\nContent-Type: text/plain\r\n\r\nold";

    fn changes(body: &str) -> UpdateArgs {
        UpdateArgs {
            uid_validity: NonZeroU32::MIN,
            uid: NonZeroU32::MIN,
            to: None,
            cc: None,
            subject: None,
            body: body.to_owned(),
        }
    }

    #[test]
    fn an_update_keeps_the_sender_and_the_fields_left_out() {
        let raw = revise(CURRENT.as_bytes(), changes("new")).unwrap();
        let kept = MessageParser::new().parse(&raw).unwrap();
        assert_eq!(addresses(kept.from()), ["alias@example.test"]);
        assert_eq!(addresses(kept.to()), ["a@example.test", "b@example.test"]);
        assert_eq!(addresses(kept.cc()), ["c@example.test"]);
        assert_eq!(kept.subject(), Some("Café"));
        assert_eq!(kept.body_text(0).unwrap().trim(), "new");

        let replaced = UpdateArgs {
            to: Some(vec!["d@example.test".to_owned()]),
            cc: Some(vec![]),
            subject: Some("Tea".to_owned()),
            ..changes("new")
        };
        let raw = revise(CURRENT.as_bytes(), replaced).unwrap();
        let replaced = MessageParser::new().parse(&raw).unwrap();
        assert_eq!(addresses(replaced.to()), ["d@example.test"]);
        assert!(replaced.cc().is_none());
        assert_eq!(replaced.subject(), Some("Tea"));
    }

    #[test]
    fn an_update_refuses_a_draft_it_would_strip() {
        for header in [
            "Bcc: <x@example.test>",
            "In-Reply-To: <x@example.test>",
            "References: <x@example.test> <y@protonmail.internalid>",
        ] {
            let current = CURRENT.replace("References: <x@protonmail.internalid>", header);
            assert!(
                revise(current.as_bytes(), changes("new")).is_err(),
                "{header}"
            );
        }
        let attached = "Subject: s\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nold\r\n--b\r\nContent-Type: application/pdf\r\nContent-Disposition: attachment\r\n\r\nx\r\n--b--\r\n";
        assert!(revise(attached.as_bytes(), changes("new")).is_err());

        let mut large = CURRENT.as_bytes().to_vec();
        large.resize(MAX_MESSAGE_BYTES as usize, b'x');
        assert!(revise(&large, changes("new")).is_ok());
        large.push(b'x');
        assert!(revise(&large, changes("new")).is_err());
    }
}
