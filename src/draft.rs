use std::num::NonZeroU32;

use imap_next::imap_types::command::CommandBody;
use imap_next::imap_types::response::Code;
use mail_builder::headers::Header;
use mail_builder::headers::address::Address;
use mail_builder::headers::text::Text;
use mail_builder::mime::MimePart;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::MAX_REQUEST_BYTES;
use crate::bridge::{Bridge, BridgeError, MAX_COMMAND_EVENTS, Reply};
use crate::mail::valid_text;

/// The only mailbox this server writes to. Bridge turns a message appended here
/// into a Proton draft and has no way to send one over IMAP.
const DRAFTS: &str = "Drafts";
const MAX_RECIPIENTS: usize = 25;
const MAX_ADDRESS_BYTES: usize = 254;
const MAX_SUBJECT_BYTES: usize = 512;
const MAX_BODY_BYTES: usize = 16 * 1024;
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
    /// Plain-text body of 1 byte to 16 KiB.
    body: String,
}

impl DraftArgs {
    /// Validates the draft and returns it as an RFC 5322 message.
    pub fn into_message(self) -> Result<Vec<u8>, BridgeError> {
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
                "body must be 1 byte to 16 KiB of plain text",
            ));
        }

        // No Message-ID or From: Proton assigns the ID, and Bridge uses the
        // account's default address as the sender.
        let mut message = Vec::new();
        write_recipients(&mut message, "To: ", self.to);
        write_recipients(&mut message, "Cc: ", cc);
        write_header(&mut message, "Subject: ", &Text::new(self.subject));
        message.extend_from_slice(b"MIME-Version: 1.0\r\n");
        MimePart::new("text/plain", body).write_part(&mut message);
        Ok(message)
    }
}

fn write_recipients(message: &mut Vec<u8>, name: &str, addresses: Vec<String>) {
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
fn is_address(value: &str) -> bool {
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

#[cfg(test)]
mod tests {
    use mail_parser::{AddressList, MessageParser};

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
        let line = "Café – 20 % = ok\t.\n.\nFrom here\n\n";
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
        assert_eq!(parsed.body_text(0).unwrap().replace("\r\n", "\n"), body);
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
}
