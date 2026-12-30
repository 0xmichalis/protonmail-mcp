use std::collections::VecDeque;
use std::env;
use std::fs::File;
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::{Duration, Instant};

use mail_builder::mime::MimePart;
use mail_parser::{AddressList, Message, MessageParser};
use sha2::{Digest, Sha256};
use tokio::sync::OwnedMutexGuard;

use crate::bridge::BridgeError;
use crate::bridge::BridgeError::InvalidInput;

const MAX_FILES: usize = 8;
const MAX_NAME: usize = 128;
pub const MAX_NAMES_BYTES: usize = MAX_FILES * MAX_NAME;
const MAX_BYTES: usize = 16 * 1024 * 1024;
// Outlast the upload timeout so a timeout followed by a retry is covered.
const RETRY_WINDOW: Duration = Duration::from_secs(5 * 60);
// Proton publishes a 25 MB outgoing attachment limit. Count even the body,
// headers, base64 expansion and line breaks against that budget.
pub const MAX_WIRE_BYTES: u32 = 25_000_000;
const TOO_LARGE: BridgeError = InvalidInput("The encoded draft would exceed 25 MB");
const DUPLICATE: BridgeError = InvalidInput("An attachment has a duplicate name or content");
const UNREADABLE: BridgeError = InvalidInput("Could not read a regular, nonempty staged file");
const INVALID: BridgeError = InvalidInput("Cannot safely preserve this draft's MIME structure");
const DISABLED: BridgeError = InvalidInput("Attachments require PROTONMAIL_ATTACHMENT_DIR");

type Hash = [u8; 32];

/// One writer per server. Keep only hashes, including after an ambiguous APPEND.
pub struct Uploads {
    directory: Option<File>,
    recent: VecDeque<(Instant, Hash)>,
}

impl Uploads {
    pub fn from_env() -> Result<Self, String> {
        let directory = env::var_os("PROTONMAIL_ATTACHMENT_DIR")
            .map(|path| open_directory(Path::new(&path)))
            .transpose()
            .map_err(|_| "PROTONMAIL_ATTACHMENT_DIR must be an absolute, private directory owned by this user on Unix")?;
        Ok(Self {
            directory,
            recent: VecDeque::new(),
        })
    }

    fn load(&self, names: Vec<String>) -> Result<Vec<Attachment>, BridgeError> {
        debug_assert!(!names.is_empty());
        let directory = self.directory.as_ref().ok_or(DISABLED)?;
        if names.len() > MAX_FILES || !names.iter().all(|name| valid_name(name)) {
            return Err(InvalidInput(
                "Use at most 8 plain staged filenames of 1–128 bytes",
            ));
        }
        let mut files: Vec<Attachment> = Vec::with_capacity(names.len());
        let mut remaining = MAX_BYTES;
        for name in names {
            let file = open_file(directory, &name)?;
            let info = file.metadata().map_err(|_| UNREADABLE)?;
            if !info.is_file() || info.len() == 0 {
                return Err(UNREADABLE);
            }
            if info.len() > remaining as u64 {
                return Err(InvalidInput("New attachments exceed 16 MiB in total"));
            }
            let size = info.len() as usize;
            let mut data = Vec::with_capacity(size + 1);
            (&file)
                .take(size as u64 + 1)
                .read_to_end(&mut data)
                .map_err(|_| UNREADABLE)?;
            let after = file.metadata().map_err(|_| UNREADABLE)?;
            if data.len() != size
                || info.len() != after.len()
                || info.modified().map_err(|_| UNREADABLE)?
                    != after.modified().map_err(|_| UNREADABLE)?
            {
                return Err(UNREADABLE);
            }
            let hash = Sha256::digest(&data).into();
            if files
                .iter()
                .any(|other| other.name.eq_ignore_ascii_case(&name) || other.hash == hash)
            {
                return Err(DUPLICATE);
            }
            remaining -= size;
            files.push(Attachment { name, data, hash });
        }
        Ok(files)
    }

    fn record(&mut self, key: Hash) -> Result<(), BridgeError> {
        // Cover immediate client retries without storing draft contents or
        // allocating an unbounded history of uploads.
        if self
            .recent
            .iter()
            .any(|(when, hash)| *hash == key && when.elapsed() < RETRY_WINDOW)
        {
            return Err(InvalidInput(
                "Recent duplicate upload. Check Drafts and Recovered Messages before retrying",
            ));
        }
        if self.recent.len() == 16 {
            self.recent.pop_front();
        }
        self.recent.push_back((Instant::now(), key));
        Ok(())
    }
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME
        && !name.starts_with('.')
        && name.trim() == name
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b" ._-()".contains(&b))
}

#[cfg(unix)]
fn open_directory(path: &Path) -> Result<File, BridgeError> {
    use rustix::fs::{Mode, OFlags, open};
    use rustix::process::geteuid;

    if !path.is_absolute() || path.parent().is_none() {
        return Err(DISABLED);
    }
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    // A trailing slash would force symlink traversal before NOFOLLOW.
    let path = path.components().collect::<std::path::PathBuf>();
    let directory = File::from(open(path, flags, Mode::empty()).map_err(|_| DISABLED)?);
    let info = directory.metadata().map_err(|_| DISABLED)?;
    if info.uid() != geteuid().as_raw() || info.mode() & 0o077 != 0 {
        return Err(DISABLED);
    }
    Ok(directory)
}

#[cfg(unix)]
fn open_file(directory: &File, name: &str) -> Result<File, BridgeError> {
    use rustix::fs::{Mode, OFlags, openat};

    // Resolve one component against the pinned directory, even if renamed.
    // NONBLOCK keeps a FIFO from hanging the worker before fstat.
    let flags =
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOCTTY;
    let file = File::from(openat(directory, name, flags, Mode::empty()).map_err(|_| UNREADABLE)?);
    if file.metadata().map_err(|_| UNREADABLE)?.nlink() != 1 {
        return Err(UNREADABLE);
    }
    Ok(file)
}

#[cfg(not(unix))]
fn open_directory(_: &Path) -> Result<File, BridgeError> {
    Err(DISABLED)
}

#[cfg(not(unix))]
fn open_file(_: &File, _: &str) -> Result<File, BridgeError> {
    Err(DISABLED)
}

struct Attachment {
    name: String,
    data: Vec<u8>,
    hash: Hash,
}

pub struct Files {
    uploads: OwnedMutexGuard<Uploads>,
    files: Vec<Attachment>,
}

impl Files {
    pub async fn load(
        uploads: OwnedMutexGuard<Uploads>,
        names: Vec<String>,
    ) -> Result<Self, BridgeError> {
        if names.is_empty() {
            return Ok(Self {
                uploads,
                files: Vec::new(),
            });
        }
        // Keep the write permit in the worker if a request is cancelled.
        tokio::task::spawn_blocking(move || {
            let files = uploads.load(names)?;
            Ok(Self { uploads, files })
        })
        .await
        .map_err(|_| UNREADABLE)?
    }

    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }

    pub fn attach(&mut self, raw: &[u8]) -> Result<(Vec<u8>, Snapshot), BridgeError> {
        let message = parse(raw)?;
        let base64: usize = self
            .files
            .iter()
            .map(|file| file.data.len().div_ceil(3) * 4)
            .sum();
        if message.root_part().raw_body().len() + base64 > MAX_WIRE_BYTES as usize {
            return Err(TOO_LARGE);
        }
        let mut expected = Snapshot::read(&message)?;
        let mut key = Sha256::new();
        key.update(raw);
        let mut hashes: Vec<_> = self.files.iter().map(|file| file.hash).collect();
        hashes.sort_unstable();
        for hash in hashes {
            key.update(hash);
        }
        let mut parts = Vec::with_capacity(self.files.len() + 1);
        // Reserve for base64 lines (76 columns) and a small header per part.
        let capacity = raw.len() + base64 + 2 * base64.div_ceil(76) + 512 * (self.files.len() + 1);
        let mut output = Vec::with_capacity(capacity.min(MAX_WIRE_BYTES as usize));
        let mut original = Vec::with_capacity(raw.len());
        // Keep folded headers byte-for-byte. Only Content-* fields belong
        // to the original MIME entity. Bridge assigns a fresh message ID.
        for header in message.headers() {
            let name = header.raw_name().to_ascii_lowercase();
            let field = &raw[header.offset_field() as usize..header.offset_end() as usize];
            if name.starts_with("content-") {
                original.extend_from_slice(field);
            } else if name != "message-id" && !name.starts_with("x-pm-") {
                output.extend_from_slice(field);
            }
        }
        if message.mime_version().is_none() {
            output.extend_from_slice(b"MIME-Version: 1.0\r\n");
        }
        original.extend_from_slice(b"\r\n");
        original.extend_from_slice(message.root_part().raw_body());
        parts.push(MimePart::raw(original));

        for file in self.files.drain(..) {
            if expected.parts.iter().any(|part| {
                part.attachment
                    && (part.hash == file.hash
                        || part
                            .name
                            .as_ref()
                            .is_some_and(|name| name.eq_ignore_ascii_case(&file.name)))
            }) {
                return Err(DUPLICATE);
            }
            expected.parts.push(Part {
                attachment: true,
                inline: false,
                cid: None,
                name: Some(file.name.clone()),
                mime: "application/octet-stream".to_owned(),
                hash: file.hash,
            });
            // Bridge may parse and rewrite charset declarations even inside
            // text/html attachments. Binary MIME keeps their bytes opaque.
            parts.push(MimePart::new("application/octet-stream", file.data).attachment(file.name));
        }
        if expected.parts.iter().filter(|part| part.attachment).count() > 100 {
            return Err(InvalidInput("A draft can have at most 100 attachments"));
        }
        MimePart::new("multipart/mixed", parts).write_part(&mut output);
        // The wrapper adds a nesting level and new parts. Enforce the same
        // size and parser limits here as on readback, before any upload.
        parse(&output)?;
        self.uploads.record(key.finalize().into())?;
        Ok((output, expected))
    }
}

fn parse(raw: &[u8]) -> Result<Message<'_>, BridgeError> {
    if raw.len() > MAX_WIRE_BYTES as usize {
        return Err(TOO_LARGE);
    }
    let headers = &raw[..raw.len().min(64 * 1024)];
    if !headers.windows(4).any(|line| line == b"\r\n\r\n") || raw.contains(&0) {
        return Err(INVALID);
    }
    let message = MessageParser::new()
        .max_depth(16)
        .max_parts(128)
        .max_encoded_nesting(0)
        .parse(raw)
        .ok_or(INVALID)?;
    if message.parts().any(|part| part.has_problems())
        || (message.headers().contains("In-Reply-To") && message.in_reply_to().is_none())
        || (message.headers().contains("References") && message.references().is_none())
    {
        return Err(INVALID);
    }
    // A second field could be ignored by one parser and used by another.
    for field in [
        "From",
        "To",
        "Cc",
        "Bcc",
        "Reply-To",
        "Subject",
        "References",
        "In-Reply-To",
        "Content-Type",
        "Content-Transfer-Encoding",
    ] {
        if message.headers().all(field).nth(1).is_some() {
            return Err(INVALID);
        }
    }
    Ok(message)
}

#[derive(PartialEq)]
struct Part {
    attachment: bool,
    inline: bool,
    cid: Option<String>,
    name: Option<String>,
    mime: String,
    hash: Hash,
}

type Addresses = Vec<(Option<String>, String)>;

fn addresses(list: Option<AddressList>) -> Result<Addresses, BridgeError> {
    list.into_iter()
        .flat_map(|list| list.mailboxes())
        .map(|address| {
            Ok((
                address.name().map(str::to_owned),
                address.address().ok_or(INVALID)?.to_owned(),
            ))
        })
        .collect()
}

/// Bridge regenerates MIME boundaries, transfer encodings and its own IDs.
/// Compare the decoded fields and parts before retiring the original.
#[derive(PartialEq)]
pub struct Snapshot {
    sender: Addresses,
    recipients: [Addresses; 4],
    subject: Option<String>,
    in_reply_to: Vec<String>,
    references: Vec<String>,
    parts: Vec<Part>,
}

impl Snapshot {
    fn read(message: &Message) -> Result<Self, BridgeError> {
        let mut parts = Vec::new();
        for part in message.root().parts().filter(|part| !part.is_multipart()) {
            let attachment = part.is_attachment() || part.is_inline();
            // Text can be re-encoded by Bridge. Files and inline images must
            // retain their exact bytes after transfer decoding.
            let (hash, problems) =
                if !attachment && let Some((text, problems)) = part.text_checked() {
                    (Sha256::digest(text.as_bytes()), problems)
                } else {
                    let (data, problems) = part.decoded_checked();
                    (Sha256::digest(data), problems)
                };
            if !problems.is_empty() {
                return Err(INVALID);
            }
            let mime = part.content_type().map_or_else(
                || "text/plain".to_owned(),
                |kind| format!("{}/{}", kind.ctype(), kind.subtype().unwrap_or_default()),
            );
            parts.push(Part {
                attachment,
                inline: part.is_inline(),
                cid: part.content_id().map(str::to_owned),
                name: part.attachment_name().map(str::to_owned),
                mime,
                hash: hash.into(),
            });
        }
        let internal = message
            .headers()
            .get("X-Pm-Internal-Id")
            .and_then(|header| std::str::from_utf8(header.raw_value()).ok())
            .map(|id| format!("{}@protonmail.internalid", id.trim()));
        Ok(Self {
            sender: addresses(message.from())?,
            recipients: [
                addresses(message.to())?,
                addresses(message.cc())?,
                addresses(message.bcc())?,
                addresses(message.reply_to())?,
            ],
            subject: message.subject().map(str::to_owned),
            in_reply_to: message
                .in_reply_to()
                .into_iter()
                .flat_map(|ids| ids.iter())
                .map(str::to_owned)
                .collect(),
            references: message
                .references()
                .into_iter()
                .flat_map(|ids| ids.iter())
                .filter(|id| Some(*id) != internal.as_deref())
                .map(str::to_owned)
                .collect(),
            parts,
        })
    }

    pub fn verify(&self, raw: &[u8]) -> Result<(), &'static str> {
        let mut saved = parse(raw)
            .and_then(|message| Self::read(&message))
            .map_err(|_| "the saved MIME could not be verified")?;
        if self.in_reply_to != saved.in_reply_to || self.references != saved.references {
            return Err("Bridge changed the reply headers");
        }
        // A create has no From and Bridge supplies the account address.
        if self.sender.is_empty() {
            saved.sender.clear();
        }
        if &saved != self {
            return Err("Bridge changed the draft content, addresses or attachments");
        }
        Ok(())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::fs::{self, Permissions};
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::sync::Arc;

    use rustix::fs::{CWD, Mode, mkfifoat};
    use tempfile::{Builder, TempDir};
    use tokio::sync::Mutex;

    use super::*;

    fn staging() -> (TempDir, Uploads) {
        let dir = Builder::new()
            .permissions(Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let uploads = Uploads {
            directory: Some(open_directory(dir.path()).unwrap()),
            recent: VecDeque::new(),
        };
        (dir, uploads)
    }

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|name| name.to_string()).collect()
    }

    #[test]
    fn only_a_single_plain_filename_can_be_resolved() {
        for name in [
            "",
            ".",
            "..",
            ".env",
            " x",
            "x ",
            "/tmp/file",
            "../file",
            "dir/file",
            "C:\\file",
            "file\0",
            "file\r\nBcc: other",
            "x\".bin",
            "x\u{202e}txt",
            &"a".repeat(MAX_NAME + 1),
        ] {
            assert!(!valid_name(name), "{name:?}");
        }
        assert!(valid_name("Report (1)_2026-01.html"));
        assert!(valid_name(&"a".repeat(MAX_NAME)));
    }

    #[test]
    fn directory_is_private_and_pinned_and_files_cannot_follow_links_or_block() {
        let (root, _) = staging();
        let (dir, uploads) = staging();
        let original = dir.path();
        let outside = root.path().join("outside");
        fs::write(&outside, "sentinel-private-data").unwrap();
        symlink(&outside, original.join("link")).unwrap();
        fs::hard_link(&outside, original.join("hard")).unwrap();
        fs::create_dir(original.join("subdir")).unwrap();
        File::create(original.join("empty")).unwrap();
        mkfifoat(CWD, original.join("fifo"), Mode::RUSR).unwrap();
        for name in ["link", "hard", "subdir", "empty", "fifo", "absent"] {
            assert!(uploads.load(names(&[name])).is_err());
        }
        assert!(open_directory(Path::new(".")).is_err());
        let renamed = root.path().join("renamed");
        fs::rename(original, &renamed).unwrap();
        symlink(root.path(), original).unwrap();
        assert!(open_directory(original).is_err());
        assert!(open_directory(&original.join("")).is_err());
        assert!(uploads.load(names(&["outside"])).is_err());
        fs::set_permissions(&renamed, Permissions::from_mode(0o755)).unwrap();
        assert!(open_directory(&renamed).is_err());
    }

    #[test]
    fn counts_total_bytes_and_duplicate_names_and_bytes_are_bounded() {
        let (dir, uploads) = staging();
        for i in 0..=MAX_FILES {
            fs::write(dir.path().join(i.to_string()), [i as u8]).unwrap();
        }
        let mut batch: Vec<_> = (0..MAX_FILES).map(|i| i.to_string()).collect();
        assert_eq!(uploads.load(batch.clone()).unwrap().len(), MAX_FILES);
        batch.push(MAX_FILES.to_string());
        assert!(uploads.load(batch).is_err());
        fs::write(dir.path().join("copy"), [0]).unwrap();
        assert!(uploads.load(names(&["0", "copy"])).is_err());
        assert!(uploads.load(names(&["0", "0"])).is_err());

        let large = File::create(dir.path().join("large")).unwrap();
        large.set_len(MAX_BYTES as u64 - 1).unwrap();
        let files = uploads.load(names(&["1", "large"])).unwrap();
        assert_eq!(files[1].data.len(), MAX_BYTES - 1);
        large.set_len(MAX_BYTES as u64).unwrap();
        assert!(uploads.load(names(&["1", "large"])).is_err());
        let uploads = Arc::new(Mutex::new(uploads)).try_lock_owned().unwrap();
        let mut files = Files { uploads, files };
        let mut raw = b"Subject: Notes\r\n\r\n".to_vec();
        raw.resize(MAX_WIRE_BYTES as usize, b'a');
        assert!(matches!(
            files.attach(&raw),
            Err(InvalidInput("The encoded draft would exceed 25 MB"))
        ));
        let (wire, expected) = files
            .attach(b"Subject: Notes\r\nContent-Type: text/plain\r\n\r\nHello")
            .unwrap();
        assert!(wire.len() <= MAX_WIRE_BYTES as usize);
        expected.verify(&wire).unwrap();
    }

    #[test]
    fn verification_catches_missing_and_altered_parts_even_with_same_name_and_size() {
        let (dir, uploads) = staging();
        fs::write(dir.path().join("report.bin"), b"ABC").unwrap();
        let files = uploads.load(names(&["report.bin"])).unwrap();
        let uploads = Arc::new(Mutex::new(uploads)).try_lock_owned().unwrap();
        let mut files = Files { uploads, files };
        let original = "To: Alex <a@example.test>\r\nBcc: <b@example.test>\r\nSubject: Note\r\nContent-Type: text/html\r\n\r\n<b>Hi</b>";
        let (wire, expected) = files.attach(original.as_bytes()).unwrap();
        let wire = String::from_utf8(wire).unwrap();
        expected.verify(wire.as_bytes()).unwrap();
        assert!(expected.verify(original.as_bytes()).is_err());
        for (old, new) in [
            ("QUJD", "QUJE"),
            ("report.bin", "other.bin"),
            ("Alex", "Jo"),
            ("Hi", "No"),
            ("<b@example.test>", "<c@example.test>"),
            ("Note", "Test"),
        ] {
            assert!(expected.verify(wire.replace(old, new).as_bytes()).is_err());
        }
        let again = files.uploads.load(names(&["report.bin"])).unwrap();
        files.files = again;
        assert!(matches!(
            files.attach(wire.as_bytes()),
            Err(InvalidInput(
                "An attachment has a duplicate name or content"
            ))
        ));
    }

    #[test]
    fn malformed_incomplete_and_ambiguous_mime_is_not_rewritten() {
        for raw in [
            "Subject: broken",
            "Subject: a\r\nSubject: b\r\n\r\nX",
            "To: a@example.test\r\nTo: b@example.test\r\n\r\nX",
            "Content-Type: text/plain\r\n\r\n\0",
            "Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nX",
            "Content-Transfer-Encoding: unknown\r\n\r\nX",
            "Content-Transfer-Encoding: base64\r\n\r\n###",
        ] {
            assert!(
                parse(raw.as_bytes())
                    .and_then(|message| Snapshot::read(&message))
                    .is_err(),
                "{raw:?}"
            );
        }
    }

    #[test]
    fn wrapped_draft_must_fit_the_readback_part_limit_before_recording_an_upload() {
        let (dir, uploads) = staging();
        fs::write(dir.path().join("new.bin"), [42]).unwrap();
        let mut files = Files {
            files: uploads.load(names(&["new.bin"])).unwrap(),
            uploads: Arc::new(Mutex::new(uploads)).try_lock_owned().unwrap(),
        };
        let draft = |leaves| {
            let body = "--b\r\nContent-Type: text/plain\r\n\r\nText\r\n".repeat(leaves);
            format!("Content-Type: multipart/mixed; boundary=b\r\n\r\n{body}--b--\r\n")
        };
        // The original root, the wrapper and the new file occupy three slots.
        assert!(parse(draft(126).as_bytes()).is_ok());
        assert!(files.attach(draft(126).as_bytes()).is_err());
        assert!(files.uploads.recent.is_empty());
        files.files = files.uploads.load(names(&["new.bin"])).unwrap();
        let (wire, expected) = files.attach(draft(125).as_bytes()).unwrap();
        assert_eq!(parse(&wire).unwrap().parts().len(), 128);
        expected.verify(&wire).unwrap();
    }

    #[test]
    fn body_verification_checks_decoded_text_but_files_require_exact_bytes() {
        let draft = |charset: &str, body: &str, disposition: &str| {
            format!(
                "Content-Type: text/plain; charset={charset}\r\nContent-Transfer-Encoding: quoted-printable\r\n{disposition}\r\n{body}"
            )
        };
        let utf8 = draft("utf-8", "Caf=C3=A9", "");
        let expected = Snapshot::read(&parse(utf8.as_bytes()).unwrap()).unwrap();
        assert!(
            expected
                .verify(draft("windows-1252", "Caf=C3=A9", "").as_bytes())
                .is_err()
        );
        expected
            .verify(draft("windows-1252", "Caf=E9", "").as_bytes())
            .unwrap();
        assert!(
            expected
                .verify(draft("utf-8", "Caf=E9", "").as_bytes())
                .is_err()
        );
        assert!(
            expected
                .verify(draft("unknown-encoding", "Caf=C3=A9", "").as_bytes())
                .is_err()
        );
        for disposition in ["attachment", "inline"] {
            let header = format!("Content-Disposition: {disposition}; filename=note.txt\r\n");
            let file = draft("utf-8", "Caf=C3=A9", &header);
            let expected = Snapshot::read(&parse(file.as_bytes()).unwrap()).unwrap();
            assert!(
                expected
                    .verify(draft("windows-1252", "Caf=E9", &header).as_bytes())
                    .is_err()
            );
        }
    }

    #[test]
    fn total_attachment_limit_includes_existing_parts() {
        let (dir, uploads) = staging();
        fs::write(dir.path().join("new.bin"), [42]).unwrap();
        let uploads = Arc::new(Mutex::new(uploads));
        for count in [99, 100] {
            let mut raw = String::from(
                "Subject: Notes\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nText\r\n",
            );
            raw.push_str(&"--b\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment\r\n\r\nx\r\n".repeat(count));
            raw.push_str("--b--\r\n");
            let guard = uploads.clone().try_lock_owned().unwrap();
            let files = guard.load(names(&["new.bin"])).unwrap();
            let mut files = Files {
                uploads: guard,
                files,
            };
            assert_eq!(files.attach(raw.as_bytes()).is_ok(), count == 99);
        }
    }

    #[test]
    fn upload_history_expires_and_is_bounded() {
        let (_dir, mut uploads) = staging();
        uploads.record([0; 32]).unwrap();
        assert!(uploads.record([0; 32]).is_err());
        uploads.recent[0].0 -= RETRY_WINDOW;
        uploads.record([0; 32]).unwrap();
        for i in 1..=16 {
            uploads.record([i; 32]).unwrap();
        }
        assert_eq!(uploads.recent.len(), 16);
        uploads.record([0; 32]).unwrap();
    }
}
