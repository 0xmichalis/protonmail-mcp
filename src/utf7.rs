//! IMAP modified UTF-7 for mailbox names, RFC 3501 section 5.1.3.
//!
//! Bridge sends and expects mailbox names in this encoding. Printable ASCII
//! stands for itself, `&` is written `&-`, and every other character is
//! UTF-16BE in base64 with `,` in place of `/`, between `&` and `-`.

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+,";
const SHIFT: char = '&';
const UNSHIFT: char = '-';

pub fn encode(name: &str) -> String {
    let mut encoded = String::with_capacity(name.len());
    let mut pending = Vec::new();
    for character in name.chars() {
        if matches!(character, ' '..='~') {
            encode_shifted(&mut pending, &mut encoded);
            encoded.push(character);
            if character == SHIFT {
                encoded.push(UNSHIFT);
            }
        } else {
            pending.extend_from_slice(character.encode_utf16(&mut [0; 2]));
        }
    }
    encode_shifted(&mut pending, &mut encoded);
    encoded
}

fn encode_shifted(units: &mut Vec<u16>, encoded: &mut String) {
    if units.is_empty() {
        return;
    }
    encoded.push(SHIFT);
    let mut bits = 0u32;
    let mut bit_count = 0;
    for unit in units.drain(..) {
        bits = (bits << 16) | u32::from(unit);
        bit_count += 16;
        while bit_count >= 6 {
            bit_count -= 6;
            encoded.push(sextet(bits >> bit_count));
        }
        bits &= (1 << bit_count) - 1;
    }
    if bit_count > 0 {
        encoded.push(sextet(bits << (6 - bit_count)));
    }
    encoded.push(UNSHIFT);
}

fn sextet(bits: u32) -> char {
    char::from(ALPHABET[(bits & 0x3f) as usize])
}

/// Returns `None` unless `name` is well-formed modified UTF-7.
pub fn decode(name: &str) -> Option<String> {
    let mut decoded = String::with_capacity(name.len());
    let mut rest = name;
    while let Some((direct, shifted)) = rest.split_once(SHIFT) {
        push_direct(direct, &mut decoded)?;
        let (base64, after) = shifted.split_once(UNSHIFT)?;
        if base64.is_empty() {
            decoded.push(SHIFT);
        } else {
            decode_shifted(base64, &mut decoded)?;
        }
        rest = after;
    }
    push_direct(rest, &mut decoded)?;
    Some(decoded)
}

fn push_direct(direct: &str, decoded: &mut String) -> Option<()> {
    if !direct.bytes().all(|byte| matches!(byte, b' '..=b'~')) {
        return None;
    }
    decoded.push_str(direct);
    Some(())
}

fn decode_shifted(base64: &str, decoded: &mut String) -> Option<()> {
    let mut units = Vec::with_capacity(base64.len() * 6 / 16);
    let mut bits = 0u32;
    let mut bit_count = 0;
    for byte in base64.bytes() {
        let value = ALPHABET.iter().position(|symbol| *symbol == byte)?;
        bits = (bits << 6) | value as u32;
        bit_count += 6;
        if bit_count >= 16 {
            bit_count -= 16;
            units.push((bits >> bit_count) as u16);
            bits &= (1 << bit_count) - 1;
        }
    }
    // Leftover bits are base64 padding: fewer than one sextet, all zero.
    if units.is_empty() || bit_count >= 6 || bits != 0 {
        return None;
    }
    for character in char::decode_utf16(units) {
        decoded.push(character.ok()?);
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_names_against_reference_encodings() {
        // The first pair is the RFC 3501 example; the rest were produced by
        // the gluon revision in Bridge 3.27.2 for mailboxes created there.
        for (name, wire) in [
            ("~peter/mail/台北/日本語", "~peter/mail/&U,BTFw-/&ZeVnLIqe-"),
            ("Folders/Εργασία", "Folders/&A5UDwQOzA7EDwwOvA7E-"),
            ("Folders/Post 📬", "Folders/Post &2D3c7A-"),
            ("Labels/R&D", "Labels/R&-D"),
            ("Labels/say \"hi\"", "Labels/say \"hi\""),
            ("é", "&AOk-"),
            ("éa", "&AOk-a"),
            ("éé", "&AOkA6Q-"),
            ("ééé", "&AOkA6QDp-"),
            ("&&", "&-&-"),
            ("", ""),
        ] {
            assert_eq!(encode(name), wire, "encode {name:?}");
            assert_eq!(decode(wire).as_deref(), Some(name), "decode {wire:?}");
        }
    }

    #[test]
    fn rejects_malformed_shift_sequences() {
        for wire in [
            "&",         // unterminated shift
            "a&b",       // unterminated shift
            "&AOk",      // missing unshift
            "&A-",       // too few bits for one UTF-16 unit
            "&AOkA-",    // dangling sextet after a full unit
            "&AOl-",     // nonzero padding bits
            "&AO/-",     // standard base64 `/` instead of `,`
            "&2D0-",     // lone high surrogate
            "&3Ow-",     // lone low surrogate
            "caf\u{e9}", // raw non-ASCII outside a shift
            "a\tb",      // control character outside a shift
        ] {
            assert_eq!(decode(wire), None, "decode {wire:?}");
        }
    }
}
