//! Renders a draft body as HTML. The only markup is `[text](target)`; everything
//! else stays text, so a caller cannot inject HTML or hide an unsupported target.

const HTTPS: &str = "https://";
const MAILTO: &str = "mailto:";

/// Converts body text to HTML, linking `[text](target)` and bare HTTPS URLs.
pub fn to_html(body: &str) -> String {
    let mut html = String::from("<div>");
    let mut rest = body;
    while let Some(next) = rest.chars().next() {
        if let Some((text, target, after)) = named_link(rest) {
            push_link(&mut html, text, target);
            rest = after;
        } else if let Some((target, after)) = bare_url(rest) {
            push_link(&mut html, target, target);
            rest = after;
        } else {
            let (character, after) = rest.split_at(next.len_utf8());
            push_text(&mut html, character);
            rest = after;
        }
    }
    html.push_str("</div>");
    html
}

/// Splits a leading `[text](target)` with a supported target from what follows.
fn named_link(input: &str) -> Option<(&str, &str, &str)> {
    let input = input.strip_prefix('[')?;
    let (text, after) = input.split_at(input.find(['[', ']', '\n'])?);
    let after = after.strip_prefix("](")?;
    let (target, after) = after.split_at(target_end(after));
    let after = after.strip_prefix(')')?;
    (!text.trim().is_empty() && is_supported(target)).then_some((text, target, after))
}

/// Splits a leading URL from what follows, leaving the sentence its punctuation.
fn bare_url(input: &str) -> Option<(&str, &str)> {
    if !input.starts_with(HTTPS) {
        return None;
    }
    let target =
        input[..target_end(input)].trim_end_matches(['.', ',', ';', ':', '!', '?', '\'', '*', '_']);
    is_supported(target).then(|| (target, &input[target.len()..]))
}

/// Finds where a target ends: at a character no URL holds, or at a closing
/// parenthesis without an opening one.
fn target_end(input: &str) -> usize {
    let mut depth = 0_usize;
    input
        .find(|character: char| match character {
            '(' => {
                depth += 1;
                false
            }
            ')' if depth == 0 => true,
            ')' => {
                depth -= 1;
                false
            }
            '<' | '>' | '"' | '[' | ']' => true,
            _ => !character.is_ascii_graphic(),
        })
        .unwrap_or(input.len())
}

/// Accepts HTTPS URLs and `mailto:` with a single address. User information in a
/// URL can pass for its host, and `mailto:` parameters can add hidden recipients.
fn is_supported(target: &str) -> bool {
    if let Some(address) = target.strip_prefix(MAILTO) {
        return crate::draft::is_address(address);
    }
    target.strip_prefix(HTTPS).is_some_and(|url| {
        let host = url.split(['/', '?', '#', '\\']).next().unwrap_or_default();
        !host.is_empty() && !host.contains('@')
    })
}

fn push_link(html: &mut String, text: &str, target: &str) {
    html.push_str("<a href=\"");
    push_text(html, target);
    html.push_str("\">");
    push_text(html, text);
    html.push_str("</a>");
}

fn push_text(html: &mut String, text: &str) {
    for character in text.chars() {
        match character {
            '&' => html.push_str("&amp;"),
            '<' => html.push_str("&lt;"),
            '>' => html.push_str("&gt;"),
            '"' => html.push_str("&quot;"),
            '\n' => html.push_str("<br>"),
            '\t' => html.push_str("&nbsp;&nbsp;&nbsp; "),
            // HTML collapses a space that starts a line or follows another one.
            ' ' if html.ends_with(' ') || html.ends_with("<br>") || html.ends_with("<div>") => {
                html.push_str("&nbsp;");
            }
            _ => html.push(character),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rendered(body: &str) -> String {
        let html = to_html(body);
        let inner = html.strip_prefix("<div>").unwrap();
        inner.strip_suffix("</div>").unwrap().to_owned()
    }

    #[test]
    fn links_named_and_bare_targets() {
        for (body, html) in [
            (
                "See [the fix](https://example.test/a?b=1&c=2).",
                "See <a href=\"https://example.test/a?b=1&amp;c=2\">the fix</a>.",
            ),
            (
                "[Ann & Bo](mailto:ann@example.test)",
                "<a href=\"mailto:ann@example.test\">Ann &amp; Bo</a>",
            ),
            (
                "[wiki](https://example.test/A_(b)) end",
                "<a href=\"https://example.test/A_(b)\">wiki</a> end",
            ),
            (
                "(see https://example.test/a).",
                "(see <a href=\"https://example.test/a\">https://example.test/a</a>).",
            ),
            (
                "[1] [two](https://example.test)",
                "[1] <a href=\"https://example.test\">two</a>",
            ),
        ] {
            assert_eq!(rendered(body), html, "{body:?}");
        }
    }

    #[test]
    fn unsupported_targets_stay_visible_text() {
        for body in [
            "[x](javascript:alert(1))",
            "[x](http://example.test)",
            "[x](data:text/html,x)",
            "[x](HTTPS://example.test)",
            "[x](https://)",
            "[x](https:///path)",
            "[x](mailto:a@example.test?bcc=b@example.test)",
            "[x](mailto:)",
            "[](mailto:a@example.test)",
            "[x] (mailto:a@example.test)",
            "[x](mailto:a@example.test",
            "[a\u{301}",
        ] {
            assert_eq!(rendered(body), body);
        }
        // The host here is evil.test, not the bank before the @.
        assert!(!rendered("[x](https://bank.test@evil.test/)").contains("href"));
    }

    #[test]
    fn body_cannot_inject_html() {
        assert_eq!(
            rendered("<img src=x onerror=\"y\"> &amp;"),
            "&lt;img src=x onerror=&quot;y&quot;&gt; &amp;amp;"
        );
        let link = rendered("[<b>](https://example.test/\"onclick=\"y)");
        assert!(
            !link.contains("<b>") && !link.contains("\"onclick"),
            "{link}"
        );
    }

    #[test]
    fn line_breaks_and_indentation_survive() {
        assert_eq!(
            rendered("a\n\n  b  c\td"),
            "a<br><br>&nbsp; b &nbsp;c&nbsp;&nbsp;&nbsp; d"
        );
    }
}
