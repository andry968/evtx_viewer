//! Cleaning log-derived text before an agent sees it.
//!
//! Event logs are attacker-influenced: a message can carry ANSI escapes that
//! repaint a terminal, or zero-width characters that hide text. Nothing here
//! changes what the viewer stores or shows in the browser — it only removes
//! characters that have no business being replayed into another program.

/// True when a character carries no visible meaning of its own and must go.
fn is_hidden(c: char) -> bool {
    match c {
        '\n' | '\t' => false,
        // C0 and DEL, C1.
        c if (c as u32) < 0x20 => true,
        '\u{7f}'..='\u{9f}' => true,
        // Zero-width, bidi overrides, isolate controls, BOM, soft hyphen.
        '\u{200b}'..='\u{200f}' => true,
        '\u{202a}'..='\u{202e}' => true,
        '\u{2066}'..='\u{2069}' => true,
        '\u{00ad}' | '\u{feff}' => true,
        _ => false,
    }
}

/// Removes control characters, ANSI escape sequences and invisible format
/// characters, keeping newlines and tabs. Text with nothing to clean is
/// returned unchanged (no copy).
pub fn clean(input: &str) -> String {
    if !input.chars().any(is_hidden) && !input.contains('\u{1b}') {
        return input.to_string();
    }

    let chars: Vec<char> = input.chars().collect();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '\u{1b}' {
            // ESC [ … final-byte (CSI) and ESC ] … BEL/ST (OSC) are consumed
            // whole, so their payload cannot leak into the output either.
            let next = chars.get(i + 1).copied();
            match next {
                Some('[') => {
                    let mut j = i + 2;
                    while j < chars.len() && !('\u{40}'..='\u{7e}').contains(&chars[j]) {
                        j += 1;
                    }
                    i = (j + 1).min(chars.len());
                    continue;
                }
                Some(']') => {
                    let mut j = i + 2;
                    while j < chars.len() && chars[j] != '\u{7}' {
                        j += 1;
                    }
                    i = (j + 1).min(chars.len());
                    continue;
                }
                _ => {
                    i += 1;
                    continue;
                }
            }
        }
        if !is_hidden(c) {
            out.push(c);
        }
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ansi_sequences_are_removed_with_their_payload() {
        assert_eq!(clean("\u{1b}[31mred\u{1b}[0m"), "red");
        assert_eq!(clean("a\u{1b}]0;title\u{7}b"), "ab");
        assert_eq!(clean("plain"), "plain");
    }

    #[test]
    fn control_and_zero_width_characters_go_but_layout_stays() {
        assert_eq!(clean("a\u{0}b\u{7}c"), "abc");
        assert_eq!(clean("a\u{200b}b\u{feff}c"), "abc");
        assert_eq!(clean("line1\nline2\ttab"), "line1\nline2\ttab");
    }

    #[test]
    fn normal_unicode_is_untouched() {
        assert_eq!(clean("日本語 café 🔒"), "日本語 café 🔒");
        assert_eq!(clean(""), "");
    }

    #[test]
    fn bidi_overrides_are_removed() {
        assert_eq!(clean("admin\u{202e}txt.exe"), "admintxt.exe");
        assert_eq!(clean("a\u{2066}b\u{2069}c"), "abc");
    }
}
