//! Removes hidden values from text before the model reads it: the value itself and the forms a
//! tool is likely to print it in (base64 at any alignment, hex, URL-encoded, JSON-escaped).
//! A program that transforms a secret some other way is not caught here; that is what binding a
//! grant to an exact command is for.

use base64::Engine;

/// Shorter values are left alone: replacing them would shred ordinary output.
pub const MIN_LEN: usize = 6;

pub struct Redactor {
    /// (needle, replacement), longest needle first.
    needles: Vec<(String, String)>,
}

impl Redactor {
    pub fn new<'a>(hidden: impl IntoIterator<Item = (&'a str, &'a str)>) -> Redactor {
        let mut needles: Vec<(String, String)> = Vec::new();
        for (name, value) in hidden {
            if value.len() < MIN_LEN {
                continue;
            }
            let mark = format!("[bf://{name}]");
            for v in variants(value) {
                if v.len() >= MIN_LEN && !needles.iter().any(|(n, _)| *n == v) {
                    needles.push((v, mark.clone()));
                }
            }
        }
        needles.sort_by_key(|n| std::cmp::Reverse(n.0.len()));
        Redactor { needles }
    }

    pub fn clean(&self, text: &str) -> String {
        let mut out = text.to_string();
        for (needle, mark) in &self.needles {
            if out.contains(needle.as_str()) {
                out = out.replace(needle.as_str(), mark);
            }
        }
        out
    }

    pub fn leaks(&self, text: &str) -> bool {
        self.needles.iter().any(|(n, _)| text.contains(n.as_str()))
    }
}

fn variants(value: &str) -> Vec<String> {
    let b = value.as_bytes();
    let mut v = vec![value.to_string()];
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    v.push(hex.to_uppercase());
    v.push(hex);
    v.push(
        b.iter()
            .map(|&c| {
                if c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.' | b'_' | b'~') {
                    (c as char).to_string()
                } else {
                    format!("%{c:02X}")
                }
            })
            .collect(),
    );
    if let Ok(j) = serde_json::to_string(value) {
        v.push(j[1..j.len() - 1].to_string());
    }
    // The value inside a longer base64 string (for example `user:token`) starts at one of three
    // alignments. For each, keep only the characters that depend on the value alone.
    for engine in [
        &base64::engine::general_purpose::STANDARD_NO_PAD,
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
    ] {
        for offset in 0..3usize {
            let mut padded = vec![0u8; offset];
            padded.extend_from_slice(b);
            let enc = engine.encode(&padded);
            let skip = (offset * 8).div_ceil(6);
            let keep = ((offset + b.len()) * 8) / 6;
            if keep > skip {
                v.push(enc[skip..keep].to_string());
            }
        }
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;

    const SECRET: &str = "pat-eu1-9f8e7d6c-5b4a";

    fn r() -> Redactor {
        Redactor::new([("hubspot/key", SECRET), ("x/short", "abc")])
    }

    #[test]
    fn raw_and_encoded_forms_are_removed() {
        let std = base64::engine::general_purpose::STANDARD;
        let hex: String = SECRET.bytes().map(|x| format!("{x:02x}")).collect();
        for text in [
            format!("token={SECRET};"),
            format!("b64 {}", std.encode(SECRET)),
            format!("basic {}", std.encode(format!("user:{SECRET}"))),
            format!("basic {}", std.encode(format!("ab:{SECRET}:tail"))),
            format!("basic {}", std.encode(format!("abc:{SECRET}x"))),
            format!("hex {hex}"),
            format!("HEX {}", hex.to_uppercase()),
        ] {
            let cleaned = r().clean(&text);
            assert!(!r().leaks(&cleaned), "still leaks: {cleaned}");
            assert!(
                cleaned.contains("[bf://hubspot/key]"),
                "no mark in: {cleaned}"
            );
            assert!(!cleaned.contains(SECRET));
        }
    }

    #[test]
    fn url_and_json_forms() {
        let red = Redactor::new([("a/b", "p@ss w\"rd/1")]);
        assert!(!red.clean("q=p%40ss%20w%22rd%2F1").contains("p%40ss"));
        assert!(!red.clean(r#"{"p":"p@ss w\"rd/1"}"#).contains("w\\\"rd"));
    }

    #[test]
    fn short_values_and_clean_text_are_untouched() {
        assert_eq!(
            r().clean("abc is fine, nothing here"),
            "abc is fine, nothing here"
        );
    }
}
