//! The language of what the owner reads: the window, the menu bar icon, the dialogs.
//!
//! English is written in the code. Every other language is one file in `locales/` that maps the
//! English text to its own. A text that has no translation is shown in English.
//!
//! A file has three parts: `@name`, the language's name in itself; `texts`, what the code shows
//! through [`Lang::t`]; `messages`, what the code below puts together in English (refusals,
//! failed checks, log phrases) and the owner's side passes through [`Lang::message`].
//!
//! Only the owner's side is translated. What a session receives (tool answers, refusals, the
//! instructions) and what the commands print stays English, whatever the setting.

use serde_json::Value;
use std::collections::HashMap;
use std::path::Path;
use std::sync::OnceLock;

/// A language is its code and its file. Adding one is one line here and one file.
const FILES: [(&str, &str); 1] = [("ru", include_str!("../locales/ru.json"))];

/// A message with fewer fixed letters than this is never matched as a pattern: `{a}: {b}` would
/// fit almost anything.
const PATTERN_MIN: usize = 8;

struct Pattern {
    /// The fixed pieces around the placeholders: one more than there are placeholders.
    fixed: Vec<String>,
    names: Vec<String>,
    to: String,
}

#[derive(serde::Deserialize)]
struct File {
    #[serde(rename = "@name")]
    name: String,
    texts: HashMap<String, String>,
    messages: HashMap<String, String>,
}

struct Table {
    code: &'static str,
    file: File,
    /// The messages with placeholders, the most specific first.
    patterns: Vec<Pattern>,
}

/// Splits `a {x} b {y}` into the fixed pieces and the placeholder names.
fn pieces(text: &str) -> (Vec<String>, Vec<String>) {
    let (mut fixed, mut names) = (vec![String::new()], Vec::new());
    let mut rest = text;
    while let Some(open) = rest.find('{') {
        let Some(len) = rest[open..].find('}') else {
            break;
        };
        let name = &rest[open + 1..open + len];
        if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            // Not a placeholder: braces that are part of the text.
            fixed.last_mut().unwrap().push_str(&rest[..open + 1]);
            rest = &rest[open + 1..];
            continue;
        }
        fixed.last_mut().unwrap().push_str(&rest[..open]);
        names.push(name.to_string());
        fixed.push(String::new());
        rest = &rest[open + len + 1..];
    }
    fixed.last_mut().unwrap().push_str(rest);
    (fixed, names)
}

fn fill(text: &str, args: &[(&str, &str)]) -> String {
    let (fixed, names) = pieces(text);
    let mut out = fixed[0].clone();
    for (name, after) in names.iter().zip(&fixed[1..]) {
        match args.iter().find(|(k, _)| k == name) {
            Some((_, v)) => out.push_str(v),
            None => out.push_str(&format!("{{{name}}}")),
        }
        out.push_str(after);
    }
    out
}

impl Pattern {
    /// The values the placeholders took in `message`, if the message has this shape.
    fn values<'a>(&self, message: &'a str) -> Option<Vec<&'a str>> {
        let last = self.fixed.len() - 1;
        if !message.starts_with(self.fixed[0].as_str()) {
            return None;
        }
        let mut at = self.fixed[0].len();
        let mut values = Vec::new();
        for (i, piece) in self.fixed.iter().enumerate().skip(1) {
            if i == last {
                if message.len() < at + piece.len() || !message.ends_with(piece.as_str()) {
                    return None;
                }
                values.push(&message[at..message.len() - piece.len()]);
            } else {
                let found = message[at..].find(piece.as_str())?;
                values.push(&message[at..at + found]);
                at += found + piece.len();
            }
        }
        Some(values)
    }
}

fn tables() -> &'static [Table] {
    static TABLES: OnceLock<Vec<Table>> = OnceLock::new();
    TABLES.get_or_init(|| {
        FILES
            .iter()
            .map(|(code, file)| {
                let file: File = serde_json::from_str(file).expect("a locale file parses");
                let mut patterns: Vec<Pattern> = file
                    .messages
                    .iter()
                    .filter_map(|(from, to)| {
                        let (fixed, names) = pieces(from);
                        let letters: usize = fixed.iter().map(|f| f.chars().count()).sum();
                        (!names.is_empty() && letters >= PATTERN_MIN).then(|| Pattern {
                            fixed,
                            names,
                            to: to.clone(),
                        })
                    })
                    .collect();
                let weight = |p: &Pattern| p.fixed.iter().map(String::len).sum::<usize>();
                patterns.sort_by(|a, b| weight(b).cmp(&weight(a)).then(a.to.cmp(&b.to)));
                Table {
                    code,
                    file,
                    patterns,
                }
            })
            .collect()
    })
}

/// A language of the interface. `Lang::EN` is the text as written in the code.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Lang(usize);

impl Lang {
    pub const EN: Lang = Lang(0);

    fn table(self) -> Option<&'static Table> {
        self.0.checked_sub(1).and_then(|i| tables().get(i))
    }

    pub fn all() -> Vec<Lang> {
        (0..=FILES.len()).map(Lang).collect()
    }

    pub fn from_code(code: &str) -> Option<Lang> {
        if code == "en" {
            return Some(Lang::EN);
        }
        FILES
            .iter()
            .position(|(c, _)| *c == code)
            .map(|i| Lang(i + 1))
    }

    pub fn code(self) -> &'static str {
        self.table().map_or("en", |t| t.code)
    }

    /// The language's name in the language itself.
    pub fn name(self) -> &'static str {
        self.table().map_or("English", |t| t.file.name.as_str())
    }

    /// The text in this language, with `{name}` placeholders filled in.
    pub fn t(self, text: &str, args: &[(&str, &str)]) -> String {
        let to = self
            .table()
            .and_then(|t| t.file.texts.get(text))
            .map_or(text, String::as_str);
        fill(to, args)
    }

    /// A message that was put together in English somewhere below (a refusal, a failed check),
    /// in this language. The message is matched against the texts the file knows; what the
    /// placeholders took is carried over, and a message inside a message is translated too.
    /// A message the file does not know stays as it is.
    pub fn message(self, message: &str) -> String {
        self.message_at(message, 0)
    }

    /// A phrase Blindfold itself wrote into the log, in this language. Only a whole phrase the
    /// file knows is changed: a log field can carry text a session chose (a command's
    /// arguments, a host), and that is shown as it was written.
    pub fn phrase(self, phrase: &str) -> String {
        self.table()
            .and_then(|t| t.file.messages.get(phrase))
            .map_or(phrase, String::as_str)
            .to_string()
    }

    fn message_at(self, message: &str, depth: u8) -> String {
        let Some(table) = self.table() else {
            return message.to_string();
        };
        if let Some(to) = table.file.messages.get(message) {
            return to.clone();
        }
        if depth >= 3 {
            return message.to_string();
        }
        for p in &table.patterns {
            if let Some(values) = p.values(message) {
                let values: Vec<String> = values
                    .iter()
                    .map(|v| self.message_at(v, depth + 1))
                    .collect();
                let args: Vec<(&str, &str)> = p
                    .names
                    .iter()
                    .map(String::as_str)
                    .zip(values.iter().map(String::as_str))
                    .collect();
                return fill(&p.to, &args);
            }
        }
        message.to_string()
    }

    /// Every text of this language, for the page.
    pub fn texts(self) -> Value {
        match self.table() {
            Some(t) => serde_json::to_value(&t.file.texts).unwrap_or_default(),
            None => Value::Object(Default::default()),
        }
    }
}

/// The first language in a list of preferences that Blindfold has; English if none.
fn first_known(preferred: impl Iterator<Item = String>) -> Lang {
    preferred
        .filter_map(|p| {
            let p = p.to_ascii_lowercase();
            Lang::from_code(p.split(['-', '_']).next().unwrap_or(""))
        })
        .next()
        .unwrap_or(Lang::EN)
}

/// The language of this Mac. The Touch ID prompt is worded by the system in this language, so
/// the reason Blindfold adds to it is in this language too, whatever the window is set to.
/// `BLINDFOLD_LANG` stands in for the system's answer.
pub fn system() -> Lang {
    static SYSTEM: OnceLock<Lang> = OnceLock::new();
    *SYSTEM.get_or_init(|| {
        if let Ok(code) = std::env::var("BLINDFOLD_LANG") {
            return first_known(std::iter::once(code));
        }
        let out = std::process::Command::new("/usr/bin/defaults")
            .args(["read", "-g", "AppleLanguages"])
            .output();
        let text = out
            .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
            .unwrap_or_default();
        // The answer is a list: ( "en-KZ", "ru-KZ" ).
        first_known(
            text.split(['(', ')', ',', '\n'])
                .map(|p| p.trim().trim_matches('"').to_string())
                .filter(|p| !p.is_empty()),
        )
    })
}

fn config(dir: &Path) -> Value {
    std::fs::read_to_string(dir.join("config.json"))
        .ok()
        .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        .unwrap_or_else(|| serde_json::json!({}))
}

/// What the owner chose in the window: a language code, or `auto` for the language of this Mac.
pub fn setting(dir: &Path) -> String {
    config(dir)["language"]
        .as_str()
        .filter(|c| Lang::from_code(c).is_some())
        .unwrap_or("auto")
        .to_string()
}

/// The language of the window, the menu and the dialogs. Read at every use: the owner can
/// change it while Blindfold runs.
pub fn owner(dir: &Path) -> Lang {
    Lang::from_code(&setting(dir)).unwrap_or_else(system)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::PathBuf;

    fn ru() -> Lang {
        Lang::from_code("ru").unwrap()
    }

    fn root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
    }

    fn files_under(dir: &Path, out: &mut Vec<PathBuf>) {
        for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            let p = e.path();
            let name = e.file_name().to_string_lossy().to_string();
            if p.is_dir() {
                if !matches!(name.as_str(), "target" | ".git" | "img") {
                    files_under(&p, out);
                }
            } else {
                out.push(p);
            }
        }
    }

    fn has_cyrillic(text: &str) -> bool {
        text.chars().any(|c| ('\u{400}'..='\u{4ff}').contains(&c))
    }

    /// The program's own sources, as one text with the escapes of string literals undone.
    fn sources() -> String {
        let mut files = Vec::new();
        files_under(&root().join("src"), &mut files);
        files
            .iter()
            .filter(|p| !p.ends_with("lang.rs"))
            .map(|p| std::fs::read_to_string(p).unwrap_or_default())
            .collect::<Vec<_>>()
            .join("\n")
            .replace("\\n", "\n")
            .replace("\\\"", "\"")
    }

    /// The string literal each call of `t(` starts with.
    fn shown_texts(code: &str) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        let mut rest = code;
        while let Some(at) = rest.find("t(") {
            let before = rest[..at].chars().next_back();
            rest = &rest[at + 2..];
            // `t(` at the end of a longer name (`act(`, `split(`) is not a call of `t`.
            if before.is_some_and(|c| c.is_alphanumeric() || c == '_') {
                continue;
            }
            let mut chars = rest.trim_start().chars();
            if chars.next() != Some('"') {
                continue;
            }
            let mut text = String::new();
            while let Some(c) = chars.next() {
                match c {
                    '"' => break,
                    '\\' => text.extend(chars.next()),
                    c => text.push(c),
                }
            }
            out.insert(text);
        }
        out
    }

    #[test]
    fn a_text_is_filled_and_translated() {
        assert_eq!(
            Lang::EN.t("Uses left: {count}", &[("count", "3")]),
            "Uses left: 3"
        );
        let text = ru().t("Uses left: {count}", &[("count", "3")]);
        assert!(text.ends_with('3') && has_cyrillic(&text), "{text}");
        // A value is put in as it is, even if it looks like a placeholder itself.
        assert_eq!(Lang::EN.t("{a} {b}", &[("a", "{b}"), ("b", "x")]), "{b} x");
        assert_eq!(
            ru().t("no such text anywhere", &[]),
            "no such text anywhere"
        );
        assert_eq!(ru().code(), "ru");
        assert!(has_cyrillic(ru().name()));
        assert_eq!(Lang::EN.name(), "English");
    }

    #[test]
    fn a_message_built_below_is_translated_with_what_it_carries() {
        let english = "there is no record bf://shop/key";
        assert_eq!(Lang::EN.message(english), english);
        let russian = ru().message(english);
        assert!(
            has_cyrillic(&russian) && russian.contains("bf://shop/key"),
            "{russian}"
        );
        // A message inside a message.
        let inner = "the mail server did not accept the mailbox name and password";
        let outer = format!(
            "{inner}. Check the address, and that this is the app password and not the mail password"
        );
        let russian = ru().message(&outer);
        assert!(
            !russian.contains("did not accept") && !russian.contains("Check"),
            "{russian}"
        );
        // A log field is changed only as a whole phrase, never by its shape.
        let chosen = "command /bin/sh -c x cannot be read: y";
        assert_ne!(ru().message(chosen), chosen);
        assert_eq!(ru().phrase(chosen), chosen);
        assert!(has_cyrillic(&ru().phrase("saved by the owner")));
        assert_eq!(
            ru().message("something nobody wrote down"),
            "something nobody wrote down"
        );
    }

    #[test]
    fn the_language_of_this_mac_is_the_first_one_blindfold_has() {
        let list = |codes: &[&str]| first_known(codes.iter().map(|c| c.to_string()));
        assert_eq!(list(&["en-KZ", "ru-KZ"]), Lang::EN);
        assert_eq!(list(&["ru-KZ", "en-KZ"]), ru());
        assert_eq!(list(&["kk-KZ", "ru_RU"]), ru());
        assert_eq!(list(&["de-DE"]), Lang::EN);
        assert_eq!(list(&[]), Lang::EN);
    }

    /// Every text the code shows through `t` has a translation, every translation is still used
    /// by the code, and both sides name the same placeholders.
    #[test]
    fn every_language_file_matches_the_code() {
        let code = sources();
        let shown = shown_texts(&code);
        assert!(
            shown.len() > 100,
            "the search for texts in the code found only {}",
            shown.len()
        );
        let names = |t: &str| pieces(t).1.into_iter().collect::<BTreeSet<_>>();
        for table in tables() {
            let (code_name, file) = (table.code, &table.file);
            assert!(!file.name.trim().is_empty());
            for text in &shown {
                assert!(
                    file.texts.contains_key(text),
                    "locales/{code_name}.json has no translation of «{text}»"
                );
            }
            for from in file.texts.keys() {
                assert!(
                    shown.contains(from),
                    "locales/{code_name}.json translates «{from}», which the code no longer shows"
                );
            }
            for from in file.messages.keys() {
                assert!(
                    code.contains(from.as_str()),
                    "locales/{code_name}.json translates the message «{from}», which the code no longer says"
                );
            }
            for (from, to) in file.texts.iter().chain(&file.messages) {
                assert_eq!(names(from), names(to), "placeholders differ in «{from}»");
                assert!(!to.trim().is_empty(), "an empty translation of «{from}»");
            }
            // A pattern with two placeholders side by side cannot tell where one value ends.
            for p in &table.patterns {
                assert!(
                    p.fixed[1..p.fixed.len() - 1].iter().all(|f| !f.is_empty()),
                    "two placeholders stand side by side in «{}»",
                    p.to
                );
            }
        }
    }

    /// The page calls its translation function `t`. A local of the same name hides it, and the
    /// view that declares one stops drawing.
    #[test]
    fn nothing_on_the_page_hides_the_translation_function() {
        let page = std::fs::read_to_string(root().join("src/ui_page.html")).unwrap();
        for hidden in [
            "const t =",
            "let t =",
            "var t =",
            " t =>",
            "(t)",
            "(t,",
            ", t)",
        ] {
            assert!(
                !page.contains(hidden),
                "the page declares its own `t`: «{hidden}»"
            );
        }
        assert!(page.contains("function t(text, args)"));
    }

    /// The buttons of the approval dialog are told apart by their text.
    #[test]
    fn the_dialog_buttons_differ_in_every_language() {
        for lang in Lang::all() {
            let labels: BTreeSet<String> = ["Deny", "Once", "For 30 days"]
                .iter()
                .map(|b| lang.t(b, &[]))
                .collect();
            assert_eq!(labels.len(), 3, "{}", lang.code());
        }
    }

    /// The repository is in English. Another language lives only in its file in `locales/`.
    #[test]
    fn no_file_but_a_language_file_holds_cyrillic() {
        let mut files = Vec::new();
        files_under(&root(), &mut files);
        let locales = root().join("locales");
        let found: Vec<String> = files
            .iter()
            .filter(|p| !p.starts_with(&locales))
            .filter(|p| std::fs::read_to_string(p).is_ok_and(|t| has_cyrillic(&t)))
            .map(|p| p.display().to_string())
            .collect();
        assert!(found.is_empty(), "Cyrillic outside locales/: {found:?}");
        assert!(has_cyrillic(FILES[0].1));
    }
}
