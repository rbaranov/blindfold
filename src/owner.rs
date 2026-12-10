//! The owner's side: the approval dialog, proof of presence (Touch ID or the login password),
//! a hidden input box. None of it passes through the model or the chat.
//!
//! A vault opened with a key from a file (tests) gets scripted answers from the environment
//! instead. A vault whose key is in the Keychain never does.

use crate::keys::KeySource;
use crate::lang::Lang;
use std::io::Write;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Deny,
    Once,
    Days(u32),
    /// Nobody answered: the request stays in the queue.
    NoAnswer,
}

pub trait Owner {
    /// The dialog's text is already in the owner's language; `lang` words its buttons.
    fn decide(&self, lang: Lang, text: &str) -> Decision;
    /// `reason` completes the system phrase «blindfold is trying to …».
    fn presence(&self, reason: &str) -> bool;
    /// The owner types a value. `hidden` hides the typing: a secret is not shown even to the one
    /// who types it, a value that is not secret (an address, a name) is, so a typo can be seen.
    fn ask_value(&self, lang: Lang, prompt: &str, hidden: bool) -> Option<String>;
    /// Shows the owner a value that must reach nobody else, and waits until he says he has it.
    /// True only when he did. The value goes neither through a command line nor through the
    /// environment of any process: other programs of the same user can read both.
    fn show_secret(&self, lang: Lang, text: &str, secret: &str) -> bool;
    /// Seconds since the last key press or mouse move.
    fn idle_secs(&self) -> u64;
    fn notify(&self, text: &str);
    /// True only for the scripted stand-in used by tests.
    fn scripted(&self) -> bool {
        false
    }
}

pub fn for_source(source: &KeySource) -> Box<dyn Owner> {
    if source.is_test() {
        Box::new(Scripted)
    } else {
        Box::new(crate::platform::SystemOwner)
    }
}

/// How long the owner may be away from the keyboard before a request goes straight to the queue
/// instead of opening a dialog on an unattended screen.
pub const AWAY_AFTER_SECS: u64 = 300;

/// Answers for tests: `BLINDFOLD_TEST_DECISION` (deny, once, days), `BLINDFOLD_TEST_PRESENCE`
/// (yes), `BLINDFOLD_TEST_INPUT`, `BLINDFOLD_TEST_IDLE` (seconds).
pub struct Scripted;

impl Owner for Scripted {
    fn decide(&self, _lang: Lang, _text: &str) -> Decision {
        match std::env::var("BLINDFOLD_TEST_DECISION").as_deref() {
            Ok("deny") => Decision::Deny,
            Ok("once") => Decision::Once,
            Ok("days") => Decision::Days(30),
            _ => Decision::NoAnswer,
        }
    }
    fn presence(&self, _reason: &str) -> bool {
        std::env::var("BLINDFOLD_TEST_PRESENCE").as_deref() == Ok("yes")
    }
    fn ask_value(&self, _lang: Lang, _prompt: &str, _hidden: bool) -> Option<String> {
        std::env::var("BLINDFOLD_TEST_INPUT")
            .ok()
            .filter(|v| !v.is_empty())
    }
    fn show_secret(&self, _lang: Lang, _text: &str, secret: &str) -> bool {
        // A test names the file that plays the part of the owner's eyes.
        std::env::var_os("BLINDFOLD_TEST_SHOWN").is_some_and(|p| {
            crate::keys::write_private(std::path::Path::new(&p), secret.as_bytes()).is_ok()
        })
    }

    fn idle_secs(&self) -> u64 {
        std::env::var("BLINDFOLD_TEST_IDLE")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(0)
    }
    fn notify(&self, _text: &str) {}
    fn scripted(&self) -> bool {
        true
    }
}

/// Reads a value from the terminal without echo; refuses when there is no terminal.
pub fn read_hidden_from_tty(prompt: &str) -> Option<String> {
    let _ = std::io::stderr().flush();
    rpassword::prompt_password(prompt)
        .ok()
        .filter(|v| !v.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The scripted answers must be unreachable for a vault whose key is in the Keychain,
    /// whatever the environment says.

    #[test]
    fn scripted_answers_only_with_a_file_key() {
        assert!(!for_source(&KeySource::System).scripted());
        assert!(for_source(&KeySource::File("/tmp/k".into())).scripted());
    }
}
