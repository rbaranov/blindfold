//! The owner's side: the approval dialog, proof of presence (Touch ID or the login password),
//! a hidden input box. None of it passes through the model or the chat.
//!
//! A vault opened with a key from a file (tests) gets scripted answers from the environment
//! instead. A vault whose key is in the Keychain never does.

use crate::keys::KeySource;
use crate::lang::Lang;
use std::io::Write;
use std::process::{Command, Stdio};
use std::time::Duration;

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
        Box::new(Mac)
    }
}

/// How long the owner may be away from the keyboard before a request goes straight to the queue
/// instead of opening a dialog on an unattended screen.
pub const AWAY_AFTER_SECS: u64 = 300;
const DIALOG_SECS: u32 = 90;

pub struct Mac;

fn osascript(lines: &[&str], args: &[&str]) -> Option<(bool, String)> {
    let mut c = Command::new("/usr/bin/osascript");
    for l in lines {
        c.arg("-e").arg(l);
    }
    c.arg("--")
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null());
    let out = c.output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    Some((
        out.status.success(),
        text.strip_suffix('\n').unwrap_or(&text).to_string(),
    ))
}

impl Owner for Mac {
    fn decide(&self, lang: Lang, text: &str) -> Decision {
        // The buttons come in as arguments, in any language, and the script answers with a word
        // of its own: a button's text never decides anything on this side. The first button
        // denies and is the one Return and Escape press.
        let dialog = format!(
            "set r to display dialog (item 1 of argv) with title \"Blindfold\" buttons {{item 2 of argv, item 3 of argv, item 4 of argv}} default button 1 cancel button 1 giving up after {DIALOG_SECS} with icon caution"
        );
        let (deny, once, days) = (
            lang.t("Deny", &[]),
            lang.t("Once", &[]),
            lang.t("For 30 days", &[]),
        );
        match osascript(
            &[
                "on run argv",
                &dialog,
                "if gave up of r then return \"none\"",
                "if button returned of r is (item 3 of argv) then return \"once\"",
                "if button returned of r is (item 4 of argv) then return \"days\"",
                "return \"deny\"",
                "end run",
            ],
            &[text, &deny, &once, &days],
        ) {
            Some((true, b)) if b == "once" => Decision::Once,
            Some((true, b)) if b == "days" => Decision::Days(30),
            Some((true, b)) if b == "none" => Decision::NoAnswer,
            // The cancel button ends the script with an error; any other answer denies too.
            Some(_) => Decision::Deny,
            None => Decision::NoAnswer,
        }
    }

    fn presence(&self, reason: &str) -> bool {
        touch_id(reason)
    }

    fn ask_value(&self, lang: Lang, prompt: &str, hidden: bool) -> Option<String> {
        let dialog = if hidden {
            "set r to display dialog (item 1 of argv) with title \"Blindfold\" default answer \"\" with hidden answer buttons {item 2 of argv, item 3 of argv} default button 2 cancel button 1 giving up after 300"
        } else {
            "set r to display dialog (item 1 of argv) with title \"Blindfold\" default answer \"\" buttons {item 2 of argv, item 3 of argv} default button 2 cancel button 1 giving up after 300"
        };
        match osascript(
            &[
                "on run argv",
                dialog,
                "if gave up of r then error number -128",
                "return text returned of r",
                "end run",
            ],
            &[prompt, &lang.t("Cancel", &[]), &lang.t("Save", &[])],
        ) {
            Some((true, v)) if !v.is_empty() => Some(v),
            _ => None,
        }
    }

    fn show_secret(&self, lang: Lang, text: &str, secret: &str) -> bool {
        show_dialog(lang, text, secret, 900) == "seen"
    }
    fn idle_secs(&self) -> u64 {
        let out = Command::new("/usr/sbin/ioreg")
            .args(["-c", "IOHIDSystem", "-d", "4"])
            .output();
        let Ok(out) = out else { return 0 };
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .find(|l| l.contains("\"HIDIdleTime\""))
            .and_then(|l| l.rsplit('=').next())
            .and_then(|n| n.trim().parse::<u64>().ok())
            .map(|ns| ns / 1_000_000_000)
            .unwrap_or(0)
    }

    fn notify(&self, text: &str) {
        let _ = osascript(
            &[
                "on run argv",
                "display notification (item 1 of argv) with title \"Blindfold\"",
                "end run",
            ],
            &[text],
        );
    }
}

/// Shows a value in a dialog with a field it can be copied from. Answers `seen` when the owner
/// pressed the button, `left` when nobody did in `give_up` seconds, `failed` when the dialog
/// could not be shown.
///
/// The whole script goes to `osascript` on its standard input. Arguments and environment are
/// visible in the process list to every program of the same user; standard input is not.
fn show_dialog(lang: Lang, text: &str, secret: &str, give_up: u32) -> &'static str {
    let quoted = |t: &str| {
        format!(
            "\"{}\"",
            t.replace('\\', "\\\\")
                .replace('"', "\\\"")
                .replace('\n', "\\n")
        )
    };
    let script = format!(
        "set r to display dialog {} default answer {} with title \"Blindfold\" buttons {{{}}} default button 1 with icon note giving up after {give_up}\nif gave up of r then return \"left\"\nreturn \"seen\"\n",
        quoted(text),
        quoted(secret),
        quoted(&lang.t("I have saved it", &[])),
    );
    let child = Command::new("/usr/bin/osascript")
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn();
    let Ok(mut child) = child else {
        return "failed";
    };
    let fed = child
        .stdin
        .take()
        .is_some_and(|mut stdin| stdin.write_all(script.as_bytes()).is_ok());
    let out = child.wait_with_output();
    match out {
        Ok(o) if fed && o.status.success() => match String::from_utf8_lossy(&o.stdout).trim() {
            "seen" => "seen",
            "left" => "left",
            _ => "failed",
        },
        _ => "failed",
    }
}

/// Touch ID, with the login password as the system's own fallback.
fn touch_id(reason: &str) -> bool {
    use block2::RcBlock;
    use objc2::runtime::Bool;
    use objc2_foundation::{NSError, NSString};
    use objc2_local_authentication::{LAContext, LAPolicy};

    let (tx, rx) = std::sync::mpsc::channel::<bool>();
    let reply = RcBlock::new(move |ok: Bool, _err: *mut NSError| {
        let _ = tx.send(ok.as_bool());
    });
    let reason = NSString::from_str(reason);
    // SAFETY: the context outlives the call; the reply block only sends a bool over a channel.
    unsafe {
        let ctx = LAContext::new();
        ctx.evaluatePolicy_localizedReason_reply(
            LAPolicy::DeviceOwnerAuthentication,
            &reason,
            &reply,
        );
        rx.recv_timeout(Duration::from_secs(120)).unwrap_or(false)
    }
}

/// Can this Mac confirm the owner at all (Touch ID or the login password)? Asks nothing.
pub fn presence_available() -> bool {
    use objc2_local_authentication::{LAContext, LAPolicy};
    // SAFETY: a plain query on a fresh context.
    unsafe {
        LAContext::new()
            .canEvaluatePolicy_error(LAPolicy::DeviceOwnerAuthentication)
            .is_ok()
    }
}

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
    /// Shows a real dialog for three seconds, so it is run by hand:
    /// `cargo test --lib the_shown_value -- --ignored`. While the dialog is up, the value must
    /// be in no process's arguments or environment.
    #[test]
    #[ignore]
    fn the_shown_value_is_not_in_any_process_arguments() {
        let secret = "DUMMY-CODE-ZZ99-QQ77-PROBE";
        let looker = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(1500));
            let out = Command::new("/bin/ps")
                .args(["-axeww", "-o", "args"])
                .output()
                .unwrap();
            String::from_utf8_lossy(&out.stdout).contains(secret)
        });
        for lang in Lang::all() {
            let text = lang.t("This is the recovery code of your Blindfold vault, name {id}. Save it in your password manager or write it down: it is shown once. Without it a copy of the vault cannot be opened, and with it and a copy anyone can read your records.", &[("id", "TEST \"1\"")]);
            assert_eq!(
                show_dialog(lang, &text, secret, 3),
                "left",
                "{}",
                lang.code()
            );
        }
        assert!(
            !looker.join().unwrap(),
            "the value is visible in the process list"
        );
    }

    #[test]
    fn scripted_answers_only_with_a_file_key() {
        assert!(!for_source(&KeySource::Keychain).scripted());
        assert!(for_source(&KeySource::File("/tmp/k".into())).scripted());
    }
}
