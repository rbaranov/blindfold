//! macOS: the Keychain, Touch ID, dialogs through `osascript`, Chrome through Apple Events,
//! LaunchAgents.

use crate::Res;
use crate::desk::Desktop;
use crate::lang::Lang;
use crate::owner::{Decision, Owner};
use crate::web::{Browser, Tab};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

pub const KEY_STORE: &str = "the Keychain";

pub fn secret_get(service: &str, account: &str) -> Res<Vec<u8>> {
    security_framework::passwords::get_generic_password(service, account).map_err(|e| e.to_string())
}

pub fn secret_set(service: &str, account: &str, value: &[u8]) -> Res<()> {
    security_framework::passwords::set_generic_password(service, account, value)
        .map_err(|e| e.to_string())
}

pub fn secret_delete(service: &str, account: &str) {
    let _ = security_framework::passwords::delete_generic_password(service, account);
}

pub fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
}

pub fn data_dir() -> PathBuf {
    home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("Library/Application Support/Blindfold")
}

/// The languages of this Mac, most preferred first: `( "en-KZ", "ru-KZ" )`.
pub fn ui_languages() -> Vec<String> {
    let out = Command::new("/usr/bin/defaults")
        .args(["read", "-g", "AppleLanguages"])
        .output();
    let text = out
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default();
    text.split(['(', ')', ',', '\n'])
        .map(|p| p.trim().trim_matches('"').to_string())
        .filter(|p| !p.is_empty())
        .collect()
}

pub fn open_url(url: &str) {
    let _ = Command::new("/usr/bin/open").arg(url).status();
}

/// Hours and minutes on this Mac's clock, without a date library.
pub fn local_hhmm(ts: i64) -> String {
    Command::new("/bin/date")
        .args(["-r", &ts.to_string(), "+%H:%M"])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default()
}

pub fn names_a_path(name: &str) -> bool {
    name.contains('/')
}

pub fn executable(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p)
        .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

/// The file names a bare program name may have on disk.
pub fn program_names(name: &str) -> Vec<String> {
    vec![name.to_string()]
}

/// Two program paths name the same file only when they are equal.
pub fn same_program(a: &str, b: &str) -> bool {
    a == b
}

/// The child leads its own process group, so a timeout stops everything it started.
pub fn own_group(c: &mut Command) {
    use std::os::unix::process::CommandExt;
    c.process_group(0);
}

pub fn kill_tree(child: &mut std::process::Child) {
    let _ = Command::new("/bin/kill")
        .args(["-KILL", &format!("-{}", child.id())])
        .status();
    let _ = child.kill();
}

pub fn private_file(o: &mut std::fs::OpenOptions) {
    use std::os::unix::fs::OpenOptionsExt;
    o.mode(0o600);
}

pub fn private_dir(dir: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
}

const AGENT_LABEL: &str = "ai.blindfold.ui";

/// A LaunchAgent that starts `blindfold ui` at login and now.
pub fn autostart(mode: &str) -> Res<()> {
    let home_dir = std::env::var("HOME").map_err(|_| "there is no HOME variable".to_string())?;
    let plist = std::path::PathBuf::from(&home_dir)
        .join("Library/LaunchAgents")
        .join(format!("{AGENT_LABEL}.plist"));
    let uid = String::from_utf8_lossy(
        &Command::new("/usr/bin/id")
            .arg("-u")
            .output()
            .map_err(|e| e.to_string())?
            .stdout,
    )
    .trim()
    .to_string();
    let launchctl = |args: &[&str]| {
        Command::new("/bin/launchctl")
            .args(args)
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    };
    match mode {
        "status" => {
            println!(
                "Autostart of the Blindfold window: {}",
                if plist.exists() { "on" } else { "off" }
            );
            Ok(())
        }
        "on" => {
            let exe = std::env::current_exe().map_err(|e| e.to_string())?;
            let text = format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict>\n<key>Label</key><string>{AGENT_LABEL}</string>\n<key>ProgramArguments</key><array><string>{}</string><string>ui</string><string>--no-open</string></array>\n<key>RunAtLoad</key><true/>\n<key>ProcessType</key><string>Interactive</string>\n</dict></plist>\n",
                exe.display()
            );
            std::fs::create_dir_all(plist.parent().unwrap()).map_err(|e| e.to_string())?;
            std::fs::write(&plist, text)
                .map_err(|e| format!("{} was not written: {e}", plist.display()))?;
            let _ = launchctl(&["bootout", &format!("gui/{uid}/{AGENT_LABEL}")]);
            if !launchctl(&[
                "bootstrap",
                &format!("gui/{uid}"),
                &plist.display().to_string(),
            ]) {
                return Err(
                    "macOS did not accept the autostart; the file is written, the window will start at the next login"
                        .into(),
                );
            }
            println!(
                "Autostart is on: the Blindfold window starts at login and is already running."
            );
            Ok(())
        }
        "off" => {
            let _ = launchctl(&["bootout", &format!("gui/{uid}/{AGENT_LABEL}")]);
            if plist.exists() {
                std::fs::remove_file(&plist).map_err(|e| e.to_string())?;
            }
            println!("Autostart is off.");
            Ok(())
        }
        _ => Err("say on, off or status".into()),
    }
}

pub fn system_browser() -> Box<dyn Browser> {
    Box::new(Chrome::default())
}

const DIALOG_SECS: u32 = 90;

pub struct SystemOwner;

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

impl Owner for SystemOwner {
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

pub struct SystemDesktop;

impl Desktop for SystemDesktop {
    fn frontmost(&self) -> Res<String> {
        osascript_stdin(
            "tell application \"System Events\" to get name of first application process whose frontmost is true\n",
        )
    }

    fn paste(&self, app: &str, value: &str) -> Res<()> {
        let saved = clipboard_get().unwrap_or_default();
        clipboard_set(value.as_bytes())?;
        let script = format!(
            "tell application \"System Events\"\n if name of first application process whose frontmost is true is not {app} then error \"front changed\"\n key code 9 using command down\nend tell\ndelay 0.3\n",
            app = applescript_str(app)
        );
        let result = osascript_stdin(&script);
        let _ = clipboard_set(&saved);
        result.map(|_| ())
    }
}

pub struct Chrome {
    pub app: String,
}

impl Default for Chrome {
    fn default() -> Chrome {
        Chrome {
            app: std::env::var("BLINDFOLD_BROWSER")
                .ok()
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| "Google Chrome".into()),
        }
    }
}

pub(crate) fn applescript_str(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

/// The script goes to `osascript` on standard input, so a value never shows in a process list.
pub(crate) fn osascript_stdin(script: &str) -> Res<String> {
    let mut child = Command::new("/usr/bin/osascript")
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("osascript did not start: {e}"))?;
    child
        .stdin
        .take()
        .unwrap()
        .write_all(script.as_bytes())
        .map_err(|e| e.to_string())?;
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(
            if err.contains("JavaScript through AppleScript is turned off")
                || err.contains("Allow JavaScript from Apple Events")
            {
                "Chrome has JavaScript from Apple Events switched off. The owner switches it on once: menu View → Developer → Allow JavaScript from Apple Events. Until then only method=\"paste\" works".to_string()
            } else if err.contains("-1743") || err.contains("Not authorized") {
                "macOS did not allow controlling the browser. The owner allows it once: System Settings → Privacy & Security → Automation".to_string()
            } else if err.contains("-1719") || err.contains("assistive") || err.contains("1002") {
                "macOS did not allow key presses. The owner allows it once: System Settings → Privacy & Security → Accessibility".to_string()
            } else {
                "the browser did not carry out the request".to_string()
            },
        );
    }
    let text = String::from_utf8_lossy(&out.stdout);
    Ok(text.strip_suffix('\n').unwrap_or(&text).to_string())
}

pub(crate) fn clipboard_get() -> Res<Vec<u8>> {
    Command::new("/usr/bin/pbpaste")
        .output()
        .map(|o| o.stdout)
        .map_err(|e| e.to_string())
}

pub(crate) fn clipboard_set(bytes: &[u8]) -> Res<()> {
    let mut c = Command::new("/usr/bin/pbcopy")
        .stdin(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    c.stdin
        .take()
        .unwrap()
        .write_all(bytes)
        .map_err(|e| e.to_string())?;
    c.wait().map(|_| ()).map_err(|e| e.to_string())
}

impl Browser for Chrome {
    fn tabs(&self) -> Res<Vec<Tab>> {
        let running = Command::new("/usr/bin/pgrep")
            .args(["-x", &self.app])
            .stdout(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !running {
            return Err(format!("{} is not running", self.app));
        }
        let script = format!(
            "set sep to character id 9\ntell application {app}\n set out to \"\"\n set wi to 0\n repeat with w in windows\n  set wi to wi + 1\n  set ai to active tab index of w\n  set ti to 0\n  repeat with t in tabs of w\n   set ti to ti + 1\n   set out to out & wi & sep & ti & sep & (ti = ai) & sep & (URL of t) & linefeed\n  end repeat\n end repeat\n return out\nend tell\n",
            app = applescript_str(&self.app)
        );
        let text = osascript_stdin(&script)?;
        Ok(text
            .lines()
            .filter_map(|l| {
                let p: Vec<&str> = l.splitn(4, '\t').collect();
                (p.len() == 4).then(|| Tab {
                    window: p[0].parse().unwrap_or(0),
                    index: p[1].parse().unwrap_or(0),
                    active: p[2] == "true",
                    url: p[3].to_string(),
                })
            })
            .collect())
    }

    fn exec(&self, tab: &Tab, js: &str) -> Res<String> {
        let script = format!(
            "tell application {app} to execute (tab {t} of window {w}) javascript {js}\n",
            app = applescript_str(&self.app),
            t = tab.index,
            w = tab.window,
            js = applescript_str(js)
        );
        osascript_stdin(&script)
    }

    fn paste(&self, tab: &Tab, value: &str) -> Res<()> {
        let saved = clipboard_get().unwrap_or_default();
        clipboard_set(value.as_bytes())?;
        let script = format!(
            "tell application {app}\n activate\n set index of window {w} to 1\n set active tab index of window 1 to {t}\n delay 0.4\n if URL of active tab of window 1 is not {url} then error \"tab changed\"\nend tell\ntell application \"System Events\" to key code 9 using command down\ndelay 0.3\n",
            app = applescript_str(&self.app),
            w = tab.window,
            t = tab.index,
            url = applescript_str(&tab.url)
        );
        let result = osascript_stdin(&script);
        let _ = clipboard_set(&saved);
        result.map(|_| ())
    }

    fn take_clipboard(&self) -> Res<String> {
        let text = String::from_utf8_lossy(&clipboard_get()?).to_string();
        clipboard_set(b"")?;
        Ok(text)
    }

    fn open(&self, url: &str) -> Res<()> {
        let script = format!(
            "tell application {app} to open location {url}\n",
            app = applescript_str(&self.app),
            url = applescript_str(url)
        );
        osascript_stdin(&script).map(|_| ())
    }
}

/// The process that holds the vault, when it is not this one. Here this process opens the
/// vault itself.
/// How the owner confirms, as the messages name it.
pub const PRESENCE: &str = "Touch ID";

pub fn holder() -> Option<Box<dyn crate::holder::Transport>> {
    None
}

/// What signs the owner's approvals for a holder in another process. Here there is none: the
/// vault is opened in this process and the owner confirms with the system's own prompt.
pub fn owner_signer() -> crate::Res<Box<dyn crate::proof::Signer>> {
    Err("the owner's approvals are signed only for the Windows service".into())
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
