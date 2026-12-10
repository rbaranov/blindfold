//! A field in the window of an ordinary application, not a browser tab. Blindfold cannot see
//! which field or page is open there: it checks only which application is in front and pastes
//! into whatever has focus. That is a weaker tie than a site's address, and grants say so.

use crate::Res;
use crate::web;

pub trait Desktop {
    /// The name of the application whose window is in front, as macOS reports it.
    fn frontmost(&self) -> Res<String>;
    /// Pastes the value into the focused field if `app` is still in front.
    fn paste(&self, app: &str, value: &str) -> Res<()>;
}

/// Why an application can never be a paste destination, whatever a grant says.
///
/// - The chat application: the focused field may be the chat box, and the value goes to the model.
/// - A browser: a page has its own destination with the site's address checked; a paste by
///   application name would go around that check.
/// - A terminal or a code editor: an agent's chat box may live there, the agent reads that
///   screen, and a pasted line may run as a command. Commands have `run`.
pub fn refused(name: &str) -> Option<&'static str> {
    let n = name.trim().to_lowercase();
    let is = |list: &[&str]| {
        list.iter()
            .any(|x| n == *x || n.starts_with(&format!("{x} ")))
    };
    if n == "*" || n.starts_with("claude") && !n[6..].starts_with(|c: char| c.is_alphanumeric()) {
        return Some(
            "a value is not pasted into the Claude application's window: the focused field may be the chat line, and the value would go to the model. Open the sign-in page in the owner's Chrome, web_fill works there",
        );
    }
    if is(&[
        "google chrome",
        "chromium",
        "safari",
        "firefox",
        "arc",
        "microsoft edge",
        "brave browser",
        "opera",
        "vivaldi",
        "yandex",
        "orion",
        "duckduckgo",
    ]) {
        return Some(
            "a value goes into a browser window only through web_fill: there Blindfold checks the page address, and pasting by application name would skip that check",
        );
    }
    if is(&[
        "terminal",
        "iterm2",
        "iterm",
        "ghostty",
        "warp",
        "kitty",
        "alacritty",
        "wezterm",
        "hyper",
        "tabby",
        "code",
        "cursor",
        "windsurf",
        "zed",
        "xcode",
        "intellij idea",
        "pycharm",
        "webstorm",
        "rustrover",
        "goland",
        "clion",
        "phpstorm",
        "android studio",
        "sublime text",
        "nova",
    ]) {
        return Some(
            "a value is not pasted into a terminal or a code editor: the session reads their screen, and a pasted line may run. For a command with a secret there is run",
        );
    }
    None
}

pub struct Mac;

impl Desktop for Mac {
    fn frontmost(&self) -> Res<String> {
        web::osascript_stdin(
            "tell application \"System Events\" to get name of first application process whose frontmost is true\n",
        )
    }

    fn paste(&self, app: &str, value: &str) -> Res<()> {
        let saved = web::clipboard_get().unwrap_or_default();
        web::clipboard_set(value.as_bytes())?;
        let script = format!(
            "tell application \"System Events\"\n if name of first application process whose frontmost is true is not {app} then error \"front changed\"\n key code 9 using command down\nend tell\ndelay 0.3\n",
            app = web::applescript_str(app)
        );
        let result = web::osascript_stdin(&script);
        let _ = web::clipboard_set(&saved);
        result.map(|_| ())
    }
}

/// A desktop made of a JSON file, for tests: `{"front": "Acme P308", "pasted": []}`.
pub struct FileDesktop {
    pub path: std::path::PathBuf,
}

impl FileDesktop {
    fn load(&self) -> Res<serde_json::Value> {
        serde_json::from_str(&std::fs::read_to_string(&self.path).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())
    }
}

impl Desktop for FileDesktop {
    fn frontmost(&self) -> Res<String> {
        Ok(self.load()?["front"].as_str().unwrap_or("").to_string())
    }
    fn paste(&self, app: &str, value: &str) -> Res<()> {
        let mut v = self.load()?;
        if v["front"].as_str() != Some(app) {
            return Err("front changed".into());
        }
        let mut pasted = v["pasted"].as_array().cloned().unwrap_or_default();
        pasted.push(serde_json::json!({"app": app, "value": value}));
        v["pasted"] = serde_json::Value::Array(pasted);
        std::fs::write(&self.path, v.to_string()).map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Needs a Mac session: `cargo test -- --ignored asks_macos`. Only reads the name.
    #[test]
    #[ignore]
    fn asks_macos_for_the_front_application() {
        let name = Mac.frontmost().unwrap();
        println!("front application: {name}");
        assert!(!name.is_empty());
    }

    #[test]
    fn chat_browser_and_terminal_are_never_destinations() {
        for name in [
            "Claude",
            "claude",
            "Claude Helper",
            "Claude*",
            "*",
            "Google Chrome",
            "Safari",
            "Arc",
            "Terminal",
            "iTerm2",
            "Code",
            "Cursor",
            "Ghostty",
        ] {
            assert!(refused(name).is_some(), "{name}");
        }
        for name in [
            "Acme P308",
            "Acme *",
            "Clauded",
            "Coder Notes",
            "Arcade",
            "Telegram",
        ] {
            assert!(refused(name).is_none(), "{name}");
        }
    }
}
