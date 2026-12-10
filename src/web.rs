//! Fields on pages in the owner's own browser. Blindfold finds the tab by its address, and the
//! script it runs there checks the page's host once more before touching a field, so a value
//! approved for one site cannot land on another.

use crate::Res;

#[derive(Clone, Debug)]
pub struct Tab {
    pub window: usize,
    pub index: usize,
    pub active: bool,
    pub url: String,
}

impl Tab {
    pub fn host(&self) -> String {
        url::Url::parse(&self.url)
            .ok()
            .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()))
            .unwrap_or_default()
    }
    /// The address without query and fragment: safe to show.
    pub fn page(&self) -> String {
        url::Url::parse(&self.url)
            .map(|u| format!("{}{}", u.host_str().unwrap_or(""), u.path()))
            .unwrap_or_default()
    }
    pub fn secure(&self) -> bool {
        self.url.starts_with("https://")
            || self.url.starts_with("http://localhost")
            || self.url.starts_with("http://127.0.0.1")
    }
}

pub trait Browser {
    fn tabs(&self) -> Res<Vec<Tab>>;
    /// Runs the script in the tab and returns its string result.
    fn exec(&self, tab: &Tab, js: &str) -> Res<String>;
    /// Pastes the value into whatever field has focus in that tab. The paste is sent by key
    /// code, not by letter: with a non-Latin keyboard layout active, a letter does not paste.
    fn paste(&self, tab: &Tab, value: &str) -> Res<()>;
    /// Returns the clipboard text and empties the clipboard.
    fn take_clipboard(&self) -> Res<String>;
    /// Opens the address in a new tab.
    fn open(&self, url: &str) -> Res<()>;
}

/// Accepts `app.hubspot.com` or a full address and returns the host.
pub fn host_of(input: &str) -> Res<String> {
    let s = input.trim();
    let host = if s.contains("://") {
        url::Url::parse(s)
            .ok()
            .and_then(|u| u.host_str().map(str::to_string))
            .ok_or_else(|| format!("address «{input}» does not parse"))?
    } else {
        s.split('/')
            .next()
            .unwrap_or("")
            .split(':')
            .next()
            .unwrap_or("")
            .to_string()
    };
    let host = host.to_ascii_lowercase();
    if host.is_empty()
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
    {
        return Err(format!("«{input}» does not look like a site address"));
    }
    Ok(host)
}

/// The tab to act on: one whose host is exactly `host`, the visible one first.
pub fn pick_tab(tabs: &[Tab], host: &str, url_contains: Option<&str>) -> Res<Tab> {
    let mut fits: Vec<&Tab> = tabs
        .iter()
        .filter(|t| {
            t.host() == host && t.secure() && url_contains.is_none_or(|p| t.url.contains(p))
        })
        .collect();
    fits.sort_by_key(|t| (!t.active, t.window, t.index));
    fits.first().map(|t| (*t).clone()).ok_or_else(|| {
        format!("the browser has no open tab for {host}; open the page and try again")
    })
}

fn js_str(s: &str) -> String {
    // JSON string literals are valid JavaScript; these two code points are the exception in old engines.
    serde_json::to_string(s)
        .unwrap_or_else(|_| "\"\"".into())
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
}

fn js_find(host: &str, selector: Option<&str>) -> String {
    format!(
        "if (location.hostname !== {h}) return 'err:origin:' + location.hostname;\
         var el = {sel};\
         if (!el) return 'err:not-found';",
        h = js_str(host),
        sel = match selector {
            Some(s) => format!("document.querySelector({})", js_str(s)),
            None => "document.activeElement".to_string(),
        }
    )
}

/// Sets the value the way a framework-driven form notices: native setter, then input and change.
pub fn fill_js(host: &str, selector: Option<&str>, value: &str) -> String {
    format!(
        "(function(){{ {find}\
         var tag = el.tagName;\
         if (tag !== 'INPUT' && tag !== 'TEXTAREA') return 'err:not-editable:' + tag;\
         el.focus();\
         var proto = tag === 'TEXTAREA' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;\
         Object.getOwnPropertyDescriptor(proto, 'value').set.call(el, {v});\
         el.dispatchEvent(new Event('input', {{bubbles: true}}));\
         el.dispatchEvent(new Event('change', {{bubbles: true}}));\
         return 'ok:' + tag + ':' + (el.type || '') + ':' + (el.name || el.id || '');\
         }})()",
        find = js_find(host, selector),
        v = js_str(value)
    )
}

pub fn read_js(host: &str, selector: Option<&str>) -> String {
    format!(
        "(function(){{ {find}\
         var v = (el.value !== undefined && el.value !== null && el.value !== '') ? String(el.value) : String(el.textContent || '').trim();\
         return 'ok:' + v;\
         }})()",
        find = js_find(host, selector)
    )
}

/// Turns the script's answer into a result or a message the agent can act on.
pub fn parse_reply(reply: &str, host: &str) -> Res<String> {
    if let Some(rest) = reply.strip_prefix("ok:") {
        return Ok(rest.to_string());
    }
    Err(match reply {
        r if r.starts_with("err:origin:") => format!(
            "the page in the tab is no longer {host}, it is {}; the value was not pasted",
            &r[11..]
        ),
        "err:not-found" => {
            "the field was not found: check the selector or click the field first".to_string()
        }
        r if r.starts_with("err:not-editable:") => {
            format!("element {} is not an input field", &r[17..])
        }
        _ => "the page did not answer the paste".to_string(),
    })
}

/// A browser made of a JSON file, for tests: `{"tabs":[{"url":…,"fields":{"#sel":"value"}}],
/// "clipboard":"…"}`. Fills are written back to the file.
pub struct FileBrowser {
    pub path: std::path::PathBuf,
}

impl FileBrowser {
    fn load(&self) -> Res<serde_json::Value> {
        serde_json::from_str(&std::fs::read_to_string(&self.path).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())
    }
    fn save(&self, v: &serde_json::Value) -> Res<()> {
        std::fs::write(&self.path, serde_json::to_string_pretty(v).unwrap())
            .map_err(|e| e.to_string())
    }
}

impl Browser for FileBrowser {
    fn tabs(&self) -> Res<Vec<Tab>> {
        let v = self.load()?;
        Ok(v["tabs"]
            .as_array()
            .into_iter()
            .flatten()
            .enumerate()
            .map(|(i, t)| Tab {
                window: 1,
                index: i + 1,
                active: i == 0,
                url: t["url"].as_str().unwrap_or("").to_string(),
            })
            .collect())
    }
    /// Understands only the two scripts this module builds, recognised by a marker comment.
    fn exec(&self, tab: &Tab, js: &str) -> Res<String> {
        let mut v = self.load()?;
        let t = &mut v["tabs"][tab.index - 1];
        let host = url::Url::parse(t["url"].as_str().unwrap_or(""))
            .ok()
            .and_then(|u| u.host_str().map(str::to_string))
            .unwrap_or_default();
        let grab = |after: &str| -> Option<String> {
            let i = js.find(after)? + after.len();
            let mut de = serde_json::Deserializer::from_str(&js[i..]).into_iter::<String>();
            de.next()?.ok()
        };
        if grab("location.hostname !== ").as_deref() != Some(host.as_str()) {
            return Ok(format!("err:origin:{host}"));
        }
        let selector = grab("document.querySelector(").unwrap_or_else(|| "#focused".into());
        if t["fields"].get(&selector).is_none() {
            return Ok("err:not-found".into());
        }
        if let Some(value) = grab(".set.call(el, ") {
            t["fields"][&selector] = serde_json::Value::String(value);
            self.save(&v)?;
            return Ok(format!(
                "ok:INPUT:text:{}",
                selector.trim_start_matches('#')
            ));
        }
        Ok(format!(
            "ok:{}",
            t["fields"][&selector].as_str().unwrap_or("")
        ))
    }
    fn paste(&self, tab: &Tab, value: &str) -> Res<()> {
        let mut v = self.load()?;
        v["tabs"][tab.index - 1]["fields"]["#focused"] =
            serde_json::Value::String(value.to_string());
        self.save(&v)
    }
    fn take_clipboard(&self) -> Res<String> {
        let mut v = self.load()?;
        let text = v["clipboard"].as_str().unwrap_or("").to_string();
        v["clipboard"] = serde_json::Value::String(String::new());
        self.save(&v)?;
        Ok(text)
    }
    fn open(&self, url: &str) -> Res<()> {
        let mut v = self.load()?;
        v["opened"] = serde_json::Value::String(url.to_string());
        self.save(&v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tab(i: usize, active: bool, url: &str) -> Tab {
        Tab {
            window: 1,
            index: i,
            active,
            url: url.into(),
        }
    }

    #[test]
    fn hosts_and_tabs() {
        assert_eq!(
            host_of("https://App.HubSpot.com/login?x=1").unwrap(),
            "app.hubspot.com"
        );
        assert_eq!(host_of("polar.sh").unwrap(), "polar.sh");
        assert!(host_of("not a host").is_err());
        let tabs = vec![
            tab(1, true, "https://www.facebook.com/"),
            tab(2, false, "https://polar.sh/dashboard?token=abc"),
            tab(3, false, "http://polar.sh/plain"),
        ];
        let t = pick_tab(&tabs, "polar.sh", None).unwrap();
        assert_eq!(t.index, 2);
        assert_eq!(
            t.page(),
            "polar.sh/dashboard",
            "the query never leaves Blindfold"
        );
        assert!(pick_tab(&tabs, "evil.polar.sh", None).is_err());
        assert!(pick_tab(&tabs, "sh", None).is_err());
    }

    #[test]
    fn the_script_checks_the_host_itself_and_quotes_the_value() {
        let js = fill_js("polar.sh", Some("input[name=\"iban\"]"), "a\"b\\c</script>");
        assert!(js.contains("location.hostname !== \"polar.sh\""));
        assert!(js.contains(r#""a\"b\\c</script>""#));
        assert!(js.contains(r#"document.querySelector("input[name=\"iban\"]")"#));
        assert!(fill_js("x.io", None, "v").contains("document.activeElement"));
        assert!(
            parse_reply("err:origin:evil.io", "polar.sh")
                .unwrap_err()
                .contains("evil.io")
        );
        assert_eq!(
            parse_reply("ok:INPUT:password:pw", "polar.sh").unwrap(),
            "INPUT:password:pw"
        );
    }
}
