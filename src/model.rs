//! What the vault holds: items, grants and requests waiting for the owner.

use crate::Res;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// The newest vault format this program can read and write.
pub const VERSION: u32 = 2;
/// A vault without copy settings: every earlier build reads and writes it.
pub const VERSION_PLAIN: u32 = 1;
/// A vault with copy settings. An earlier build does not know them and would drop them on its
/// next write, so the vault is stamped with this version and that build refuses to open it.
pub const VERSION_WITH_COPY: u32 = 2;

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct VaultData {
    pub version: u32,
    #[serde(default)]
    pub items: BTreeMap<String, Item>,
    #[serde(default)]
    pub grants: Vec<Grant>,
    #[serde(default)]
    pub pending: Vec<Pending>,
    /// Where copies of the vault go and what opens them; absent until the owner sets it up.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup: Option<crate::backup::Backup>,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// API key, password, token, recovery code.
    Secret,
    /// The owner's or the company's data for forms: name, phone, IBAN.
    Personal,
    /// Seed of a time-based one-time code; only the current code is ever used.
    Totp,
    /// How to read the owner's mailbox. Only the mail reader uses it: it is never put into a
    /// command, a request or a page, because whoever holds it can reset other passwords.
    Mailbox,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Item {
    pub kind: Kind,
    /// Hidden values are never returned to the model, only delivered to an approved destination.
    pub hidden: bool,
    #[serde(default)]
    pub label: String,
    /// Shown to the model in listings: when to use this item and when not to.
    #[serde(default)]
    pub note: String,
    pub value: String,
    pub created: i64,
    pub updated: i64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Dest {
    /// A program at an absolute path. `argv` is a pattern for the arguments after it. `env` says
    /// which environment variable may carry which reference, `stdin` which reference may be
    /// written to standard input. A variable that is not listed gets nothing.
    ///
    /// `stdin_text` is for input that is more than one bare value: the exact text the command
    /// will read, with `{{bf://section/name}}` where values go. The text around the values is
    /// written by the agent, so the owner approves it letter for letter.
    Command {
        program: String,
        #[serde(default)]
        argv: Vec<String>,
        #[serde(default)]
        env: BTreeMap<String, String>,
        #[serde(default)]
        stdin: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stdin_text: Option<String>,
    },
    /// HTTPS requests to these hosts.
    Http {
        hosts: Vec<String>,
        #[serde(default)]
        methods: Vec<String>,
        #[serde(default)]
        path_prefix: String,
    },
    /// Pages of these hosts in the owner's browser.
    Web { hosts: Vec<String> },
    /// Mail from these sender domains: a sign-in code goes into a field on one of `hosts`, a
    /// confirmation link is opened if it leads to one of them. The grant's reference is the mailbox.
    ///
    /// `apps` is for a code that goes into an application's window instead of a page.
    Mail {
        from: Vec<String>,
        #[serde(default)]
        hosts: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        apps: Vec<String>,
    },
    /// The focused field in the front window of one of these applications. Blindfold checks the
    /// application's name and nothing else: not the page, not the field.
    App { apps: Vec<String> },
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Grant {
    pub id: String,
    /// Patterns of references this grant lets through; `*` matches any run of characters.
    #[serde(default)]
    pub refs: Vec<String>,
    /// Acts the owner allows at the destination without a value: register, accept_terms, oauth_consent…
    #[serde(default)]
    pub actions: Vec<String>,
    pub dest: Dest,
    #[serde(default)]
    pub reason: String,
    pub created: i64,
    #[serde(default)]
    pub expires: Option<i64>,
    #[serde(default)]
    pub uses_left: Option<u32>,
    #[serde(default)]
    pub uses: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Pending {
    pub id: String,
    pub proposal: Grant,
    pub requested: i64,
    #[serde(default)]
    pub cwd: String,
}

/// `bf://hubspot/personal-access-key` and `hubspot/personal-access-key` name the same item.
pub fn normalize_ref(raw: &str) -> Res<String> {
    let r = raw.trim().strip_prefix("bf://").unwrap_or(raw.trim());
    let ok_seg = |s: &str| {
        !s.is_empty()
            && s.chars().all(|c| {
                c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-')
            })
    };
    let segs: Vec<&str> = r.split('/').collect();
    if segs.len() < 2 || !segs.iter().all(|s| ok_seg(s)) {
        return Err(format!(
            "reference «{raw}» is malformed: it must be section/name in lowercase Latin letters, digits and . _ -, for example hubspot/personal-access-key"
        ));
    }
    Ok(r.to_string())
}

/// A reference pattern may also contain `*`.
pub fn normalize_ref_pattern(raw: &str) -> Res<String> {
    let r = raw.trim().strip_prefix("bf://").unwrap_or(raw.trim());
    if r.is_empty()
        || !r.chars().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-' | '/' | '*')
        })
    {
        return Err(format!("reference pattern «{raw}» is malformed"));
    }
    Ok(r.to_string())
}

impl Item {
    /// May the value itself be shown to the model and on the owner's page?
    pub fn shown(&self) -> bool {
        !self.hidden && !matches!(self.kind, Kind::Totp | Kind::Mailbox)
    }
}

impl Dest {
    pub fn describe(&self) -> String {
        match self {
            Dest::Command {
                program,
                argv,
                env,
                stdin,
                stdin_text,
            } => {
                let mut text = format!("command {} {}", program, argv.join(" "))
                    .trim_end()
                    .to_string();
                let mut inputs: Vec<String> =
                    env.iter().map(|(k, r)| format!("{k} ← {r}")).collect();
                if let Some(r) = stdin {
                    inputs.push(format!("standard input ← {r}"));
                }
                if let Some(t) = stdin_text {
                    inputs.push(format!("standard input ← text «{}»", one_line(t)));
                }
                if !inputs.is_empty() {
                    text.push_str(&format!(" (values: {})", inputs.join(", ")));
                }
                text
            }
            Dest::Http {
                hosts,
                methods,
                path_prefix,
            } => {
                let m = if methods.is_empty() {
                    "any method".to_string()
                } else {
                    methods.join(", ")
                };
                let p = if path_prefix.is_empty() {
                    String::new()
                } else {
                    format!(", path from {path_prefix}")
                };
                format!("HTTPS requests to {} ({m}{p})", hosts.join(", "))
            }
            Dest::Web { hosts } => format!("pages {} in the browser", hosts.join(", ")),
            Dest::Mail { from, hosts, apps } => {
                let mut to = Vec::new();
                if !hosts.is_empty() {
                    to.push(format!(
                        "a code into the fields of pages {}, links to the same pages",
                        hosts.join(", ")
                    ));
                }
                if !apps.is_empty() {
                    to.push(format!(
                        "a code into the focused field of the window of application {}",
                        apps.join(", ")
                    ));
                }
                format!("mail from {}: {}", from.join(", "), to.join("; "))
            }
            Dest::App { apps } => format!(
                "the focused field of the window of application {} (Blindfold does not see which field is open)",
                apps.join(", ")
            ),
        }
    }
}

impl Grant {
    /// One line that names the destination in full: the whole program path or the hosts. It is
    /// what the Touch ID prompt shows, so the owner can tell a request he did not expect.
    pub fn short(&self, lang: crate::lang::Lang) -> String {
        match &self.dest {
            Dest::Command { program, argv, .. } => format!("{program} {}", argv.join(" "))
                .trim_end()
                .to_string(),
            Dest::Http { hosts, .. } => {
                lang.t("requests to {hosts}", &[("hosts", &hosts.join(", "))])
            }
            Dest::Web { hosts } => lang.t("site {hosts}", &[("hosts", &hosts.join(", "))]),
            Dest::Mail { from, hosts, apps } => lang.t(
                "read mail from {senders} and enter codes: {places}",
                &[
                    ("senders", &from.join(", ")),
                    (
                        "places",
                        &hosts
                            .iter()
                            .cloned()
                            .chain(apps.iter().map(|a| lang.t("window {app}", &[("app", a)])))
                            .collect::<Vec<_>>()
                            .join(", "),
                    ),
                ],
            ),
            Dest::App { apps } => lang.t(
                "paste into the window of application {apps}",
                &[("apps", &apps.join(", "))],
            ),
        }
    }

    pub fn describe(&self) -> String {
        let mut what = Vec::new();
        if !self.refs.is_empty() {
            let verb = match self.dest {
                Dest::Mail { .. } => "read mailbox",
                _ => "use",
            };
            what.push(format!("{verb} {}", self.refs.join(", ")));
        }
        if !self.actions.is_empty() {
            what.push(format!("acts: {}", self.actions.join(", ")));
        }
        let mut limit = Vec::new();
        if let Some(u) = self.uses_left {
            limit.push(format!("uses left: {u}"));
        }
        if let Some(e) = self.expires {
            limit.push(format!("until {}", fmt_time(e)));
        }
        let limit = if limit.is_empty() {
            String::new()
        } else {
            format!(" [{}]", limit.join(", "))
        };
        format!("{} → {}{}", what.join("; "), self.dest.describe(), limit)
    }
}

/// A multi-line text on one line, with the line breaks still visible.
pub fn one_line(text: &str) -> String {
    text.replace("\r\n", "\n").replace('\n', " ⏎ ")
}

/// UTC timestamp as `2026-12-02 19:30`, without a date library.
pub fn fmt_time(ts: i64) -> String {
    let days = ts.div_euclid(86400);
    let secs = ts.rem_euclid(86400);
    // Civil-from-days, Howard Hinnant's algorithm.
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02} UTC",
        secs / 3600,
        (secs % 3600) / 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refs_are_normalized() {
        assert_eq!(
            normalize_ref("bf://hubspot/personal-access-key").unwrap(),
            "hubspot/personal-access-key"
        );
        assert_eq!(
            normalize_ref("profile/company/phone").unwrap(),
            "profile/company/phone"
        );
        assert!(normalize_ref("single").is_err());
        assert!(normalize_ref("Has/Upper").is_err());
        assert!(normalize_ref("a/../b").is_ok()); // dots are plain characters here, not paths
        assert!(normalize_ref("a//b").is_err());
    }

    #[test]
    fn the_confirmation_line_names_the_whole_program_path() {
        let g = |program: &str| Grant {
            id: "g".into(),
            refs: vec!["hubspot/key".into()],
            actions: vec![],
            dest: Dest::Command {
                program: program.into(),
                argv: vec!["hs".into(), "project".into(), "upload".into()],
                env: Default::default(),
                stdin: None,
                stdin_text: None,
            },
            reason: String::new(),
            created: 0,
            expires: None,
            uses_left: None,
            uses: 0,
        };
        assert_eq!(
            g("/opt/homebrew/bin/npx").short(crate::lang::Lang::EN),
            "/opt/homebrew/bin/npx hs project upload"
        );
        assert_ne!(
            g("/opt/homebrew/bin/npx").short(crate::lang::Lang::EN),
            g("/tmp/x/npx").short(crate::lang::Lang::EN),
            "a look-alike program in another folder reads differently"
        );
    }

    #[test]
    fn time_is_formatted() {
        assert_eq!(fmt_time(0), "1970-01-01 00:00 UTC");
        assert_eq!(fmt_time(1_796_240_000), "2026-12-02 19:33 UTC");
    }
}
