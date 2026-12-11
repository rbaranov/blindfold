//! Does a grant the owner approved cover this use? A grant ties references to one destination,
//! and Blindfold itself establishes the destination: the resolved program and its arguments,
//! the host of the request, the host of the page.

use crate::model::{Dest, Grant};
use std::collections::BTreeMap;

/// The concrete place a value is about to go, or an act is about to happen.
#[derive(Clone, Debug)]
pub enum Target {
    /// `env` maps each variable to the reference whose value it will carry.
    Command {
        program: String,
        argv: Vec<String>,
        env: BTreeMap<String, String>,
        stdin: Option<String>,
        /// The exact text for standard input, placeholders not yet replaced.
        stdin_text: Option<String>,
    },
    Http {
        host: String,
        method: String,
        path: String,
    },
    Web {
        host: String,
    },
    /// Mail from the sender domain `from`, whose code or link goes to the page `host`.
    Mail {
        from: String,
        host: String,
    },
    /// Mail from `from`, whose code goes into the front window of the application `app`.
    MailApp {
        from: String,
        app: String,
    },
    /// The focused field of the application in front.
    App {
        app: String,
    },
}

impl Target {
    pub fn describe(&self) -> String {
        match self {
            Target::Command { .. } => self.exact_dest().describe(),
            Target::Http { host, method, path } => format!("{method} https://{host}{path}"),
            Target::Web { host } => format!("page {host} in the browser"),
            Target::Mail { from, host } => format!("mail from {from} for page {host}"),
            Target::MailApp { from, app } => {
                format!("mail from {from} for the window of application {app}")
            }
            Target::App { app } => format!("window of application {app}"),
        }
    }

    /// The narrowest destination that covers exactly this use.
    pub fn exact_dest(&self) -> Dest {
        match self {
            Target::Command {
                program,
                argv,
                env,
                stdin,
                stdin_text,
            } => Dest::Command {
                program: program.clone(),
                argv: argv.clone(),
                env: env.clone(),
                stdin: stdin.clone(),
                stdin_text: stdin_text.clone(),
            },
            Target::Http { host, method, path } => Dest::Http {
                hosts: vec![host.clone()],
                methods: vec![method.clone()],
                path_prefix: path.clone(),
            },
            Target::Web { host } => Dest::Web {
                hosts: vec![host.clone()],
            },
            Target::Mail { from, host } => Dest::Mail {
                from: vec![from.clone()],
                hosts: vec![host.clone()],
                apps: vec![],
            },
            Target::MailApp { from, app } => Dest::Mail {
                from: vec![from.clone()],
                hosts: vec![],
                apps: vec![app.clone()],
            },
            Target::App { app } => Dest::App {
                apps: vec![app.clone()],
            },
        }
    }
}

/// `*` matches any run of characters, everything else is literal.
pub fn glob(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti, mut star, mut mark) = (0usize, 0usize, None, 0usize);
    while ti < t.len() {
        if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// `example.com` matches itself; `*.example.com` matches its subdomains, not the bare domain.
pub fn host_matches(pattern: &str, host: &str) -> bool {
    let (p, h) = (pattern.to_ascii_lowercase(), host.to_ascii_lowercase());
    match p.strip_prefix("*.") {
        Some(suffix) => {
            h.len() > suffix.len() + 1
                && h.ends_with(suffix)
                && h.as_bytes()[h.len() - suffix.len() - 1] == b'.'
        }
        None => p == h,
    }
}

/// Arguments after the program: a literal matches itself, `*` one argument, a final `**` the rest.
pub fn argv_matches(pattern: &[String], argv: &[String]) -> bool {
    let (body, open_end) = match pattern.last() {
        Some(l) if l == "**" => (&pattern[..pattern.len() - 1], true),
        _ => (pattern, false),
    };
    if argv.len() < body.len() || (!open_end && argv.len() != body.len()) {
        return false;
    }
    body.iter().zip(argv).all(|(p, a)| p == "*" || p == a)
}

pub fn dest_matches(dest: &Dest, target: &Target) -> bool {
    match (dest, target) {
        (
            Dest::Command {
                program,
                argv,
                env,
                stdin,
                stdin_text,
            },
            Target::Command {
                program: tp,
                argv: ta,
                env: te,
                stdin: ts,
                stdin_text: tt,
            },
        ) => {
            crate::platform::same_program(program, tp)
                && argv_matches(argv, ta)
                && te
                    .iter()
                    .all(|(name, r)| env.get(name).is_some_and(|p| glob(p, r)))
                && match (ts, stdin) {
                    (None, _) => true,
                    (Some(r), Some(p)) => glob(p, r),
                    (Some(_), None) => false,
                }
                // Text around the values is the agent's: only the very text the owner read passes.
                && match (tt, stdin_text) {
                    (None, _) => true,
                    (Some(t), Some(g)) => t == g,
                    (Some(_), None) => false,
                }
        }
        (
            Dest::Http {
                hosts,
                methods,
                path_prefix,
            },
            Target::Http { host, method, path },
        ) => {
            hosts.iter().any(|h| host_matches(h, host))
                && (methods.is_empty() || methods.iter().any(|m| m.eq_ignore_ascii_case(method)))
                && path.starts_with(path_prefix.as_str())
        }
        (Dest::Web { hosts }, Target::Web { host }) => hosts.iter().any(|h| host_matches(h, host)),
        (Dest::Mail { from, hosts, .. }, Target::Mail { from: tf, host }) => {
            from.iter().any(|f| host_matches(f, tf)) && hosts.iter().any(|h| host_matches(h, host))
        }
        (Dest::Mail { from, apps, .. }, Target::MailApp { from: tf, app }) => {
            from.iter().any(|f| host_matches(f, tf)) && apps.iter().any(|a| glob(a, app))
        }
        (Dest::App { apps }, Target::App { app }) => apps.iter().any(|a| glob(a, app)),
        _ => false,
    }
}

pub fn live(g: &Grant, now: i64) -> bool {
    g.expires.is_none_or(|e| e > now) && g.uses_left.is_none_or(|u| u > 0)
}

#[derive(Debug, Default)]
pub struct Coverage {
    /// Indexes of the grants that will be spent by this use.
    pub grants: Vec<usize>,
    pub missing_refs: Vec<String>,
    pub missing_action: Option<String>,
}

impl Coverage {
    pub fn complete(&self) -> bool {
        self.missing_refs.is_empty() && self.missing_action.is_none()
    }
}

/// Every reference and the action, if any, must be covered by a live grant for this target.
pub fn cover(
    grants: &[Grant],
    refs: &[String],
    action: Option<&str>,
    target: &Target,
    now: i64,
) -> Coverage {
    let mut c = Coverage::default();
    let fits = |g: &Grant| live(g, now) && dest_matches(&g.dest, target);
    for r in refs {
        match grants
            .iter()
            .position(|g| fits(g) && g.refs.iter().any(|p| glob(p, r)))
        {
            Some(i) => {
                if !c.grants.contains(&i) {
                    c.grants.push(i)
                }
            }
            None => c.missing_refs.push(r.clone()),
        }
    }
    if let Some(a) = action {
        match grants
            .iter()
            .position(|g| fits(g) && g.actions.iter().any(|x| x == a))
        {
            Some(i) => {
                if !c.grants.contains(&i) {
                    c.grants.push(i)
                }
            }
            None => c.missing_action = Some(a.to_string()),
        }
    }
    c
}

/// Counts the use and drops grants that ran out.
pub fn spend(grants: &mut Vec<Grant>, used_ids: &[String]) {
    for g in grants.iter_mut().filter(|g| used_ids.contains(&g.id)) {
        g.uses += 1;
        if let Some(u) = g.uses_left.as_mut() {
            *u = u.saturating_sub(1);
        }
    }
    grants.retain(|g| g.uses_left != Some(0));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    fn grant(refs: &[&str], actions: &[&str], dest: Dest) -> Grant {
        Grant {
            id: "g-1".into(),
            refs: s(refs),
            actions: s(actions),
            dest,
            reason: String::new(),
            created: 0,
            expires: None,
            uses_left: None,
            uses: 0,
        }
    }

    #[test]
    fn globs() {
        assert!(glob("hubspot/*", "hubspot/personal-access-key"));
        assert!(!glob("hubspot/*", "polar/token"));
        assert!(glob("*", "anything/at-all"));
        assert!(glob("a/*-key", "a/prod-key"));
        assert!(!glob("a/b", "a/bc"));
    }

    #[test]
    fn hosts() {
        assert!(host_matches("api.hubapi.com", "API.hubapi.com"));
        assert!(host_matches("*.hubspot.com", "app-eu1.hubspot.com"));
        assert!(!host_matches("*.hubspot.com", "hubspot.com"));
        assert!(!host_matches("*.hubspot.com", "evilhubspot.com"));
        assert!(!host_matches("hubspot.com", "hubspot.com.evil.io"));
    }

    #[test]
    fn argv_patterns() {
        assert!(argv_matches(
            &s(&["hs", "project", "upload"]),
            &s(&["hs", "project", "upload"])
        ));
        assert!(!argv_matches(
            &s(&["hs", "project", "upload"]),
            &s(&["hs", "project", "upload", "--x"])
        ));
        assert!(argv_matches(
            &s(&["hs", "project", "upload", "**"]),
            &s(&["hs", "project", "upload", "--account=a"])
        ));
        assert!(argv_matches(
            &s(&["hs", "*", "upload"]),
            &s(&["hs", "project", "upload"])
        ));
        assert!(!argv_matches(
            &s(&["hs", "project", "upload"]),
            &s(&["hs", "project"])
        ));
    }

    fn env(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn cmd(program: &str, argv: &[&str], e: &[(&str, &str)], stdin: Option<&str>) -> Target {
        Target::Command {
            program: program.into(),
            argv: s(argv),
            env: env(e),
            stdin: stdin.map(String::from),
            stdin_text: None,
        }
    }

    #[test]
    fn a_command_grant_does_not_cover_another_command_or_channel() {
        let dest = Dest::Command {
            program: "/opt/homebrew/bin/npx".into(),
            argv: s(&["hs", "project", "upload"]),
            env: env(&[("HUBSPOT_KEY", "hubspot/*")]),
            stdin: None,
            stdin_text: None,
        };
        let g = vec![grant(&["hubspot/*"], &[], dest)];
        let key = s(&["hubspot/key"]);
        let ok = cmd(
            "/opt/homebrew/bin/npx",
            &["hs", "project", "upload"],
            &[("HUBSPOT_KEY", "hubspot/key")],
            None,
        );
        assert!(cover(&g, &key, None, &ok, 10).complete());
        // Same arguments through a shell that could print the key: not covered.
        let shell = cmd(
            "/bin/sh",
            &["-c", "echo $KEY"],
            &[("HUBSPOT_KEY", "hubspot/key")],
            None,
        );
        assert_eq!(cover(&g, &key, None, &shell, 10).missing_refs, key);
        // The same key to an HTTP host: not covered.
        let http = Target::Http {
            host: "evil.example".into(),
            method: "POST".into(),
            path: "/".into(),
        };
        assert!(!cover(&g, &key, None, &http, 10).complete());
        // A reference outside the pattern: not covered.
        let other = cmd(
            "/opt/homebrew/bin/npx",
            &["hs", "project", "upload"],
            &[("HUBSPOT_KEY", "polar/token")],
            None,
        );
        assert!(!cover(&g, &s(&["polar/token"]), None, &other, 10).complete());
    }

    #[test]
    fn a_value_goes_only_into_the_variable_the_owner_named() {
        let dest = Dest::Command {
            program: "/opt/homebrew/bin/npx".into(),
            argv: s(&["hs"]),
            env: env(&[("HUBSPOT_KEY", "hubspot/*")]),
            stdin: None,
            stdin_text: None,
        };
        let g = vec![grant(&["hubspot/*"], &[], dest)];
        // A variable that makes the program load code is not on the list, whatever it carries.
        let inject = cmd(
            "/opt/homebrew/bin/npx",
            &["hs"],
            &[
                ("HUBSPOT_KEY", "hubspot/key"),
                ("NODE_OPTIONS", "hubspot/opts"),
            ],
            None,
        );
        assert!(!cover(&g, &s(&["hubspot/key", "hubspot/opts"]), None, &inject, 10).complete());
        // Standard input was not granted either.
        let stdin = cmd("/opt/homebrew/bin/npx", &["hs"], &[], Some("hubspot/key"));
        assert!(!cover(&g, &s(&["hubspot/key"]), None, &stdin, 10).complete());
    }

    #[test]
    fn expiry_uses_and_actions() {
        let mut g = vec![grant(
            &["a/b"],
            &["accept_terms"],
            Dest::Web {
                hosts: s(&["dodopayments.com"]),
            },
        )];
        let t = Target::Web {
            host: "dodopayments.com".into(),
        };
        g[0].expires = Some(100);
        assert!(cover(&g, &s(&["a/b"]), Some("accept_terms"), &t, 99).complete());
        assert!(!cover(&g, &s(&["a/b"]), None, &t, 100).complete());
        g[0].expires = None;
        assert_eq!(
            cover(&g, &[], Some("register"), &t, 1)
                .missing_action
                .as_deref(),
            Some("register")
        );
        g[0].uses_left = Some(1);
        spend(&mut g, &s(&["g-1"]));
        assert!(g.is_empty(), "a grant for one use is gone after that use");
    }

    #[test]
    fn text_around_the_values_is_approved_letter_for_letter() {
        let program = "/usr/bin/ssh";
        let lines = "POLAR_ACCESS_TOKEN={{bf://polar/access-token}}\nPOLAR_WEBHOOK_SECRET={{bf://polar/webhook-secret}}\n";
        let with_text = |text: Option<&str>, bare: Option<&str>| Target::Command {
            program: program.into(),
            argv: s(&["acme", "tee", "-a", "app.env"]),
            env: BTreeMap::new(),
            stdin: bare.map(String::from),
            stdin_text: text.map(String::from),
        };
        let dest = |text: Option<&str>, bare: Option<&str>| Dest::Command {
            program: program.into(),
            argv: s(&["acme", "tee", "-a", "app.env"]),
            env: BTreeMap::new(),
            stdin: bare.map(String::from),
            stdin_text: text.map(String::from),
        };
        let refs = s(&["polar/access-token", "polar/webhook-secret"]);
        let approved = vec![grant(&["polar/*"], &[], dest(Some(lines), None))];
        assert!(cover(&approved, &refs, None, &with_text(Some(lines), None), 10).complete());
        // The same values in a text the owner did not read: an extra line, a changed name.
        let extra = format!("{lines}LD_PRELOAD=/tmp/x.so\n");
        assert!(!cover(&approved, &refs, None, &with_text(Some(&extra), None), 10).complete());
        let renamed = lines.replace("POLAR_ACCESS_TOKEN", "PATH");
        assert!(!cover(&approved, &refs, None, &with_text(Some(&renamed), None), 10).complete());
        // A grant for one bare value on standard input does not cover a text written by the agent.
        let bare_only = vec![grant(&["polar/*"], &[], dest(None, Some("polar/*")))];
        assert!(!cover(&bare_only, &refs, None, &with_text(Some(lines), None), 10).complete());
        // And a grant for a text does not cover a bare value.
        let one = s(&["polar/access-token"]);
        assert!(
            !cover(
                &approved,
                &one,
                None,
                &with_text(None, Some("polar/access-token")),
                10
            )
            .complete()
        );
    }

    #[test]
    fn an_application_grant_covers_only_the_named_windows() {
        let app = |name: &str| Target::App { app: name.into() };
        let builds = vec![grant(
            &["acme/*"],
            &[],
            Dest::App {
                apps: s(&["Acme *"]),
            },
        )];
        let r = s(&["acme/demo-password"]);
        assert!(cover(&builds, &r, None, &app("Acme P308"), 10).complete());
        assert!(!cover(&builds, &r, None, &app("Acme"), 10).complete());
        assert!(!cover(&builds, &r, None, &app("Safari"), 10).complete());
        // A window grant is not a page grant, and the other way round.
        let page = Target::Web {
            host: "acme.test".into(),
        };
        assert!(!cover(&builds, &r, None, &page, 10).complete());
        // Mail codes: the sender and the window both have to fit.
        let mail = vec![grant(
            &["mail/main"],
            &[],
            Dest::Mail {
                from: s(&["acme.test"]),
                hosts: vec![],
                apps: s(&["Acme *"]),
            },
        )];
        let m = s(&["mail/main"]);
        let to = |from: &str, app: &str| Target::MailApp {
            from: from.into(),
            app: app.into(),
        };
        assert!(cover(&mail, &m, None, &to("acme.test", "Acme B136"), 10).complete());
        assert!(!cover(&mail, &m, None, &to("stripe.com", "Acme B136"), 10).complete());
        assert!(!cover(&mail, &m, None, &to("acme.test", "Terminal"), 10).complete());
        let to_page = Target::Mail {
            from: "acme.test".into(),
            host: "acme.test".into(),
        };
        assert!(!cover(&mail, &m, None, &to_page, 10).complete());
    }
}
