//! The owner's window: a page served on this machine only, and the data behind it. The menu bar
//! icon (`tray`) shows the same data. Nothing here returns a hidden value, and everything that
//! widens what sessions may do still asks for Touch ID.

use crate::Res;
use crate::broker::Broker;
use crate::lang::{self, Lang};
use crate::mail;
use crate::model::{Kind, normalize_ref};
use crate::policy;
use crate::scan::{self, Found};
use serde_json::{Value, json};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub const DEFAULT_PORT: u16 = 47615;
const PAGE: &str = include_str!("ui_page.html");

// ---------- settings ----------

fn config_path(dir: &Path) -> PathBuf {
    dir.join("config.json")
}

fn config(dir: &Path) -> Value {
    std::fs::read_to_string(config_path(dir))
        .ok()
        .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        .unwrap_or_else(|| json!({}))
}

fn set_config(dir: &Path, key: &str, value: Value) -> Res<()> {
    let mut v = config(dir);
    v[key] = value;
    std::fs::write(config_path(dir), serde_json::to_string_pretty(&v).unwrap())
        .map_err(|e| format!("the setting was not saved: {e}"))
}

/// Is the menu bar icon wanted? Yes unless the owner switched it off.
pub fn tray_wanted(dir: &Path) -> bool {
    config(dir)["tray"].as_bool().unwrap_or(true)
}

pub fn set_tray_wanted(dir: &Path, on: bool) -> Res<()> {
    set_config(dir, "tray", json!(on))
}

/// The page is opened with this token in its address, and every request carries it. It keeps
/// other pages in the browser from talking to Blindfold. It is not a second factor: approvals
/// are protected by Touch ID.
pub fn token(dir: &Path) -> Res<String> {
    let path = dir.join("ui-token");
    if let Ok(t) = std::fs::read_to_string(&path) {
        let t = t.trim().to_string();
        if t.len() >= 32 {
            return Ok(t);
        }
    }
    let mut raw = [0u8; 24];
    crate::random(&mut raw)?;
    let t = crate::keys::hex(&raw);
    crate::keys::write_private(&path, t.as_bytes())?;
    Ok(t)
}

pub fn url(port: u16, token: &str) -> String {
    format!("http://127.0.0.1:{port}/?t={token}")
}

// ---------- wording ----------

fn action_name(a: &str, lang: Lang) -> String {
    match a {
        "register" => lang.t("create an account", &[]),
        "accept_terms" => lang.t("accept the terms", &[]),
        "oauth_consent" => lang.t("consent to an application's access", &[]),
        "submit_form" => lang.t("submit a form", &[]),
        other => other.to_string(),
    }
}

/// What a session asks for, in one sentence for the owner: who gets which value, or which act on
/// which site. It heads a request in the window; the exact destination follows it.
pub fn ask_line(g: &crate::model::Grant, lang: Lang) -> String {
    use crate::model::Dest;
    let names = g.refs.join(", ");
    match &g.dest {
        Dest::Command { program, .. } => {
            let program = program.rsplit('/').next().unwrap_or(program);
            lang.t(
                "A session wants to give {names} to the program {program}",
                &[("names", &names), ("program", program)],
            )
        }
        Dest::Http { hosts, .. } => lang.t(
            "A session wants to send {names} in requests to {hosts}",
            &[("names", &names), ("hosts", &hosts.join(", "))],
        ),
        Dest::App { apps } => lang.t(
            "A session wants to paste {names} into the window of {apps}",
            &[("names", &names), ("apps", &apps.join(", "))],
        ),
        Dest::Mail { from, hosts, apps } => {
            let places = hosts
                .iter()
                .chain(apps.iter())
                .cloned()
                .collect::<Vec<_>>()
                .join(", ");
            lang.t(
                "A session asks Blindfold to enter codes from {senders} mail on {places}",
                &[("senders", &from.join(", ")), ("places", &places)],
            )
        }
        Dest::Web { hosts } => {
            let hosts = hosts.join(", ");
            let acts = g
                .actions
                .iter()
                .map(|a| action_name(a, lang))
                .collect::<Vec<_>>()
                .join(", ");
            match (g.refs.is_empty(), acts.is_empty()) {
                (false, true) => lang.t(
                    "A session wants to fill in {names} on {hosts}",
                    &[("names", &names), ("hosts", &hosts)],
                ),
                (true, false) => lang.t(
                    "A session wants to {acts} on {hosts}",
                    &[("acts", &acts), ("hosts", &hosts)],
                ),
                _ => lang.t(
                    "A session wants to fill in {names} and {acts} on {hosts}",
                    &[("names", &names), ("acts", &acts), ("hosts", &hosts)],
                ),
            }
        }
    }
}

/// A grant or a request as a short title and a few plain lines, for the window and the menu.
pub fn present(g: &crate::model::Grant, lang: Lang) -> (String, Vec<String>) {
    use crate::model::Dest;
    let refs = || {
        g.refs
            .iter()
            .map(|r| format!("bf://{r}"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let mut lines = Vec::new();
    let title = match &g.dest {
        Dest::Command {
            program,
            argv,
            env,
            stdin,
            stdin_text,
        } => {
            let name = program.rsplit('/').next().unwrap_or(program);
            lines.push(lang.t("Program: {program}", &[("program", program)]));
            for (var, r) in env {
                lines.push(lang.t(
                    "Variable {var} gets bf://{name}",
                    &[("var", var), ("name", r)],
                ));
            }
            if let Some(r) = stdin {
                lines.push(lang.t("Standard input gets bf://{name}", &[("name", r)]));
            }
            if let Some(t) = stdin_text {
                lines.push(lang.t(
                    "Standard input gets this text, with values in place of the references:",
                    &[],
                ));
                lines.extend(t.lines().map(|l| format!("    {l}")));
            }
            if argv.iter().any(|a| a == "*" || a == "**") {
                lines.push(lang.t(
                    "«*» stands for any one argument, «**» for any arguments at the end",
                    &[],
                ));
            }
            let command = format!("{name} {}", argv.join(" "));
            lang.t("Command: {command}", &[("command", command.trim_end())])
        }
        Dest::Http {
            hosts,
            methods,
            path_prefix,
        } => {
            lines.push(lang.t("Put into the request: {names}", &[("names", &refs())]));
            if !methods.is_empty() {
                lines.push(lang.t("Methods: {methods}", &[("methods", &methods.join(", "))]));
            }
            if !path_prefix.is_empty() {
                lines.push(lang.t("The path starts with {prefix}", &[("prefix", path_prefix)]));
            }
            lang.t("Requests to {hosts}", &[("hosts", &hosts.join(", "))])
        }
        Dest::App { apps } => {
            lines.push(lang.t("Pasted: {names}", &[("names", &refs())]));
            lines.push(lang.t("Into the field that has focus. Blindfold does not see which field it is or which page is open: it checks only the application's name", &[]));
            lang.t(
                "Window of application {apps}",
                &[("apps", &apps.join(", "))],
            )
        }
        Dest::Mail { from, hosts, apps } => {
            lines.push(lang.t("Mailbox: {names}", &[("names", &refs())]));
            if !hosts.is_empty() {
                lines.push(lang.t(
                    "A code from a message is entered into a field on: {hosts}",
                    &[("hosts", &hosts.join(", "))],
                ));
                lines.push(lang.t(
                    "A link from a message is opened if it leads to the same sites",
                    &[],
                ));
            }
            if !apps.is_empty() {
                lines.push(lang.t(
                    "A code from a message is entered into the focused field of the window of application: {apps}. Blindfold does not see which field it is",
                    &[("apps", &apps.join(", "))],
                ));
            }
            lines.push(lang.t(
                "The session gets neither the message, nor its subject, nor the code",
                &[],
            ));
            lang.t("Mail from {senders}", &[("senders", &from.join(", "))])
        }
        Dest::Web { hosts } => {
            if !g.refs.is_empty() {
                lines.push(lang.t("Entered into fields: {names}", &[("names", &refs())]));
            }
            if !g.actions.is_empty() {
                let acts = g
                    .actions
                    .iter()
                    .map(|a| action_name(a, lang))
                    .collect::<Vec<_>>()
                    .join(", ");
                lines.push(lang.t("Allowed: {acts}", &[("acts", &acts)]));
            }
            lang.t("Site {hosts}", &[("hosts", &hosts.join(", "))])
        }
    };
    if let Some(u) = g.uses_left {
        lines.push(lang.t("Uses left: {count}", &[("count", &u.to_string())]));
    }
    (title, lines)
}

// ---------- data ----------

/// What both the page and the menu bar icon show.
pub fn state(tray_running: bool) -> Res<Value> {
    let b = Broker::open()?;
    let d = b.store.read()?;
    let now = crate::now();
    let dir = b.store.dir();
    let lang = lang::owner(dir);
    // Why the last copy failed is said in the owner's language, like every other refusal.
    // The window catches the copies up while it runs: a folder that came back needs no change
    // of the vault to get its copy.
    b.store.copy_out(false);
    let mut copy = crate::backup::status(&b.store, &d);
    if let Some(e) = copy["error"].as_str() {
        let said: Vec<String> = e.split("; ").map(|part| lang.message(part)).collect();
        copy["error"] = json!(said.join("; "));
    }
    Ok(json!({
        "lang": lang.code(),
        "languages": Lang::all().iter().map(|l| json!({"code": l.code(), "name": l.name()})).collect::<Vec<_>>(),
        "test_mode": b.test_mode,
        "items": d.items.iter().map(|(r, i)| {
            let mut o = json!({"ref": r, "kind": i.kind, "hidden": i.hidden, "label": i.label, "note": i.note, "updated": i.updated});
            if i.shown() { o["value"] = json!(i.value); }
            o
        }).collect::<Vec<_>>(),
        "grants": d.grants.iter().filter(|g| policy::live(g, now)).map(|g| {
            let (title, lines) = present(g, lang);
            json!({"id": g.id, "title": title, "lines": lines, "created": g.created, "expires": g.expires, "uses": g.uses, "reason": g.reason})
        }).collect::<Vec<_>>(),
        "pending": d.pending.iter().map(|p| {
            let (exact, mut lines) = present(&p.proposal, lang);
            lines.insert(0, exact);
            json!({"id": p.id, "title": ask_line(&p.proposal, lang), "lines": lines, "reason": p.proposal.reason, "cwd": p.cwd, "requested": p.requested})
        }).collect::<Vec<_>>(),
        "mail_servers": MAIL_SERVERS.iter().map(|(d, h, _)| (d.to_string(), json!(h))).collect::<serde_json::Map<_, _>>(),
        // The log keeps what was written when it happened. The phrases Blindfold itself writes
        // are shown in the owner's language; everything else is shown as it is.
        "log": journal(b.audit.path(), 200).into_iter().map(|mut l| {
            for key in ["outcome", "target"] {
                if let Some(text) = l[key].as_str().map(|t| lang.phrase(t)) {
                    l[key] = json!(text);
                }
            }
            l
        }).collect::<Vec<_>>(),
        "settings": {"tray": tray_wanted(dir), "tray_running": tray_running, "language": lang::setting(dir)},
        "backup": copy,
        "paths": {"vault": crate::store::Store::vault_path(dir).display().to_string(), "log": b.audit.path().display().to_string()},
    }))
}

/// The last lines of the journal, newest first.
pub fn journal(path: &Path, n: usize) -> Vec<Value> {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    let mut lines: Vec<Value> = text
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect();
    let skip = lines.len().saturating_sub(n);
    lines.drain(..skip);
    lines.reverse();
    lines
}

// ---------- actions ----------

fn ids(body: &Value) -> Vec<String> {
    body["ids"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

/// Addresses whose mail server is known without asking: (domain, IMAP server, name for the owner).
/// Only what was signed in to for real is here; any other provider is reached by naming its
/// server in the form.
const MAIL_SERVERS: [(&str, &str, &str); 2] = [
    ("gmail.com", "imap.gmail.com", "Gmail"),
    ("googlemail.com", "imap.gmail.com", "Gmail"),
];

/// The files the owner was shown in the last search; only these may be moved from the page.
static SCANNED: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

/// The reference a mailbox gets when the owner names none: the first is `mail/main`, the same
/// address keeps its record, another address is named after its part before the `@`.
pub fn mailbox_ref(existing: &[(String, String)], address: &str) -> String {
    if let Some((r, _)) = existing.iter().find(|(_, user)| user == address) {
        return r.clone();
    }
    if !existing.iter().any(|(r, _)| r == "mail/main") {
        return "mail/main".into();
    }
    let mut name = String::new();
    for c in address
        .split('@')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
        .chars()
    {
        if c.is_ascii_lowercase() || c.is_ascii_digit() {
            name.push(c);
        } else if !name.ends_with('-') {
            name.push('-');
        }
    }
    let name = name.trim_matches('-');
    format!("mail/{}", if name.is_empty() { "box" } else { name })
}

/// A record sessions can already use the moment it exists takes the owner's confirmation.
fn confirm_new(b: &Broker, r: &str) -> Res<()> {
    if b.granted_ahead(r)? {
        b.owner_present(&lang::system().t(
            "add record bf://{name}: a standing grant already opens it to sessions",
            &[("name", r)],
        ))?;
    }
    Ok(())
}

fn add_mailbox(b: &Broker, body: &Value) -> Res<Value> {
    let text = |k: &str| body[k].as_str().map(str::trim).filter(|s| !s.is_empty());
    let address = text("address")
        .ok_or("enter the mail address")?
        .to_ascii_lowercase();
    let domain = match address.split_once('@') {
        Some((name, domain)) if !name.is_empty() && domain.contains('.') => domain,
        _ => return Err("the mail address is malformed: it must be name@domain".into()),
    };
    // The server may be named with its port: imap.example.com:1993.
    let (named, port) = match text("host").map(|h| h.rsplit_once(':').unwrap_or((h, ""))) {
        Some((h, p)) => (Some(h), p.parse::<u16>().ok()),
        None => (None, None),
    };
    let host = match named {
        Some(h) => h.to_ascii_lowercase(),
        None => MAIL_SERVERS
            .iter()
            .find(|(d, _, _)| *d == domain)
            .map(|(_, h, _)| h.to_string())
            .ok_or("this address needs a mail server: choose Google Workspace or enter the IMAP server")?,
    };
    let mut password = body["password"].as_str().unwrap_or("").to_string();
    if host == "imap.gmail.com" {
        // Google shows an app password in four groups; the spaces are not part of it.
        password.retain(|c| !c.is_whitespace());
    }
    if password.is_empty() {
        return Err("enter the app password".into());
    }
    let m = mail::Mailbox {
        kind: "imap".into(),
        host,
        port: port
            .or(body["port"].as_u64().and_then(|p| u16::try_from(p).ok()))
            .unwrap_or(993),
        user: address.clone(),
        password,
        folder: "INBOX".into(),
        // A test vault may talk to a stand-in server on this computer without TLS; a real
        // vault never does, whatever the page sends (`Imap::connect`).
        tls: body["tls"]
            .as_bool()
            .unwrap_or(!(b.test_mode && named == Some("127.0.0.1"))),
    };
    // Nothing is saved until the server has let this name and password in.
    let messages = mail::probe(&m, b.test_mode).map_err(|e| {
        if e.contains("did not accept") {
            format!("{e}. Check the address, and that this is the app password and not the mail password")
        } else {
            e
        }
    })?;
    let items = b.store.read()?.items;
    let boxes: Vec<(String, String)> = items
        .iter()
        .filter(|(_, i)| i.kind == Kind::Mailbox)
        .filter_map(|(r, i)| Some((r.clone(), mail::Mailbox::parse(&i.value).ok()?.user)))
        .collect();
    let r = match text("ref") {
        Some(r) => normalize_ref(r)?,
        None => mailbox_ref(&boxes, &address),
    };
    match items.get(&r) {
        Some(i) if i.kind != Kind::Mailbox => {
            return Err(format!(
                "record bf://{r} already exists, and it is not a mailbox"
            ));
        }
        Some(_) => {
            b.owner_present(&lang::system().t("replace mailbox bf://{name}", &[("name", &r)]))?
        }
        None => confirm_new(b, &r)?,
    }
    b.put_item(&r, &m.to_value(), Kind::Mailbox, true, Some(&address), None)?;
    b.audit.record(
        "set",
        std::slice::from_ref(&r),
        "Blindfold window",
        "mailbox saved after a sign-in check",
        json!({}),
    );
    Ok(json!({"stored": r, "address": address, "messages": messages}))
}

/// A search of the whole home folder can find hundreds of files; the page shows the first ones.
const SHOWN_AT_ONCE: usize = 100;

/// Where the owner may point the search by name; anything else is a path he types.
const PLACES: [(&str, &str); 4] = [
    ("home", ""),
    ("downloads", "Downloads"),
    ("documents", "Documents"),
    ("desktop", "Desktop"),
];

fn find_keys(body: &Value) -> Res<Value> {
    let folder = match body["place"].as_str() {
        Some(place) => {
            let (_, sub) = PLACES
                .iter()
                .find(|(name, _)| *name == place)
                .ok_or("no such place")?;
            let home = std::env::var("HOME").map_err(|_| "the home folder is not known")?;
            PathBuf::from(home).join(sub)
        }
        None => PathBuf::from(body["path"].as_str().map(str::trim).unwrap_or("")),
    };
    if !folder.is_absolute() || !folder.is_dir() {
        return Err(format!(
            "there is no folder «{folder}». Write the whole path, for example /Users/name/Projects",
            folder = folder.display()
        ));
    }
    let (found, closed) = scan::scan_report(std::slice::from_ref(&folder));
    let mut shown = SCANNED.lock().map_err(|_| "a search is running")?;
    shown.clear();
    let more = found.len().saturating_sub(SHOWN_AT_ONCE);
    let found: Vec<Value> = found
        .iter()
        .take(SHOWN_AT_ONCE)
        .map(|f| {
            let (path, mut o) = match f {
                Found::Env { path, names } => (path, json!({"kind": "env", "names": names})),
                Found::Single { path, chars } => (path, json!({"kind": "single", "chars": chars})),
            };
            let (section, name) = scan::suggest(path);
            let section = match f {
                Found::Env { .. } => scan::suggest_env_section(path),
                Found::Single { .. } => section,
            };
            shown.push(path.clone());
            o["path"] = json!(path);
            o["section"] = json!(section);
            o["name"] = json!(name);
            o
        })
        .collect();
    Ok(json!({"folder": folder, "found": found, "more": more, "unreadable": closed}))
}

fn import_found(b: &Broker, body: &Value) -> Res<Value> {
    let path = PathBuf::from(body["path"].as_str().unwrap_or(""));
    if !SCANNED
        .lock()
        .map_err(|_| "a search is running")?
        .contains(&path)
    {
        return Err(
            "this file is not from the last search: press «Find keys in a folder» again".into(),
        );
    }
    let target = "Blindfold window";
    if let Some(section) = body["section"].as_str().filter(|s| !s.is_empty()) {
        let existing = b.store.read()?.items;
        for (r, _, _) in Broker::env_refs(&path, section)? {
            if !existing.contains_key(&r) && b.granted_ahead(&r)? {
                confirm_new(b, &r)?;
                break;
            }
        }
        let (added, skipped) = b.import_env(&path, section)?;
        b.audit
            .record("set", &added, target, "moved from a file", json!({}));
        return Ok(json!({"added": added, "skipped": skipped}));
    }
    let r = normalize_ref(body["ref"].as_str().unwrap_or(""))?;
    confirm_new(b, &r)?;
    let r = b.import_file(&path, &r, None)?;
    b.audit.record(
        "set",
        std::slice::from_ref(&r),
        target,
        "moved from a file",
        json!({}),
    );
    Ok(json!({"added": [r], "skipped": []}))
}

fn action(path: &str, body: &Value, on_tray: &dyn Fn(bool)) -> Res<Value> {
    let b = Broker::open()?;
    match path {
        "/api/mailbox" => add_mailbox(&b, body),
        "/api/scan" => find_keys(body),
        // The answer names the code, never holds it: the code is shown in Blindfold's own dialog.
        "/api/backup" => match body["now"].as_bool() {
            Some(true) => b.backup_status(true),
            _ => b.backup_setup(
                body["folder"].as_str(),
                body["new_code"].as_bool().unwrap_or(false),
            ),
        },
        "/api/import" => import_found(&b, body),
        "/api/approve" => {
            let approved = b.approve(
                &ids(body),
                Some(30),
                body["once"].as_bool().unwrap_or(false),
            )?;
            Ok(json!({"approved": approved.len()}))
        }
        "/api/deny" => Ok(json!({"denied": b.deny(&ids(body))?})),
        "/api/revoke" => Ok(json!({"revoked": b.revoke(&ids(body))?})),
        "/api/item" => {
            let r = normalize_ref(body["ref"].as_str().unwrap_or(""))?;
            let value = body["value"].as_str().unwrap_or("");
            let kind = match body["kind"].as_str() {
                Some("personal") => Kind::Personal,
                Some("totp") => Kind::Totp,
                Some("mailbox") => {
                    return Err(
                        "a mailbox is added with the «Mailbox» button: it is saved after a sign-in check"
                            .into(),
                    );
                }
                _ => Kind::Secret,
            };
            if b.store.read()?.items.contains_key(&r) {
                b.owner_present(
                    &lang::system().t("replace the value of bf://{name}", &[("name", &r)]),
                )?;
            } else {
                confirm_new(&b, &r)?;
            }
            let text = |k: &str| body[k].as_str().filter(|s| !s.is_empty());
            b.put_item(
                &r,
                value,
                kind,
                !body["visible"].as_bool().unwrap_or(false),
                text("label"),
                text("note"),
            )?;
            b.audit.record(
                "set",
                std::slice::from_ref(&r),
                "Blindfold window",
                "saved by the owner",
                json!({}),
            );
            Ok(json!({"stored": r}))
        }
        "/api/item/delete" => {
            let r = normalize_ref(body["ref"].as_str().unwrap_or(""))?;
            if !b.store.read()?.items.contains_key(&r) {
                return Err(format!("there is no record bf://{r}"));
            }
            b.owner_present(
                &lang::system().t("delete record bf://{name} for good", &[("name", &r)]),
            )?;
            b.store.update(|v| {
                v.items.remove(&r);
                Ok(())
            })?;
            b.audit.record(
                "rm",
                std::slice::from_ref(&r),
                "Blindfold window",
                "deleted by the owner",
                json!({}),
            );
            Ok(json!({"removed": r}))
        }
        "/api/settings" => {
            let dir = b.store.dir();
            if let Some(code) = body["language"].as_str() {
                if code != "auto" && Lang::from_code(code).is_none() {
                    return Err("there is no such language".into());
                }
                set_config(dir, "language", json!(code))?;
                return Ok(json!({"language": code}));
            }
            let on = body["tray"]
                .as_bool()
                .ok_or("the setting's value is missing")?;
            set_tray_wanted(dir, on)?;
            on_tray(on);
            Ok(json!({"tray": on}))
        }
        _ => Err("no such action".into()),
    }
}

// ---------- server ----------

pub fn bind(port: u16) -> Res<tiny_http::Server> {
    tiny_http::Server::http(("127.0.0.1", port)).map_err(|e| format!("port {port} is taken: {e}"))
}

fn header<'a>(req: &'a tiny_http::Request, name: &str) -> Option<&'a str> {
    req.headers()
        .iter()
        .find(|h| h.field.as_str().as_str().eq_ignore_ascii_case(name))
        .map(|h| h.value.as_str())
}

fn respond(req: tiny_http::Request, status: u16, content_type: &str, body: String) {
    let mut resp = tiny_http::Response::from_string(body).with_status_code(status);
    for (k, v) in [
        ("Content-Type", content_type),
        ("Cache-Control", "no-store"),
        ("X-Frame-Options", "DENY"),
        ("Referrer-Policy", "no-referrer"),
        (
            "Content-Security-Policy",
            "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; form-action 'none'; base-uri 'none'",
        ),
    ] {
        resp.add_header(tiny_http::Header::from_bytes(k.as_bytes(), v.as_bytes()).unwrap());
    }
    let _ = req.respond(resp);
}

/// Serves until the process ends. `on_tray` is told when the owner switches the icon on or off.
pub fn serve(
    server: tiny_http::Server,
    port: u16,
    token: String,
    tray_running: bool,
    on_tray: impl Fn(bool),
) {
    let hosts = [format!("127.0.0.1:{port}"), format!("localhost:{port}")];
    let origins = [
        format!("http://127.0.0.1:{port}"),
        format!("http://localhost:{port}"),
    ];
    let home = crate::store::home();
    for mut req in server.incoming_requests() {
        // The owner can change the language while the window is open.
        let lang = lang::owner(&home);
        // A page on another site that points a name at 127.0.0.1 arrives with its own Host.
        if !header(&req, "Host").is_some_and(|h| hosts.iter().any(|x| x == h)) {
            respond(
                req,
                403,
                "text/plain; charset=utf-8",
                lang.t(
                    "This window opens only at this computer's own address.",
                    &[],
                ),
            );
            continue;
        }
        let full = req.url().to_string();
        let (path, query) = full.split_once('?').unwrap_or((&full, ""));
        let post = *req.method() == tiny_http::Method::Post;
        if path == "/" && !post {
            let given = query
                .split('&')
                .find_map(|kv| kv.strip_prefix("t="))
                .unwrap_or("");
            if given == token {
                respond(
                    req,
                    200,
                    "text/html; charset=utf-8",
                    PAGE.replace("__TOKEN__", &token),
                );
            } else {
                respond(
                    req,
                    403,
                    "text/html; charset=utf-8",
                    format!(
                        "<!doctype html><meta charset=utf-8><title>Blindfold</title><body style=\"font:16px -apple-system,sans-serif;padding:40px\">{}",
                        lang.t(
                            "Open the Blindfold window from the menu bar icon or with the command blindfold ui.",
                            &[]
                        )
                    ),
                );
            }
            continue;
        }
        let json_type = "application/json; charset=utf-8";
        // What went wrong is shown to the owner on the page, so it is said in his language.
        let fail = |text: &str| json!({"error": lang.message(text)}).to_string();
        if header(&req, "X-Blindfold-Token") != Some(token.as_str()) {
            respond(req, 403, json_type, fail("no access"));
            continue;
        }
        if header(&req, "Origin").is_some_and(|o| !origins.iter().any(|x| x == o)) {
            respond(req, 403, json_type, fail("a request from another page"));
            continue;
        }
        let result = if !post {
            match path {
                "/api/state" => state(tray_running),
                "/api/texts" => Ok(lang.texts()),
                _ => Err("no such address".into()),
            }
        } else {
            let mut text = String::new();
            let _ = req.as_reader().take(256 * 1024).read_to_string(&mut text);
            match serde_json::from_str::<Value>(&text) {
                Ok(body) => action(path, &body, &on_tray),
                Err(_) => Err("the request body is not JSON".into()),
            }
        };
        match result {
            Ok(v) => respond(req, 200, json_type, v.to_string()),
            Err(e) => respond(req, 400, json_type, fail(&e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mailbox_gets_a_name_the_owner_does_not_have_to_invent() {
        let pair = |r: &str, u: &str| (r.to_string(), u.to_string());
        assert_eq!(mailbox_ref(&[], "me@gmail.com"), "mail/main");
        let one = [pair("mail/main", "me@gmail.com")];
        assert_eq!(mailbox_ref(&one, "me@gmail.com"), "mail/main");
        assert_eq!(
            mailbox_ref(&one, "Ivan.Petrov+work@corp.kz"),
            "mail/ivan-petrov-work"
        );
        let renamed = [pair("mail/old", "me@gmail.com")];
        assert_eq!(mailbox_ref(&renamed, "me@gmail.com"), "mail/old");
        assert_eq!(mailbox_ref(&renamed, "other@gmail.com"), "mail/main");
    }
}
