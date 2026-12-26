//! Every operation goes the same way: establish the destination, find the owner's grant for it,
//! deliver the value, clean what comes back, write the journal.

use crate::audit::Audit;
use crate::desk::{self, Desktop};
use crate::keys::KeySource;
use crate::model::*;
use crate::owner::{AWAY_AFTER_SECS, Decision, Owner};
use crate::policy::{self, Target};
use crate::redact::Redactor;
use crate::store::Store;
use crate::web::{self, Browser};
use crate::{Res, http, mail, now, otp, random_id, run};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub struct Broker {
    pub store: Store,
    pub owner: Box<dyn Owner>,
    pub browser: Box<dyn Browser>,
    pub desktop: Box<dyn Desktop>,
    pub runner: Box<dyn run::Runner>,
    pub audit: Audit,
    pub test_mode: bool,
}

/// What a caller may do with an item it names.
fn deliverable(item: &Item) -> Res<String> {
    match item.kind {
        Kind::Totp => otp::totp(&otp::seed_from(&item.value)?, now()),
        Kind::Mailbox => Err(MAILBOX_ONLY.into()),
        _ => Ok(item.value.clone()),
    }
}

const MAILBOX_ONLY: &str = "this is a mailbox access record: only mail_code reads it, it is not put into a command, a request or a field";

/// A message counts as sent for this sign-in if the server received it this long before the call.
const FRESH_MAIL_SECS: i64 = 120;

/// The name of an application as the owner or the agent wrote it. Some applications are never
/// a destination, see `desk::refused`.
fn app_name(raw: &str) -> Res<String> {
    let a = raw.trim();
    if a.chars().filter(|c| c.is_alphanumeric()).count() < 3 || a.chars().any(char::is_control) {
        return Err(format!("«{raw}» does not look like an application name"));
    }
    if let Some(why) = desk::refused(a) {
        return Err(why.into());
    }
    Ok(a.to_string())
}

fn sender_domain(raw: &str) -> Res<String> {
    let d = raw.trim().trim_start_matches('@').to_ascii_lowercase();
    let ok = d.split('.').filter(|l| !l.is_empty()).count() >= 2
        && d.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'));
    if ok {
        Ok(d)
    } else {
        Err(format!(
            "«{raw}» does not look like a sender's domain, it must look like stripe.com"
        ))
    }
}

fn redactor(data: &VaultData) -> Redactor {
    Redactor::new(
        data.items
            .iter()
            .filter(|(_, i)| i.hidden)
            .map(|(r, i)| (r.as_str(), i.value.as_str())),
    )
}

impl Broker {
    pub fn open() -> Res<Broker> {
        let source = KeySource::from_env();
        let dir = crate::store::home();
        let store = Store::open(&dir, &source)?;
        Ok(Self::with(store, &source))
    }

    pub fn with(store: Store, source: &KeySource) -> Broker {
        let browser: Box<dyn Browser> = match std::env::var_os("BLINDFOLD_TEST_BROWSER") {
            Some(p) if source.is_test() => Box::new(web::FileBrowser {
                path: PathBuf::from(p),
            }),
            _ => crate::platform::system_browser(),
        };
        let desktop: Box<dyn Desktop> = match std::env::var_os("BLINDFOLD_TEST_DESKTOP") {
            Some(p) if source.is_test() => Box::new(desk::FileDesktop {
                path: PathBuf::from(p),
            }),
            _ => Box::new(crate::platform::SystemDesktop),
        };
        Broker {
            runner: Box::new(run::LocalRunner),
            desktop,
            audit: Audit::new(store.dir()),
            owner: crate::owner::for_source(source),
            browser,
            test_mode: source.is_test(),
            store,
        }
    }

    // ---------- what the model may see ----------

    pub fn list(&self) -> Res<Value> {
        let data = self.store.read()?;
        let t = now();
        Ok(json!({
            "items": data.items.iter().map(|(r, i)| {
                let mut o = json!({"ref": format!("bf://{r}"), "kind": i.kind, "hidden": i.hidden, "label": i.label, "note": i.note});
                if i.shown() { o["value"] = json!(i.value); }
                o
            }).collect::<Vec<_>>(),
            "grants": data.grants.iter().filter(|g| policy::live(g, t)).map(|g| json!({"id": g.id, "allows": g.describe()})).collect::<Vec<_>>(),
            "waiting_for_owner": data.pending.iter().map(|p| json!({"id": p.id, "asks": p.proposal.describe()})).collect::<Vec<_>>(),
        }))
    }

    // ---------- permission ----------

    /// Returns the ids of the grants this use will spend, or says why it cannot go ahead.
    fn authorize(
        &self,
        op: &str,
        refs: &[String],
        action: Option<&str>,
        target: &Target,
        reason: &str,
    ) -> Res<Vec<String>> {
        let data = self.store.read()?;
        for r in refs {
            let Some(item) = data.items.get(r) else {
                return Err(format!(
                    "the vault has no record bf://{r}. Look in list for the same value under another name; if there is none, get it yourself where you can (generate for a new password, a sign-up or a sign-in, then web_capture for the key it issues). ask_owner is for a value only the owner has"
                ));
            };
            // The mailbox goes to the mail reader and nowhere else, whatever a grant says.
            if (item.kind == Kind::Mailbox) != (op == "mail_code") {
                return Err(if op == "mail_code" {
                    format!("bf://{r} is not a mailbox record")
                } else {
                    MAILBOX_ONLY.to_string()
                });
            }
        }
        let cov = policy::cover(&data.grants, refs, action, target, now());
        let mut ids: Vec<String> = cov
            .grants
            .iter()
            .map(|&i| data.grants[i].id.clone())
            .collect();
        if cov.complete() {
            return Ok(ids);
        }
        let proposal = Grant {
            id: random_id("g")?,
            refs: cov.missing_refs,
            actions: cov.missing_action.into_iter().collect(),
            dest: target.exact_dest(),
            reason: reason.to_string(),
            created: now(),
            expires: None,
            uses_left: None,
            uses: 0,
        };
        match self.propose(proposal) {
            Ok(id) => {
                ids.push(id);
                Ok(ids)
            }
            Err(e) => {
                self.audit
                    .record(op, refs, &target.describe(), "no grant", json!({"why": e}));
                Err(e)
            }
        }
    }

    /// Puts the request to the owner. Ok(id) is a grant that now exists.
    fn propose(&self, proposal: Grant) -> Res<String> {
        // The owner reads the same title and lines here as on the page, in his language.
        let lang = self.lang();
        let (title, lines) = crate::ui::present(&proposal, lang);
        let reason = if proposal.reason.is_empty() {
            lang.t("none given", &[])
        } else {
            proposal.reason.clone()
        };
        let text = format!(
            "{}\n\n{title}\n{}\n\n{}",
            lang.t("A Claude session asks for permission.", &[]),
            lines.join("\n"),
            lang.t(
                "The session's explanation: {reason}",
                &[("reason", &reason)]
            ),
        );
        let at_keyboard = self.owner.idle_secs() < AWAY_AFTER_SECS;
        let decision = if at_keyboard {
            self.owner.decide(lang, &text)
        } else {
            Decision::NoAnswer
        };
        // Every answer the owner gives in the dialog is written down, like one from the queue.
        let decided = |op: &str, outcome: &str, extra: Value| {
            self.audit.record(
                op,
                &proposal.refs,
                &proposal.dest.describe(),
                outcome,
                extra,
            )
        };
        match decision {
            Decision::Deny => {
                decided("deny", "denied by the owner", json!({"by": "dialog"}));
                Err("the owner denied the request in the Blindfold dialog. Do not repeat the call; tell the owner the step stays with him".into())
            }
            Decision::Once | Decision::Days(_) => {
                let sys = crate::lang::system();
                if !self.owner.presence(&sys.t(
                    "allow a Claude session: {what}",
                    &[("what", &clip(&proposal.short(sys), 160))],
                )) {
                    decided(
                        "approve",
                        "not confirmed by the owner",
                        json!({"by": "dialog"}),
                    );
                    return Err(format!(
                        "the owner did not confirm the grant ({})",
                        crate::platform::PRESENCE
                    ));
                }
                let mut g = proposal.clone();
                let term = match decision {
                    Decision::Once => {
                        g.uses_left = Some(1);
                        "once".to_string()
                    }
                    Decision::Days(d) => {
                        g.expires = Some(now() + d as i64 * 86400);
                        format!("{d} days")
                    }
                    _ => String::new(),
                };
                let id = g.id.clone();
                self.store.update(|v| {
                    v.grants.push(g);
                    Ok(())
                })?;
                decided(
                    "approve",
                    "approved by the owner",
                    json!({"grant": id, "by": "dialog", "term": term}),
                );
                Ok(id)
            }
            Decision::NoAnswer => {
                let id = self.queue(proposal)?;
                self.owner.notify(&lang.t(
                    "A Claude session waits for permission. Approve it in the Blindfold window",
                    &[],
                ));
                Err(format!(
                    "the owner has not granted this, request {id} is queued. The owner approves it at the computer: the Blindfold window, tab Waiting for you, or `blindfold approve` ({how}). Go on with work that does not depend on it; repeat this call after the approval. If everything else is done, ask the owner once and name the window",
                    how = crate::platform::PRESENCE
                ))
            }
        }
    }

    fn queue(&self, proposal: Grant) -> Res<String> {
        self.store.update(|v| {
            if let Some(p) = v.pending.iter().find(|p| {
                p.proposal.refs == proposal.refs
                    && p.proposal.actions == proposal.actions
                    && p.proposal.dest == proposal.dest
            }) {
                return Ok(p.id.clone());
            }
            let id = random_id("p")?;
            v.pending.push(Pending {
                id: id.clone(),
                proposal,
                requested: now(),
                cwd: std::env::current_dir()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default(),
            });
            Ok(id)
        })
    }

    fn spend(&self, ids: &[String]) -> Res<()> {
        self.store.update(|v| {
            policy::spend(&mut v.grants, ids);
            Ok(())
        })
    }

    /// The agent names in advance everything a task will need; the owner approves it in one go.
    pub fn request_grant(
        &self,
        refs: &[String],
        actions: &[String],
        dest: Dest,
        reason: &str,
    ) -> Res<Value> {
        let proposal = self.checked_grant(refs, actions, dest, reason)?;
        let data = self.store.read()?;
        if let Some(g) = data.grants.iter().find(|g| {
            policy::live(g, now())
                && g.dest == proposal.dest
                && proposal.refs.iter().all(|r| g.refs.contains(r))
                && proposal.actions.iter().all(|a| g.actions.contains(a))
        }) {
            return Ok(json!({"status": "already_granted", "grant": g.id, "allows": g.describe()}));
        }
        let described = proposal.describe();
        match self.propose(proposal) {
            Ok(id) => {
                self.audit.record(
                    "request_grant",
                    refs,
                    &described,
                    "allowed",
                    json!({"grant": id}),
                );
                Ok(json!({"status": "granted", "grant": id, "allows": described}))
            }
            Err(e) => {
                self.audit.record(
                    "request_grant",
                    refs,
                    &described,
                    "no grant",
                    json!({"why": e}),
                );
                Err(e)
            }
        }
    }

    /// Validates a grant written by a person or proposed by an agent.
    pub fn checked_grant(
        &self,
        refs: &[String],
        actions: &[String],
        dest: Dest,
        reason: &str,
    ) -> Res<Grant> {
        let mut refs: Vec<String> = refs
            .iter()
            .map(|r| normalize_ref_pattern(r))
            .collect::<Res<_>>()?;
        // For a command the references are the ones its variables and standard input carry.
        let dest = match dest {
            Dest::Command {
                program,
                argv,
                env,
                stdin,
                stdin_text,
            } => {
                let mut bound = BTreeMap::new();
                for (name, r) in env {
                    if !run::valid_env_name(&name) {
                        return Err(format!(
                            "«{name}» is not fit for an environment variable name"
                        ));
                    }
                    bound.insert(name, normalize_ref_pattern(&r)?);
                }
                let stdin = stdin.as_deref().map(normalize_ref_pattern).transpose()?;
                if stdin.is_some() && stdin_text.is_some() {
                    return Err("there is one standard input: either one value (stdin) or a text with placeholders (stdin_text)".into());
                }
                let in_text: Vec<String> = stdin_text
                    .as_deref()
                    .map(http::refs_in)
                    .unwrap_or_default()
                    .iter()
                    .map(|r| normalize_ref(r))
                    .collect::<Res<_>>()?;
                for r in bound.values().chain(stdin.iter()).chain(in_text.iter()) {
                    if !refs.contains(r) {
                        refs.push(r.clone());
                    }
                }
                if bound.is_empty() && stdin.is_none() && in_text.is_empty() {
                    return Err("for a command, say where each value goes: env {NAME: bf://section/name}, stdin, or stdin_text with placeholders {{bf://section/name}}".into());
                }
                Dest::Command {
                    program,
                    argv,
                    env: bound,
                    stdin,
                    stdin_text,
                }
            }
            other => other,
        };
        for r in &refs {
            if r.split('/').next().is_none_or(|first| first.contains('*')) || !r.contains('/') {
                return Err(format!(
                    "pattern «{r}» is too wide: the first section is written in full, for example hubspot/*"
                ));
            }
        }
        for a in actions {
            if a.is_empty() || !a.chars().all(|c| c.is_ascii_lowercase() || c == '_') {
                return Err(format!(
                    "act «{a}» is malformed: lowercase Latin letters and _, for example accept_terms"
                ));
            }
        }
        if refs.is_empty() && actions.is_empty() {
            return Err("the grant has neither references nor acts".into());
        }
        let check_hosts = |hosts: &[String]| -> Res<Vec<String>> {
            if hosts.is_empty() {
                return Err("no address is named".into());
            }
            hosts
                .iter()
                .map(|h| {
                    let h = h.trim().to_ascii_lowercase();
                    let base = h.strip_prefix("*.").unwrap_or(&h);
                    let labels = base.split(':').next().unwrap_or("").split('.').filter(|l| !l.is_empty()).count();
                    let local = base.starts_with("localhost") || base.starts_with("127.0.0.1");
                    if base.contains('*') || base.contains('/') || (labels < 2 && !local) {
                        return Err(format!("address «{h}» does not fit: it must be a host like app.example.com or *.example.com"));
                    }
                    Ok(h)
                })
                .collect()
        };
        let dest = match dest {
            Dest::Command {
                program,
                argv,
                env,
                stdin,
                stdin_text,
            } => {
                if argv.iter().rev().skip(1).any(|a| a == "**") {
                    return Err("«**» is allowed only as the last argument".into());
                }
                Dest::Command {
                    program: self.runner.resolve(&program, None)?,
                    argv,
                    env,
                    stdin,
                    stdin_text,
                }
            }
            Dest::Http {
                hosts,
                methods,
                path_prefix,
            } => Dest::Http {
                hosts: check_hosts(&hosts)?,
                methods: methods.iter().map(|m| m.to_ascii_uppercase()).collect(),
                path_prefix,
            },
            Dest::Web { hosts } => Dest::Web {
                hosts: check_hosts(&hosts)?,
            },
            Dest::Mail { from, hosts, apps } => {
                if refs.is_empty() {
                    return Err("for mail, name the mailbox record: refs [bf://mail/name]".into());
                }
                if !actions.is_empty() {
                    return Err("a mail grant has no acts".into());
                }
                if hosts.is_empty() && apps.is_empty() {
                    return Err(
                        "say where the code from a message goes: sites or applications".into(),
                    );
                }
                Dest::Mail {
                    from: check_hosts(&from)?,
                    hosts: if hosts.is_empty() {
                        hosts
                    } else {
                        check_hosts(&hosts)?
                    },
                    apps: apps.iter().map(|a| app_name(a)).collect::<Res<_>>()?,
                }
            }
            Dest::App { apps } => {
                if apps.is_empty() {
                    return Err("no application is named".into());
                }
                if !actions.is_empty() {
                    return Err("a grant for an application window has no acts".into());
                }
                Dest::App {
                    apps: apps.iter().map(|a| app_name(a)).collect::<Res<_>>()?,
                }
            }
        };
        Ok(Grant {
            id: random_id("g")?,
            refs,
            actions: actions.to_vec(),
            dest,
            reason: reason.to_string(),
            created: now(),
            expires: None,
            uses_left: None,
            uses: 0,
        })
    }

    // ---------- delivery ----------

    #[allow(clippy::too_many_arguments)]
    pub fn run(
        &self,
        argv: &[String],
        env: &BTreeMap<String, String>,
        stdin_ref: Option<&str>,
        stdin_text: Option<&str>,
        cwd: Option<&str>,
        timeout_secs: u64,
        reason: &str,
    ) -> Res<Value> {
        let (name, args) = argv.split_first().ok_or("argv is empty")?;
        let cwd_path = cwd.map(PathBuf::from);
        let program = self.runner.resolve(name, cwd_path.as_deref())?;
        let mut refs = Vec::new();
        let mut env_refs = BTreeMap::new();
        for (k, r) in env {
            if !run::valid_env_name(k) {
                return Err(format!("«{k}» is not fit for an environment variable name"));
            }
            if !r.trim().starts_with("bf://") {
                return Err(format!(
                    "the value of variable {k} is given as a reference bf://section/name. The owner saves a value that is not secret in the Blindfold window: Records → Key or password → More → May be shown to the model"
                ));
            }
            let r = normalize_ref(r)?;
            if !refs.contains(&r) {
                refs.push(r.clone());
            }
            env_refs.insert(k.clone(), r);
        }
        let stdin_ref = stdin_ref.map(normalize_ref).transpose()?;
        if let Some(r) = &stdin_ref
            && !refs.contains(r)
        {
            refs.push(r.clone());
        }
        if stdin_ref.is_some() && stdin_text.is_some() {
            return Err("there is one standard input: either one value (stdin) or a text with placeholders (stdin_text)".into());
        }
        for r in stdin_text.map(http::refs_in).unwrap_or_default() {
            let r = normalize_ref(&r)?;
            if !refs.contains(&r) {
                refs.push(r);
            }
        }
        if refs.is_empty() {
            return Err(
                "the call has no bf:// reference. Run a command without secrets the usual way"
                    .into(),
            );
        }
        let target = Target::Command {
            program: program.clone(),
            argv: args.to_vec(),
            env: env_refs.clone(),
            stdin: stdin_ref.clone(),
            stdin_text: stdin_text.map(String::from),
        };
        let grants = self.authorize("run", &refs, None, &target, reason)?;
        let data = self.store.read()?;
        let value = |r: &String| deliverable(&data.items[r]);
        let mut env_values = BTreeMap::new();
        for (k, r) in &env_refs {
            env_values.insert(k.clone(), value(r)?);
        }
        let mut stdin = stdin_ref.as_ref().map(value).transpose()?;
        if let Some(text) = stdin_text {
            // Every placeholder was authorized above, so each one has a value.
            let value_of = |name: &str| data.items.get(name).and_then(|i| deliverable(i).ok());
            stdin = Some(http::substitute(text, http::Encode::Raw, &value_of));
        }
        let out = self.runner.run(run::RunSpec {
            program,
            args: args.to_vec(),
            env: env_values,
            stdin,
            cwd: cwd_path,
            timeout: Duration::from_secs(timeout_secs.clamp(1, 900)),
        })?;
        self.spend(&grants)?;
        let red = redactor(&data);
        self.audit.record(
            "run",
            &refs,
            &target.describe(),
            if out.timed_out { "timed out" } else { "done" },
            json!({"exit_code": out.exit_code, "grants": grants}),
        );
        Ok(
            json!({"exit_code": out.exit_code, "timed_out": out.timed_out, "stdout": red.clean(&out.stdout), "stderr": red.clean(&out.stderr)}),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn http(
        &self,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        body: Option<&str>,
        capture: &[(String, String)],
        timeout_secs: u64,
        reason: &str,
    ) -> Res<Value> {
        let target = http::target_of(method, url)?;
        let mut refs: Vec<String> = Vec::new();
        let texts = std::iter::once(url)
            .chain(headers.iter().map(|(_, v)| v.as_str()))
            .chain(body);
        for t in texts {
            for r in http::refs_in(t) {
                let r = normalize_ref(&r)?;
                if !refs.contains(&r) {
                    refs.push(r);
                }
            }
        }
        if headers.iter().any(|(k, _)| k.contains("{{")) {
            return Err("a placeholder in a header name is not supported".into());
        }
        if refs.is_empty() {
            return Err("the request has no {{bf://…}} placeholder. Send a request without secrets the usual way".into());
        }
        let capture: Vec<(String, String)> = capture
            .iter()
            .map(|(p, r)| Ok((p.clone(), normalize_ref(r)?)))
            .collect::<Res<_>>()?;
        let before = self.store.read()?;
        // Replacing a stored value needs the owner's grant like using it does.
        let mut need = refs.clone();
        for (_, r) in &capture {
            if before.items.contains_key(r) && !need.contains(r) {
                need.push(r.clone());
            }
        }
        let grants = self.authorize("http", &need, None, &target, reason)?;
        let data = self.store.read()?;
        let value_of = |name: &str| data.items.get(name).and_then(|i| deliverable(i).ok());
        let url_final = http::substitute(url, http::Encode::Percent, &value_of);
        let headers_final: Vec<(String, String)> = headers
            .iter()
            .map(|(k, v)| (k.clone(), http::substitute(v, http::Encode::Raw, &value_of)))
            .collect();
        let body_final = body.map(|b| http::substitute(b, http::body_encoding(headers), &value_of));
        let resp = http::send(
            method,
            &url_final,
            &headers_final,
            body_final.as_deref(),
            Duration::from_secs(timeout_secs.clamp(1, 300)),
        )?;
        self.spend(&grants)?;
        let mut captured = Vec::new();
        let mut capture_errors = Vec::new();
        if !capture.is_empty() {
            match serde_json::from_str::<Value>(&resp.body) {
                Ok(parsed) => {
                    for (pointer, r) in &capture {
                        match parsed.pointer(pointer).and_then(|v| {
                            v.as_str()
                                .map(str::to_string)
                                .or_else(|| v.is_number().then(|| v.to_string()))
                        }) {
                            Some(v) if !v.is_empty() => {
                                self.put_item(r, &v, Kind::Secret, true, None, None)?;
                                captured.push(format!("bf://{r}"));
                            }
                            _ => capture_errors
                                .push(format!("the response has no string at pointer {pointer}")),
                        }
                    }
                }
                Err(_) => capture_errors
                    .push("the response is not JSON, there is nothing to save from it".to_string()),
            }
        }
        let red = redactor(&self.store.read()?);
        self.audit.record(
            "http",
            &refs,
            &target.describe(),
            "done",
            json!({"status": resp.status, "captured": captured, "grants": grants}),
        );
        Ok(json!({
            "status": resp.status,
            "content_type": resp.content_type,
            "location": resp.location.map(|l| red.clean(&l)),
            "body": red.clean(&resp.body),
            "body_truncated": resp.truncated,
            "captured": captured,
            "capture_errors": capture_errors,
        }))
    }

    pub fn web_fill(
        &self,
        site: &str,
        r: &str,
        selector: Option<&str>,
        url_contains: Option<&str>,
        method: &str,
        reason: &str,
    ) -> Res<Value> {
        let host = web::host_of(site)?;
        let r = normalize_ref(r)?;
        let target = Target::Web { host: host.clone() };
        let refs = vec![r.clone()];
        let grants = self.authorize("web_fill", &refs, None, &target, reason)?;
        let data = self.store.read()?;
        let value = deliverable(&data.items[&r])?;
        let tab = web::pick_tab(&self.browser.tabs()?, &host, url_contains)?;
        let field = self.put_into_page(&tab, &host, selector, method, &value)?;
        self.spend(&grants)?;
        self.audit.record(
            "web_fill",
            &refs,
            &target.describe(),
            "pasted",
            json!({"page": tab.page(), "field": field, "grants": grants}),
        );
        Ok(json!({"filled": true, "page": tab.page(), "field": field}))
    }

    fn put_into_page(
        &self,
        tab: &web::Tab,
        host: &str,
        selector: Option<&str>,
        method: &str,
        value: &str,
    ) -> Res<String> {
        match method {
            "paste" => {
                self.browser.paste(tab, value)?;
                Ok("the focused field".to_string())
            }
            _ => web::parse_reply(
                &self
                    .browser
                    .exec(tab, &web::fill_js(host, selector, value))?,
                host,
            ),
        }
    }

    /// The application in front must be the one named; then the value goes into its focused field.
    fn put_into_app(&self, app: &str, value: &str) -> Res<()> {
        let front = self.desktop.frontmost()?;
        // A grant may be a pattern; the window actually in front is judged by its own name.
        if let Some(why) = desk::refused(&front) {
            return Err(why.into());
        }
        if front != app {
            return Err(format!(
                "the window in front is application «{front}», not «{app}». Click the right field of that application and try again"
            ));
        }
        self.desktop.paste(app, value).map_err(|e| {
            if e.contains("front changed") {
                format!("window «{app}» left the front, the value was not pasted")
            } else {
                e
            }
        })
    }

    /// Puts a vault value into the focused field of an application's front window.
    pub fn app_fill(&self, app: &str, r: &str, reason: &str) -> Res<Value> {
        let app = app_name(app)?;
        let r = normalize_ref(r)?;
        let target = Target::App { app: app.clone() };
        let refs = vec![r.clone()];
        let grants = self.authorize("app_fill", &refs, None, &target, reason)?;
        let data = self.store.read()?;
        let value = deliverable(&data.items[&r])?;
        self.put_into_app(&app, &value)?;
        self.spend(&grants)?;
        self.audit.record(
            "app_fill",
            &refs,
            &target.describe(),
            "pasted",
            json!({"grants": grants}),
        );
        Ok(json!({"filled": true, "app": app, "field": "the focused field"}))
    }

    /// Takes the sign-in code or the confirmation link from a fresh message of one sender and
    /// uses it where it is for: a page field, an application's focused field, or a new tab for
    /// the link. The message, its subject and the code are not returned.
    #[allow(clippy::too_many_arguments)]
    pub fn mail_code(
        &self,
        mailbox: &str,
        from: &str,
        site: Option<&str>,
        app: Option<&str>,
        kind: &str,
        selector: Option<&str>,
        url_contains: Option<&str>,
        method: &str,
        code_length: Option<usize>,
        link_contains: Option<&str>,
        wait_secs: u64,
        reason: &str,
    ) -> Res<Value> {
        enum To {
            Page(String),
            Link(String),
            App(String),
        }
        let r = normalize_ref(mailbox)?;
        let from = sender_domain(from)?;
        let to = match (kind, site, app) {
            ("code", Some(s), None) => To::Page(web::host_of(s)?),
            ("link", Some(s), None) => To::Link(web::host_of(s)?),
            ("code", None, Some(a)) => To::App(app_name(a)?),
            ("code" | "link", _, _) => {
                return Err("name one place for the code: site (a page) or app (an application window); a link is opened only on a site".into());
            }
            (other, _, _) => return Err(format!("kind «{other}»: it must be code or link")),
        };
        let target = match &to {
            To::Page(host) | To::Link(host) => Target::Mail {
                from: from.clone(),
                host: host.clone(),
            },
            To::App(app) => Target::MailApp {
                from: from.clone(),
                app: app.clone(),
            },
        };
        let refs = vec![r.clone()];
        let grants = self.authorize("mail_code", &refs, None, &target, reason)?;
        let data = self.store.read()?;
        let cfg = mail::Mailbox::parse(&data.items[&r].value)?;
        // A missing tab or a wrong window is found out before the mailbox is opened.
        let tab = match &to {
            To::Page(host) => Some(web::pick_tab(&self.browser.tabs()?, host, url_contains)?),
            To::App(app) => {
                let front = self.desktop.frontmost()?;
                if &front != app {
                    return Err(format!(
                        "the window in front is application «{front}», not «{app}». Click the code field and try again"
                    ));
                }
                None
            }
            To::Link(_) => None,
        };
        let since = now() - FRESH_MAIL_SECS;
        let deadline = std::time::Instant::now() + Duration::from_secs(wait_secs.clamp(0, 150));
        let msg = loop {
            if let Some(m) = mail::recent(&cfg, &from, since, self.test_mode)?
                .into_iter()
                .next()
            {
                break m;
            }
            if std::time::Instant::now() >= deadline {
                self.audit.record(
                    "mail_code",
                    &refs,
                    &target.describe(),
                    "no message",
                    json!({}),
                );
                return Err(format!(
                    "there is no fresh message from {from}. Make sure the service has sent it and repeat the call; old messages are not used"
                ));
            }
            std::thread::sleep(Duration::from_secs(3));
        };
        let received = fmt_time(msg.received);
        // The agent gets the message's age, not a clock time in another zone to misread.
        let age = (now() - msg.received).max(0);
        let (out, outcome) = match &to {
            To::Link(host) => {
                let url = mail::extract_link(&msg, host, link_contains)?;
                self.browser.open(&url)?;
                (
                    json!({"opened": true, "site": host, "from": msg.from_domain, "received_seconds_ago": age}),
                    "link opened",
                )
            }
            To::Page(host) => {
                let tab = tab.expect("a page destination has its tab");
                let code = mail::extract_code(&msg, code_length)?;
                let field = self.put_into_page(&tab, host, selector, method, &code)?;
                (
                    json!({"filled": true, "page": tab.page(), "field": field, "from": msg.from_domain, "received_seconds_ago": age}),
                    "code pasted",
                )
            }
            To::App(app) => {
                let code = mail::extract_code(&msg, code_length)?;
                self.put_into_app(app, &code)?;
                (
                    json!({"filled": true, "app": app, "field": "the focused field", "from": msg.from_domain, "received_seconds_ago": age}),
                    "code pasted",
                )
            }
        };
        self.spend(&grants)?;
        self.audit.record(
            "mail_code",
            &refs,
            &target.describe(),
            outcome,
            json!({"from": msg.from_domain, "received": received, "grants": grants}),
        );
        Ok(out)
    }

    /// Moves a value from the page or the clipboard into the vault without showing it.
    pub fn web_capture(
        &self,
        site: Option<&str>,
        selector: Option<&str>,
        from_clipboard: bool,
        r: &str,
        label: Option<&str>,
        reason: &str,
    ) -> Res<Value> {
        let r = normalize_ref(r)?;
        let exists = self.store.read()?.items.contains_key(&r);
        let (value, source, grants) = if from_clipboard {
            if exists {
                return Err(format!(
                    "record bf://{r} already exists; an existing record is not replaced from the clipboard. Give a new name"
                ));
            }
            (
                self.browser.take_clipboard()?,
                "clipboard".to_string(),
                Vec::new(),
            )
        } else {
            let host = web::host_of(site.ok_or("the site to take the value from is not named")?)?;
            let target = Target::Web { host: host.clone() };
            let grants = if exists {
                self.authorize(
                    "web_capture",
                    std::slice::from_ref(&r),
                    None,
                    &target,
                    reason,
                )?
            } else {
                Vec::new()
            };
            let tab = web::pick_tab(&self.browser.tabs()?, &host, None)?;
            (
                web::parse_reply(
                    &self.browser.exec(&tab, &web::read_js(&host, selector))?,
                    &host,
                )?,
                tab.page(),
                grants,
            )
        };
        let value = value.trim().to_string();
        if value.is_empty() {
            return Err(format!(
                "the source ({source}) is empty, there is nothing to save"
            ));
        }
        self.put_item(&r, &value, Kind::Secret, true, label, None)?;
        self.spend(&grants)?;
        self.audit.record(
            "web_capture",
            std::slice::from_ref(&r),
            &source,
            "saved",
            json!({}),
        );
        Ok(json!({"stored": format!("bf://{r}"), "from": source, "length": value.chars().count()}))
    }

    /// Has the owner allowed this act on this site? The answer is the owner's, given in advance.
    pub fn permit(&self, site: &str, action: &str, reason: &str) -> Res<Value> {
        let host = web::host_of(site)?;
        let target = Target::Web { host: host.clone() };
        let grants = self.authorize("permit", &[], Some(action), &target, reason)?;
        self.spend(&grants)?;
        self.audit.record(
            "permit",
            &[],
            &target.describe(),
            "allowed",
            json!({"action": action, "grants": grants}),
        );
        Ok(
            json!({"allowed": true, "action": action, "site": host, "grant": grants, "basis": format!("the owner allowed this act on this site in Blindfold and confirmed it with {}", crate::platform::PRESENCE)}),
        )
    }

    pub fn generate(&self, r: &str, length: usize, label: Option<&str>) -> Res<Value> {
        let r = normalize_ref(r)?;
        if self.store.read()?.items.contains_key(&r) {
            return Err(format!(
                "record bf://{r} already exists; a new password is not written over it"
            ));
        }
        self.put_item(&r, &otp::password(length)?, Kind::Secret, true, label, None)?;
        self.audit.record(
            "generate",
            std::slice::from_ref(&r),
            "",
            "created",
            json!({}),
        );
        Ok(
            json!({"stored": format!("bf://{r}"), "kind": "password", "length": length.clamp(12, 128)}),
        )
    }

    /// The owner types a value into Blindfold's own box instead of pasting it into the chat.
    /// `kind` says what the value is: `secret` and `personal` are hidden from the model and typed
    /// hidden; `visible` is a value that is not secret (an address, a company's name): the owner
    /// sees what he types, and sessions see the value in `list`. There is no default: with one, a
    /// session that did not think about the kind would make the owner type his own name blind.
    pub fn ask_owner(&self, r: &str, prompt: &str, kind: Option<&str>) -> Res<Value> {
        const KINDS: &str = "visible (not secret: a person's name, an email address, a company name; the owner sees what he types, you see it in list), personal (form data hidden from you: an IBAN, an ID number) or secret (a password, a key, a token)";
        let (kind, hidden) = match kind {
            Some("secret") => (Kind::Secret, true),
            Some("personal") => (Kind::Personal, true),
            Some("visible") => (Kind::Personal, false),
            Some(other) => return Err(format!("kind {other} is not known: {KINDS}")),
            None => {
                return Err(format!(
                    "the owner was not asked: kind is missing. Say what the value is: {KINDS}"
                ));
            }
        };
        let r = normalize_ref(r)?;
        if self.store.read()?.items.contains_key(&r) {
            return Err(format!(
                "record bf://{r} already exists. The owner can replace it in the Blindfold window, tab Records"
            ));
        }
        if self.owner.idle_secs() >= AWAY_AFTER_SECS {
            return Err(format!(
                "the owner is away from the computer. He will add the value of bf://{r} himself in the Blindfold window, tab Records; go on with work that does not depend on it"
            ));
        }
        let lang = self.lang();
        let text = format!(
            "{}\n\n{prompt}\n\n{}",
            lang.t(
                "A Claude session asks for a value for bf://{name}.",
                &[("name", &r)]
            ),
            if hidden {
                lang.t("Only Blindfold will see the value.", &[])
            } else {
                lang.t(
                    "This value is not secret: Claude sessions will see it.",
                    &[],
                )
            },
        );
        let value = self
            .owner
            .ask_value(lang, &text, hidden)
            .ok_or("the owner did not enter a value")?;
        self.put_item(&r, value.trim(), kind, hidden, Some(prompt), None)?;
        self.audit.record(
            "ask_owner",
            std::slice::from_ref(&r),
            "",
            "saved",
            json!({}),
        );
        Ok(json!({"stored": format!("bf://{r}")}))
    }

    // ---------- the owner's commands ----------

    /// Creates or replaces an item. Replacing is the caller's responsibility to authorize.
    pub fn put_item(
        &self,
        r: &str,
        value: &str,
        kind: Kind,
        hidden: bool,
        label: Option<&str>,
        note: Option<&str>,
    ) -> Res<()> {
        if value.is_empty() {
            return Err("an empty value is not saved".into());
        }
        if kind == Kind::Totp {
            otp::seed_from(value)?;
        }
        if kind == Kind::Mailbox {
            mail::Mailbox::parse(value)?;
        }
        let t = now();
        self.store.update(|v| {
            match v.items.get_mut(r) {
                Some(i) => {
                    // A value from a page or an API answer never becomes the mailbox, and the
                    // mailbox never turns into something a command could be given.
                    if (i.kind == Kind::Mailbox) != (kind == Kind::Mailbox) {
                        return Err(format!(
                            "record bf://{r} is of another kind. To replace it the owner deletes the old one: blindfold rm {r}"
                        ));
                    }
                    i.value = value.to_string();
                    i.updated = t;
                    if let Some(l) = label {
                        i.label = l.to_string();
                    }
                    if let Some(n) = note {
                        i.note = n.to_string();
                    }
                }
                None => {
                    v.items.insert(
                        r.to_string(),
                        Item {
                            kind,
                            hidden: hidden || matches!(kind, Kind::Totp | Kind::Mailbox),
                            label: label.unwrap_or("").to_string(),
                            note: note.unwrap_or("").to_string(),
                            value: value.to_string(),
                            created: t,
                            updated: t,
                        },
                    );
                }
            }
            Ok(())
        })
    }

    /// Does a standing grant already let sessions use a record with this name? Such a record
    /// reaches them the moment it is saved.
    pub fn granted_ahead(&self, r: &str) -> Res<bool> {
        let (data, t) = (self.store.read()?, now());
        Ok(data
            .grants
            .iter()
            .any(|g| policy::live(g, t) && g.refs.iter().any(|p| policy::glob(p, r))))
    }

    /// One value from a file becomes a hidden secret. The file is left as it is.
    pub fn import_file(&self, file: &Path, r: &str, label: Option<&str>) -> Res<String> {
        let r = normalize_ref(r)?;
        if self.store.read()?.items.contains_key(&r) {
            return Err(format!(
                "record bf://{r} already exists; it can be replaced in the Blindfold window or with blindfold set {r}"
            ));
        }
        let text = std::fs::read_to_string(file)
            .map_err(|e| format!("{file} cannot be read: {e}", file = file.display()))?;
        let name = file.file_name().and_then(|n| n.to_str()).unwrap_or("");
        self.put_item(
            &r,
            text.trim(),
            Kind::Secret,
            true,
            Some(label.unwrap_or(name)),
            None,
        )?;
        Ok(r)
    }

    /// The names an environment file would get in a section, in the file's order.
    pub fn env_refs(file: &Path, section: &str) -> Res<Vec<(String, String, String)>> {
        let text = std::fs::read_to_string(file)
            .map_err(|e| format!("{file} cannot be read: {e}", file = file.display()))?;
        let pairs = parse_env(&text);
        if pairs.is_empty() {
            return Err("the file has no lines of the form KEY=value".into());
        }
        pairs
            .into_iter()
            .map(|(k, v)| {
                let r = normalize_ref(&format!("{section}/{}", env_key_to_name(&k)))?;
                Ok((r, k, v))
            })
            .collect()
    }

    /// Every `NAME=value` line becomes a hidden secret; records that exist are left alone.
    /// Returns the references added and the ones passed over.
    pub fn import_env(&self, file: &Path, section: &str) -> Res<(Vec<String>, Vec<String>)> {
        let existing = self.store.read()?.items;
        let (mut added, mut skipped) = (Vec::new(), Vec::new());
        for (r, k, v) in Self::env_refs(file, section)? {
            if existing.contains_key(&r) {
                skipped.push(r);
                continue;
            }
            self.put_item(&r, &v, Kind::Secret, true, Some(&k), None)?;
            added.push(r);
        }
        Ok((added, skipped))
    }

    // ---------- the copy of the vault ----------

    /// Sets where copies go. The first time, and whenever `new_code` is set, a new recovery code
    /// is made and shown to the owner once; nothing is saved until he says he has it.
    pub fn backup_setup(&self, folder: Option<&str>, new_code: bool) -> Res<Value> {
        let sys = crate::lang::system();
        let before = self.store.read()?.backup;
        let folders = match folder.map(str::trim).filter(|f| !f.is_empty()) {
            Some(f) => {
                let path = Path::new(f);
                if !path.is_absolute() || !path.is_dir() {
                    return Err(format!(
                        "there is no folder «{folder}». Write the whole path, for example /Users/name/Projects",
                        folder = f
                    ));
                }
                vec![f.to_string()]
            }
            None => match &before {
                Some(b) if !b.folders.is_empty() => b.folders.clone(),
                _ => return Err("name the folder for the copies".into()),
            },
        };
        self.owner_present(&sys.t(
            "keep copies of the Blindfold vault in {folder}",
            &[("folder", &folders.join(", "))],
        ))?;
        let made = match &before {
            Some(b) if !new_code => crate::backup::Backup {
                folders,
                ..b.clone()
            },
            _ => {
                let code = crate::backup::Code::new()?;
                let lang = self.lang();
                let text = lang.t(
                    "This is the recovery code of your Blindfold vault, name {id}. Save it in your password manager or write it down: it is shown once. Without it a copy of the vault cannot be opened, and with it and a copy anyone can read your records.",
                    &[("id", &code.id())],
                );
                if !self.owner.show_secret(lang, &text, &code.text()) {
                    return Err(
                        "the recovery code was not shown to the end, so nothing was changed".into(),
                    );
                }
                crate::backup::Backup {
                    folders,
                    slot: self.store.lock_key_under(&code)?,
                    code_id: code.id(),
                    created: now(),
                }
            }
        };
        let (id, saved) = (made.code_id.clone(), made.folders.clone());
        let is_new = before.as_ref().is_none_or(|b| b.code_id != id);
        self.store.update(|v| {
            v.backup = Some(made);
            // An earlier build would drop these settings on its next write; from now on it
            // refuses the vault instead.
            v.version = v.version.max(crate::model::VERSION_WITH_COPY);
            Ok(())
        })?;
        self.store.copy_out(true);
        self.audit.record(
            "backup",
            &[],
            &saved.join(", "),
            if is_new {
                "copy set up with a new recovery code"
            } else {
                "copy folder changed"
            },
            json!({"code": id}),
        );
        Ok(json!({"folders": saved, "code_id": id, "new_code": is_new}))
    }

    /// The state of the copy, after making one now if `now` is set.
    pub fn backup_status(&self, now: bool) -> Res<Value> {
        self.store.copy_out(now);
        Ok(crate::backup::status(&self.store, &self.store.read()?))
    }

    /// The language the owner reads the window and the dialogs in.
    pub fn lang(&self) -> crate::lang::Lang {
        crate::lang::owner(self.store.dir())
    }

    /// `reason` completes the system's Touch ID phrase, so it is worded in the system's
    /// language: `lang::system()`.
    pub fn owner_present(&self, reason: &str) -> Res<()> {
        if self.owner.presence(reason) {
            Ok(())
        } else {
            Err(format!(
                "the owner's confirmation ({how}) was not given",
                how = crate::platform::PRESENCE
            ))
        }
    }

    pub fn add_grant(&self, mut g: Grant, days: Option<u32>, uses: Option<u32>) -> Res<Grant> {
        g.expires = days.map(|d| now() + d as i64 * 86400);
        g.uses_left = uses;
        self.owner_present(
            &crate::lang::system().t("give Claude sessions a Blindfold grant", &[]),
        )?;
        let out = g.clone();
        self.store.update(|v| {
            v.grants.push(g);
            Ok(())
        })?;
        self.audit.record(
            "grant",
            &out.refs,
            &out.dest.describe(),
            "granted by the owner",
            json!({"grant": out.id}),
        );
        Ok(out)
    }

    /// Turns the named queued requests into grants after one confirmation. The caller names
    /// exactly the requests it showed to the owner.
    pub fn approve(&self, ids: &[String], days: Option<u32>, once: bool) -> Res<Vec<Grant>> {
        let data = self.store.read()?;
        let chosen: Vec<Pending> = data
            .pending
            .iter()
            .filter(|p| ids.contains(&p.id))
            .cloned()
            .collect();
        if chosen.is_empty() {
            return Err("the queue has no such requests".into());
        }
        let sys = crate::lang::system();
        let first = clip(&chosen[0].proposal.short(sys), 140);
        let reason = if chosen.len() > 1 {
            sys.t(
                "allow Claude sessions: {what} and {count} more",
                &[("what", &first), ("count", &(chosen.len() - 1).to_string())],
            )
        } else {
            sys.t("allow Claude sessions: {what}", &[("what", &first)])
        };
        self.owner_present(&reason)?;
        let approved: Vec<Grant> = chosen
            .iter()
            .map(|p| {
                let mut g = p.proposal.clone();
                g.created = now();
                if once {
                    g.uses_left = Some(1);
                } else {
                    g.expires = days.map(|d| now() + d as i64 * 86400);
                }
                g
            })
            .collect();
        let chosen_ids: Vec<String> = chosen.iter().map(|p| p.id.clone()).collect();
        let grants = approved.clone();
        self.store.update(|v| {
            v.pending.retain(|p| !chosen_ids.contains(&p.id));
            v.grants.extend(grants);
            Ok(())
        })?;
        for g in &approved {
            self.audit.record(
                "approve",
                &g.refs,
                &g.dest.describe(),
                "approved by the owner",
                json!({"grant": g.id, "by": "queue", "term": if once { "once".to_string() } else { days.map_or("no term".to_string(), |d| format!("{d} days")) }}),
            );
        }
        Ok(approved)
    }

    pub fn deny(&self, ids: &[String]) -> Res<usize> {
        let denied: Vec<Pending> = self
            .store
            .read()?
            .pending
            .into_iter()
            .filter(|p| ids.contains(&p.id))
            .collect();
        let n = self.store.update(|v| {
            let before = v.pending.len();
            v.pending.retain(|p| !ids.contains(&p.id));
            Ok(before - v.pending.len())
        })?;
        for p in &denied {
            self.audit.record(
                "deny",
                &p.proposal.refs,
                &p.proposal.dest.describe(),
                "denied by the owner",
                json!({"by": "queue", "request": p.id}),
            );
        }
        Ok(n)
    }

    pub fn revoke(&self, ids: &[String]) -> Res<usize> {
        let n = self.store.update(|v| {
            let before = v.grants.len();
            v.grants.retain(|g| !ids.contains(&g.id));
            Ok(before - v.grants.len())
        })?;
        self.audit.record(
            "revoke",
            &[],
            &ids.join(", "),
            "revoked by the owner",
            json!({"count": n}),
        );
        Ok(n)
    }
}

fn clip(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        text.to_string()
    } else {
        format!("{}…", text.chars().take(max).collect::<String>())
    }
}

/// `KEY=value` lines of an env file: comments, `export`, and one layer of quotes are understood.
pub fn parse_env(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        let line = line.strip_prefix("export ").unwrap_or(line).trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let (k, mut v) = (k.trim(), v.trim());
        if !run::valid_env_name(k) {
            continue;
        }
        let quoted = v.len() >= 2
            && ((v.starts_with('"') && v.ends_with('"'))
                || (v.starts_with('\'') && v.ends_with('\'')));
        if quoted {
            v = &v[1..v.len() - 1];
        } else if let Some(i) = v.find(" #") {
            v = v[..i].trim();
        }
        if !v.is_empty() {
            out.push((k.to_string(), v.to_string()));
        }
    }
    out
}

pub fn env_key_to_name(key: &str) -> String {
    key.to_ascii_lowercase().replace('_', "-")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_files() {
        let text = "# prod\nexport POLAR_ACCESS_TOKEN=\"polar_oat_abc\"\nWEBHOOK_SECRET='whsec x'\nEMPTY=\nPLAIN=v1 # note\nbad line\n1BAD=x\n";
        assert_eq!(
            parse_env(text),
            vec![
                ("POLAR_ACCESS_TOKEN".into(), "polar_oat_abc".into()),
                ("WEBHOOK_SECRET".into(), "whsec x".into()),
                ("PLAIN".into(), "v1".into())
            ]
        );
        assert_eq!(env_key_to_name("POLAR_ACCESS_TOKEN"), "polar-access-token");
    }
}
