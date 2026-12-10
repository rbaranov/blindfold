//! The owner's command line. Everything that widens what sessions may do asks for Touch ID.

use blindfold::broker::Broker;
use blindfold::keys::{self, KeySource};
use blindfold::model::*;
use blindfold::owner::read_hidden_from_tty;
use blindfold::store::{Store, home};
use blindfold::{Res, policy};
use clap::{Parser, Subcommand};
use std::io::{IsTerminal, Read};

#[derive(Parser)]
#[command(
    name = "blindfold",
    version,
    about = "Secrets and form data for Claude Code sessions: under the owner's grants, never shown to the model"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)]
enum Cmd {
    /// Create the vault and its key in the Keychain
    Init,
    /// Status: where the vault is, how many records and grants, what waits for the owner
    Status,
    /// Save a value; it is typed hidden or read from standard input
    Set {
        reference: String,
        /// Label: what this value is
        #[arg(long)]
        label: Option<String>,
        /// A note for the agent: when to use it and when not
        #[arg(long)]
        note: Option<String>,
        /// Form data (name, phone, IBAN), not an access secret
        #[arg(long)]
        personal: bool,
        /// The value may be shown to the model (company name, site)
        #[arg(long)]
        visible: bool,
        /// A one-time code key (base32 or an otpauth:// link)
        #[arg(long)]
        totp: bool,
        /// Read the value from standard input
        #[arg(long)]
        stdin: bool,
        /// A mailbox Blindfold takes sign-in codes from; the value is the mailbox password
        /// (for Gmail, an app password)
        #[arg(long, requires = "host", requires = "user")]
        mailbox: bool,
        /// For a mailbox: the IMAP server, for example imap.gmail.com
        #[arg(long)]
        host: Option<String>,
        /// For a mailbox: the sign-in name, usually the mail address
        #[arg(long)]
        user: Option<String>,
        /// For a mailbox: the server's port
        #[arg(long, default_value_t = 993)]
        port: u16,
        /// For a mailbox: the folder with the messages
        #[arg(long, default_value = "INBOX")]
        folder: String,
        #[arg(long, hide = true)]
        no_tls: bool,
    },
    /// Move every value of an env file into a section of the vault
    ImportEnv {
        file: std::path::PathBuf,
        /// The section, for example acme-prod
        #[arg(long)]
        section: String,
    },
    /// Find files with keys in the named folders: what they hold (without values) and which
    /// command moves them into the vault
    FindKeys {
        #[arg(required = true)]
        paths: Vec<std::path::PathBuf>,
    },
    /// Move one value from a file (a key, a token) into the vault
    ImportFile {
        file: std::path::PathBuf,
        /// Where to save it: section/name
        #[arg(long = "ref")]
        reference: String,
        #[arg(long)]
        label: Option<String>,
    },
    /// The vault's records without hidden values
    List,
    /// Grants in force
    Grants,
    /// Session requests that wait for the owner
    Pending,
    /// Give a grant in advance
    Grant {
        /// References or patterns, comma-separated, for example hubspot/*
        #[arg(long, value_delimiter = ',')]
        refs: Vec<String>,
        /// Acts on a site, comma-separated: register, accept_terms, oauth_consent, submit_form
        #[arg(long, value_delimiter = ',')]
        actions: Vec<String>,
        /// Sites, comma-separated: app.hubspot.com,*.hubspot.com
        #[arg(long, value_delimiter = ',')]
        web: Vec<String>,
        /// Hosts for HTTPS requests, comma-separated
        #[arg(long, value_delimiter = ',')]
        http: Vec<String>,
        /// Mail from these senders (domains, comma-separated): a code from a message is entered on
        /// the sites of --web or in the application windows of --app; --refs names the mailbox record
        #[arg(long, value_delimiter = ',')]
        mail_from: Vec<String>,
        /// Application windows, comma-separated, for example "Acme P308" or "Acme *": the value
        /// is pasted into the focused field
        #[arg(long, value_delimiter = ',')]
        app: Vec<String>,
        /// HTTP methods, comma-separated; without them any method fits
        #[arg(long, value_delimiter = ',')]
        methods: Vec<String>,
        /// The start of the request path
        #[arg(long, default_value = "")]
        path_prefix: String,
        /// Term in days
        #[arg(long, default_value_t = 30)]
        days: u32,
        /// No term
        #[arg(long)]
        forever: bool,
        /// How many times it may be used
        #[arg(long)]
        uses: Option<u32>,
        #[arg(long, default_value = "")]
        reason: String,
        /// For a command: VARIABLE_NAME=section/name, may be repeated
        #[arg(long = "env", value_name = "NAME=REF")]
        env: Vec<String>,
        /// For a command: the reference whose value goes to standard input
        #[arg(long)]
        stdin_ref: Option<String>,
        /// For a command: the exact text of standard input with placeholders {{bf://section/name}}
        #[arg(long)]
        stdin_text: Option<String>,
        /// The command: a program and an argument pattern after «--» ('*' is one argument, '**' at the end is the rest)
        #[arg(last = true)]
        command: Vec<String>,
    },
    /// Approve requests from the queue: all or the named ones
    Approve {
        ids: Vec<String>,
        #[arg(long, default_value_t = 30)]
        days: u32,
        /// For one use only
        #[arg(long)]
        once: bool,
    },
    /// Deny requests from the queue
    Deny { ids: Vec<String> },
    /// Revoke grants
    Revoke { ids: Vec<String> },
    /// Delete a record from the vault
    Rm { reference: String },
    /// Show a hidden value in the owner's terminal
    Reveal { reference: String },
    /// The last lines of the log
    Log {
        #[arg(short, default_value_t = 20)]
        n: usize,
    },
    /// The MCP server for Claude Code (standard input and output)
    Mcp,
    /// The Blindfold window: a page in the browser and an icon in the menu bar
    Ui {
        /// Do not show the menu bar icon in this run
        #[arg(long)]
        no_tray: bool,
        /// Do not open the page in the browser
        #[arg(long)]
        no_open: bool,
        #[arg(long, default_value_t = blindfold::ui::DEFAULT_PORT)]
        port: u16,
    },
    /// Start the Blindfold window at login: on, off or status
    Autostart { mode: String },
    /// Check the environment: the vault, the owner's confirmation, access to the browser
    Doctor {
        /// Show a real Touch ID prompt and wait for the answer
        #[arg(long)]
        touch: bool,
        /// Check the sign-in to a mailbox by its vault record, for example mail/main
        #[arg(long, value_name = "REF")]
        mail: Option<String>,
    },
    /// Copies of the vault that survive this Mac: where they go and how they are doing
    Backup {
        #[command(subcommand)]
        action: BackupCmd,
    },
    /// Bring a vault back from a copy on a computer that has none; asks for the recovery code
    Restore {
        /// A copy file: blindfold-copy-….bfc
        file: std::path::PathBuf,
    },
    /// Check on a separate probe record that another program cannot read the Keychain silently
    SelftestKeychain {
        /// One more program to check, for example another build of blindfold
        #[arg(long)]
        other: Option<std::path::PathBuf>,
    },
    /// Print the self-check's probe record (not the vault key)
    #[command(hide = true)]
    SelftestRead,
}

#[derive(Subcommand)]
enum BackupCmd {
    /// Keep copies in a folder; the first time shows the recovery code once, in a dialog
    Setup {
        /// The folder for the copies: the whole path
        #[arg(long)]
        folder: std::path::PathBuf,
    },
    /// Make a new recovery code; the old one stops opening new copies
    Code,
    /// Make a copy now
    Now,
    /// Where the copies go and when the last one was made
    Status,
}

fn print_backup(status: &serde_json::Value) {
    if status["configured"] != true {
        println!(
            "Copy: not set up. The records exist only on this computer: blindfold backup setup --folder <folder>"
        );
        return;
    }
    let folders: Vec<&str> = status["folders"]
        .as_array()
        .map(|a| a.iter().filter_map(|f| f.as_str()).collect())
        .unwrap_or_default();
    println!("Copy folder: {}", folders.join(", "));
    println!(
        "Recovery code: name {}",
        status["code_id"].as_str().unwrap_or("")
    );
    match status["ok_at"].as_i64() {
        Some(t) => println!(
            "Last copy: {}{}",
            fmt_time(t),
            if status["current"] == true {
                ""
            } else {
                " (the vault has changed since)"
            }
        ),
        None => println!("Last copy: none yet"),
    }
    if let Some(e) = status["error"].as_str() {
        println!("The last copy failed: {e}");
    }
}

fn main() {
    let cli = Cli::parse();
    if let Err(e) = real_main(cli) {
        eprintln!("blindfold: {e}");
        std::process::exit(1);
    }
}

fn real_main(cli: Cli) -> Res<()> {
    let source = KeySource::from_env();
    match cli.cmd {
        Cmd::Mcp => {
            blindfold::mcp::serve();
            Ok(())
        }
        Cmd::Ui {
            no_tray,
            no_open,
            port,
        } => {
            use blindfold::{tray, ui};
            let dir = home();
            Store::open(&dir, &source)?;
            let token = ui::token(&dir)?;
            let server = match ui::bind(port) {
                Ok(s) => s,
                Err(_) => {
                    // Another copy already serves the window: show it instead of starting a second one.
                    if !no_open {
                        tray::open_window(port, &token);
                    }
                    println!(
                        "The Blindfold window is already running: {}",
                        ui::url(port, &token)
                    );
                    return Ok(());
                }
            };
            println!("The Blindfold window: {}", ui::url(port, &token));
            if !no_open {
                tray::open_window(port, &token);
            }
            if no_tray {
                ui::serve(server, port, token, false, |_| {});
                return Ok(());
            }
            let server_token = token.clone();
            tray::run(port, token, move |proxy| {
                std::thread::spawn(move || {
                    ui::serve(server, port, server_token, true, move |on| {
                        let _ = proxy.send_event(tray::UserEvent::Tray(on));
                    });
                });
            })
        }
        Cmd::Init => {
            let dir = home();
            Store::init(&dir, &source)?;
            println!("Vault created: {}", Store::vault_path(&dir).display());
            match &source {
                KeySource::Keychain => println!(
                    "The key is in the Keychain (item «Blindfold»). macOS will not give it to another program without your consent."
                ),
                KeySource::File(p) => println!(
                    "TEST MODE: the key is in file {}. Do not put real secrets here.",
                    p.display()
                ),
            }
            Ok(())
        }
        Cmd::SelftestKeychain { other } => selftest_keychain(other),
        Cmd::Autostart { mode } => autostart(&mode),
        Cmd::SelftestRead => {
            println!("{}", String::from_utf8_lossy(&keys::selftest::get()?));
            Ok(())
        }
        Cmd::Doctor { touch, mail } => match mail {
            Some(reference) => doctor_mail(&reference),
            None => doctor(&source, touch),
        },
        Cmd::Status => {
            let dir = home();
            println!("Vault: {}", Store::vault_path(&dir).display());
            println!(
                "Key: {}",
                if source.is_test() {
                    "in a file, TEST MODE"
                } else {
                    "in the Keychain"
                }
            );
            let b = Broker::open()?;
            let d = b.store.read()?;
            let live = d
                .grants
                .iter()
                .filter(|g| policy::live(g, blindfold::now()))
                .count();
            println!(
                "Records: {}, grants in force: {}, waiting for the owner: {}",
                d.items.len(),
                live,
                d.pending.len()
            );
            println!("Log: {}", b.audit.path().display());
            Ok(())
        }
        Cmd::Set {
            reference,
            label,
            note,
            personal,
            visible,
            totp,
            stdin,
            mailbox,
            host,
            user,
            port,
            folder,
            no_tls,
        } => {
            let b = Broker::open()?;
            let r = normalize_ref(&reference)?;
            if no_tls && !b.test_mode {
                return Err("a mailbox is read only over a secure connection".into());
            }
            let value = if stdin {
                let mut s = String::new();
                std::io::stdin()
                    .read_to_string(&mut s)
                    .map_err(|e| e.to_string())?;
                s.trim_end_matches(['\n', '\r']).to_string()
            } else {
                read_hidden_from_tty(&format!("Value for bf://{r} (typing is hidden): "))
                    .ok_or("no value was entered; without a terminal use --stdin")?
            };
            if b.store.read()?.items.contains_key(&r) {
                b.owner_present(
                    &blindfold::lang::system()
                        .t("replace the value of bf://{name}", &[("name", &r)]),
                )?;
            }
            let value = if mailbox {
                blindfold::mail::Mailbox {
                    kind: "imap".into(),
                    host: host.unwrap_or_default(),
                    port,
                    user: user.unwrap_or_default(),
                    password: value,
                    folder,
                    tls: !no_tls,
                }
                .to_value()
            } else {
                value
            };
            let kind = if mailbox {
                Kind::Mailbox
            } else if totp {
                Kind::Totp
            } else if personal {
                Kind::Personal
            } else {
                Kind::Secret
            };
            b.put_item(
                &r,
                &value,
                kind,
                !visible,
                label.as_deref(),
                note.as_deref(),
            )?;
            println!("Saved: bf://{r}");
            Ok(())
        }
        Cmd::ImportEnv { file, section } => {
            let (added, skipped) = Broker::open()?.import_env(&file, &section)?;
            println!("Records moved: {}", added.len());
            for r in &added {
                println!("  bf://{r}");
            }
            if !skipped.is_empty() {
                println!("Already there and not replaced: {}", skipped.len());
                for r in &skipped {
                    println!("  bf://{r}");
                }
            }
            println!(
                "File {} is untouched. It is no longer needed as a store; deleting it is your decision.",
                file.display()
            );
            Ok(())
        }
        Cmd::FindKeys { paths } => {
            use blindfold::scan::{Found, scan_report, suggest};
            let (found, closed) = scan_report(&paths);
            for p in &closed {
                println!(
                    "{} — the folder did not open and was not searched. macOS keeps Downloads, Documents and Desktop closed until the program is allowed in.",
                    p.display()
                );
            }
            if found.is_empty() {
                println!(
                    "No files with keys were found. The named folders were searched four levels deep; values were read no further than to tell the kind of file."
                );
                return Ok(());
            }
            for f in &found {
                match f {
                    Found::Env { path, names } => {
                        let (folder, _) = suggest(path);
                        println!(
                            "{} — an environment file, values: {}: {}",
                            path.display(),
                            names.len(),
                            names.join(", ")
                        );
                        println!(
                            "    blindfold import-env '{}' --section {folder}",
                            path.display()
                        );
                    }
                    Found::Single { path, chars } => {
                        let (folder, name) = suggest(path);
                        println!("{} — one value, characters: {chars}", path.display());
                        println!(
                            "    blindfold import-file '{}' --ref {folder}/{name}",
                            path.display()
                        );
                    }
                }
            }
            println!(
                "\nFiles found: {}. Values are not shown. The section and name in the commands are a suggestion, you may change them. After the move the file stays in place: deleting it is your decision.",
                found.len()
            );
            Ok(())
        }
        Cmd::ImportFile {
            file,
            reference,
            label,
        } => {
            let r = Broker::open()?.import_file(&file, &reference, label.as_deref())?;
            println!("Saved: bf://{r}");
            println!(
                "File {} is untouched. It is no longer needed as a store; deleting it is your decision.",
                file.display()
            );
            Ok(())
        }
        Cmd::List => {
            let d = Broker::open()?.store.read()?;
            for (r, i) in &d.items {
                let kind = match i.kind {
                    Kind::Secret => "secret",
                    Kind::Personal => "form data",
                    Kind::Totp => "one-time codes",
                    Kind::Mailbox => "mailbox",
                };
                let shown = if i.hidden {
                    "hidden".to_string()
                } else {
                    i.value.clone()
                };
                println!(
                    "bf://{r}  [{kind}; {shown}]  {}{}",
                    i.label,
                    if i.note.is_empty() {
                        String::new()
                    } else {
                        format!(" — {}", i.note)
                    }
                );
            }
            if d.items.is_empty() {
                println!("The vault is empty. Add a record in the Blindfold window: blindfold ui");
            }
            Ok(())
        }
        Cmd::Grants => {
            let d = Broker::open()?.store.read()?;
            for g in d
                .grants
                .iter()
                .filter(|g| policy::live(g, blindfold::now()))
            {
                println!("{}  {}  (times used: {})", g.id, g.describe(), g.uses);
            }
            if d.grants.is_empty() {
                println!("No grants.");
            }
            Ok(())
        }
        Cmd::Pending => {
            let d = Broker::open()?.store.read()?;
            for p in &d.pending {
                println!(
                    "{}  {}\n    the session's explanation: {}\n    from folder: {}",
                    p.id,
                    p.proposal.describe(),
                    if p.proposal.reason.is_empty() {
                        "none given"
                    } else {
                        &p.proposal.reason
                    },
                    p.cwd
                );
            }
            if d.pending.is_empty() {
                println!("No requests.");
            } else {
                println!("\nApprove all: blindfold approve    Deny: blindfold deny <id>");
            }
            Ok(())
        }
        Cmd::Grant {
            refs,
            actions,
            web,
            http,
            methods,
            path_prefix,
            days,
            forever,
            uses,
            reason,
            env,
            stdin_ref,
            stdin_text,
            command,
            mail_from,
            app,
        } => {
            let b = Broker::open()?;
            let dest = if !mail_from.is_empty() {
                if (web.is_empty() && app.is_empty()) || !command.is_empty() || !http.is_empty() {
                    return Err("for mail, say where the code is entered: --mail-from stripe.com --web dashboard.stripe.com --refs mail/main (or --app \"Application name\")".into());
                }
                Dest::Mail {
                    from: mail_from,
                    hosts: web,
                    apps: app,
                }
            } else if !app.is_empty() {
                if !web.is_empty() || !command.is_empty() || !http.is_empty() {
                    return Err("name one destination: --app, --web, --http or a command".into());
                }
                Dest::App { apps: app }
            } else {
                match (!command.is_empty(), !web.is_empty(), !http.is_empty()) {
                    (true, false, false) => {
                        let mut bound = std::collections::BTreeMap::new();
                        for pair in &env {
                            let (name, r) = pair.split_once('=').ok_or_else(|| {
                                format!("«{pair}» is not of the form NAME=section/name")
                            })?;
                            bound.insert(name.to_string(), r.to_string());
                        }
                        Dest::Command {
                            program: command[0].clone(),
                            argv: command[1..].to_vec(),
                            env: bound,
                            stdin: stdin_ref,
                            stdin_text,
                        }
                    }
                    (false, true, false) => Dest::Web { hosts: web },
                    (false, false, true) => Dest::Http {
                        hosts: http,
                        methods,
                        path_prefix,
                    },
                    _ => return Err(
                        "name one destination: --web sites, --http hosts, or a command after «--»"
                            .into(),
                    ),
                }
            };
            let g = b.checked_grant(&refs, &actions, dest, &reason)?;
            println!("Grant: {}", g.describe());
            let g = b.add_grant(g, (!forever).then_some(days), uses)?;
            println!("Granted: {}  {}", g.id, g.describe());
            Ok(())
        }
        Cmd::Approve { ids, days, once } => {
            let b = Broker::open()?;
            let d = b.store.read()?;
            // Only what is printed here is approved: a request that arrives while the owner is
            // reading stays in the queue.
            let mut shown = Vec::new();
            for p in d
                .pending
                .iter()
                .filter(|p| ids.is_empty() || ids.contains(&p.id))
            {
                println!(
                    "{}  {}\n    the session's explanation: {}",
                    p.id,
                    p.proposal.describe(),
                    p.proposal.reason
                );
                shown.push(p.id.clone());
            }
            if shown.is_empty() {
                return Err("the queue has no such requests".into());
            }
            let approved = b.approve(&shown, Some(days), once)?;
            println!("Approved: {}", approved.len());
            Ok(())
        }
        Cmd::Deny { ids } => {
            println!("Denied: {}", Broker::open()?.deny(&ids)?);
            Ok(())
        }
        Cmd::Revoke { ids } => {
            println!("Revoked: {}", Broker::open()?.revoke(&ids)?);
            Ok(())
        }
        Cmd::Backup { action } => {
            let b = Broker::open()?;
            match action {
                BackupCmd::Setup { folder } => {
                    let done = b.backup_setup(folder.to_str(), false)?;
                    if done["new_code"] == true {
                        println!(
                            "Copies are set up. The recovery code was shown in the dialog; its name is {}.",
                            done["code_id"].as_str().unwrap_or("")
                        );
                    } else {
                        println!("The copy folder is changed; the recovery code stays the same.");
                    }
                    print_backup(&b.backup_status(false)?);
                }
                BackupCmd::Code => {
                    let done = b.backup_setup(None, true)?;
                    println!(
                        "A new recovery code was shown in the dialog; its name is {}. Copies made before open with the old code.",
                        done["code_id"].as_str().unwrap_or("")
                    );
                }
                BackupCmd::Now => print_backup(&b.backup_status(true)?),
                BackupCmd::Status => print_backup(&b.backup_status(false)?),
            }
            Ok(())
        }
        Cmd::Restore { file } => {
            let dir = home();
            if Store::vault_path(&dir).exists() || source.exists() {
                return Err(format!(
                    "this computer already has a Blindfold vault ({}); a restore does not replace it",
                    Store::vault_path(&dir).display()
                ));
            }
            // The code is typed hidden or into Blindfold's own box, never given as an argument.
            let typed = if std::io::stdin().is_terminal() {
                read_hidden_from_tty("Recovery code (typing is hidden): ")
            } else {
                let lang = blindfold::lang::system();
                blindfold::owner::for_source(&source).ask_value(
                    lang,
                    &lang.t("Enter the recovery code of the Blindfold vault copy.", &[]),
                    true,
                )
            }
            .ok_or("no recovery code was entered")?;
            let code = blindfold::backup::Code::parse(&typed)?;
            let (key, vault, data) = blindfold::backup::open_copy(&file, &code)?;
            Store::restore(&dir, &source, &key, &vault)?;
            blindfold::audit::Audit::new(&dir).record(
                "restore",
                &[],
                &file.display().to_string(),
                "vault restored from a copy",
                serde_json::json!({"records": data.items.len(), "grants": data.grants.len()}),
            );
            println!(
                "The vault is restored: records {}, grants {}.",
                data.items.len(),
                data.grants.len()
            );
            Ok(())
        }
        Cmd::Rm { reference } => {
            let b = Broker::open()?;
            let r = normalize_ref(&reference)?;
            if !b.store.read()?.items.contains_key(&r) {
                return Err(format!("there is no record bf://{r}"));
            }
            b.owner_present(
                &blindfold::lang::system().t("delete record bf://{name} for good", &[("name", &r)]),
            )?;
            b.store.update(|v| {
                v.items.remove(&r);
                Ok(())
            })?;
            println!("Deleted: bf://{r}");
            Ok(())
        }
        Cmd::Reveal { reference } => {
            if !std::io::stdout().is_terminal() {
                return Err("a value is shown only in the owner's terminal".into());
            }
            let b = Broker::open()?;
            let r = normalize_ref(&reference)?;
            let d = b.store.read()?;
            let item = d
                .items
                .get(&r)
                .ok_or_else(|| format!("there is no record bf://{r}"))?;
            b.owner_present(
                &blindfold::lang::system().t("show the value of bf://{name}", &[("name", &r)]),
            )?;
            println!("{}", item.value);
            Ok(())
        }
        Cmd::Log { n } => {
            let path = home().join("audit.jsonl");
            let text = std::fs::read_to_string(&path).unwrap_or_default();
            let lines: Vec<&str> = text.lines().collect();
            for l in &lines[lines.len().saturating_sub(n)..] {
                let Ok(v) = serde_json::from_str::<serde_json::Value>(l) else {
                    continue;
                };
                let refs: Vec<&str> = v["refs"]
                    .as_array()
                    .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
                    .unwrap_or_default();
                println!(
                    "{}  {:<13} {:<20} {}  {}",
                    v["time"].as_str().unwrap_or(""),
                    v["op"].as_str().unwrap_or(""),
                    v["outcome"].as_str().unwrap_or(""),
                    refs.join(","),
                    v["target"].as_str().unwrap_or("")
                );
            }
            Ok(())
        }
    }
}

/// Stores a probe value in a separate Keychain item, reads it back as this program, then asks
/// `/usr/bin/security` for it the way a shell would and checks that the value does not come out.
fn selftest_keychain(other: Option<std::path::PathBuf>) -> Res<()> {
    let mut raw = [0u8; 16];
    blindfold::random(&mut raw)?;
    let probe = format!("probe-{}", keys::hex(&raw));
    keys::selftest::put(probe.as_bytes())?;
    let own = keys::selftest::get()
        .map(|v| v == probe.as_bytes())
        .unwrap_or(false);
    println!(
        "This program reads its own item silently: {}",
        if own { "yes" } else { "NO" }
    );
    println!(
        "macOS may now show a window asking for a password. Do not type it: the window closes by itself in 8 seconds."
    );
    let mut probes: Vec<(String, std::process::Command)> = Vec::new();
    let mut security = std::process::Command::new("/usr/bin/security");
    security.args([
        "find-generic-password",
        "-s",
        keys::selftest::SERVICE,
        "-a",
        keys::selftest::ACCOUNT,
        "-w",
    ]);
    probes.push(("security from the shell".into(), security));
    if let Some(path) = other {
        let mut c = std::process::Command::new(&path);
        c.arg("selftest-read");
        probes.push((format!("another build {}", path.display()), c));
    }
    let mut leaked_any = false;
    for (name, mut cmd) in probes {
        let mut child = cmd
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .map_err(|e| e.to_string())?;
        let started = std::time::Instant::now();
        let finished = loop {
            match child.try_wait() {
                Ok(Some(_)) => break true,
                Ok(None) if started.elapsed().as_secs() >= 8 => {
                    let _ = child.kill();
                    break false;
                }
                Ok(None) => std::thread::sleep(std::time::Duration::from_millis(100)),
                Err(_) => break true,
            }
        };
        let out = child
            .wait_with_output()
            .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
            .unwrap_or_default();
        let leaked = out.contains(&probe);
        leaked_any |= leaked;
        println!(
            "Another program ({name}): {}",
            if leaked {
                "GOT the value without a question"
            } else if finished {
                "did not get the value, macOS refused"
            } else {
                "did not get the value, macOS waited for the owner's consent"
            }
        );
    }
    keys::selftest::remove();
    if own && !leaked_any {
        Ok(())
    } else {
        Err("the Keychain does not protect the key the way Blindfold relies on".into())
    }
}

/// Signs in to the mailbox and says how many messages the folder holds. Nothing is read.
fn doctor_mail(reference: &str) -> Res<()> {
    let b = Broker::open()?;
    let r = normalize_ref(reference)?;
    let d = b.store.read()?;
    let item = d
        .items
        .get(&r)
        .filter(|i| i.kind == Kind::Mailbox)
        .ok_or_else(|| format!("bf://{r} is not a mailbox record"))?;
    b.owner_present(
        &blindfold::lang::system().t("check the sign-in to mailbox bf://{name}", &[("name", &r)]),
    )?;
    let m = blindfold::mail::Mailbox::parse(&item.value)?;
    let n = blindfold::mail::probe(&m, b.test_mode)?;
    println!(
        "Signed in to mailbox {} at {}. Messages in folder {}: {n}. No message was read.",
        m.user, m.host, m.folder
    );
    Ok(())
}

fn doctor(source: &KeySource, touch: bool) -> Res<()> {
    use blindfold::owner::Owner;
    use blindfold::web::Browser;
    let dir = home();
    let mark = |ok: bool| if ok { "yes" } else { "NO" };
    println!(
        "Vault {}: {}",
        Store::vault_path(&dir).display(),
        match Store::open(&dir, source) {
            Ok(_) => "opens".to_string(),
            Err(e) => format!("does not open ({e})"),
        }
    );
    if let Ok(b) = Broker::open() {
        print_backup(&b.backup_status(false)?);
    }
    println!(
        "Mode: {}",
        if source.is_test() {
            "TEST, the key is in a file"
        } else {
            "normal, the key is in the Keychain"
        }
    );
    println!(
        "The owner's confirmation (Touch ID or password) is available: {}",
        mark(blindfold::owner::presence_available())
    );
    if touch {
        println!("Waiting for Touch ID…");
        println!(
            "Confirmation received: {}",
            mark(blindfold::owner::Mac.presence(
                &blindfold::lang::system().t("check the owner's confirmation for Blindfold", &[])
            ))
        );
    }
    let chrome = blindfold::web::Chrome::default();
    match chrome.tabs() {
        Err(e) => println!("Browser {}: {e}", chrome.app),
        Ok(tabs) => {
            println!("Browser {}: tabs seen: {}", chrome.app, tabs.len());
            match tabs.iter().find(|t| t.url.starts_with("http")) {
                None => {
                    println!("Filling fields by selector: cannot be checked, no page is open")
                }
                Some(t) => match chrome.exec(t, "'ok'") {
                    Ok(_) => println!("Filling fields by selector: works"),
                    Err(e) => println!("Filling fields by selector: does not work. {e}"),
                },
            }
        }
    }
    Ok(())
}

const AGENT_LABEL: &str = "ai.blindfold.ui";

/// A LaunchAgent that starts `blindfold ui` at login and now.
fn autostart(mode: &str) -> Res<()> {
    let home_dir = std::env::var("HOME").map_err(|_| "there is no HOME variable".to_string())?;
    let plist = std::path::PathBuf::from(&home_dir)
        .join("Library/LaunchAgents")
        .join(format!("{AGENT_LABEL}.plist"));
    let uid = String::from_utf8_lossy(
        &std::process::Command::new("/usr/bin/id")
            .arg("-u")
            .output()
            .map_err(|e| e.to_string())?
            .stdout,
    )
    .trim()
    .to_string();
    let launchctl = |args: &[&str]| {
        std::process::Command::new("/bin/launchctl")
            .args(args)
            .stderr(std::process::Stdio::null())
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
