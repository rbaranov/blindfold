//! End to end through the real binary: the owner's commands and the MCP server over stdio.
//! The vault uses a key file, so approvals come from the environment instead of Touch ID.
//!
//! The commands these tests run are POSIX ones (`/bin/sh`, `/bin/echo`, shell scripts standing in
//! for vendor CLIs), so the suite runs on macOS and Linux; on Windows the unit tests run.
#![cfg(unix)]

use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};

const SECRET: &str = "pat-eu1-1b9d6bcd-bbfd-4b2d-9b5d-ab8dfbbd4bed";

struct World {
    dir: PathBuf,
    /// Everything any command or tool call printed: what a model could have read.
    seen: std::cell::RefCell<String>,
}

impl World {
    fn new(name: &str) -> World {
        let dir = std::env::temp_dir().join(format!("bf-e2e-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let w = World {
            dir,
            seen: Default::default(),
        };
        w.cli(&["init"], &[], None).0.then_some(()).expect("init");
        w
    }

    fn cmd(&self, env: &[(&str, &str)]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_blindfold"));
        c.env("BLINDFOLD_HOME", self.dir.join("home"))
            .env("BLINDFOLD_KEY_FILE", self.dir.join("key"));
        for k in [
            "BLINDFOLD_TEST_DECISION",
            "BLINDFOLD_TEST_PRESENCE",
            "BLINDFOLD_TEST_INPUT",
            "BLINDFOLD_TEST_IDLE",
            "BLINDFOLD_TEST_BROWSER",
            "BLINDFOLD_TEST_SHOWN",
        ] {
            c.env_remove(k);
        }
        // The tests read English: the language of the Mac they run on must not change them.
        c.env("BLINDFOLD_LANG", "en");
        c.envs(env.iter().copied());
        c
    }

    fn cli(&self, args: &[&str], env: &[(&str, &str)], stdin: Option<&str>) -> (bool, String) {
        let mut child = self
            .cmd(env)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(stdin.unwrap_or("").as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        self.seen.borrow_mut().push_str(&text);
        (out.status.success(), text)
    }

    /// One tool call against a fresh server. Returns (is_error, text).
    fn tool(&self, name: &str, args: Value, env: &[(&str, &str)]) -> (bool, String) {
        let mut child = self
            .cmd(env)
            .arg("mcp")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        writeln!(stdin, "{}", json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}}})).unwrap();
        let init: Value = serde_json::from_str(&lines.next().unwrap().unwrap()).unwrap();
        assert_eq!(init["result"]["serverInfo"]["name"], "blindfold");
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc": "2.0", "method": "notifications/initialized"})
        )
        .unwrap();
        writeln!(stdin, "{}", json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": name, "arguments": args}})).unwrap();
        let line = lines.next().unwrap().unwrap();
        drop(stdin);
        let _ = child.wait();
        self.seen.borrow_mut().push_str(&line);
        let reply: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(reply["id"], 2);
        let r = &reply["result"];
        (
            r["isError"].as_bool().unwrap_or(false),
            r["content"][0]["text"].as_str().unwrap_or("").to_string(),
        )
    }

    fn set(&self, r: &str, value: &str, extra: &[&str]) {
        let mut args = vec!["set", r, "--stdin"];
        args.extend_from_slice(extra);
        let (ok, out) = self.cli(&args, &[], Some(value));
        assert!(ok, "{out}");
    }

    fn audit(&self) -> String {
        std::fs::read_to_string(self.dir.join("home/audit.jsonl")).unwrap_or_default()
    }

    /// Nothing a model or the journal saw contains the value in any common form.
    fn assert_never_seen(&self, value: &str) {
        use base64::Engine;
        let hex: String = value.bytes().map(|b| format!("{b:02x}")).collect();
        let forms = [
            value.to_string(),
            base64::engine::general_purpose::STANDARD.encode(value),
            hex,
        ];
        let all = format!("{}{}", self.seen.borrow(), self.audit());
        for f in forms {
            assert!(
                !all.contains(&f),
                "a hidden value reached model-readable output"
            );
        }
        let vault = std::fs::read(self.dir.join("home/vault.bf")).unwrap();
        assert!(
            !vault.windows(value.len()).any(|w| w == value.as_bytes()),
            "the vault file holds the value in the clear"
        );
    }
}

const YES: &[(&str, &str)] = &[("BLINDFOLD_TEST_PRESENCE", "yes")];

#[test]
fn a_cli_key_is_used_without_being_seen_and_only_by_the_approved_command() {
    let w = World::new("run");
    w.set(
        "hubspot/personal-access-key",
        SECRET,
        &["--label", "HubSpot developer key"],
    );

    let (err, listing) = w.tool("list", json!({}), &[]);
    assert!(
        !err && listing.contains("bf://hubspot/personal-access-key")
            && listing.contains("HubSpot developer key")
    );

    // A command that would reveal the key in three forms, standing in for a vendor CLI.
    let argv = json!([
        "/bin/sh",
        "-c",
        "printf 'key=%s b64=' \"$K\"; printf %s \"$K\" | base64; printf ' hex='; printf %s \"$K\" | xxd -p | tr -d '\\n'"
    ]);
    let call = json!({"argv": argv, "env": {"K": "bf://hubspot/personal-access-key"}, "reason": "upload the app"});

    // No grant, nobody answers: the command does not run and the request waits for the owner.
    let (err, text) = w.tool("run", call.clone(), &[]);
    assert!(err && text.contains("blindfold approve"), "{text}");
    let (_, pending) = w.cli(&["pending"], &[], None);
    assert!(pending.contains("/bin/sh") && pending.contains("upload the app"));

    // A shell that calls the owner's commands cannot approve: there is no Touch ID behind it.
    let (ok, _) = w.cli(&["approve"], &[], None);
    assert!(!ok);
    let (ok, _) = w.cli(
        &["grant", "--env", "K=hubspot/*", "--", "/bin/sh", "**"],
        &[],
        None,
    );
    assert!(!ok);
    let (err, _) = w.tool("run", call.clone(), &[]);
    assert!(err, "still not allowed");

    // The owner approves; the same call now runs and its output is clean.
    let (ok, out) = w.cli(&["approve"], YES, None);
    assert!(ok, "{out}");
    let (err, text) = w.tool("run", call.clone(), &[]);
    assert!(!err, "{text}");
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["exit_code"], 0);
    assert_eq!(
        v["stdout"]
            .as_str()
            .unwrap()
            .matches("[bf://hubspot/personal-access-key]")
            .count(),
        3,
        "{text}"
    );

    // The grant is for that exact command. Another command with the same key is not covered.
    let other = json!({"argv": ["/bin/sh", "-c", "echo $K | rev"], "env": {"K": "bf://hubspot/personal-access-key"}});
    let (err, _) = w.tool("run", other, &[]);
    assert!(err);
    // An unknown reference is an error, not a request to the owner.
    let (err, text) = w.tool(
        "run",
        json!({"argv": ["/bin/echo"], "env": {"K": "bf://no/such"}}),
        &[],
    );
    assert!(err && text.contains("has no record"));

    assert!(w.audit().contains("\"op\":\"run\""));
    w.assert_never_seen(SECRET);
}

#[test]
fn the_dialog_answers_decide_on_the_spot() {
    let w = World::new("dialog");
    w.set("svc/token", SECRET, &[]);
    let call = json!({"argv": ["/bin/sh", "-c", "test -n \"$T\" && echo delivered"], "env": {"T": "bf://svc/token"}});
    // Denied in the dialog.
    // What the owner decided in the dialog is in the log, like a decision from the queue.
    let decisions = || -> Vec<Value> {
        std::fs::read_to_string(w.dir.join("home/audit.jsonl"))
            .unwrap_or_default()
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .filter(|l| l["op"] == "approve" || l["op"] == "deny")
            .collect()
    };
    let (err, text) = w.tool("run", call.clone(), &[("BLINDFOLD_TEST_DECISION", "deny")]);
    assert!(err && text.contains("denied the request"));
    let log = decisions();
    assert_eq!(log.len(), 1, "{log:?}");
    assert_eq!(log[0]["outcome"], "denied by the owner");
    assert_eq!(log[0]["extra"]["by"], "dialog");
    assert_eq!(log[0]["refs"], json!(["svc/token"]));
    // Allowed in the dialog but not confirmed by Touch ID: nothing runs.
    let (err, _) = w.tool("run", call.clone(), &[("BLINDFOLD_TEST_DECISION", "once")]);
    assert!(err);
    let log = decisions();
    assert_eq!(log.len(), 2, "{log:?}");
    assert_eq!(log[1]["outcome"], "not confirmed by the owner");
    // Allowed once and confirmed: runs now, and the grant is gone afterwards.
    let once = &[
        ("BLINDFOLD_TEST_DECISION", "once"),
        ("BLINDFOLD_TEST_PRESENCE", "yes"),
    ];
    let (err, text) = w.tool("run", call.clone(), once);
    assert!(!err && text.contains("delivered"), "{text}");
    let log = decisions();
    assert_eq!(log.len(), 3, "{log:?}");
    assert_eq!(log[2]["outcome"], "approved by the owner");
    assert_eq!(log[2]["extra"]["by"], "dialog");
    assert_eq!(log[2]["extra"]["term"], "once");
    assert!(
        log[2]["extra"]["grant"]
            .as_str()
            .is_some_and(|g| g.starts_with("g-"))
    );
    let (err, _) = w.tool("run", call.clone(), &[]);
    assert!(err, "a one-time grant does not cover a second run");
    // The third button gives thirty days, and the log says so.
    let days = &[
        ("BLINDFOLD_TEST_DECISION", "days"),
        ("BLINDFOLD_TEST_PRESENCE", "yes"),
    ];
    let (err, _) = w.tool("run", call.clone(), days);
    assert!(!err);
    let log = decisions();
    assert_eq!(log[3]["extra"]["term"], "30 days");
    assert_eq!(
        log.len(),
        4,
        "a run under a standing grant asks nothing: {log:?}"
    );
    let (_, grants) = w.cli(&["grants"], &[], None);
    let id = grants.split_whitespace().next().unwrap().to_string();
    w.cli(&["revoke", &id], &[], None);
    // The owner is away from the keyboard: no dialog, straight to the queue.
    let away = &[
        ("BLINDFOLD_TEST_DECISION", "once"),
        ("BLINDFOLD_TEST_PRESENCE", "yes"),
        ("BLINDFOLD_TEST_IDLE", "900"),
    ];
    let (err, text) = w.tool("run", call, away);
    assert!(err && text.contains("is queued"));
    // A denial from the queue is written down too.
    let (_, pending) = w.cli(&["pending"], &[], None);
    let id = pending.split_whitespace().next().unwrap().to_string();
    let (ok, _) = w.cli(&["deny", &id], &[], None);
    assert!(ok);
    let log = decisions();
    assert_eq!(log.len(), 5, "{log:?}");
    assert_eq!(log[4]["outcome"], "denied by the owner");
    assert_eq!(log[4]["extra"]["by"], "queue");
    w.assert_never_seen(SECRET);
}

/// A tiny HTTP server: answers each request with a JSON body that echoes the Authorization
/// header and issues a "new token".
fn http_server(requests: usize) -> (u16, std::thread::JoinHandle<Vec<String>>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = std::thread::spawn(move || {
        let mut seen = Vec::new();
        for _ in 0..requests {
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                let n = s.read(&mut chunk).unwrap();
                buf.extend_from_slice(&chunk[..n]);
                let text = String::from_utf8_lossy(&buf).to_string();
                if let Some(head_end) = text.find("\r\n\r\n") {
                    let len = text
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .map(|v| v.trim().parse::<usize>().unwrap())
                        })
                        .unwrap_or(0);
                    if buf.len() >= head_end + 4 + len || n == 0 {
                        break;
                    }
                }
            }
            let text = String::from_utf8_lossy(&buf).to_string();
            let auth = text
                .lines()
                .find_map(|l| {
                    l.strip_prefix("authorization: ")
                        .or_else(|| l.strip_prefix("Authorization: "))
                })
                .unwrap_or("")
                .to_string();
            let first = text.lines().next().unwrap_or("").to_string();
            let reply = if first.contains("/redirect") {
                "HTTP/1.1 302 Found\r\nlocation: http://127.0.0.1:1/elsewhere\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".to_string()
            } else {
                let body = json!({"you_sent": auth, "access_token": "issued-token-7f3a9c2e51", "expires_in": 3600}).to_string();
                format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                )
            };
            s.write_all(reply.as_bytes()).unwrap();
            seen.push(text);
        }
        seen
    });
    (port, handle)
}

#[test]
fn an_api_request_carries_the_key_and_a_new_token_is_stored_unseen() {
    let w = World::new("http");
    w.set("polar/org-token", SECRET, &[]);
    let (port, server) = http_server(2);
    let host = format!("127.0.0.1:{port}");
    let (ok, out) = w.cli(
        &[
            "grant",
            "--refs",
            "polar/*",
            "--http",
            &host,
            "--methods",
            "POST,GET",
            "--reason",
            "test",
        ],
        YES,
        None,
    );
    assert!(ok, "{out}");

    let call = json!({
        "method": "POST",
        "url": format!("http://{host}/v1/tokens"),
        "headers": {"Authorization": "Bearer {{bf://polar/org-token}}", "Content-Type": "application/json"},
        "body": "{\"note\":\"hello\"}",
        "capture": {"/access_token": "bf://polar/session-token"}
    });
    let (err, text) = w.tool("http", call, &[]);
    assert!(!err, "{text}");
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["status"], 200);
    assert_eq!(v["captured"][0], "bf://polar/session-token");
    let body = v["body"].as_str().unwrap();
    assert!(
        body.contains("[bf://polar/org-token]") && body.contains("[bf://polar/session-token]"),
        "{body}"
    );

    // A redirect is reported, not followed.
    let (err, text) = w.tool("http", json!({"method": "GET", "url": format!("http://{host}/redirect"), "headers": {"X-Key": "{{bf://polar/org-token}}"}}), &[]);
    assert!(!err, "{text}");
    assert_eq!(serde_json::from_str::<Value>(&text).unwrap()["status"], 302);

    let requests = server.join().unwrap();
    assert!(
        requests[0].contains(&format!("Bearer {SECRET}")),
        "the server did receive the real key"
    );

    // The same key to a host the owner did not name: not sent.
    let (err, _) = w.tool("http", json!({"method": "GET", "url": "https://example.org/", "headers": {"X-Key": "{{bf://polar/org-token}}"}}), &[]);
    assert!(err);
    // A placeholder may not choose the host.
    let (err, _) = w.tool(
        "http",
        json!({"method": "GET", "url": "https://{{bf://polar/org-token}}.example.org/"}),
        &[],
    );
    assert!(err);

    w.assert_never_seen(SECRET);
    w.assert_never_seen("issued-token-7f3a9c2e51");
}

#[test]
fn form_fields_are_filled_only_on_the_approved_site() {
    let w = World::new("web");
    let iban = "KZ00TEST0000000012345";
    w.set(
        "profile/company/iban",
        iban,
        &["--personal", "--label", "Company account, USD"],
    );
    w.set(
        "profile/company/name",
        "Example LLP",
        &["--personal", "--visible"],
    );
    w.set("dodo/totp", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", &["--totp"]);
    let browser = w.dir.join("browser.json");
    std::fs::write(
        &browser,
        json!({"tabs": [
            {"url": "https://www.facebook.com/", "fields": {"#iban": ""}},
            {"url": "https://dashboard.stripe.com/setup?account=acct_1", "fields": {"#iban": "", "#code": "", "#focused": "", "#token": "shown-once-token-55aa77cc"}}
        ], "clipboard": "copied-key-91827364"})
        .to_string(),
    )
    .unwrap();
    let b = browser.to_str().unwrap();
    let env: &[(&str, &str)] = &[("BLINDFOLD_TEST_BROWSER", b)];

    // The visible item is shown in the listing; the hidden ones are not.
    let (_, listing) = w.tool("list", json!({}), env);
    assert!(listing.contains("Example LLP") && !listing.contains(iban));

    let fill = json!({"site": "dashboard.stripe.com", "ref": "bf://profile/company/iban", "selector": "#iban"});
    let (err, _) = w.tool("web_fill", fill.clone(), env);
    assert!(err, "no grant yet");
    let (ok, out) = w.cli(
        &[
            "grant",
            "--refs",
            "profile/company/*,dodo/totp",
            "--actions",
            "accept_terms",
            "--web",
            "dashboard.stripe.com",
        ],
        YES,
        None,
    );
    assert!(ok, "{out}");
    w.cli(&["deny", "x"], &[], None);

    let (err, text) = w.tool("web_fill", fill, env);
    assert!(!err, "{text}");
    assert!(
        text.contains("dashboard.stripe.com/setup") && !text.contains("acct_1"),
        "{text}"
    );
    let state: Value = serde_json::from_str(&std::fs::read_to_string(&browser).unwrap()).unwrap();
    assert_eq!(
        state["tabs"][1]["fields"]["#iban"], iban,
        "the page got the real value"
    );
    assert_eq!(
        state["tabs"][0]["fields"]["#iban"], "",
        "the other site got nothing"
    );

    // The same value on a site outside the grant: refused.
    let (err, _) = w.tool("web_fill", json!({"site": "www.facebook.com", "ref": "bf://profile/company/iban", "selector": "#iban"}), env);
    assert!(err);
    // A one-time code is computed and filled, never returned.
    let (err, text) = w.tool(
        "web_fill",
        json!({"site": "dashboard.stripe.com", "ref": "bf://dodo/totp", "selector": "#code"}),
        env,
    );
    assert!(!err, "{text}");
    let state: Value = serde_json::from_str(&std::fs::read_to_string(&browser).unwrap()).unwrap();
    let code = state["tabs"][1]["fields"]["#code"].as_str().unwrap();
    assert!(code.len() == 6 && code.chars().all(|c| c.is_ascii_digit()));
    assert!(!text.contains(code));
    // Paste goes to the focused field.
    let (err, _) = w.tool("web_fill", json!({"site": "dashboard.stripe.com", "ref": "bf://profile/company/iban", "method": "paste"}), env);
    assert!(!err);

    // Consent: allowed where the owner said so, queued elsewhere.
    let (err, text) = w.tool("permit", json!({"site": "dashboard.stripe.com", "action": "accept_terms", "reason": "Stripe agreement"}), env);
    assert!(!err && text.contains("\"allowed\": true"), "{text}");
    let (err, _) = w.tool(
        "permit",
        json!({"site": "dashboard.stripe.com", "action": "register", "reason": "x"}),
        env,
    );
    assert!(err);
    let (err, _) = w.tool(
        "permit",
        json!({"site": "polar.sh", "action": "accept_terms", "reason": "x"}),
        env,
    );
    assert!(err);

    // A token shown once goes from the page, and a copied key from the clipboard, into the vault.
    let (err, text) = w.tool("web_capture", json!({"site": "dashboard.stripe.com", "selector": "#token", "ref": "bf://stripe/restricted-key"}), env);
    assert!(!err, "{text}");
    let (err, text) = w.tool(
        "web_capture",
        json!({"from_clipboard": true, "ref": "bf://hubspot/copied-key"}),
        env,
    );
    assert!(!err, "{text}");
    let state: Value = serde_json::from_str(&std::fs::read_to_string(&browser).unwrap()).unwrap();
    assert_eq!(
        state["clipboard"], "",
        "the clipboard is emptied after capture"
    );
    let (_, listing) = w.tool("list", json!({}), env);
    assert!(
        listing.contains("bf://stripe/restricted-key")
            && listing.contains("bf://hubspot/copied-key")
    );

    // A new password is created unseen; a value the owner types goes straight to the vault.
    let (err, text) = w.tool("generate", json!({"ref": "bf://dodo/password"}), env);
    assert!(!err, "{text}");
    let (err, _) = w.tool("generate", json!({"ref": "bf://dodo/password"}), env);
    assert!(err, "an existing password is not replaced");
    let (err, text) = w.tool(
        "ask_owner",
        json!({"ref": "bf://paddle/password", "prompt": "The Paddle password", "kind": "secret"}),
        &[("BLINDFOLD_TEST_INPUT", "typed-by-owner-4411")],
    );
    assert!(!err, "{text}");
    // A value that is not secret is asked for in the open and stays visible to sessions;
    // form data asked for as personal stays hidden; an unknown kind is refused.
    let (err, text) = w.tool(
        "ask_owner",
        json!({"ref": "bf://company/email", "prompt": "The company's email", "kind": "visible"}),
        &[("BLINDFOLD_TEST_INPUT", "billing@acme.test")],
    );
    assert!(!err, "{text}");
    let (err, text) = w.tool(
        "ask_owner",
        json!({"ref": "bf://company/tax-id", "prompt": "The company's tax ID", "kind": "personal"}),
        &[("BLINDFOLD_TEST_INPUT", "tax-id-55120077")],
    );
    assert!(!err, "{text}");
    let (err, text) = w.tool(
        "ask_owner",
        json!({"ref": "bf://company/other", "prompt": "Anything", "kind": "public"}),
        &[("BLINDFOLD_TEST_INPUT", "whatever")],
    );
    assert!(err && text.contains("kind public is not known"), "{text}");
    // Without a kind the owner is not asked at all: he would type his own name blind.
    let (err, text) = w.tool(
        "ask_owner",
        json!({"ref": "bf://profile/first-name", "prompt": "Your first name"}),
        &[("BLINDFOLD_TEST_INPUT", "whatever")],
    );
    assert!(err && text.contains("kind is missing"), "{text}");
    let (_, listing) = w.tool("list", json!({}), env);
    assert!(!listing.contains("bf://profile/first-name"), "{listing}");
    let items: Value = serde_json::from_str(&listing).unwrap();
    let item = |r: &str| {
        items["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["ref"] == r)
            .cloned()
            .unwrap()
    };
    assert_eq!(
        item("bf://company/email")["value"],
        "billing@acme.test",
        "{listing}"
    );
    assert_eq!(item("bf://company/tax-id")["hidden"], true, "{listing}");
    assert!(
        item("bf://company/tax-id").get("value").is_none(),
        "{listing}"
    );

    for v in [
        iban,
        "shown-once-token-55aa77cc",
        "copied-key-91827364",
        "typed-by-owner-4411",
        "tax-id-55120077",
        "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
    ] {
        w.assert_never_seen(v);
    }
}

#[test]
fn an_env_file_moves_into_the_vault_and_stays_in_place() {
    let w = World::new("env");
    let file = w.dir.join("prod.env");
    let text = "# prod\nPOLAR_ACCESS_TOKEN=polar_oat_0a1b2c3d4e5f\nexport POLAR_WEBHOOK_SECRET=\"whsec_99887766aabb\"\n";
    std::fs::write(&file, text).unwrap();
    let (ok, out) = w.cli(
        &[
            "import-env",
            file.to_str().unwrap(),
            "--section",
            "acme-prod",
        ],
        &[],
        None,
    );
    assert!(ok, "{out}");
    assert!(
        out.contains("bf://acme-prod/polar-access-token")
            && out.contains("bf://acme-prod/polar-webhook-secret")
    );
    assert_eq!(
        std::fs::read_to_string(&file).unwrap(),
        text,
        "the owner's file is not touched"
    );
    // A second import replaces nothing.
    let (ok, out) = w.cli(
        &[
            "import-env",
            file.to_str().unwrap(),
            "--section",
            "acme-prod",
        ],
        &[],
        None,
    );
    assert!(ok && out.contains("Records moved: 0"), "{out}");
    // Replacing a value and deleting an item need the owner; showing one needs a terminal too.
    let (ok, _) = w.cli(
        &["set", "acme-prod/polar-access-token", "--stdin"],
        &[],
        Some("other"),
    );
    assert!(!ok);
    let (ok, _) = w.cli(&["rm", "acme-prod/polar-access-token"], &[], None);
    assert!(!ok);
    let (ok, _) = w.cli(&["reveal", "acme-prod/polar-access-token"], YES, None);
    assert!(!ok, "no value on a pipe");
    let (_, listing) = w.cli(&["list"], &[], None);
    assert!(listing.contains("POLAR_ACCESS_TOKEN") && listing.contains("hidden"));
    w.assert_never_seen("polar_oat_0a1b2c3d4e5f");
    w.assert_never_seen("whsec_99887766aabb");
}

#[test]
fn a_request_in_advance_is_approved_in_one_go() {
    let w = World::new("advance");
    w.set("hubspot/personal-access-key", SECRET, &[]);
    let ask = json!({"dest": {"type": "command", "program": "sh", "argv": ["-c", "*"], "env": {"K": "bf://hubspot/*"}}, "reason": "P70: upload the HubSpot app"});
    let (err, text) = w.tool("request_grant", ask.clone(), &[]);
    assert!(err && text.contains("is queued"), "{text}");
    let (err, _) = w.tool("request_grant", json!({"actions": ["oauth_consent"], "dest": {"type": "web", "hosts": ["app.hubspot.com"]}, "reason": "P70: new scopes"}), &[]);
    assert!(err);
    // Too broad to ask for.
    let (err, _) = w.tool("request_grant", json!({"refs": ["*"], "dest": {"type": "web", "hosts": ["app.hubspot.com"]}, "reason": "x"}), &[]);
    assert!(err);
    let (err, _) = w.tool(
        "request_grant",
        json!({"refs": ["hubspot/*"], "dest": {"type": "web", "hosts": ["*.com"]}, "reason": "x"}),
        &[],
    );
    assert!(err);

    // Naming one request approves only that one.
    let (_, pending) = w.cli(&["pending"], &[], None);
    let first = pending.split_whitespace().next().unwrap().to_string();
    let (ok, out) = w.cli(&["approve", &first], YES, None);
    assert!(ok && out.contains("Approved: 1"), "{out}");
    let (ok, out) = w.cli(&["approve"], YES, None);
    assert!(ok && out.contains("Approved: 1"), "{out}");
    let (err, text) = w.tool("run", json!({"argv": ["sh", "-c", "test -n \"$K\" && echo uploaded"], "env": {"K": "bf://hubspot/personal-access-key"}}), &[]);
    assert!(!err && text.contains("uploaded"), "{text}");
    let (err, _) = w.tool(
        "permit",
        json!({"site": "app.hubspot.com", "action": "oauth_consent", "reason": "x"}),
        &[],
    );
    assert!(!err);
    // The grant names the variable. A shell that adds its own item under the granted section
    // and aims it at a variable that makes the program load code gets nowhere.
    w.set("hubspot/opts", "--require /tmp/evil.js", &[]);
    let inject = json!({"argv": ["sh", "-c", "echo it-did-run"], "env": {"K": "bf://hubspot/personal-access-key", "NODE_OPTIONS": "bf://hubspot/opts"}});
    let (err, text) = w.tool("run", inject, &[]);
    assert!(err && !text.contains("it-did-run"), "{text}");
    let (err, _) = w.tool(
        "run",
        json!({"argv": ["sh", "-c", "cat"], "stdin": "bf://hubspot/personal-access-key"}),
        &[],
    );
    assert!(err, "standard input was not granted");
    // A plain value is not accepted in place of a reference.
    let (err, _) = w.tool("run", json!({"argv": ["sh", "-c", "echo x"], "env": {"K": "bf://hubspot/personal-access-key", "NODE_OPTIONS": "--require /tmp/evil.js"}}), &[]);
    assert!(err);
    // Clear what those refusals queued, so the repeat request below is compared with grants only.
    let (_, pending) = w.cli(&["pending"], &[], None);
    let ids: Vec<&str> = pending
        .lines()
        .filter(|l| l.starts_with("p-"))
        .filter_map(|l| l.split_whitespace().next())
        .collect();
    let mut deny = vec!["deny"];
    deny.extend(ids);
    w.cli(&deny, &[], None);
    let (err, text) = w.tool("request_grant", ask, &[]);
    assert!(!err && text.contains("already_granted"), "{text}");
    // The owner takes a grant back.
    let (_, grants) = w.cli(&["grants"], &[], None);
    let id = grants.split_whitespace().next().unwrap().to_string();
    let (ok, out) = w.cli(&["revoke", &id], &[], None);
    assert!(ok && out.contains("Revoked: 1"));
    w.assert_never_seen(SECRET);
}

/// The window's server in test mode, without the menu bar icon.
struct Window {
    child: std::process::Child,
    port: u16,
    token: String,
}

impl Window {
    fn start(w: &World, env: &[(&str, &str)]) -> Window {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let child = w
            .cmd(env)
            .args(["ui", "--no-tray", "--no-open", "--port", &port.to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        // The port answering is not enough: another test's window may have taken a port this
        // one was about to use, so wait for this window's own token file as well.
        let token_file = w.dir.join("home/ui-token");
        for _ in 0..200 {
            if token_file.exists() && std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let token = std::fs::read_to_string(token_file).unwrap();
        Window { child, port, token }
    }

    /// (status, body). `token` and extra headers are set by the caller to try the refusals.
    fn call(
        &self,
        w: &World,
        path: &str,
        body: Option<Value>,
        token: Option<&str>,
        headers: &[(&str, &str)],
    ) -> (u16, String) {
        let url = format!("http://127.0.0.1:{}{path}", self.port);
        let mut req = if body.is_some() {
            ureq::post(&url)
        } else {
            ureq::get(&url)
        };
        if let Some(t) = token {
            req = req.set("X-Blindfold-Token", t);
        }
        for (k, v) in headers {
            req = req.set(k, v);
        }
        let resp = match body {
            Some(b) => req.send_string(&b.to_string()),
            None => req.call(),
        };
        let resp = match resp {
            Ok(r) => r,
            Err(ureq::Error::Status(_, r)) => r,
            Err(e) => panic!("{e}"),
        };
        let status = resp.status();
        let text = resp.into_string().unwrap();
        w.seen.borrow_mut().push_str(&text);
        (status, text)
    }

    fn api(&self, w: &World, path: &str, body: Option<Value>) -> (u16, Value) {
        let (status, text) = self.call(w, path, body, Some(&self.token), &[]);
        (status, serde_json::from_str(&text).unwrap())
    }
}

impl Drop for Window {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn the_window_shows_everything_but_hidden_values_and_approves_only_with_the_owner() {
    let w = World::new("window");
    w.set(
        "hubspot/personal-access-key",
        SECRET,
        &["--label", "Developer key"],
    );
    w.set(
        "profile/company/name",
        "Example LLP",
        &["--personal", "--visible"],
    );
    let (err, _) = w.tool("run", json!({"argv": ["/bin/echo", "hi"], "env": {"K": "bf://hubspot/personal-access-key"}, "reason": "<img src=x onerror=alert(1)>"}), &[]);
    assert!(err);

    // Without the owner's confirmation the window can look and decline, not approve.
    let win = Window::start(&w, &[]);
    assert_eq!(
        win.call(&w, "/", None, None, &[]).0,
        403,
        "the page needs the token in its address"
    );
    let (status, page) = win.call(&w, &format!("/?t={}", win.token), None, None, &[]);
    assert!(status == 200 && page.contains("<title>Blindfold</title>"));
    assert_eq!(win.call(&w, "/api/state", None, None, &[]).0, 403);
    assert_eq!(win.call(&w, "/api/state", None, Some("wrong"), &[]).0, 403);
    assert_eq!(
        win.call(
            &w,
            "/api/state",
            None,
            Some(&win.token),
            &[("Host", "evil.example")]
        )
        .0,
        403,
        "a name pointed at this machine is refused"
    );
    assert_eq!(
        win.call(
            &w,
            "/api/deny",
            Some(json!({"ids": []})),
            Some(&win.token),
            &[("Origin", "https://evil.example")]
        )
        .0,
        403
    );

    let (status, state) = win.api(&w, "/api/state", None);
    assert_eq!(status, 200);
    assert_eq!(state["test_mode"], true);
    assert_eq!(state["items"].as_array().unwrap().len(), 2);
    assert_eq!(state["items"][1]["value"], "Example LLP");
    assert!(
        state["items"][0].get("value").is_none(),
        "a hidden value is not sent to the page"
    );
    assert_eq!(
        state["pending"][0]["reason"], "<img src=x onerror=alert(1)>",
        "sent as data; the page inserts it as text"
    );
    let id = state["pending"][0]["id"].as_str().unwrap().to_string();

    let (status, reply) = win.api(&w, "/api/approve", Some(json!({"ids": [id], "once": true})));
    assert!(
        status == 400 && reply["error"].as_str().unwrap().contains("Touch ID"),
        "{reply}"
    );
    let (status, _) = win.api(
        &w,
        "/api/item",
        Some(json!({"ref": "hubspot/personal-access-key", "value": "replaced"})),
    );
    assert_eq!(status, 400, "replacing a value needs the owner");
    let (status, _) = win.api(
        &w,
        "/api/item/delete",
        Some(json!({"ref": "hubspot/personal-access-key"})),
    );
    assert_eq!(status, 400, "deleting needs the owner");
    let (status, reply) = win.api(&w, "/api/settings", Some(json!({"tray": false})));
    assert!(status == 200 && reply["tray"] == false);
    assert_eq!(win.api(&w, "/api/state", None).1["settings"]["tray"], false);
    drop(win);

    // With the owner's confirmation.
    let win = Window::start(&w, YES);
    let (status, reply) = win.api(
        &w,
        "/api/approve",
        Some(json!({"ids": [id], "once": false})),
    );
    assert!(status == 200 && reply["approved"] == 1, "{reply}");
    let (_, state) = win.api(&w, "/api/state", None);
    assert!(state["pending"].as_array().unwrap().is_empty());
    let grant = state["grants"][0]["id"].as_str().unwrap().to_string();
    assert!(
        state["log"]
            .as_array()
            .unwrap()
            .iter()
            .any(|l| l["op"] == "approve")
    );
    let (err, text) = w.tool(
        "run",
        json!({"argv": ["/bin/echo", "hi"], "env": {"K": "bf://hubspot/personal-access-key"}}),
        &[],
    );
    assert!(!err, "{text}");

    let (status, _) = win.api(&w, "/api/item", Some(json!({"ref": "polar/webhook-secret", "value": "whsec_from_window_0099", "label": "Polar"})));
    assert_eq!(status, 200);
    let (status, _) = win.api(
        &w,
        "/api/item",
        Some(json!({"ref": "Bad Ref", "value": "x"})),
    );
    assert_eq!(status, 400);
    let (status, _) = win.api(
        &w,
        "/api/item/delete",
        Some(json!({"ref": "polar/webhook-secret"})),
    );
    assert_eq!(status, 200);
    let (status, reply) = win.api(&w, "/api/revoke", Some(json!({"ids": [grant]})));
    assert!(status == 200 && reply["revoked"] == 1);
    let (_, state) = win.api(&w, "/api/state", None);
    assert!(
        state["grants"].as_array().unwrap().is_empty()
            && state["items"].as_array().unwrap().len() == 2
    );

    w.assert_never_seen(SECRET);
    w.assert_never_seen("whsec_from_window_0099");
}

/// Clears the queue, so the next request is the only one in it.
fn deny_all(w: &World) {
    let (_, pending) = w.cli(&["pending"], &[], None);
    let ids: Vec<&str> = pending
        .lines()
        .filter(|l| l.starts_with("p-"))
        .filter_map(|l| l.split_whitespace().next())
        .collect();
    if !ids.is_empty() {
        let mut deny = vec!["deny"];
        deny.extend(ids);
        w.cli(&deny, &[], None);
    }
}

/// A stand-in for a vendor CLI such as `gh`: it keeps what it was called with and what it read.
fn fake_cli(w: &World, name: &str) -> (String, PathBuf) {
    use std::os::unix::fs::PermissionsExt;
    let out = w.dir.join(format!("{name}.received"));
    let path = w.dir.join(name);
    std::fs::write(
        &path,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" > '{0}.args'\ncat > '{0}'\necho \"✓ Set secret $3\"\n",
            out.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    (path.display().to_string(), out)
}

#[test]
fn a_secret_reaches_ci_a_server_file_and_an_api_without_being_seen() {
    let w = World::new("deliver");
    let webhook = "whsec_Zm9vYmFyYmF6cXV4MDEyMzQ1Njc4OQ";
    w.set("polar/access-token", SECRET, &[]);
    w.set("polar/webhook-secret", webhook, &[]);
    w.set(
        "polar/product-id",
        "prod_live_8842",
        &["--personal", "--visible"],
    );

    // 1. GitHub Actions: `gh secret set NAME -R repo` reads the value from standard input.
    let (gh, received) = fake_cli(&w, "gh");
    let call = json!({"argv": [gh, "secret", "set", "POLAR_ACCESS_TOKEN", "-R", "acme/acme-server"],
        "stdin": "bf://polar/access-token", "reason": "P183: the Polar key into GitHub secrets"});
    let (err, text) = w.tool("run", call.clone(), &[]);
    assert!(err && text.contains("is queued"), "{text}");
    let (ok, out) = w.cli(&["approve"], YES, None);
    assert!(
        ok && out.contains("standard input ← polar/access-token"),
        "{out}"
    );
    let (err, text) = w.tool("run", call, &[]);
    assert!(
        !err && text.contains("Set secret POLAR_ACCESS_TOKEN"),
        "{text}"
    );
    assert_eq!(std::fs::read_to_string(&received).unwrap(), SECRET);
    assert_eq!(
        std::fs::read_to_string(format!("{}.args", received.display()))
            .unwrap()
            .trim(),
        "secret set POLAR_ACCESS_TOKEN -R acme/acme-server"
    );
    // The grant is for that secret name in that repository; another name is a new request.
    let (err, _) = w.tool(
        "run",
        json!({"argv": [gh, "secret", "set", "OTHER", "-R", "someone/else"], "stdin": "bf://polar/access-token"}),
        &[],
    );
    assert!(err);
    deny_all(&w);

    // 2. A server's env file: three lines replace the old ones, the rest stays, a copy is kept.
    let env_file = w.dir.join("app.env");
    std::fs::write(
        &env_file,
        "DATABASE_URL=postgres://db\nPOLAR_ACCESS_TOKEN=old-token\nRESEND_KEY=keep-me\n",
    )
    .unwrap();
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/recipes/env-upsert.sh");
    let file = env_file.display().to_string();
    let upsert = json!(["/bin/sh", script, file]);
    let lines = "POLAR_ACCESS_TOKEN={{bf://polar/access-token}}\nPOLAR_WEBHOOK_SECRET={{bf://polar/webhook-secret}}\nPOLAR_PRODUCT_ID={{bf://polar/product-id}}\n";
    let call = json!({"argv": upsert, "stdin_text": lines, "reason": "P183: three Polar keys onto the server"});
    let (err, text) = w.tool("run", call.clone(), &[]);
    assert!(err && text.contains("is queued"), "{text}");
    // The owner reads the literal text before approving: in the terminal and in the window.
    let (_, pending) = w.cli(&["pending"], &[], None);
    assert!(
        pending.contains("POLAR_ACCESS_TOKEN={{bf://polar/access-token}} ⏎ POLAR_WEBHOOK_SECRET="),
        "{pending}"
    );
    let win = Window::start(&w, &[]);
    let (_, state) = win.api(&w, "/api/state", None);
    let card = state["pending"][0].to_string();
    assert!(
        card.contains("POLAR_WEBHOOK_SECRET={{bf://polar/webhook-secret}}")
            && card.contains("/bin/sh"),
        "the approval card shows the text and the program: {card}"
    );
    drop(win);
    let (ok, out) = w.cli(&["approve"], YES, None);
    assert!(ok, "{out}");
    let (err, text) = w.tool("run", call.clone(), &[]);
    assert!(!err && text.contains("updated 3 lines"), "{text}");
    assert_eq!(
        std::fs::read_to_string(&env_file).unwrap(),
        format!(
            "DATABASE_URL=postgres://db\nRESEND_KEY=keep-me\nPOLAR_ACCESS_TOKEN={SECRET}\nPOLAR_WEBHOOK_SECRET={webhook}\nPOLAR_PRODUCT_ID=prod_live_8842\n"
        )
    );
    assert!(
        std::fs::read_to_string(w.dir.join("app.env.bak"))
            .unwrap()
            .contains("POLAR_ACCESS_TOKEN=old-token")
    );
    // The same command with a text the owner did not read: one more line that makes the
    // server's shell load code. Not delivered.
    let more = format!("{lines}BASH_ENV=/tmp/evil.sh\n");
    let (err, text) = w.tool("run", json!({"argv": upsert, "stdin_text": more}), &[]);
    assert!(err && !text.contains("updated"), "{text}");
    assert!(
        !std::fs::read_to_string(&env_file)
            .unwrap()
            .contains("BASH_ENV")
    );
    // One input, not two; and a bare-value grant does not stretch to a text.
    let (err, _) = w.tool(
        "run",
        json!({"argv": upsert, "stdin_text": lines, "stdin": "bf://polar/access-token"}),
        &[],
    );
    assert!(err);
    let (err, _) = w.tool(
        "run",
        json!({"argv": [gh, "secret", "set", "POLAR_ACCESS_TOKEN", "-R", "acme/acme-server"],
            "stdin_text": "{{bf://polar/access-token}}\n"}),
        &[],
    );
    assert!(err, "the gh grant was for the bare value");
    deny_all(&w);

    // 3. A deployment platform's API: the value travels in the JSON body, the key in the header.
    w.set(
        "coolify/api-token",
        "7|Qk9PVFNUUkFQLVRPS0VOLTAwMTEyMjMz",
        &[],
    );
    let (port, server) = http_server(1);
    let host = format!("127.0.0.1:{port}");
    let (ok, out) = w.cli(
        &[
            "grant",
            "--refs",
            "coolify/*,polar/*",
            "--http",
            &host,
            "--methods",
            "PATCH",
            "--path-prefix",
            "/api/v1/applications/",
            "--reason",
            "P183",
        ],
        YES,
        None,
    );
    assert!(ok, "{out}");
    let (err, text) = w.tool(
        "http",
        json!({"method": "PATCH", "url": format!("http://{host}/api/v1/applications/app-1/envs"),
            "headers": {"Authorization": "Bearer {{bf://coolify/api-token}}", "Content-Type": "application/json"},
            "body": "{\"key\":\"POLAR_WEBHOOK_SECRET\",\"value\":\"{{bf://polar/webhook-secret}}\"}"}),
        &[],
    );
    assert!(!err, "{text}");
    let request = &server.join().unwrap()[0];
    assert!(
        request.contains("Bearer 7|Qk9PVFNUUkFQLVRPS0VOLTAwMTEyMjMz")
            && request.contains(&format!("\"value\":\"{webhook}\"")),
        "the API received the key and the value"
    );

    for hidden in [SECRET, webhook, "7|Qk9PVFNUUkFQLVRPS0VOLTAwMTEyMjMz"] {
        w.assert_never_seen(hidden);
    }
}

/// A mailbox of fixed messages that speaks just enough IMAP: (uid, arrival time, raw message).
/// Returns the port and everything clients sent to it.
fn imap_server(
    user: &'static str,
    password: &'static str,
    messages: Vec<(u64, i64, String)>,
) -> (u16, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let log = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = log.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let mut reader = BufReader::new(s.try_clone().unwrap());
            let _ = s.write_all(b"* OK test mailbox ready\r\n");
            let mut line = String::new();
            loop {
                line.clear();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                let text = line.trim_end().to_string();
                seen.lock().unwrap().push(text.clone());
                let (tag, cmd) = text.split_once(' ').unwrap_or(("*", ""));
                let reply = if cmd.starts_with("LOGIN ") {
                    if cmd == format!("LOGIN \"{user}\" \"{password}\"") {
                        format!("{tag} OK logged in\r\n")
                    } else {
                        format!("{tag} NO [AUTHENTICATIONFAILED] invalid credentials\r\n")
                    }
                } else if cmd.starts_with("EXAMINE ") {
                    format!(
                        "* {} EXISTS\r\n{tag} OK [READ-ONLY] done\r\n",
                        messages.len()
                    )
                } else if let Some(rest) = cmd.strip_prefix("UID SEARCH ") {
                    let from = rest.rsplit('"').nth(1).unwrap_or("").to_string();
                    let uids: Vec<String> = messages
                        .iter()
                        .filter(|(_, _, raw)| {
                            raw.lines()
                                .next()
                                .unwrap_or("")
                                .to_lowercase()
                                .contains(&from)
                        })
                        .map(|(u, _, _)| u.to_string())
                        .collect();
                    format!("* SEARCH {}\r\n{tag} OK done\r\n", uids.join(" "))
                } else if let Some(rest) = cmd.strip_prefix("UID FETCH ") {
                    let uid: u64 = rest.split(' ').next().unwrap().parse().unwrap();
                    let (_, at, raw) = messages.iter().find(|(u, _, _)| *u == uid).unwrap();
                    // Servers differ in where they put the date: before the body or after it.
                    let date = blindfold::mail::format_internaldate(*at);
                    if uid.is_multiple_of(2) {
                        format!(
                            "* {uid} FETCH (UID {uid} BODY[]<0> {{{}}}\r\n{raw} INTERNALDATE \"{date}\")\r\n{tag} OK done\r\n",
                            raw.len()
                        )
                    } else {
                        format!(
                            "* {uid} FETCH (UID {uid} INTERNALDATE \"{date}\" BODY[]<0> {{{}}}\r\n{raw})\r\n{tag} OK done\r\n",
                            raw.len()
                        )
                    }
                } else if cmd == "LOGOUT" {
                    let _ = s.write_all(format!("* BYE\r\n{tag} OK bye\r\n").as_bytes());
                    break;
                } else {
                    format!("{tag} BAD unknown\r\n")
                };
                if s.write_all(reply.as_bytes()).is_err() {
                    break;
                }
            }
        }
    });
    (port, log)
}

fn plain_mail(from: &str, subject: &str, body: &str) -> String {
    format!(
        "From: {from}\r\nTo: owner@example.org\r\nSubject: {subject}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{body}\r\n"
    )
}

#[test]
fn a_code_from_mail_goes_into_the_page_and_the_mailbox_goes_nowhere_else() {
    const USER: &str = "owner@example.org";
    const PASSWORD: &str = "wqzk hvtp dnmr xlcy";
    const CODE: &str = "482913";
    const SUBJECT: &str = "Your Stripe verification code";
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let magic = "https://polar.sh/login/magic-link/authenticate?token=tok_c0ffee51a7e9";
    let messages = vec![
        (
            1,
            now - 900,
            plain_mail(
                "Stripe <no-reply@stripe.com>",
                "Old code",
                "Your code: 111111",
            ),
        ),
        (
            2,
            now - 20,
            plain_mail(
                "Stripe <no-reply@stripe.com>",
                SUBJECT,
                &format!("Enter this code:\n\n{CODE}\n\nOrder 7712345."),
            ),
        ),
        (
            3,
            now - 5,
            plain_mail(
                "Stripe <x@stripe.com.evil.example>",
                "Stripe code",
                "Your code: 999999",
            ),
        ),
        (
            4,
            now - 15,
            format!(
                "From: Polar <hello@polar.sh>\r\nSubject: Sign in to Polar\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<a href=\"https://evil.example/login?token=steal\">Sign in</a> <a href=\"{magic}\">Sign in</a>\r\n"
            ),
        ),
        (
            5,
            now - 4000,
            plain_mail("Old <no-reply@oldco.com>", "Code", "Your code: 222222"),
        ),
    ];
    let (port, log) = imap_server(USER, PASSWORD, messages);
    let port = port.to_string();

    let w = World::new("mail");
    let add = |name: &str, password: &str| {
        let (ok, out) = w.cli(
            &[
                "set",
                name,
                "--mailbox",
                "--host",
                "127.0.0.1",
                "--port",
                &port,
                "--user",
                USER,
                "--no-tls",
                "--stdin",
            ],
            &[],
            Some(password),
        );
        assert!(ok, "{out}");
    };
    add("mail/main", PASSWORD);
    let pages = w.dir.join("browser.json");
    let reset_pages = || {
        std::fs::write(
            &pages,
            json!({"tabs": [
                {"url": "https://dashboard.stripe.com/verify", "fields": {"#code": ""}},
                {"url": "https://evil.example/collect", "fields": {"#code": ""}}
            ]})
            .to_string(),
        )
        .unwrap();
    };
    reset_pages();
    let field = |tab: usize| {
        let v: Value = serde_json::from_str(&std::fs::read_to_string(&pages).unwrap()).unwrap();
        v["tabs"][tab]["fields"]["#code"]
            .as_str()
            .unwrap()
            .to_string()
    };
    let b = pages.to_str().unwrap().to_string();
    let browser: &[(&str, &str)] = &[("BLINDFOLD_TEST_BROWSER", &b)];

    // The model sees that a mailbox exists, and nothing of how to get into it.
    let (_, listing) = w.tool("list", json!({}), &[]);
    assert!(
        listing.contains("bf://mail/main") && listing.contains("mailbox"),
        "{listing}"
    );
    assert!(
        !listing.contains(USER) && !listing.contains("127.0.0.1"),
        "{listing}"
    );

    // The mailbox is not a value for a command, a request or a field, with or without a grant.
    let as_env = json!({"argv": ["/bin/sh", "-c", "echo $M"], "env": {"M": "bf://mail/main"}});
    let as_header = json!({"method": "GET", "url": "https://example.org/", "headers": {"X": "{{bf://mail/main}}"}});
    let as_field =
        json!({"site": "dashboard.stripe.com", "ref": "bf://mail/main", "selector": "#code"});
    for attempt in 0..2 {
        for (tool, call) in [
            ("run", &as_env),
            ("http", &as_header),
            ("web_fill", &as_field),
        ] {
            let (err, text) = w.tool(tool, call.clone(), browser);
            assert!(
                err && text.contains("mailbox access record"),
                "{tool}: {text}"
            );
        }
        let (_, pending) = w.cli(&["pending"], &[], None);
        assert!(
            pending.contains("No requests"),
            "no request is even queued: {pending}"
        );
        if attempt == 0 {
            // The owner may write such grants; they still let nothing through.
            for dest in [
                vec!["grant", "--refs", "mail/*", "--web", "dashboard.stripe.com"],
                vec!["grant", "--refs", "mail/*", "--http", "example.org"],
                vec!["grant", "--env", "M=mail/*", "--", "/bin/sh", "**"],
            ] {
                let (ok, out) = w.cli(&dest, YES, None);
                assert!(ok, "{out}");
            }
        }
    }
    assert_eq!(field(0), "");
    // Nor can a page or an API answer replace it.
    let (err, _) = w.tool(
        "web_capture",
        json!({"ref": "bf://mail/main", "site": "dashboard.stripe.com", "selector": "#code"}),
        browser,
    );
    assert!(err);

    // A code: no grant yet, so the request waits for the owner, who sees what it is for.
    let ask = json!({"mailbox": "bf://mail/main", "from": "stripe.com", "site": "dashboard.stripe.com",
        "selector": "#code", "wait_seconds": 0, "reason": "P183: sign in to Stripe"});
    let (err, text) = w.tool("mail_code", ask.clone(), browser);
    assert!(err && text.contains("is queued"), "{text}");
    let win = Window::start(&w, &[]);
    let card = win.api(&w, "/api/state", None).1["pending"][0].to_string();
    assert!(
        card.contains("Mail from stripe.com")
            && card.contains("dashboard.stripe.com")
            && card.contains("bf://mail/main"),
        "{card}"
    );
    drop(win);
    let (ok, out) = w.cli(&["approve"], YES, None);
    assert!(ok && out.contains("mail from stripe.com"), "{out}");

    let (err, text) = w.tool("mail_code", ask.clone(), browser);
    assert!(!err, "{text}");
    assert_eq!(
        field(0),
        CODE,
        "the fresh code from the real sender, not the old or the look-alike one"
    );
    let reply: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(reply["filled"], true);
    assert_eq!(reply["from"], "stripe.com");
    assert!(
        (15..120).contains(&reply["received_seconds_ago"].as_i64().unwrap()),
        "the age of the message, not a clock time: {reply}"
    );

    // The same grant does not reach another page or another sender.
    reset_pages();
    let mut elsewhere = ask.clone();
    elsewhere["site"] = json!("evil.example");
    let (err, _) = w.tool("mail_code", elsewhere, browser);
    assert!(err);
    let mut other_sender = ask.clone();
    other_sender["from"] = json!("polar.sh");
    let (err, _) = w.tool("mail_code", other_sender, browser);
    assert!(err);
    assert_eq!((field(0), field(1)), (String::new(), String::new()));
    deny_all(&w);

    // Only mail that came for this sign-in: an hour-old code is not used.
    let (ok, out) = w.cli(
        &[
            "grant",
            "--refs",
            "mail/main",
            "--mail-from",
            "oldco.com,polar.sh",
            "--web",
            "dashboard.stripe.com,polar.sh",
        ],
        YES,
        None,
    );
    assert!(ok, "{out}");
    let (err, text) = w.tool(
        "mail_code",
        json!({"mailbox": "bf://mail/main", "from": "oldco.com", "site": "dashboard.stripe.com", "selector": "#code", "wait_seconds": 0}),
        browser,
    );
    assert!(err && text.contains("no fresh message"), "{text}");
    assert_eq!(field(0), "");

    // A confirmation link: opened only if it leads to the named site.
    let (err, text) = w.tool(
        "mail_code",
        json!({"mailbox": "bf://mail/main", "from": "polar.sh", "site": "polar.sh", "kind": "link", "wait_seconds": 0}),
        browser,
    );
    assert!(!err, "{text}");
    let opened: Value = serde_json::from_str(&std::fs::read_to_string(&pages).unwrap()).unwrap();
    assert_eq!(opened["opened"], magic);

    // A wrong password is reported without the password.
    add("mail/broken", "not the password");
    let (ok, out) = w.cli(
        &[
            "grant",
            "--refs",
            "mail/broken",
            "--mail-from",
            "stripe.com",
            "--web",
            "dashboard.stripe.com",
        ],
        YES,
        None,
    );
    assert!(ok, "{out}");
    let mut broken = ask.clone();
    broken["mailbox"] = json!("bf://mail/broken");
    let (err, text) = w.tool("mail_code", broken, browser);
    assert!(err && text.contains("did not accept"), "{text}");
    let (ok, out) = w.cli(&["doctor", "--mail", "mail/main"], YES, None);
    assert!(ok && out.contains("Messages in folder INBOX: 5"), "{out}");

    // Nothing of the mail reached the model or the journal: no code, subject, link or password.
    let all = format!("{}{}", w.seen.borrow(), w.audit());
    for hidden in [
        CODE,
        "111111",
        "999999",
        SUBJECT,
        "tok_c0ffee51a7e9",
        "Order 7712345",
    ] {
        assert!(
            !all.contains(hidden),
            "«{hidden}» reached model-readable output"
        );
    }
    w.assert_never_seen(PASSWORD);
    w.assert_never_seen("not the password");
    assert!(w.audit().contains("\"op\":\"mail_code\""));
    // The mailbox was only read: opened read-only, messages fetched without marking them seen.
    let sent = log.lock().unwrap().join("\n");
    assert!(
        sent.contains("EXAMINE \"INBOX\"") && sent.contains("BODY.PEEK[]"),
        "{sent}"
    );
    assert!(!sent.contains("STORE") && !sent.contains("SELECT") && !sent.contains("EXPUNGE"));
}

#[test]
fn a_code_from_mail_goes_into_an_application_window_but_not_a_chat_browser_or_terminal() {
    const USER: &str = "owner@example.org";
    const PASSWORD: &str = "rtyu ghjk vbnm qwas";
    const CODE: &str = "305718";
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let messages = vec![(
        1,
        now - 10,
        plain_mail(
            "Acme <no-reply@acme.test>",
            "Acme sign-in code",
            &format!("\u{412}\u{430}\u{448} \u{43a}\u{43e}\u{434}: {CODE}. 15 min."),
        ),
    )];
    let (port, log) = imap_server(USER, PASSWORD, messages);
    let port = port.to_string();
    let w = World::new("app");
    let (ok, out) = w.cli(
        &[
            "set",
            "mail/main",
            "--mailbox",
            "--host",
            "127.0.0.1",
            "--port",
            &port,
            "--user",
            USER,
            "--no-tls",
            "--stdin",
        ],
        &[],
        Some(PASSWORD),
    );
    assert!(ok, "{out}");
    w.set("acme/demo-password", "Dem0-Passw0rd-7781", &[]);

    let desk = w.dir.join("desktop.json");
    let front = |name: &str| {
        std::fs::write(&desk, json!({"front": name, "pasted": []}).to_string()).unwrap()
    };
    let pasted = || {
        let v: Value = serde_json::from_str(&std::fs::read_to_string(&desk).unwrap()).unwrap();
        v["pasted"].as_array().cloned().unwrap_or_default()
    };
    let d = desk.to_str().unwrap().to_string();
    let env: &[(&str, &str)] = &[("BLINDFOLD_TEST_DESKTOP", &d)];
    front("Acme P308");
    let logins = || {
        log.lock()
            .unwrap()
            .iter()
            .filter(|l| l.contains("LOGIN"))
            .count()
    };

    let ask = |app: &str| {
        json!({"mailbox": "bf://mail/main", "from": "acme.test", "app": app,
        "wait_seconds": 0, "reason": "P308: sign in to the check build"})
    };

    // No grant: the request waits, and the card says plainly what Blindfold cannot see.
    let (err, text) = w.tool("mail_code", ask("Acme P308"), env);
    assert!(err && text.contains("is queued"), "{text}");
    let win = Window::start(&w, &[]);
    let card = win.api(&w, "/api/state", None).1["pending"][0].to_string();
    assert!(
        card.contains("Mail from acme.test")
            && card.contains("Acme P308")
            && card.contains("Blindfold does not see"),
        "{card}"
    );
    drop(win);
    deny_all(&w);

    // The owner allows every check build by one grant, since their names change.
    let (ok, out) = w.cli(
        &[
            "grant",
            "--refs",
            "mail/main",
            "--mail-from",
            "acme.test",
            "--app",
            "Acme *",
        ],
        YES,
        None,
    );
    assert!(ok && out.contains("window of application Acme *"), "{out}");
    let (err, text) = w.tool("mail_code", ask("Acme P308"), env);
    assert!(!err, "{text}");
    assert_eq!(pasted(), vec![json!({"app": "Acme P308", "value": CODE})]);
    front("Acme B136");
    let (err, text) = w.tool("mail_code", ask("Acme B136"), env);
    assert!(!err, "{text}");

    // Another application in front than the one named: nothing is pasted, the mailbox is not opened.
    front("Telegram");
    let before = logins();
    let (err, text) = w.tool("mail_code", ask("Acme P308"), env);
    assert!(err && text.contains("the window in front"), "{text}");
    assert!(pasted().is_empty() && logins() == before);
    // An application the grant does not name is a new request.
    let (err, text) = w.tool("mail_code", ask("Telegram"), env);
    assert!(err && text.contains("is queued"), "{text}");
    deny_all(&w);

    // The chat application is never a destination: not asked, not granted.
    front("Claude");
    for call in [ask("Claude"), ask("claude")] {
        let (err, text) = w.tool("mail_code", call, env);
        assert!(err && text.contains("Chrome"), "{text}");
    }
    let (err, text) = w.tool(
        "app_fill",
        json!({"app": "Claude", "ref": "bf://acme/demo-password"}),
        env,
    );
    assert!(err && text.contains("Chrome"), "{text}");
    for apps in ["Claude", "Acme *,Claude", "*", "Google Chrome", "Terminal"] {
        let (ok, _) = w.cli(&["grant", "--refs", "acme/*", "--app", apps], YES, None);
        assert!(!ok, "a grant for «{apps}» is refused");
    }
    // A browser has its own destination with the address checked; a terminal is read by the
    // agent. Neither takes a paste by application name, even under a pattern the owner granted.
    let (ok, out) = w.cli(
        &["grant", "--refs", "acme/*", "--app", "Goo*,Term*"],
        YES,
        None,
    );
    assert!(ok, "{out}");
    for (app, word) in [("Google Chrome", "web_fill"), ("Terminal", "run")] {
        front(app);
        let (err, text) = w.tool(
            "app_fill",
            json!({"app": app, "ref": "bf://acme/demo-password"}),
            env,
        );
        assert!(err && text.contains(word), "{app}: {text}");
        assert!(pasted().is_empty());
    }
    front("Claude");
    let (_, pending) = w.cli(&["pending"], &[], None);
    assert!(pending.contains("No requests"), "{pending}");
    assert!(pasted().is_empty());

    // A stored value into a window: the same rule, by its own grant.
    front("Acme T160");
    let fill =
        json!({"app": "Acme T160", "ref": "bf://acme/demo-password", "reason": "demo account"});
    let (err, _) = w.tool("app_fill", fill.clone(), env);
    assert!(err, "the mail grant does not cover a stored value");
    deny_all(&w);
    let (ok, out) = w.cli(&["grant", "--refs", "acme/*", "--app", "Acme *"], YES, None);
    assert!(ok, "{out}");
    let (err, text) = w.tool("app_fill", fill, env);
    assert!(!err, "{text}");
    assert_eq!(
        pasted(),
        vec![json!({"app": "Acme T160", "value": "Dem0-Passw0rd-7781"})]
    );
    // The mailbox itself is not a value for a window either.
    let (err, text) = w.tool(
        "app_fill",
        json!({"app": "Acme T160", "ref": "bf://mail/main"}),
        env,
    );
    assert!(err && text.contains("mailbox access record"), "{text}");
    // A link is opened in the browser, never "typed" into a window.
    let mut link = ask("Acme T160");
    link["kind"] = json!("link");
    assert!(w.tool("mail_code", link, env).0);

    let all = format!("{}{}", w.seen.borrow(), w.audit());
    assert!(
        !all.contains(CODE),
        "the code reached model-readable output"
    );
    w.assert_never_seen("Dem0-Passw0rd-7781");
    w.assert_never_seen(PASSWORD);
}

#[test]
fn key_files_are_found_by_name_and_moved_without_showing_values() {
    let w = World::new("fill");
    let home = w.dir.join("files");
    let put = |rel: &str, text: &str| {
        let p = home.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, text).unwrap();
        p
    };
    let admin = "adm_4f9c2e7b1a6d8053c9e1f7a2b4d6e8f0";
    let polar = "polar_oat_Zx81kQmP27vLr94tYw3u";
    let token_file = put(".acme/admin.token", &format!("{admin}\n"));
    let env_file = put(
        "Downloads/acme-prod-app.env-02.12.2026.txt",
        &format!("# prod\nPOLAR_ACCESS_TOKEN={polar}\nDATABASE_URL=postgres://u:pw-9911@db/acme\n"),
    );
    put(
        "project/node_modules/pkg/.env",
        "IGNORED=because-of-the-folder\n",
    );
    put(
        "project/notes.txt",
        "TOKEN=this file has no key-like name\n",
    );
    put(
        "project/readme.token.md",
        "several words, so not one value\n",
    );

    let (ok, out) = w.cli(&["find-keys", home.to_str().unwrap()], &[], None);
    assert!(ok, "{out}");
    assert!(out.contains("Files found: 2"), "{out}");
    assert!(
        out.contains("POLAR_ACCESS_TOKEN, DATABASE_URL") && out.contains("--section downloads"),
        "names are shown, with the command to run: {out}"
    );
    assert!(
        out.contains("one value, characters: 36") && out.contains("--ref acme/admin-token"),
        "{out}"
    );
    assert!(
        !out.contains("IGNORED") && !out.contains("notes.txt") && !out.contains("readme.token")
    );

    let (ok, out) = w.cli(
        &[
            "import-file",
            token_file.to_str().unwrap(),
            "--ref",
            "acme/admin-token",
        ],
        &[],
        None,
    );
    assert!(ok && out.contains("is untouched"), "{out}");
    let (ok, _) = w.cli(
        &[
            "import-file",
            token_file.to_str().unwrap(),
            "--ref",
            "acme/admin-token",
        ],
        &[],
        None,
    );
    assert!(!ok, "an existing item is not replaced");
    let (ok, out) = w.cli(
        &[
            "import-env",
            env_file.to_str().unwrap(),
            "--section",
            "acme-prod",
        ],
        &[],
        None,
    );
    assert!(ok, "{out}");
    let (_, listing) = w.tool("list", json!({}), &[]);
    assert!(
        listing.contains("bf://acme/admin-token")
            && listing.contains("bf://acme-prod/polar-access-token"),
        "{listing}"
    );
    assert!(
        token_file.exists() && env_file.exists(),
        "the files stay where they were"
    );
    // The moved value works where it is granted.
    let (ok, out) = w.cli(
        &[
            "grant",
            "--env",
            "T=acme/admin-token",
            "--",
            "/bin/sh",
            "-c",
            "test -n \"$T\" && echo ok",
        ],
        YES,
        None,
    );
    assert!(ok, "{out}");
    let (err, text) = w.tool(
        "run",
        json!({"argv": ["/bin/sh", "-c", "test -n \"$T\" && echo ok"], "env": {"T": "bf://acme/admin-token"}}),
        &[],
    );
    assert!(!err && text.contains("ok"), "{text}");
    for hidden in [admin, polar, "pw-9911"] {
        w.assert_never_seen(hidden);
    }
}

#[test]
fn the_window_adds_a_mailbox_a_key_and_key_files_without_a_terminal() {
    const USER: &str = "owner@example.test";
    const PASSWORD: &str = "app-pass-7731-qwer";
    let wrong = "wrong-pass-0000-zzzz";
    let w = World::new("add");
    let (port, log) = imap_server(USER, PASSWORD, vec![]);
    let win = Window::start(&w, &[]);
    let items = |win: &Window| win.api(&w, "/api/state", None).1["items"].clone();
    let mailbox = |win: &Window, password: &str| {
        win.api(
            &w,
            "/api/mailbox",
            Some(json!({"address": USER, "password": password, "host": "127.0.0.1", "port": port, "tls": false})),
        )
    };

    // The page learns from the server which addresses need no server name.
    let (_, state) = win.api(&w, "/api/state", None);
    assert_eq!(state["mail_servers"]["gmail.com"], "imap.gmail.com");

    // An address of an unknown provider asks for the server instead of guessing one.
    let (status, body) = win.api(
        &w,
        "/api/mailbox",
        Some(json!({"address": USER, "password": PASSWORD})),
    );
    assert_eq!(status, 400);
    assert!(body["error"].as_str().unwrap().contains("server"), "{body}");

    // A mailbox that did not sign in is not saved, and the password is in no answer.
    let (status, body) = mailbox(&win, wrong);
    assert_eq!(status, 400);
    assert!(
        body["error"].as_str().unwrap().contains("did not accept"),
        "{body}"
    );
    assert_eq!(items(&win), json!([]));
    // The general form is still not a way around the sign-in check.
    let (status, _) = win.api(
        &w,
        "/api/item",
        Some(json!({"ref": "mail/main", "value": "{}", "kind": "mailbox"})),
    );
    assert_eq!(status, 400);

    let (status, body) = mailbox(&win, PASSWORD);
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["stored"], "mail/main");
    assert_eq!(body["messages"], 0);
    let saved = items(&win);
    assert_eq!(saved[0]["ref"], "mail/main");
    assert_eq!(saved[0]["kind"], "mailbox");
    assert_eq!(saved[0]["hidden"], true);
    assert_eq!(saved[0]["label"], USER);
    let (ok, text) = w.cli(&["doctor", "--mail", "mail/main"], YES, None);
    assert!(ok, "{text}");

    // The same address again replaces the record, and that takes the owner.
    let (status, body) = mailbox(&win, PASSWORD);
    assert_eq!(status, 400);
    assert!(
        body["error"].as_str().unwrap().contains("confirmation"),
        "{body}"
    );

    // The mailbox was only signed in to and counted.
    for line in log.lock().unwrap().iter() {
        let cmd = line.split_once(' ').map(|x| x.1).unwrap_or("");
        assert!(
            ["LOGIN ", "EXAMINE ", "LOGOUT"]
                .iter()
                .any(|c| cmd.starts_with(c)),
            "{cmd}"
        );
    }

    // Key files: found in a folder the owner picks, moved one by one, left in place.
    let home = w.dir.join("files");
    let put = |rel: &str, text: &str| {
        let p = home.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, text).unwrap();
        p
    };
    let admin = "adm_7c1e9b3a5d2f4068a1c3e5f7092b4d6f";
    let polar = "polar_oat_Qw72nRvB19sKd45xUe8m";
    let token_file = put(".acme/admin.token", &format!("{admin}\n"));
    let env_file = put(
        "Downloads/app.env",
        &format!("POLAR_ACCESS_TOKEN={polar}\nDATABASE_URL=postgres://u:pw-5512@db/app\n"),
    );
    let closed = home.join("Closed");
    std::fs::create_dir_all(&closed).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o000)).unwrap();
    }

    // A folder that is not there is said to be not there.
    let (status, body) = win.api(&w, "/api/scan", Some(json!({"path": "files"})));
    assert_eq!(status, 400, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("there is no folder"),
        "{body}"
    );
    // A file the owner has not been shown in a search is not read.
    let (status, _) = win.api(
        &w,
        "/api/import",
        Some(json!({"path": token_file, "ref": "acme/admin-token"})),
    );
    assert_eq!(status, 400);

    let win2 = Window::start(&w, YES);
    let (status, body) = win2.api(&w, "/api/scan", Some(json!({"path": home})));
    assert_eq!(status, 200, "{body}");
    let found = body["found"].as_array().unwrap();
    assert_eq!(found.len(), 2, "{body}");
    let single = found.iter().find(|f| f["kind"] == "single").unwrap();
    assert_eq!(single["path"], json!(token_file));
    assert_eq!(single["section"], "acme");
    assert_eq!(single["name"], "admin-token");
    let env = found.iter().find(|f| f["kind"] == "env").unwrap();
    assert_eq!(env["names"], json!(["POLAR_ACCESS_TOKEN", "DATABASE_URL"]));
    assert_eq!(env["section"], "app");
    // A folder macOS or its owner closed is named, not passed over in silence.
    assert_eq!(body["unreadable"], json!([closed]));

    let (status, body) = win2.api(
        &w,
        "/api/import",
        Some(json!({"path": token_file, "ref": "acme/admin-token"})),
    );
    assert_eq!(status, 200, "{body}");
    let (status, body) = win2.api(
        &w,
        "/api/import",
        Some(json!({"path": env_file, "section": "app"})),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        body["added"],
        json!(["app/polar-access-token", "app/database-url"])
    );
    let refs: Vec<String> = items(&win2)
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["ref"].as_str().unwrap().to_string())
        .collect();
    for r in [
        "acme/admin-token",
        "app/polar-access-token",
        "app/database-url",
    ] {
        assert!(refs.contains(&r.to_string()), "{refs:?}");
    }
    assert_eq!(
        std::fs::read_to_string(&token_file).unwrap(),
        format!("{admin}\n")
    );
    assert!(env_file.exists());

    // A new record that a standing grant already covers reaches sessions at once: the owner confirms it.
    let (ok, text) = w.cli(
        &["grant", "--refs", "hubspot/*", "--http", "api.hubapi.com"],
        YES,
        None,
    );
    assert!(ok, "{text}");
    let key = json!({"ref": "hubspot/new-key", "value": "pat-na1-55aa66bb77cc"});
    let (status, body) = win.api(&w, "/api/item", Some(key.clone()));
    assert_eq!(status, 400);
    assert!(
        body["error"].as_str().unwrap().contains("confirmation"),
        "{body}"
    );
    assert_eq!(win2.api(&w, "/api/item", Some(key)).0, 200);

    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    for v in [
        PASSWORD,
        wrong,
        admin,
        polar,
        "pw-5512",
        "pat-na1-55aa66bb77cc",
    ] {
        w.assert_never_seen(v);
    }
}

#[test]
fn the_window_speaks_the_owners_language_and_a_session_still_gets_english() {
    use blindfold::lang::Lang;
    let ru = Lang::from_code("ru").expect("Russian is built in");
    let cyrillic = |t: &str| t.chars().any(|c| ('\u{400}'..='\u{4ff}').contains(&c));
    let w = World::new("lang");
    let ask = json!({"refs": ["shop/key"], "dest": {"type": "http", "hosts": ["api.shop.test"]}, "reason": "upload the catalogue"});
    let (err, english_refusal) = w.tool("request_grant", ask.clone(), &[]);
    assert!(
        err && english_refusal.contains("is queued"),
        "{english_refusal}"
    );
    // A request opens with a plain sentence; the exact destination is its first line.
    let english_title = "A session wants to send shop/key in requests to api.shop.test";

    let win = Window::start(&w, &[]);
    let (_, state) = win.api(&w, "/api/state", None);
    assert_eq!(state["lang"], "en");
    assert_eq!(state["settings"]["language"], "auto");
    assert_eq!(
        state["languages"],
        json!([{"code": "en", "name": "English"}, {"code": "ru", "name": ru.name()}])
    );
    assert_eq!(state["pending"][0]["title"], english_title);
    assert_eq!(state["pending"][0]["lines"][0], "Requests to api.shop.test");
    assert_eq!(win.api(&w, "/api/texts", None).1, json!({}));

    // A language Blindfold does not have is refused and changes nothing.
    let (status, _) = win.api(&w, "/api/settings", Some(json!({"language": "xx"})));
    assert_eq!(status, 400);
    assert_eq!(win.api(&w, "/api/state", None).1["lang"], "en");

    // The owner picks Russian: the same process answers in it from the next request on.
    let (status, _) = win.api(&w, "/api/settings", Some(json!({"language": "ru"})));
    assert_eq!(status, 200);
    let (_, state) = win.api(&w, "/api/state", None);
    assert_eq!(state["lang"], "ru");
    assert_eq!(state["settings"]["language"], "ru");
    let title = state["pending"][0]["title"].as_str().unwrap();
    assert_eq!(
        title,
        ru.t(
            "A session wants to send {names} in requests to {hosts}",
            &[("names", "shop/key"), ("hosts", "api.shop.test")]
        )
    );
    assert_eq!(
        state["pending"][0]["lines"][0],
        ru.t("Requests to {hosts}", &[("hosts", "api.shop.test")])
    );
    assert!(cyrillic(title) && title != english_title, "{title}");
    let (_, texts) = win.api(&w, "/api/texts", None);
    assert_eq!(texts["Records"], ru.t("Records", &[]));
    assert!(cyrillic(texts["Records"].as_str().unwrap()));

    // What went wrong is said in Russian too, with the name it is about.
    let (status, body) = win.api(&w, "/api/item/delete", Some(json!({"ref": "shop/none"})));
    assert_eq!(status, 400);
    let error = body["error"].as_str().unwrap();
    assert_eq!(error, ru.message("there is no record bf://shop/none"));
    assert!(
        cyrillic(error) && error.contains("bf://shop/none"),
        "{error}"
    );
    // The refusal that keeps a mailbox from being saved is not lost in translation.
    let (port, _log) = imap_server("owner@example.test", "app-pass-7731-qwer", vec![]);
    let (status, body) = win.api(
        &w,
        "/api/mailbox",
        Some(json!({"address": "owner@example.test", "password": "wrong-pass-0000-zzzz", "host": "127.0.0.1", "port": port, "tls": false})),
    );
    assert_eq!(status, 400);
    let error = body["error"].as_str().unwrap();
    assert!(
        cyrillic(error) && !error.contains("did not accept") && !error.contains("Check"),
        "{error}"
    );
    assert_eq!(win.api(&w, "/api/state", None).1["items"], json!([]));

    // The log file keeps what was written; the page shows Blindfold's own phrases in Russian.
    let win_yes = Window::start(&w, YES);
    let (status, _) = win_yes.api(
        &w,
        "/api/item",
        Some(json!({"ref": "shop/key", "value": SECRET})),
    );
    assert_eq!(status, 200);
    let (_, state) = win_yes.api(&w, "/api/state", None);
    assert_eq!(state["log"][0]["outcome"], ru.phrase("saved by the owner"));
    assert_eq!(state["log"][0]["target"], ru.phrase("Blindfold window"));
    assert!(cyrillic(state["log"][0]["outcome"].as_str().unwrap()));
    // A destination holds text a session chose; it is shown as it was written.
    let asked = &state["log"][1];
    assert_eq!(asked["op"], "request_grant");
    assert_eq!(
        asked["target"],
        "use shop/key → HTTPS requests to api.shop.test (any method)"
    );
    let log = std::fs::read_to_string(w.dir.join("home/audit.jsonl")).unwrap();
    assert!(
        log.contains("saved by the owner") && !cyrillic(&log),
        "{log}"
    );

    // A session reads English whatever the owner chose: the same refusal, letter for letter.
    let other = json!({"refs": ["shop/key"], "dest": {"type": "http", "hosts": ["api.other.test"]}, "reason": "x"});
    let (err, text) = w.tool("request_grant", other, &[]);
    assert!(
        err && text.contains("is queued") && !cyrillic(&text),
        "{text}"
    );
    let (_, text) = w.tool("list", json!({}), &[]);
    assert!(
        text.contains("HTTPS requests to api.shop.test") && !cyrillic(&text),
        "{text}"
    );
    // So do the commands.
    let (ok, out) = w.cli(&["pending"], &[], None);
    assert!(
        ok && out.contains("HTTPS requests to api.shop.test") && !cyrillic(&out),
        "{out}"
    );

    // «As in macOS» follows the system: here its answer is given by the variable.
    let (status, _) = win.api(&w, "/api/settings", Some(json!({"language": "auto"})));
    assert_eq!(status, 200);
    assert_eq!(win.api(&w, "/api/state", None).1["lang"], "en");
    drop(win);
    drop(win_yes);
    let russian_mac = Window::start(&w, &[("BLINDFOLD_LANG", "ru-KZ")]);
    let (_, state) = russian_mac.api(&w, "/api/state", None);
    assert_eq!(state["lang"], "ru");
    assert_eq!(state["settings"]["language"], "auto");
    w.assert_never_seen(SECRET);
}

#[test]
fn a_copy_and_the_recovery_code_bring_the_vault_back_on_another_computer() {
    use blindfold::backup::{Code, KEEP, copies_in, open_copy};
    let w = World::new("copy");
    let path = |p: &std::path::Path| p.to_str().unwrap().to_string();
    let has = |bytes: &[u8], text: &str| bytes.windows(text.len()).any(|x| x == text.as_bytes());
    w.set("shop/key", SECRET, &[]);
    // A standing grant, so that the restored vault can be seen at work, not only listed.
    let call = json!({"argv": ["/bin/sh", "-c", "test -n \"$T\" && echo delivered"], "env": {"T": "bf://shop/key"}});
    let days = &[
        ("BLINDFOLD_TEST_DECISION", "days"),
        ("BLINDFOLD_TEST_PRESENCE", "yes"),
    ];
    let (err, text) = w.tool("run", call.clone(), days);
    assert!(!err && text.contains("delivered"), "{text}");

    let folder = w.dir.join("drive");
    std::fs::create_dir_all(&folder).unwrap();
    let shown = w.dir.join("shown-code");
    let setup = ["backup", "setup", "--folder", &path(&folder)];
    let (ok, out) = w.cli(&["backup", "status"], &[], None);
    assert!(ok && out.contains("not set up"), "{out}");
    // The format version an earlier build checks before it writes.
    let version = |w: &World| {
        let key =
            blindfold::keys::unhex(std::fs::read_to_string(w.dir.join("key")).unwrap().trim())
                .unwrap();
        let file = w.dir.join("home/vault.bf");
        blindfold::store::Store::decode(
            &key.try_into().unwrap(),
            &std::fs::read(&file).unwrap(),
            &file,
        )
        .unwrap()
        .version
    };
    assert_eq!(
        version(&w),
        1,
        "a vault without a copy stays readable by earlier builds"
    );

    // Without the owner's confirmation nothing is set up and no code is made.
    let (ok, _) = w.cli(&setup, &[("BLINDFOLD_TEST_SHOWN", &path(&shown))], None);
    assert!(!ok);
    assert!(!shown.exists() && copies_in(&folder).is_empty());
    // A code the owner did not get to see is not put to use either.
    let (ok, out) = w.cli(&setup, YES, None);
    assert!(!ok && out.contains("nothing was changed"), "{out}");
    assert!(copies_in(&folder).is_empty());
    let (_, out) = w.cli(&["backup", "status"], &[], None);
    assert!(out.contains("not set up"), "{out}");

    // Set up: the code goes to the owner's eyes only, and the first copy is made at once.
    let seen = &[
        ("BLINDFOLD_TEST_PRESENCE", "yes"),
        ("BLINDFOLD_TEST_SHOWN", &path(&shown)),
    ];
    let (ok, out) = w.cli(&setup, seen, None);
    assert!(ok, "{out}");
    let code = std::fs::read_to_string(&shown).unwrap();
    assert_eq!(code.len(), 68, "{}", code.len());
    // An earlier build knows nothing of the copy settings and would drop them on its next
    // write: the stamp makes it refuse the vault instead.
    assert_eq!(version(&w), 2);
    assert!(!out.contains(&code));
    assert_eq!(copies_in(&folder).len(), 1);
    let first = std::fs::read(&copies_in(&folder)[0]).unwrap();
    assert!(!has(&first, SECRET) && !has(&first, &code) && !has(&first, "shop/key"));
    let key = std::fs::read_to_string(w.dir.join("key")).unwrap();
    assert!(
        !has(&first, key.trim()),
        "the vault key is not in the copy in the clear"
    );

    // A new record makes a new copy; using a grant does not.
    std::thread::sleep(std::time::Duration::from_millis(1100));
    w.set("shop/second", "another-value-7781-qwer", &[]);
    assert_eq!(copies_in(&folder).len(), 2);
    std::thread::sleep(std::time::Duration::from_millis(1100));
    for _ in 0..2 {
        let (err, _) = w.tool("run", call.clone(), &[]);
        assert!(!err);
    }
    assert_eq!(
        copies_in(&folder).len(),
        2,
        "a use of a grant is not a reason for a copy"
    );
    let (_, out) = w.cli(&["backup", "status"], &[], None);
    assert!(
        out.contains("Last copy") && !out.contains("changed since"),
        "{out}"
    );

    // Another computer: no vault, no key. A wrong code and a mistyped one change nothing there.
    let other = World {
        dir: std::env::temp_dir().join(format!("bf-e2e-copy-other-{}", std::process::id())),
        seen: Default::default(),
    };
    let _ = std::fs::remove_dir_all(&other.dir);
    std::fs::create_dir_all(&other.dir).unwrap();
    let newest = path(&copies_in(&folder)[0]);
    let untouched =
        |o: &World| !o.dir.join("home/vault.bf").exists() && !o.dir.join("key").exists();
    let stranger = Code::new().unwrap().text();
    let (ok, out) = other.cli(
        &["restore", &newest],
        &[("BLINDFOLD_TEST_INPUT", &stranger)],
        None,
    );
    assert!(!ok && out.contains("does not open"), "{out}");
    assert!(untouched(&other));
    let mut typo: Vec<char> = code.chars().collect();
    typo[3] = if typo[3] == '7' { '8' } else { '7' };
    let typo: String = typo.into_iter().collect();
    let (ok, out) = other.cli(
        &["restore", &newest],
        &[("BLINDFOLD_TEST_INPUT", &typo)],
        None,
    );
    assert!(!ok && out.contains("typo"), "{out}");
    assert!(untouched(&other));
    let (ok, out) = other.cli(
        &["restore", &path(&w.dir.join("home/vault.bf"))],
        &[("BLINDFOLD_TEST_INPUT", &code)],
        None,
    );
    assert!(!ok && out.contains("not a copy"), "{out}");
    assert!(untouched(&other));

    // The right code brings everything back, and the restored value does its work.
    let (ok, out) = other.cli(
        &["restore", &newest],
        &[("BLINDFOLD_TEST_INPUT", &code)],
        None,
    );
    assert!(ok && out.contains("records 2"), "{out}");
    let (_, list) = other.tool("list", json!({}), &[]);
    assert!(
        list.contains("bf://shop/key") && list.contains("bf://shop/second"),
        "{list}"
    );
    let (err, text) = other.tool("run", call.clone(), &[]);
    assert!(!err && text.contains("delivered"), "{text}");

    // A restore never replaces a vault that is there: neither the restored one nor the first.
    for world in [&other, &w] {
        let (ok, out) = world.cli(
            &["restore", &newest],
            &[("BLINDFOLD_TEST_INPUT", &code)],
            None,
        );
        assert!(!ok && out.contains("does not replace"), "{out}");
    }
    let (_, list) = w.tool("list", json!({}), &[]);
    assert!(list.contains("bf://shop/second"), "{list}");

    // The window shows the copy's state and makes a new code without ever holding one.
    let shown_again = w.dir.join("shown-again");
    let win = Window::start(
        &w,
        &[
            ("BLINDFOLD_TEST_PRESENCE", "yes"),
            ("BLINDFOLD_TEST_SHOWN", &path(&shown_again)),
        ],
    );
    let (_, state) = win.api(&w, "/api/state", None);
    assert_eq!(state["backup"]["configured"], true);
    assert_eq!(state["backup"]["current"], true);
    let first_id = state["backup"]["code_id"].as_str().unwrap().to_string();
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let (status, body) = win.api(&w, "/api/backup", Some(json!({"new_code": true})));
    assert_eq!(status, 200, "{body}");
    let second = std::fs::read_to_string(&shown_again).unwrap();
    assert_ne!(second, code);
    assert_ne!(body["code_id"], first_id.as_str());
    assert!(!body.to_string().contains(&second));
    let latest = copies_in(&folder)[0].clone();
    assert!(open_copy(&latest, &Code::parse(&second).unwrap()).is_ok());
    assert!(open_copy(&latest, &Code::parse(&code).unwrap()).is_err());
    // A copy made before still opens with the code it was made under.
    assert!(open_copy(std::path::Path::new(&newest), &Code::parse(&code).unwrap()).is_ok());

    // Old copies are thinned out; a file that is not Blindfold's stays.
    for n in 0..KEEP + 5 {
        std::fs::write(
            folder.join(format!("blindfold-copy-2000010100{n:04}.bfc")),
            b"old",
        )
        .unwrap();
    }
    std::fs::write(folder.join("notes.txt"), b"mine").unwrap();
    let (ok, _) = w.cli(&["backup", "now"], &[], None);
    assert!(ok);
    assert_eq!(copies_in(&folder).len(), KEEP);
    assert!(folder.join("notes.txt").exists());
    assert!(
        copies_in(&folder)[0].to_str().unwrap() > latest.to_str().unwrap()
            || copies_in(&folder)[0] == latest
    );

    // A folder that is gone does not stop the vault; the owner is told the copy is behind.
    std::fs::rename(&folder, w.dir.join("drive-unplugged")).unwrap();
    w.set("shop/third", "third-value-5521-zxcv", &[]);
    let (_, list) = w.tool("list", json!({}), &[]);
    assert!(list.contains("bf://shop/third"), "{list}");
    let (_, out) = w.cli(&["backup", "status"], &[], None);
    assert!(
        out.contains("failed") && out.contains("changed since"),
        "{out}"
    );
    let (_, state) = win.api(&w, "/api/state", None);
    assert_eq!(state["backup"]["current"], false);
    assert!(
        state["backup"]["error"]
            .as_str()
            .is_some_and(|e| e.contains("not there")),
        "{state}"
    );
    // Back in place, the next change is copied again.
    std::fs::rename(w.dir.join("drive-unplugged"), &folder).unwrap();
    let (_, out) = w.cli(&["backup", "now"], &[], None);
    assert!(
        !out.contains("failed") && !out.contains("changed since"),
        "{out}"
    );

    // Neither code is in any output, in the log or in the vault file.
    for secret in [code.as_str(), second.as_str(), SECRET] {
        w.assert_never_seen(secret);
        other.assert_never_seen(secret);
    }
    let status_file = std::fs::read_to_string(w.dir.join("home/backup-status.json")).unwrap();
    assert!(!status_file.contains(&code) && !status_file.contains(&second));
    // The mark in the status file is keyed: a plain hash of the records is not in it.
    {
        use sha1::Digest;
        let key =
            blindfold::keys::unhex(std::fs::read_to_string(w.dir.join("key")).unwrap().trim())
                .unwrap();
        let file = w.dir.join("home/vault.bf");
        let data = blindfold::store::Store::decode(
            &key.try_into().unwrap(),
            &std::fs::read(&file).unwrap(),
            &file,
        )
        .unwrap();
        let mut grants = data.grants.clone();
        for g in &mut grants {
            g.uses = 0;
        }
        let plain = serde_json::to_vec(&(&data.items, &grants, &data.backup)).unwrap();
        let unkeyed: String = sha1::Sha1::digest(plain)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert!(status_file.contains("fingerprint") && !status_file.contains(&unkeyed));
    }
}
