//! MCP server over standard input and output: one JSON-RPC message per line.

use crate::Res;
use crate::broker::Broker;
use crate::model::Dest;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::{BufRead, Write};

const INSTRUCTIONS: &str = "Blindfold holds the owner's secrets (API keys, passwords, tokens, one-time code seeds) and form data (company and personal details), and uses them on the owner's behalf. Use it whenever work would otherwise stop to ask the owner for a key, a password, a login, a sign-up, a consent or a form field.\n\
Rules:\n\
- Refer to values as bf://section/name. A hidden value is never shown to you: Blindfold puts it into a command's environment (run), an HTTPS request (http) or a page field in the owner's Chrome (web_fill). Do not ask the owner to paste a secret into the chat, and do not read one from a file or a page: use ask_owner or web_capture.\n\
- Each use needs the owner's grant for that exact destination. If there is none, the call is queued for the owner and you are told so: go on with other work and retry later. Do not look for another route to the same value.\n\
- At the start of a task, call list, then request_grant once for everything the task will need, so the owner approves in one go before leaving.\n\
- To put a secret where an app expects it, deliver it yourself instead of asking the owner to paste it: GitHub Actions is run with `gh secret set NAME -R owner/repo` and stdin; an env file on a server is run with stdin_text lines NAME={{bf://section/name}}; a platform API such as Coolify is http.\n\
- The owner comes last. When the vault lacks a value, go in this order. First, list: the same value may be there under another name; do not ask for it again under a new one. Second, an account the task needs: sign up or sign in yourself (permit, generate for the password, web_fill, mail_code). Third, a key or a token the service issues: issue it in that account and take it with web_capture or with capture in http. Only then ask_owner, for what only the owner has: a key to an account you cannot get into, a fact you cannot look up.\n\
- Do not ask the owner to sign up somewhere, to invent an address or to copy a password from an email. If a service mailed a password, use its password reset: mail_code opens the link, generate makes the new password.\n\
- An open value (list shows it) you type into the page yourself, without web_fill and without a grant. If list shows several names or addresses, their labels and notes say what each is for: take the one that fits and name your choice in the report. If there is none, ask once with kind visible, under a general name such as bf://profile/email, not under the service's name.\n\
- Signing up, accepting terms or an OAuth consent on a site: call permit first. An allowed answer is the owner's advance permission for that act on that site.\n\
- A sign-in page in the app's built-in browser pane: Blindfold cannot fill it. Open that page in the owner's Chrome and use web_fill there.\n\
- A code or a link sent to the owner's email: mail_code, if list shows a mailbox item. Without one, it stays the owner's step.\n\
- A mailbox and keys that lie in files are added by the owner himself: send him to the Blindfold window, tab Records: the menu bar icon opens it. Do not give him terminal commands with flags.\n\
- Not handled here, still the owner's: CAPTCHAs, SMS codes, identity checks (document, selfie), paying by card, releases.";

fn tools() -> Value {
    let reason = json!({"type": "string", "description": "One sentence for the owner: what this is for. Shown in the approval dialog."});
    json!([
        {
            "name": "list",
            "description": "What the vault holds (references, labels and notes, never hidden values), which grants are active and which requests wait for the owner. Call this first. Read each item's note: it says when to use it, for example company phone versus the director's personal phone.",
            "inputSchema": {"type": "object", "properties": {}}
        },
        {
            "name": "request_grant",
            "description": "Ask the owner in advance for permission to use values at one destination, or to perform acts on a site. Ask once per task for everything it needs. The owner decides how long it lasts. dest is one of: {type:'command', program:'npx', argv:[…], env:{ENV_NAME:'bf://section/name'}, stdin:'bf://section/name', stdin_text:'A={{bf://svc/a}}\\n'} where argv is a pattern for the arguments after the program ('*' is one argument, a final '**' is the rest), env names exactly which variable carries which value, and stdin or stdin_text (one of them) says what the command reads from standard input; {type:'http', hosts:['api.hubapi.com'], methods:['POST'], path_prefix:'/crm/'}; {type:'web', hosts:['app.hubspot.com','*.hubspot.com']}; {type:'mail', from:['stripe.com'], hosts:['dashboard.stripe.com']} with refs naming the mailbox item, for codes and links from that sender's emails (apps:['Acme P308'] instead of hosts when the code goes into an application window); {type:'app', apps:['Acme P308']} for app_fill.",
            "inputSchema": {"type": "object", "required": ["dest", "reason"], "properties": {
                "refs": {"type": "array", "items": {"type": "string"}, "description": "References or patterns such as bf://hubspot/*"},
                "actions": {"type": "array", "items": {"type": "string"}, "description": "For web destinations: register, accept_terms, oauth_consent, submit_form"},
                "dest": {"type": "object"},
                "reason": reason
            }}
        },
        {
            "name": "run",
            "description": "Run a command with vault values in its environment or on its standard input. Use it for CLIs that need a key, for example a vendor CLI upload or deploy. Output comes back with hidden values removed. The grant is tied to the resolved program path and its exact arguments, so pass the real command, not a shell wrapper.",
            "inputSchema": {"type": "object", "required": ["argv"], "properties": {
                "argv": {"type": "array", "items": {"type": "string"}, "description": "Program and arguments"},
                "env": {"type": "object", "additionalProperties": {"type": "string"}, "description": "ENV_NAME to reference, e.g. {\"HUBSPOT_PERSONAL_ACCESS_KEY\": \"bf://hubspot/personal-access-key\"}"},
                "stdin": {"type": "string", "description": "Reference whose value is written to the command's standard input, e.g. for `gh secret set NAME`"},
                "stdin_text": {"type": "string", "description": "Instead of stdin: the exact text for standard input with {{bf://section/name}} where values go, e.g. \"A={{bf://svc/a}}\\nB={{bf://svc/b}}\\n\" for an env file. The owner approves this text letter for letter, so keep it the same between calls"},
                "cwd": {"type": "string", "description": "Absolute path of the working directory"},
                "timeout_seconds": {"type": "integer", "description": "Default 120, at most 900"},
                "reason": reason
            }}
        },
        {
            "name": "http",
            "description": "Send an HTTPS request with {{bf://section/name}} placeholders in the query string, header values or body. Redirects are not followed. The response comes back with hidden values removed. capture stores strings from a JSON response in the vault (for example a newly issued token) without showing them.",
            "inputSchema": {"type": "object", "required": ["method", "url"], "properties": {
                "method": {"type": "string"},
                "url": {"type": "string"},
                "headers": {"type": "object", "additionalProperties": {"type": "string"}},
                "body": {"type": "string"},
                "capture": {"type": "object", "additionalProperties": {"type": "string"}, "description": "JSON pointer to reference, e.g. {\"/access_token\": \"bf://polar/access-token\"}"},
                "timeout_seconds": {"type": "integer"},
                "reason": reason
            }}
        },
        {
            "name": "web_fill",
            "description": "Put a vault value into a field of a page open in the owner's Chrome: a password, an IBAN, an ID number, the current one-time code of a TOTP item. Blindfold checks the page's host against the grant itself. Give a CSS selector, or click into the field first and omit it. method 'paste' types into the focused field through the clipboard and works inside embedded payment frames.",
            "inputSchema": {"type": "object", "required": ["site", "ref"], "properties": {
                "site": {"type": "string", "description": "Host or address of the page, e.g. dashboard.stripe.com"},
                "ref": {"type": "string"},
                "selector": {"type": "string"},
                "url_contains": {"type": "string", "description": "Picks one tab when several are open on the site"},
                "method": {"type": "string", "enum": ["js", "paste"]},
                "reason": reason
            }}
        },
        {
            "name": "web_capture",
            "description": "Store a value in the vault without reading it yourself: from an element of a page in the owner's Chrome, or from the clipboard after you clicked the site's Copy button. Use it for a token a site shows once. Capture before you read or screenshot that page.",
            "inputSchema": {"type": "object", "required": ["ref"], "properties": {
                "ref": {"type": "string", "description": "Where to store it, e.g. bf://hubspot/personal-access-key"},
                "site": {"type": "string"},
                "selector": {"type": "string"},
                "from_clipboard": {"type": "boolean"},
                "label": {"type": "string"},
                "reason": reason
            }}
        },
        {
            "name": "app_fill",
            "description": "Put a vault value into the focused field of an application's front window (a desktop app, not a browser page). Click into the field first. Blindfold checks only that the named application is in front; it cannot see which field has focus, so the owner's grant is for the application. Never works for the Claude app, browsers, terminals and code editors: open sign-in pages in the owner's Chrome and use web_fill, give commands their secrets with run.",
            "inputSchema": {"type": "object", "required": ["app", "ref"], "properties": {
                "app": {"type": "string", "description": "Name of the application exactly as macOS shows it for the front application"},
                "ref": {"type": "string"},
                "reason": reason
            }}
        },
        {
            "name": "mail_code",
            "description": "A site sent a sign-in code or a confirmation link to the owner's email: Blindfold reads the mailbox itself, takes the newest message from that sender (received in the last two minutes or while it waits) and types the code into the page field in the owner's Chrome, or opens the link. You get neither the message nor the code. Trigger the email first, click into the code field, then call this. Needs a mailbox item (kind mailbox in list) and the owner's grant for that sender and that site.",
            "inputSchema": {"type": "object", "required": ["mailbox", "from"], "properties": {
                "mailbox": {"type": "string", "description": "Reference of the mailbox item, e.g. bf://mail/main"},
                "from": {"type": "string", "description": "Sender's domain, e.g. stripe.com; its subdomains fit too"},
                "site": {"type": "string", "description": "Host of the page where the code goes, or the host the link leads to"},
                "app": {"type": "string", "description": "Instead of site, for a code only: the application whose focused field gets the code, e.g. a desktop build. Click into the field first; the name must be exactly what macOS shows for the front application"},
                "kind": {"type": "string", "enum": ["code", "link"], "description": "Default code"},
                "selector": {"type": "string"},
                "url_contains": {"type": "string"},
                "method": {"type": "string", "enum": ["js", "paste"]},
                "code_length": {"type": "integer", "description": "Digits in the code, if the message holds other numbers"},
                "link_contains": {"type": "string", "description": "Part of the link's address, if the message holds several links to the site"},
                "wait_seconds": {"type": "integer", "description": "How long to wait for the message, default 60, at most 150"},
                "reason": reason
            }}
        },
        {
            "name": "permit",
            "description": "Ask whether the owner has allowed an act on a site: register (create an account), accept_terms, oauth_consent, submit_form. An allowed answer is the owner's own advance permission, confirmed with his fingerprint, face or PIN. Without one, the request is queued for the owner.",
            "inputSchema": {"type": "object", "required": ["site", "action", "reason"], "properties": {
                "site": {"type": "string"},
                "action": {"type": "string"},
                "reason": reason
            }}
        },
        {
            "name": "generate",
            "description": "Create a strong password and store it hidden, for a new account. Fill it with web_fill.",
            "inputSchema": {"type": "object", "required": ["ref"], "properties": {
                "ref": {"type": "string"},
                "length": {"type": "integer"},
                "label": {"type": "string"}
            }}
        },
        {
            "name": "ask_owner",
            "description": "The last resort: ask the owner for a value that only the owner has and that you cannot get yourself by a sign-up, a sign-in, generate or web_capture. This interrupts the owner. They type it into Blindfold's own box and it is stored under the reference. Say what kind of value it is: a secret and hidden form data are typed hidden and stay hidden from you; a value that is not secret (a person's name, an email address, a company name) is typed in the open, so the owner sees a typo, and you see it in list.",
            "inputSchema": {"type": "object", "required": ["ref", "prompt", "kind"], "properties": {
                "ref": {"type": "string"},
                "prompt": {"type": "string", "description": "The owner sees this out of nowhere, so say, in the owner's language: which service (its name and site), what the value is, what the task needs it for, where to get it (the address of the page that shows it) and what it looks like"},
                "kind": {"type": "string", "enum": ["secret", "personal", "visible"], "description": "visible: a value that is not secret (a person's name, an email address, a company name). personal: the owner's or the company's form data hidden from you (IBAN, ID number). secret: a password, a key, a token"}
            }}
        }
    ])
}

fn strs(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

fn str_map(v: &Value) -> BTreeMap<String, String> {
    v.as_object()
        .map(|o| {
            o.iter()
                .filter_map(|(k, x)| x.as_str().map(|s| (k.clone(), s.to_string())))
                .collect()
        })
        .unwrap_or_default()
}

fn opt<'a>(a: &'a Value, key: &str) -> Option<&'a str> {
    a.get(key).and_then(Value::as_str).filter(|s| !s.is_empty())
}

fn need<'a>(a: &'a Value, key: &str) -> Res<&'a str> {
    opt(a, key).ok_or_else(|| format!("parameter {key} is missing"))
}

pub fn call(name: &str, a: &Value) -> Res<Value> {
    // Where another process holds the vault, the call goes there with this process's
    // environment, so a command starts as it would from here.
    if let Some(t) = crate::platform::holder() {
        return t.send(&crate::holder::Request::Tool {
            name: name.into(),
            args: a.clone(),
            env: std::env::vars().collect(),
        });
    }
    call_with(&Broker::open()?, name, a)
}

/// A tool call on a broker the caller made: this process's own, or a holder's for a client.
pub fn call_with(b: &Broker, name: &str, a: &Value) -> Res<Value> {
    let reason = opt(a, "reason").unwrap_or("");
    match name {
        "list" => b.list(),
        "request_grant" => {
            let dest: Dest = serde_json::from_value(a.get("dest").cloned().unwrap_or(Value::Null))
                .map_err(|e| format!("dest is malformed: {e}"))?;
            b.request_grant(&strs(&a["refs"]), &strs(&a["actions"]), dest, reason)
        }
        "run" => b.run(
            &strs(&a["argv"]),
            &str_map(&a["env"]),
            opt(a, "stdin"),
            a.get("stdin_text")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty()),
            opt(a, "cwd"),
            a["timeout_seconds"].as_u64().unwrap_or(120),
            reason,
        ),
        "http" => {
            let headers: Vec<(String, String)> = str_map(&a["headers"]).into_iter().collect();
            let capture: Vec<(String, String)> = str_map(&a["capture"]).into_iter().collect();
            b.http(
                need(a, "method")?,
                need(a, "url")?,
                &headers,
                opt(a, "body"),
                &capture,
                a["timeout_seconds"].as_u64().unwrap_or(60),
                reason,
            )
        }
        "web_fill" => b.web_fill(
            need(a, "site")?,
            need(a, "ref")?,
            opt(a, "selector"),
            opt(a, "url_contains"),
            opt(a, "method").unwrap_or("js"),
            reason,
        ),
        "web_capture" => b.web_capture(
            opt(a, "site"),
            opt(a, "selector"),
            a["from_clipboard"].as_bool().unwrap_or(false),
            need(a, "ref")?,
            opt(a, "label"),
            reason,
        ),
        "mail_code" => b.mail_code(
            need(a, "mailbox")?,
            need(a, "from")?,
            opt(a, "site"),
            opt(a, "app"),
            opt(a, "kind").unwrap_or("code"),
            opt(a, "selector"),
            opt(a, "url_contains"),
            opt(a, "method").unwrap_or("js"),
            a["code_length"].as_u64().map(|n| n as usize),
            opt(a, "link_contains"),
            a["wait_seconds"].as_u64().unwrap_or(60),
            reason,
        ),
        "app_fill" => b.app_fill(need(a, "app")?, need(a, "ref")?, reason),
        "permit" => b.permit(need(a, "site")?, need(a, "action")?, reason),
        "generate" => b.generate(
            need(a, "ref")?,
            a["length"].as_u64().unwrap_or(24) as usize,
            opt(a, "label"),
        ),
        "ask_owner" => b.ask_owner(need(a, "ref")?, need(a, "prompt")?, opt(a, "kind")),
        other => Err(format!("no such tool: {other}")),
    }
}

pub fn handle(msg: &Value) -> Option<Value> {
    let id = msg.get("id").cloned();
    let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
    let result = match method {
        "initialize" => json!({
            "protocolVersion": msg["params"]["protocolVersion"].as_str().unwrap_or("2025-06-18"),
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "blindfold", "version": env!("CARGO_PKG_VERSION")},
            "instructions": INSTRUCTIONS,
        }),
        "ping" => json!({}),
        "tools/list" => json!({"tools": tools()}),
        "tools/call" => {
            let name = msg["params"]["name"].as_str().unwrap_or("");
            let args = msg["params"]
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            match call(name, &args) {
                Ok(v) => {
                    json!({"content": [{"type": "text", "text": serde_json::to_string_pretty(&v).unwrap_or_default()}]})
                }
                Err(e) => json!({"content": [{"type": "text", "text": e}], "isError": true}),
            }
        }
        _ => {
            let id = id?; // a notification needs no answer
            return Some(
                json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32601, "message": format!("method not found: {method}")}}),
            );
        }
    };
    id.map(|id| json!({"jsonrpc": "2.0", "id": id, "result": result}))
}

pub fn serve() {
    let stdin = std::io::stdin();
    let mut out = std::io::stdout();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        if line.trim().is_empty() {
            continue;
        }
        let reply = match serde_json::from_str::<Value>(&line) {
            Ok(msg) => handle(&msg),
            Err(_) => Some(
                json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32700, "message": "parse error"}}),
            ),
        };
        if let Some(r) = reply
            && writeln!(out, "{r}").and_then(|_| out.flush()).is_err()
        {
            break;
        }
    }
}
