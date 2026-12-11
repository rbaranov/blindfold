//! The vault held by one process and used by others. Where the system cannot keep the key from
//! the agent's own account (Windows, a server), a service of another account holds the vault and
//! the sessions' `blindfold mcp` and the owner's commands are its clients. A client holds neither
//! the key nor the values: it sends a tool call or an owner's operation and gets the same answer
//! the broker gives in-process.
//!
//! The transport is the system's (a named pipe on Windows); this file is what goes over it:
//! one JSON request and one JSON answer per line.
//!
//! An operation that widens what sessions may do needs the owner's signature (`proof.rs`) over a
//! challenge of this holder and over the very operation; the holder checks it itself.

use crate::Res;
use crate::broker::Broker;
use crate::keys::KeySource;
use crate::lang::Lang;
use crate::model::{Kind, normalize_ref};
use crate::owner::{Decision, Owner};
use crate::proof::{Challenges, OwnerKey, Proof, Signer, signed_bytes};
use crate::run::{ClientRunner, Runner};
use crate::store::Store;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::cell::Cell;
use std::collections::BTreeMap;
use std::io::{BufRead, Write};
use std::path::PathBuf;

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Request {
    /// A tool of the MCP server. `env` is the client's environment: a command starts with it,
    /// as it would from the client itself.
    Tool {
        name: String,
        args: Value,
        #[serde(default)]
        env: BTreeMap<String, String>,
    },
    /// A one-time challenge for the owner's signature.
    Challenge,
    /// An operation of the owner: `pending`, `grants`, `approve`, `deny`, `revoke`, `set`.
    Owner {
        name: String,
        args: Value,
        #[serde(default)]
        proof: Option<Proof>,
    },
}

/// The operations that widen what sessions may do and so take the owner's signature. `set`
/// takes it when it replaces a record or adds one a grant already covers (`set_needs_proof`).
pub const SIGNED: &[&str] = &["approve"];

/// Who sent a request, as far as starting its commands goes.
pub trait Client {
    /// A runner that starts a command as this client, with the environment it sent.
    fn runner(&self, env: BTreeMap<String, String>) -> Box<dyn Runner>;
}

/// A client of the same account as the holder: the command is started by the holder itself.
pub struct SameAccount;

impl Client for SameAccount {
    fn runner(&self, env: BTreeMap<String, String>) -> Box<dyn Runner> {
        Box::new(ClientRunner { env })
    }
}

pub struct Holder {
    dir: PathBuf,
    source: KeySource,
    owner_key: OwnerKey,
    challenges: Challenges,
}

/// The owner as a holder sees him: no dialog and no Touch ID, only a signature checked before
/// the operation started. It confirms presence once.
struct SignedOwner {
    signed: Cell<bool>,
}

impl Owner for SignedOwner {
    fn decide(&self, _lang: Lang, _text: &str) -> Decision {
        Decision::NoAnswer
    }
    fn presence(&self, _reason: &str) -> bool {
        self.signed.replace(false)
    }
    fn ask_value(&self, _lang: Lang, _prompt: &str, _hidden: bool) -> Option<String> {
        None
    }
    fn show_secret(&self, _lang: Lang, _text: &str, _secret: &str) -> bool {
        false
    }
    fn idle_secs(&self) -> u64 {
        // A holder has no screen to show a dialog on: a request goes to the queue at once.
        u64::MAX
    }
    fn notify(&self, _text: &str) {}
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

impl Holder {
    pub fn new(dir: PathBuf, source: KeySource, owner_key: OwnerKey) -> Holder {
        Holder {
            dir,
            source,
            owner_key,
            challenges: Challenges::default(),
        }
    }

    fn broker(&self, signed: bool, runner: Box<dyn Runner>) -> Res<Broker> {
        let store = Store::open(&self.dir, &self.source)?;
        let mut b = Broker::with(store, &self.source);
        b.owner = Box::new(SignedOwner {
            signed: Cell::new(signed),
        });
        b.runner = runner;
        Ok(b)
    }

    /// True only for a signature over a challenge of this holder, taken now, and this operation.
    fn signed(&self, name: &str, args: &Value, proof: Option<&Proof>) -> bool {
        let Some(p) = proof else { return false };
        self.challenges.take(&p.challenge)
            && self
                .owner_key
                .verify(&signed_bytes(&p.challenge, name, args), &p.signature())
    }

    pub fn handle(&self, req: Request, client: &dyn Client) -> Res<Value> {
        match req {
            Request::Challenge => Ok(json!({"challenge": self.challenges.issue()?})),
            Request::Tool { name, args, env } => {
                crate::mcp::call_with(&self.broker(false, client.runner(env))?, &name, &args)
            }
            Request::Owner { name, args, proof } => {
                let signed = self.signed(&name, &args, proof.as_ref());
                let b = self.broker(signed, client.runner(BTreeMap::new()))?;
                owner_op(&b, &name, &args)
            }
        }
    }

    /// One line of a request in, one line of the answer out.
    pub fn answer(&self, line: &str, client: &dyn Client) -> String {
        let answer = match serde_json::from_str::<Request>(line) {
            Ok(req) => self.handle(req, client),
            Err(e) => Err(format!("the request is malformed: {e}")),
        };
        match answer {
            Ok(v) => json!({"ok": v}),
            Err(e) => json!({"error": e}),
        }
        .to_string()
    }

    /// Serves one client: a request per line, an answer per line, until the client closes.
    pub fn serve(&self, read: impl BufRead, mut write: impl Write) {
        for line in read.lines() {
            let Ok(line) = line else { break };
            if line.trim().is_empty() {
                continue;
            }
            let out = self.answer(&line, &SameAccount);
            if writeln!(write, "{out}")
                .and_then(|_| write.flush())
                .is_err()
            {
                break;
            }
        }
    }
}

/// Does saving this record take the owner's signature? Replacing a record does, and so does a
/// new record a standing grant already lets sessions use: either widens what sessions get.
pub fn set_needs_proof(b: &Broker, r: &str) -> Res<bool> {
    Ok(b.store.read()?.items.contains_key(r) || b.granted_ahead(r)?)
}

fn owner_op(b: &Broker, name: &str, a: &Value) -> Res<Value> {
    let ids = strs(&a["ids"]);
    match name {
        "pending" => Ok(serde_json::to_value(b.store.read()?.pending).unwrap_or_default()),
        "grants" => {
            let now = crate::now();
            let live: Vec<_> = b
                .store
                .read()?
                .grants
                .into_iter()
                .filter(|g| crate::policy::live(g, now))
                .collect();
            Ok(serde_json::to_value(live).unwrap_or_default())
        }
        "approve" => {
            let days = a["days"].as_u64().map(|d| d as u32);
            let once = a["once"].as_bool().unwrap_or(false);
            let grants = b.approve(&ids, days, once)?;
            Ok(json!({"approved": grants.len()}))
        }
        "deny" => Ok(json!({"denied": b.deny(&ids)?})),
        // Lets the owner's command ask for a signature only when the holder will want one.
        "set_needs_proof" => Ok(json!(set_needs_proof(
            b,
            &normalize_ref(a["ref"].as_str().unwrap_or(""))?
        )?)),
        "revoke" => Ok(json!({"revoked": b.revoke(&ids)?})),
        "set" => {
            let r = normalize_ref(a["ref"].as_str().unwrap_or(""))?;
            let value = a["value"].as_str().ok_or("parameter value is missing")?;
            let kind = match a["kind"].as_str().unwrap_or("secret") {
                "secret" => Kind::Secret,
                "personal" => Kind::Personal,
                "totp" => Kind::Totp,
                other => return Err(format!("records of kind «{other}» are not set here")),
            };
            if set_needs_proof(b, &r)? {
                b.owner_present(&format!("replace the value of bf://{r}"))?;
            }
            b.put_item(
                &r,
                value,
                kind,
                a["hidden"].as_bool().unwrap_or(true),
                a["label"].as_str(),
                a["note"].as_str(),
            )?;
            Ok(json!({"saved": format!("bf://{r}")}))
        }
        other => Err(format!("no such operation: {other}")),
    }
}

/// How a client reaches a holder: one request, one answer.
pub trait Transport {
    fn send(&self, req: &Request) -> Res<Value>;
}

/// Turns a line of the holder's answer into a result.
pub fn read_answer(line: &str) -> Res<Value> {
    let v: Value =
        serde_json::from_str(line).map_err(|_| "the vault's holder answered nonsense")?;
    match (v.get("ok"), v.get("error")) {
        (Some(ok), _) => Ok(ok.clone()),
        (_, Some(e)) => Err(e
            .as_str()
            .unwrap_or("the vault's holder refused")
            .to_string()),
        _ => Err("the vault's holder answered nonsense".into()),
    }
}

/// An owner's operation with a signature when one is needed: a challenge, the owner's device
/// signs, the operation goes with the proof.
pub fn owner_call(
    t: &dyn Transport,
    signer: Option<&dyn Signer>,
    name: &str,
    args: Value,
) -> Res<Value> {
    let proof = match signer {
        Some(s) => {
            let c = t.send(&Request::Challenge)?;
            let c = c["challenge"]
                .as_str()
                .ok_or("the holder gave no challenge")?;
            // The holder checks the signature over the operation as it parsed it, and serde_json
            // writes that back the same way.
            let sig = s.sign(&signed_bytes(c, name, &args))?;
            Some(Proof::new(c, &sig))
        }
        None => None,
    };
    t.send(&Request::Owner {
        name: name.into(),
        args,
        proof,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proof::EcdsaSigner;

    /// The holder in the same process, with every request and answer going through JSON text,
    /// the way the pipe carries them.
    struct Loop<'a>(&'a Holder);

    impl Transport for Loop<'_> {
        fn send(&self, req: &Request) -> Res<Value> {
            let text = serde_json::to_string(req).unwrap();
            let mut out = Vec::new();
            self.0
                .serve(std::io::Cursor::new(format!("{text}\n")), &mut out);
            read_answer(String::from_utf8(out).unwrap().trim())
        }
    }

    fn holder() -> (Holder, EcdsaSigner, tempdir::Dir) {
        let d = tempdir::Dir::new();
        let source = KeySource::File(d.path.join("key"));
        Store::init(&d.path, &source).unwrap();
        let (signer, key) = EcdsaSigner::generate().unwrap();
        (Holder::new(d.path.clone(), source, key), signer, d)
    }

    mod tempdir {
        pub struct Dir {
            pub path: std::path::PathBuf,
        }
        impl Dir {
            pub fn new() -> Dir {
                let path = std::env::temp_dir().join(crate::random_id("bf-holder").unwrap());
                std::fs::create_dir_all(&path).unwrap();
                Dir { path }
            }
        }
        impl Drop for Dir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.path);
            }
        }
    }

    fn tool(name: &str, args: Value) -> Request {
        Request::Tool {
            name: name.into(),
            args,
            env: std::env::vars().collect(),
        }
    }

    #[cfg(unix)]
    const ECHO: &[&str] = &["/bin/sh", "-c", "echo $T"];
    #[cfg(windows)]
    const ECHO: &[&str] = &["cmd", "/d", "/c", "echo %T%"];

    #[test]
    fn a_session_waits_for_the_owners_signature_and_never_sees_the_value() {
        let (h, signer, _d) = holder();
        let t = Loop(&h);
        owner_call(
            &t,
            None,
            "set",
            json!({"ref": "svc/token", "value": "tok-7731-made-up"}),
        )
        .unwrap();
        let call = json!({"argv": ECHO, "env": {"T": "bf://svc/token"}, "reason": "test"});

        // No grant: the request goes to the queue, nobody is asked.
        let first = t.send(&tool("run", call.clone())).unwrap_err();
        assert!(first.contains("queued"), "{first}");
        let pending = owner_call(&t, None, "pending", json!({})).unwrap();
        let id = pending[0]["id"].as_str().unwrap().to_string();

        // An approval without a signature, with a wrong one, or with a replayed one fails.
        let approve = json!({"ids": [id], "once": true});
        assert!(owner_call(&t, None, "approve", approve.clone()).is_err());
        let (stranger, _) = EcdsaSigner::generate().unwrap();
        assert!(owner_call(&t, Some(&stranger), "approve", approve.clone()).is_err());
        let c = t.send(&Request::Challenge).unwrap()["challenge"]
            .as_str()
            .unwrap()
            .to_string();
        let sig = signer
            .sign(&signed_bytes(
                &c,
                "approve",
                &json!({"ids": ["other"], "once": true}),
            ))
            .unwrap();
        let moved = Request::Owner {
            name: "approve".into(),
            args: approve.clone(),
            proof: Some(Proof::new(&c, &sig)),
        };
        assert!(
            t.send(&moved).is_err(),
            "a signature over another operation"
        );
        assert_eq!(
            owner_call(&t, None, "pending", json!({})).unwrap()[0]["id"],
            id
        );

        // The owner's signature approves it, and the command gets the value.
        owner_call(&t, Some(&signer), "approve", approve).unwrap();
        let out = t.send(&tool("run", call)).unwrap();
        assert_eq!(out["exit_code"], 0, "{out}");
        assert!(!out.to_string().contains("tok-7731-made-up"), "{out}");
        assert!(
            out["stdout"].as_str().unwrap().contains("[bf://svc/token]"),
            "{out}"
        );
    }

    #[test]
    fn replacing_a_record_takes_the_signature() {
        let (h, signer, _d) = holder();
        let t = Loop(&h);
        let set = |v: &str| json!({"ref": "svc/token", "value": v});
        owner_call(&t, None, "set", set("first-made-up")).unwrap();
        assert!(owner_call(&t, None, "set", set("second-made-up")).is_err());
        owner_call(&t, Some(&signer), "set", set("second-made-up")).unwrap();
    }

    #[test]
    fn a_challenge_serves_one_operation() {
        let (h, signer, _d) = holder();
        let t = Loop(&h);
        owner_call(
            &t,
            None,
            "set",
            json!({"ref": "a/b", "value": "v1-made-up"}),
        )
        .unwrap();
        let args = json!({"ref": "a/b", "value": "v2-made-up"});
        let c = t.send(&Request::Challenge).unwrap()["challenge"]
            .as_str()
            .unwrap()
            .to_string();
        let proof = Proof::new(&c, &signer.sign(&signed_bytes(&c, "set", &args)).unwrap());
        let req = || Request::Owner {
            name: "set".into(),
            args: args.clone(),
            proof: Some(proof.clone()),
        };
        t.send(&req()).unwrap();
        assert!(t.send(&req()).is_err(), "the same challenge twice");
    }
}
