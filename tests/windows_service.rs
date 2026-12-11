//! The Blindfold service on a real Windows: installed as a test service, reached over its pipe,
//! starting a command as the account that asked. It installs a service, so it needs an
//! administrator and runs only when BLINDFOLD_SERVICE_TEST=1 (Windows CI sets it).

#![cfg(windows)]

use blindfold::holder::{Request, Transport, owner_call};
use blindfold::proof::EcdsaSigner;
use serde_json::{Value, json};
use std::path::PathBuf;
use std::process::Command;
use std::time::Instant;

const NAME: &str = "BlindfoldTestCI";
const VALUE: &str = "tok-5520-made-up";

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_blindfold")
}

fn blindfold(args: &[&str]) -> String {
    let out = Command::new(bin()).args(args).output().unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "blindfold {args:?}: {text}");
    text
}

/// Removes the service however the test ends.
struct Installed;

impl Drop for Installed {
    fn drop(&mut self) {
        let _ = Command::new(bin())
            .args(["service", "uninstall", "--name", NAME])
            .status();
    }
}

fn tool(t: &dyn Transport, name: &str, args: Value) -> Result<Value, String> {
    t.send(&Request::Tool {
        name: name.into(),
        args,
        env: std::env::vars().collect(),
    })
}

/// A run, approved once by the owner's signature when it is queued.
fn run_approved(t: &dyn Transport, signer: &EcdsaSigner, args: Value) -> Value {
    match tool(t, "run", args.clone()) {
        Ok(v) => v,
        Err(e) => {
            assert!(e.contains("queued"), "{e}");
            let pending = owner_call(t, None, "pending", json!({})).unwrap();
            let id = pending[0]["id"].as_str().unwrap().to_string();
            owner_call(
                t,
                Some(signer),
                "approve",
                json!({"ids": [id], "once": true}),
            )
            .unwrap();
            tool(t, "run", args).unwrap()
        }
    }
}

/// The access entries of an SDDL's DACL, without the order.
fn aces(sddl: &str) -> Vec<String> {
    let dacl = &sddl[sddl.find("D:").unwrap()..];
    let mut v: Vec<String> = dacl
        .split('(')
        .skip(1)
        .map(|a| a.trim_end_matches(')').to_string())
        .collect();
    v.sort();
    v
}

#[test]
fn the_service_holds_the_vault_and_starts_commands_as_the_owner() {
    if std::env::var("BLINDFOLD_SERVICE_TEST").as_deref() != Ok("1") {
        eprintln!(
            "skipped: set BLINDFOLD_SERVICE_TEST=1 on a Windows computer as an administrator"
        );
        return;
    }
    let work = std::env::temp_dir().join(format!("bf-service-{}", std::process::id()));
    std::fs::create_dir_all(&work).unwrap();
    let work_s = work.display().to_string();
    blindfold(&["service", "test-key", "--folder", &work_s]);
    let key_file = work.join("owner-key.json").display().to_string();

    // The service named Blindfold waits for Windows Hello and is not installed with a test key.
    let refused = Command::new(bin())
        .args(["service", "install", "--owner-key", &key_file])
        .output()
        .unwrap();
    assert!(!refused.status.success());

    // Installing for real starts with Windows Hello, which a CI runner does not have.
    let mut hello = Command::new(bin())
        .args(["service", "install", "--name", "BlindfoldTestHello"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let started = Instant::now();
    while hello.try_wait().unwrap().is_none() {
        if started.elapsed().as_secs() > 60 {
            let _ = hello.kill();
            panic!("the installation waited for Windows Hello");
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    let hello = hello.wait_with_output().unwrap();
    let said = String::from_utf8_lossy(&hello.stderr).to_string();
    assert!(
        !hello.status.success() && said.contains("Windows Hello"),
        "{said}"
    );
    eprintln!("without Windows Hello: {}", said.trim());

    let _installed = Installed;
    blindfold(&[
        "service",
        "install",
        "--name",
        NAME,
        "--owner-key",
        &key_file,
    ]);

    // The folder: SYSTEM and administrators only, nothing inherited.
    let data = PathBuf::from(std::env::var("ProgramData").unwrap()).join(NAME);
    let sddl = blindfold::platform::sddl_of(&data).unwrap();
    eprintln!("installed; folder {sddl}");
    assert!(sddl.contains("D:P"), "{sddl}");
    assert_eq!(
        aces(&sddl),
        vec!["A;OICI;FA;;;BA".to_string(), "A;OICI;FA;;;SY".to_string()],
        "{sddl}"
    );

    let t = blindfold::platform::pipe_transport(NAME);
    let signer = EcdsaSigner::load(&work.join("owner-signing.key")).unwrap();
    owner_call(&t, None, "set", json!({"ref": "svc/token", "value": VALUE})).unwrap();
    assert!(
        owner_call(
            &t,
            None,
            "set",
            json!({"ref": "svc/token", "value": "other-made-up"})
        )
        .is_err(),
        "replacing a record needs the signature"
    );
    let key = std::fs::read_dir(&data)
        .unwrap()
        .filter_map(|e| e.ok())
        .find(|e| e.file_name().to_string_lossy().ends_with(".dpapi"));
    assert!(key.is_some(), "the vault key lies in the service's folder");

    // The command runs as this account, not as SYSTEM, and its output hides the value.
    let me = String::from_utf8(Command::new("whoami").output().unwrap().stdout).unwrap();
    let out = run_approved(
        &t,
        &signer,
        json!({"argv": ["cmd", "/d", "/c", "whoami & echo %T%"], "env": {"T": "bf://svc/token"}, "reason": "test"}),
    );
    assert_eq!(out["exit_code"], 0, "{out}");
    let stdout = out["stdout"].as_str().unwrap().to_lowercase();
    assert!(stdout.contains(me.trim().to_lowercase().as_str()), "{out}");
    assert!(!stdout.contains("nt authority\\system"), "{out}");
    assert!(stdout.contains("[bf://svc/token]"), "{out}");
    assert!(!out.to_string().contains(VALUE), "{out}");
    eprintln!("ran as {}: {}", me.trim(), out["stdout"]);

    // The time limit stops the command and everything it started.
    let started = Instant::now();
    let out = run_approved(
        &t,
        &signer,
        json!({"argv": ["cmd", "/d", "/c", "ping -n 60 127.0.0.1 & echo %T%"], "env": {"T": "bf://svc/token"}, "reason": "test", "timeout_seconds": 3}),
    );
    assert_eq!(out["timed_out"], true, "{out}");
    assert!(started.elapsed().as_secs() < 30, "{:?}", started.elapsed());
    eprintln!("stopped at the time limit after {:?}", started.elapsed());

    // Batch files are not started.
    let batch = work.join("deploy.cmd");
    std::fs::write(&batch, "@echo %T%\r\n").unwrap();
    let e = tool(
        &t,
        "run",
        json!({"argv": [batch.display().to_string()], "env": {"T": "bf://svc/token"}, "reason": "test"}),
    )
    .unwrap_err();
    assert!(e.contains("batch"), "{e}");
    eprintln!("batch file: {e}");

    // The owner's commands go to the service and sign with the owner's key.
    let signing = work.join("owner-signing.key").display().to_string();
    let cli = |args: &[&str], stdin: Option<&str>| -> std::process::Output {
        use std::io::Write;
        let mut child = Command::new(bin())
            .args(args)
            .env("BLINDFOLD_SERVICE", NAME)
            .env("BLINDFOLD_OWNER_SIGNING_KEY", &signing)
            .env_remove("BLINDFOLD_KEY_FILE")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        if let Some(text) = stdin {
            child
                .stdin
                .take()
                .unwrap()
                .write_all(text.as_bytes())
                .unwrap();
        }
        drop(child.stdin.take());
        child.wait_with_output().unwrap()
    };
    let saved = cli(&["set", "svc/token", "--stdin"], Some("tok-6631-made-up"));
    assert!(saved.status.success(), "{saved:?}");
    let queued = tool(
        &t,
        "run",
        json!({"argv": ["cmd", "/d", "/c", "echo %T%"], "env": {"T": "bf://svc/token"}, "reason": "cli"}),
    )
    .unwrap_err();
    assert!(queued.contains("queued"), "{queued}");
    let listed = cli(&["pending"], None);
    assert!(
        String::from_utf8_lossy(&listed.stdout).contains("cli"),
        "{listed:?}"
    );
    let approved = cli(&["approve", "--once"], None);
    assert!(approved.status.success(), "{approved:?}");
    let out = tool(
        &t,
        "run",
        json!({"argv": ["cmd", "/d", "/c", "echo %T%"], "env": {"T": "bf://svc/token"}, "reason": "cli"}),
    )
    .unwrap();
    assert!(
        out["stdout"].as_str().unwrap().contains("[bf://svc/token]"),
        "{out}"
    );
    assert!(!out.to_string().contains("tok-6631-made-up"), "{out}");
    eprintln!(
        "owner's commands through the service: {}",
        String::from_utf8_lossy(&approved.stdout).trim()
    );

    // Nobody else may open an instance of the service's pipe and wait for its clients.
    assert!(second_instance_refused(NAME));

    // A pipe of the same kind served by an ordinary program is not trusted.
    fake_server_is_refused();

    let _ = std::fs::remove_dir_all(&work);
}

fn second_instance_refused(name: &str) -> bool {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
    use windows::Win32::System::Pipes::{CreateNamedPipeW, PIPE_TYPE_BYTE};
    use windows::core::PCWSTR;
    let path: Vec<u16> = format!(r"\\.\pipe\{}", name.to_ascii_lowercase())
        .encode_utf16()
        .chain([0])
        .collect();
    // SAFETY: a plain create; a handle that came back is closed.
    unsafe {
        let h = CreateNamedPipeW(
            PCWSTR(path.as_ptr()),
            PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_BYTE,
            255,
            0,
            0,
            0,
            None,
        );
        if h.is_invalid() {
            return true;
        }
        let _ = CloseHandle(h);
        false
    }
}

fn fake_server_is_refused() {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
    use windows::Win32::System::Pipes::{CreateNamedPipeW, PIPE_TYPE_BYTE};
    use windows::core::PCWSTR;
    let fake = "BlindfoldTestFake";
    let path: Vec<u16> = format!(r"\\.\pipe\{}", fake.to_ascii_lowercase())
        .encode_utf16()
        .chain([0])
        .collect();
    // SAFETY: the handle is closed below.
    let h = unsafe {
        CreateNamedPipeW(
            PCWSTR(path.as_ptr()),
            PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_BYTE,
            1,
            0,
            0,
            0,
            None,
        )
    };
    assert!(!h.is_invalid());
    let e = blindfold::platform::pipe_transport(fake)
        .send(&Request::Challenge)
        .unwrap_err();
    assert!(e.contains("nothing was sent"), "{e}");
    eprintln!("fake server: {e}");
    unsafe {
        let _ = CloseHandle(h);
    }
}

/// The public half of an RSA key made with openssl for the tests (its private half was
/// deleted), in the form Windows Hello gives it.
const RSA_SPKI: &str = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAufatlZawe8CmcoSeA6YGc6NyuWRCYEiD+ILGSMRds/97XpYXls4a5TYOcLdKnLHXYnZNjXKc53i0sq31uJsUcBjw+bWsDcQ6Epb2cdKBWj6EXCMAFSppRPnwsbq63q0RPCKK11IhHgtZvpQgi1FL9ePpoj5myt5mTWtxxtEjZ9TakGXyIKwRpAT89ZbZiTv8JzUWORe8xXBP4c6NDH6NKUtKxwvKoEvgs8FVz90zHX50pasyytQSEbeAB4AEA7LH0e/0EtPYaxr1HD/R6iTyZUbRkm7O5LyuyLQoJoKTl1/XbI2E2Qxo1X6emLuv91fBExh9Kt4MIhkcLmEmSAdRcQIDAQAB";

/// The step `blindfold service install` runs as an administrator after Windows Hello made the
/// key: the key's public half and the owner's account come as arguments.
#[test]
fn the_elevated_step_installs_with_a_hello_key() {
    if std::env::var("BLINDFOLD_SERVICE_TEST").as_deref() != Ok("1") {
        return;
    }
    use base64::Engine;
    const RSA_NAME: &str = "BlindfoldTestRsa";
    let spki = base64::engine::general_purpose::STANDARD
        .decode(RSA_SPKI)
        .unwrap();
    let key = blindfold::proof::OwnerKey::rsa_from_spki(&spki).unwrap();
    let sid = blindfold::platform::current_user().unwrap();
    let result = std::env::temp_dir().join(format!("bf-result-{}.txt", std::process::id()));
    let install = || {
        Command::new(bin())
            .args([
                "service",
                "install",
                "--name",
                RSA_NAME,
                "--hello-key",
                &key.public,
            ])
            .args([
                "--owner-sid",
                &sid,
                "--result",
                &result.display().to_string(),
            ])
            .output()
            .unwrap()
    };
    struct Remove;
    impl Drop for Remove {
        fn drop(&mut self) {
            let _ = Command::new(bin())
                .args(["service", "uninstall", "--name", "BlindfoldTestRsa"])
                .status();
        }
    }
    let first = install();
    let _remove = Remove;
    assert!(first.status.success(), "{first:?}");
    let data = PathBuf::from(std::env::var("ProgramData").unwrap()).join(RSA_NAME);
    let config = std::fs::read_to_string(data.join("owner.json")).unwrap();
    assert!(
        config.contains(&sid) && config.contains("rsa-pkcs1-sha256"),
        "{config}"
    );
    let t = blindfold::platform::pipe_transport(RSA_NAME);
    assert!(t.send(&Request::Challenge).unwrap()["challenge"].is_string());

    // Installing again over a working service is refused, and the reason reaches the owner.
    let again = install();
    assert!(!again.status.success());
    let reason = std::fs::read_to_string(&result).unwrap_or_default();
    assert!(reason.contains("already installed"), "{reason}");
    assert!(
        t.send(&Request::Challenge).is_ok(),
        "the service still serves"
    );
    eprintln!("elevated step: installed with a Hello key; again: {reason}");
    let _ = std::fs::remove_file(&result);
}
