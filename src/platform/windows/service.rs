//! The Blindfold service: installed by an administrator, started by Windows, runs as
//! `LocalSystem`, holds the vault in `%ProgramData%\<name>` and serves the owner's processes over
//! the pipe.
//!
//! Its name is `Blindfold`. A name that starts with `BlindfoldTest` is a test service: it takes an
//! approval key whose private half is in a file, which the service named `Blindfold` never does.

use super::{IN_SERVICE, acl, pipe, spawn::TokenRunner};
use crate::Res;
use crate::holder::{Client, Holder};
use crate::keys::KeySource;
use crate::proof::OwnerKey;
use crate::run::Runner;
use crate::store::Store;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::{BufRead, BufReader, Write};
use std::os::windows::io::OwnedHandle;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use windows_service::service::{
    ServiceAccess, ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode,
    ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};

pub const NAME: &str = "Blindfold";
const TEST_PREFIX: &str = "BlindfoldTest";

fn check_name(name: &str) -> Res<()> {
    let ok = name == NAME
        || name.strip_prefix(TEST_PREFIX).is_some_and(|rest| {
            !rest.is_empty() && rest.chars().all(|c| c.is_ascii_alphanumeric())
        });
    if ok {
        Ok(())
    } else {
        Err(format!(
            "a service is named {NAME} or {TEST_PREFIX}<letters and digits>"
        ))
    }
}

fn env_dir(var: &str) -> Res<PathBuf> {
    std::env::var_os(var)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| format!("Windows does not say where {var} is"))
}

/// Where the installed program lies: a folder only administrators may write to.
pub fn program_path(name: &str) -> Res<PathBuf> {
    check_name(name)?;
    Ok(env_dir("ProgramFiles")?.join(name).join("blindfold.exe"))
}

pub fn data_dir(name: &str) -> Res<PathBuf> {
    check_name(name)?;
    Ok(env_dir("ProgramData")?.join(name))
}

#[derive(Serialize, Deserialize)]
struct Config {
    /// The only account the service serves.
    owner_sid: String,
    /// Checks the owner's approvals.
    owner_key: OwnerKey,
}

/// A test key's public half from a file (`blindfold service test-key`).
pub fn key_from_file(path: &std::path::Path) -> Res<OwnerKey> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("{} cannot be read: {e}", path.display()))?;
    serde_json::from_str(&text).map_err(|e| format!("the approval key is malformed: {e}"))
}

/// Run by the owner in his own account, not as an administrator: Windows Hello makes his
/// approval key, then Windows asks an administrator's confirmation (UAC) for the rest. The
/// owner's account is passed to the elevated step by name, so an owner with an ordinary
/// account who confirms with an administrator's one stays the owner.
pub fn install_as_owner(name: &str) -> Res<()> {
    check_name(name)?;
    // Before the Hello key is replaced: a working service keeps the key it checks against.
    refuse_if_installed(name)?;
    println!("Windows Hello: confirm to make Blindfold's approval key");
    let key = super::hello::create(name)?;
    let sid = acl::current_user()?;
    let result = std::env::temp_dir().join(format!("blindfold-install-{}.txt", std::process::id()));
    let _ = std::fs::remove_file(&result);
    let args = [
        "service".to_string(),
        "install".into(),
        "--name".into(),
        name.into(),
        "--hello-key".into(),
        key.public.clone(),
        "--owner-sid".into(),
        sid,
        "--result".into(),
        result.display().to_string(),
    ];
    println!("Windows asks an administrator's confirmation to install the service");
    let code = super::elevate::run_elevated(&args)?;
    let text = std::fs::read_to_string(&result).unwrap_or_default();
    let _ = std::fs::remove_file(&result);
    if code == 0 {
        Ok(())
    } else if text.trim().is_empty() {
        Err(format!("the installation did not finish (code {code})"))
    } else {
        Err(text.trim().to_string())
    }
}

/// Run as an administrator. Copies this program to `Program Files`, prepares the protected
/// folder, registers the service and starts it. The vault and its key are made by the service
/// itself at its first start, so they are protected under its own account. `owner_sid` names
/// the account the service serves; without it, the account running this.
pub fn install(name: &str, owner_key: OwnerKey, owner_sid: Option<String>) -> Res<()> {
    check_name(name)?;
    if name == NAME && owner_key.alg != crate::proof::Alg::RsaPkcs1Sha256 {
        return Err(
            "the service named Blindfold takes only a Windows Hello key: `blindfold service install` without --owner-key, from the owner's account".into(),
        );
    }
    let owner_sid = match owner_sid {
        // A local or domain account, or one of Microsoft Entra ID.
        Some(s) if s.starts_with("S-1-5-21-") || s.starts_with("S-1-12-1-") => s,
        Some(s) => return Err(format!("{s} is not a person's account")),
        None => acl::current_user()?,
    };
    refuse_if_installed(name)?;

    let data = data_dir(name)?;
    acl::private_dir(&data)?;
    let config = Config {
        owner_sid,
        owner_key,
    };
    std::fs::write(
        data.join("owner.json"),
        serde_json::to_string_pretty(&config).unwrap_or_default(),
    )
    .map_err(|e| format!("the service's settings were not written: {e}"))?;

    let program = program_path(name)?;
    std::fs::create_dir_all(program.parent().unwrap_or(&program))
        .map_err(|e| format!("the program's folder was not made: {e}"))?;
    let me = std::env::current_exe().map_err(|e| e.to_string())?;
    std::fs::copy(&me, &program)
        .map_err(|e| format!("the program was not copied to {}: {e}", program.display()))?;

    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )
    .map_err(|e| {
        format!("Windows did not let the service be registered (run as administrator): {e}")
    })?;
    let info = ServiceInfo {
        name: name.into(),
        display_name: name.into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: program,
        launch_arguments: vec!["service".into(), "run".into(), "--name".into(), name.into()],
        dependencies: vec![],
        account_name: None,
        account_password: None,
    };
    let service = manager
        .create_service(&info, ServiceAccess::START | ServiceAccess::QUERY_STATUS)
        .map_err(|e| format!("the service was not registered: {e}"))?;
    service
        .start::<&str>(&[])
        .map_err(|e| format!("the service did not start: {e}"))?;
    for _ in 0..600 {
        match service.query_status().map(|s| s.current_state) {
            Ok(ServiceState::Running) => return Ok(()),
            Ok(ServiceState::Stopped) => break,
            _ => std::thread::sleep(Duration::from_millis(100)),
        }
    }
    Err(format!(
        "the service did not start; its reason is in {}",
        data.join("service.log").display()
    ))
}

/// A service of this name is registered. Any account may ask.
fn installed(name: &str) -> bool {
    ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .and_then(|m| m.open_service(name, ServiceAccess::QUERY_STATUS))
        .is_ok()
}

fn refuse_if_installed(name: &str) -> Res<()> {
    if installed(name) {
        return Err(format!(
            "service {name} is already installed. To install it again, first `blindfold service uninstall --name {name}` as an administrator; the vault stays"
        ));
    }
    Ok(())
}

/// Stops and removes the service and its program. The vault stays where it is.
pub fn uninstall(name: &str) -> Res<PathBuf> {
    check_name(name)?;
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| e.to_string())?;
    let service = manager
        .open_service(
            name,
            ServiceAccess::STOP | ServiceAccess::DELETE | ServiceAccess::QUERY_STATUS,
        )
        .map_err(|e| format!("the service is not found: {e}"))?;
    let _ = service.stop();
    for _ in 0..100 {
        if service
            .query_status()
            .is_ok_and(|s| s.current_state == ServiceState::Stopped)
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    service
        .delete()
        .map_err(|e| format!("the service was not removed: {e}"))?;
    drop(service);
    let program = program_path(name)?;
    for _ in 0..50 {
        if std::fs::remove_file(&program).is_ok() || !program.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    if let Some(folder) = program.parent() {
        let _ = std::fs::remove_dir(folder);
    }
    data_dir(name)
}

/// Started by Windows: `blindfold service run --name <name>`.
pub fn run(name: &str) -> Res<()> {
    check_name(name)?;
    let _ = SERVICE_NAME.set(name.to_string());
    service_dispatcher::start(name, ffi_service_main)
        .map_err(|e| format!("this command is started by Windows as a service: {e}"))
}

static SERVICE_NAME: OnceLock<String> = OnceLock::new();

define_windows_service!(ffi_service_main, service_main);

fn service_main(_args: Vec<OsString>) {
    let name = SERVICE_NAME.get().cloned().unwrap_or_default();
    if let Err(e) = serve(&name)
        && let Ok(dir) = data_dir(&name)
    {
        let _ = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(dir.join("service.log"))
            .and_then(|mut f| writeln!(f, "{} {e}", crate::now()));
    }
}

fn status(state: ServiceState, accept: ServiceControlAccept) -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: accept,
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: if state == ServiceState::StartPending {
            Duration::from_secs(60)
        } else {
            Duration::default()
        },
        process_id: None,
    }
}

struct TokenClient {
    token: Arc<OwnedHandle>,
}

impl Client for TokenClient {
    fn runner(&self, env: BTreeMap<String, String>) -> Box<dyn Runner> {
        Box::new(TokenRunner {
            token: self.token.clone(),
            env,
        })
    }
}

fn serve(name: &str) -> Res<()> {
    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = stop.clone();
    let wake_name = name.to_string();
    let handle = service_control_handler::register(name, move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            stop_flag.store(true, Ordering::SeqCst);
            // The listening thread waits for a client: become one, so it sees the flag.
            let _ = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(pipe::path(&wake_name));
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    })
    .map_err(|e| e.to_string())?;
    handle
        .set_service_status(status(
            ServiceState::StartPending,
            ServiceControlAccept::empty(),
        ))
        .map_err(|e| e.to_string())?;

    let result = (|| {
        let dir = data_dir(name)?;
        let _ = IN_SERVICE.set(dir.clone());
        let config: Config = serde_json::from_str(
            &std::fs::read_to_string(dir.join("owner.json"))
                .map_err(|e| format!("the service's settings cannot be read: {e}"))?,
        )
        .map_err(|e| format!("the service's settings are malformed: {e}"))?;
        if name == NAME && config.owner_key.alg != crate::proof::Alg::RsaPkcs1Sha256 {
            return Err("the service named Blindfold takes only a Windows Hello key".to_string());
        }
        let source = KeySource::System;
        if !Store::vault_path(&dir).exists() {
            Store::init(&dir, &source)?;
        }
        let holder = Arc::new(Holder::new(dir, source, config.owner_key));
        let owner_sid = Arc::new(config.owner_sid);
        let mut server = pipe::Server::new(name, &owner_sid)?;
        let mut next = server.listen()?;
        // Running only once the pipe exists: install waits for it, and a client that comes
        // right after finds the service.
        handle
            .set_service_status(status(
                ServiceState::Running,
                ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
            ))
            .map_err(|e| e.to_string())?;
        loop {
            let accepted = next.accept();
            if stop.load(Ordering::SeqCst) {
                return Ok(());
            }
            // A free instance exists before this client is served, so the name never lapses.
            next = server.listen()?;
            // A client that left before it was connected is not an error of the service.
            if let Ok(connected) = accepted {
                let (holder, owner_sid) = (holder.clone(), owner_sid.clone());
                std::thread::spawn(move || serve_client(&holder, &owner_sid, connected));
            }
        }
    })();
    let _ = handle.set_service_status(status(ServiceState::Stopped, ServiceControlAccept::empty()));
    result
}

fn serve_client(holder: &Holder, owner_sid: &str, connected: pipe::Connected) {
    let mut reader = BufReader::new(&connected.stream);
    let mut line = String::new();
    if reader.read_line(&mut line).is_err() || line.trim().is_empty() {
        return;
    }
    let answer = match connected.client_token() {
        Err(e) => serde_json::json!({ "error": e }).to_string(),
        Ok(token) => match acl::token_user(super::wide::raw(&token)) {
            Ok(sid) if sid == owner_sid => holder.answer(
                line.trim(),
                &TokenClient {
                    token: Arc::new(token),
                },
            ),
            _ => serde_json::json!({ "error": "the Blindfold service serves only the account that installed it" })
                .to_string(),
        },
    };
    let mut stream = &connected.stream;
    let _ = writeln!(stream, "{answer}").and_then(|_| stream.flush());
}
