//! The named pipe between the service and the owner's processes.
//!
//! The service keeps one unconnected instance at all times, made with an access list that lets
//! the owner read and write but not open instances of his own; the very first instance is made
//! with FILE_FLAG_FIRST_PIPE_INSTANCE, so the service does not start on a name someone took.
//! A client checks the server before it sends anything: it must run in session 0, where only
//! services run, and from the service's folder in `Program Files` when the system says which
//! program it is.

use super::acl::{Descriptor, pipe_sddl};
use super::wide::{own, raw, wide};
use crate::Res;
use crate::holder::{Request, Transport, read_answer};
use serde_json::Value;
use std::fs::File;
use std::io::{BufRead, BufReader, Write};
use std::os::windows::io::OwnedHandle;
use windows::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, GENERIC_READ, HANDLE,
};
use windows::Win32::Security::RevertToSelf;
use windows::Win32::Security::{TOKEN_DUPLICATE, TOKEN_IMPERSONATE, TOKEN_QUERY};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_NONE,
    FILE_WRITE_DATA, OPEN_EXISTING, PIPE_ACCESS_DUPLEX, SECURITY_IMPERSONATION,
    SECURITY_SQOS_PRESENT,
};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeServerProcessId, GetNamedPipeServerSessionId,
    ImpersonateNamedPipeClient, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
    PIPE_UNLIMITED_INSTANCES, PIPE_WAIT, WaitNamedPipeW,
};
use windows::Win32::System::Threading::{
    GetCurrentThread, OpenProcess, OpenThreadToken, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};
use windows::core::{PCWSTR, PWSTR};

pub fn path(service_name: &str) -> String {
    format!(r"\\.\pipe\{}", service_name.to_ascii_lowercase())
}

pub struct Server {
    name: Vec<u16>,
    descriptor: Descriptor,
    first: bool,
}

/// An instance waiting for a client.
pub struct Listening(OwnedHandle);

/// A connected client: its stream and the account it acts for.
pub struct Connected {
    pub stream: File,
}

impl Server {
    pub fn new(service_name: &str, owner_sid: &str) -> Res<Server> {
        Ok(Server {
            name: wide(path(service_name)),
            descriptor: Descriptor::new(&pipe_sddl(owner_sid))?,
            first: true,
        })
    }

    pub fn listen(&mut self) -> Res<Listening> {
        let sa = self.descriptor.attributes();
        let mut mode = PIPE_ACCESS_DUPLEX;
        if self.first {
            mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
        }
        // SAFETY: the name and the attributes outlive the call.
        let h = unsafe {
            CreateNamedPipeW(
                PCWSTR(self.name.as_ptr()),
                mode,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                64 * 1024,
                64 * 1024,
                0,
                Some(&sa),
            )
        };
        if h.is_invalid() {
            return Err(format!(
                "the pipe was not made: {}",
                windows::core::Error::from_win32()
            ));
        }
        self.first = false;
        Ok(Listening(unsafe { own(h) }))
    }
}

impl Listening {
    pub fn accept(self) -> Res<Connected> {
        // SAFETY: the handle is a pipe instance of this process.
        match unsafe { ConnectNamedPipe(raw(&self.0), None) } {
            Ok(()) => {}
            Err(e) if e.code() == ERROR_PIPE_CONNECTED.to_hresult() => {}
            Err(e) => return Err(format!("a client did not connect: {e}")),
        }
        Ok(Connected {
            stream: File::from(self.0),
        })
    }
}

impl Connected {
    /// The client's token, for acting as the client. Windows gives it only after the server
    /// has read from the pipe, so it is taken after the request.
    pub fn client_token(&self) -> Res<OwnedHandle> {
        use std::os::windows::io::AsRawHandle;
        let pipe = HANDLE(self.stream.as_raw_handle());
        // SAFETY: the thread acts as the client only until RevertToSelf below.
        unsafe {
            ImpersonateNamedPipeClient(pipe).map_err(|e| format!("the client is unknown: {e}"))?;
            let mut token = HANDLE::default();
            let got = OpenThreadToken(
                GetCurrentThread(),
                TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_IMPERSONATE,
                true,
                &mut token,
            );
            RevertToSelf()
                .map_err(|e| format!("the service could not stop acting as the client: {e}"))?;
            got.map_err(|e| format!("the client's token is unknown: {e}"))?;
            Ok(own(token))
        }
    }
}

pub struct Client {
    service_name: String,
}

impl Client {
    pub fn new(service_name: &str) -> Client {
        Client {
            service_name: service_name.to_string(),
        }
    }

    fn open(&self) -> Res<File> {
        let name = wide(path(&self.service_name));
        for _ in 0..20 {
            // SAFETY: the name outlives the call; the handle is owned below.
            let h = unsafe {
                CreateFileW(
                    PCWSTR(name.as_ptr()),
                    GENERIC_READ.0 | FILE_WRITE_DATA.0,
                    FILE_SHARE_NONE,
                    None,
                    OPEN_EXISTING,
                    FILE_FLAGS_AND_ATTRIBUTES(SECURITY_SQOS_PRESENT.0 | SECURITY_IMPERSONATION.0),
                    None,
                )
            };
            match h {
                Ok(h) => {
                    let h = unsafe { own(h) };
                    self.check_server(raw(&h))?;
                    return Ok(File::from(h));
                }
                Err(e) if e.code() == ERROR_PIPE_BUSY.to_hresult() => {
                    // SAFETY: plain wait on a name.
                    let _ = unsafe { WaitNamedPipeW(PCWSTR(name.as_ptr()), 5000) };
                }
                Err(e) if e.code() == ERROR_FILE_NOT_FOUND.to_hresult() => {
                    return Err(format!(
                        "the Blindfold service «{}» is not running. The owner installs it with `blindfold service install` or starts it in Windows Services",
                        self.service_name
                    ));
                }
                Err(e) => return Err(format!("the Blindfold service did not answer: {e}")),
            }
        }
        Err("the Blindfold service is busy".into())
    }

    /// The server must be a service (session 0), the pipe must belong to SYSTEM, and, when
    /// Windows says which program serves it, that must be the installed Blindfold.
    fn check_server(&self, pipe: HANDLE) -> Res<()> {
        let mut session = u32::MAX;
        // SAFETY: plain queries on an open pipe.
        unsafe { GetNamedPipeServerSessionId(pipe, &mut session) }
            .map_err(|e| format!("the pipe's server is unknown: {e}"))?;
        if session != 0 {
            return Err(format!(
                "the pipe «{}» is served by a program in session {session}, not by the Blindfold service; nothing was sent",
                path(&self.service_name)
            ));
        }
        // The service makes the pipe owned by SYSTEM; a program of the owner's account cannot.
        let owner = super::acl::owner_of_handle(pipe)?;
        if owner != super::acl::SYSTEM {
            return Err(format!(
                "the pipe «{}» belongs to {owner}, not to the Blindfold service; nothing was sent",
                path(&self.service_name)
            ));
        }
        // Where Windows also says which program serves the pipe, it must be the installed one.
        let mut pid = 0u32;
        unsafe { GetNamedPipeServerProcessId(pipe, &mut pid) }.map_err(|e| e.to_string())?;
        let Ok(process) = (unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) })
        else {
            return Ok(());
        };
        let process = unsafe { own(process) };
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        if unsafe {
            QueryFullProcessImageNameW(
                raw(&process),
                PROCESS_NAME_WIN32,
                PWSTR(buf.as_mut_ptr()),
                &mut len,
            )
        }
        .is_err()
        {
            return Ok(());
        }
        let image = String::from_utf16_lossy(&buf[..len as usize]);
        let expected = super::service::program_path(&self.service_name)?;
        if !image.eq_ignore_ascii_case(&expected.display().to_string()) {
            return Err(format!(
                "the pipe «{}» is served by {image}, not by the installed Blindfold; nothing was sent",
                path(&self.service_name)
            ));
        }
        Ok(())
    }
}

impl Transport for Client {
    fn send(&self, req: &Request) -> Res<Value> {
        let mut stream = self.open()?;
        let line = serde_json::to_string(req).map_err(|e| e.to_string())?;
        writeln!(stream, "{line}")
            .and_then(|_| stream.flush())
            .map_err(|e| format!("the request did not reach the Blindfold service: {e}"))?;
        let mut answer = String::new();
        BufReader::new(stream)
            .read_line(&mut answer)
            .map_err(|e| format!("the Blindfold service did not answer: {e}"))?;
        read_answer(answer.trim())
    }
}
