//! A command started by the service as the owner: with the client's token, the client's
//! environment and the granted values over it. Rust's `Command` cannot take a token, so the
//! argument line, the environment block and the handles are built here.

use super::wide::{own, raw, wide};
use crate::Res;
use crate::run::{RunOut, RunSpec, Runner};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::Write;
use std::os::windows::io::OwnedHandle;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;
use windows::Win32::Foundation::{
    HANDLE, HANDLE_FLAG_INHERIT, SetHandleInformation, WAIT_OBJECT_0,
};
use windows::Win32::Security::{
    DuplicateTokenEx, ImpersonateLoggedOnUser, RevertToSelf, SECURITY_ATTRIBUTES,
    SecurityImpersonation, TOKEN_ALL_ACCESS, TokenPrimary,
};
use windows::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject, TerminateJobObject,
};
use windows::Win32::System::Pipes::CreatePipe;
use windows::Win32::System::Threading::{
    CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW,
    DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetExitCodeProcess,
    InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST,
    PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROCESS_INFORMATION, ResumeThread, STARTF_USESTDHANDLES,
    STARTUPINFOEXW, UpdateProcThreadAttribute, WaitForSingleObject,
};
use windows::core::{PCWSTR, PWSTR};

/// Runs `f` acting as the client, so a path he names is opened with his rights, not with
/// `SYSTEM`'s.
fn as_client<T>(token: &OwnedHandle, f: impl FnOnce() -> Res<T>) -> Res<T> {
    // SAFETY: the thread acts as the client only until RevertToSelf.
    unsafe { ImpersonateLoggedOnUser(raw(token)) }
        .map_err(|e| format!("the service could not act as the owner: {e}"))?;
    let out = f();
    if unsafe { RevertToSelf() }.is_err() {
        // A thread that cannot come back must not serve anyone else.
        std::process::abort();
    }
    out
}

/// One argument the way `CommandLineToArgvW` and the C runtime read it back.
pub fn quote(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '\n', '\u{b}', '"']) {
        return arg.to_string();
    }
    let mut out = String::from('"');
    let mut slashes = 0;
    for c in arg.chars() {
        match c {
            '\\' => slashes += 1,
            '"' => {
                out.extend(std::iter::repeat_n('\\', slashes * 2 + 1));
                out.push('"');
                slashes = 0;
            }
            _ => {
                out.extend(std::iter::repeat_n('\\', slashes));
                out.push(c);
                slashes = 0;
            }
        }
    }
    out.extend(std::iter::repeat_n('\\', slashes * 2));
    out.push('"');
    out
}

/// The program in quotes (its path cannot hold one) and the arguments after it.
pub fn command_line(program: &str, args: &[String]) -> String {
    let mut line = format!("\"{program}\"");
    for a in args {
        line.push(' ');
        line.push_str(&quote(a));
    }
    line
}

/// The client's variables with the granted ones over them. Windows names do not depend on
/// case, so a client's `token` is dropped when the grant sets `TOKEN`.
pub fn environment(base: &BTreeMap<String, String>, values: &BTreeMap<String, String>) -> Vec<u16> {
    let mut all: Vec<(String, String)> = base
        .iter()
        .filter(|(k, _)| !values.keys().any(|v| v.eq_ignore_ascii_case(k)))
        .map(|(k, v)| (k.clone(), v.clone()))
        .chain(values.iter().map(|(k, v)| (k.clone(), v.clone())))
        .collect();
    all.sort_by_key(|(k, _)| k.to_uppercase());
    let mut block: Vec<u16> = Vec::new();
    for (k, v) in all {
        block.extend(format!("{k}={v}").encode_utf16());
        block.push(0);
    }
    block.push(0);
    block
}

pub struct TokenRunner {
    pub token: Arc<OwnedHandle>,
    pub env: BTreeMap<String, String>,
}

impl TokenRunner {
    fn path(&self) -> Option<std::ffi::OsString> {
        self.env
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("PATH"))
            .map(|(_, v)| v.into())
    }
}

impl Runner for TokenRunner {
    fn resolve(&self, name: &str, cwd: Option<&Path>) -> Res<String> {
        let program = as_client(&self.token, || {
            crate::run::resolve_program_in(name, cwd, self.path().as_deref())
        })?;
        if super::batch_file(&program) {
            return Err(format!(
                "{program} is a batch file: cmd.exe reads its arguments by its own rules, so the service does not start it. Grant the program it calls"
            ));
        }
        Ok(program)
    }

    fn run(&self, spec: RunSpec) -> Res<RunOut> {
        if super::batch_file(&spec.program) {
            return Err("the service does not start batch files".into());
        }
        spawn(&self.token, &self.env, spec)
    }
}

struct Pipe {
    read: OwnedHandle,
    write: OwnedHandle,
}

/// A pipe whose `child` end is inheritable and the other end is not.
fn pipe(child_reads: bool) -> Res<Pipe> {
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: std::ptr::null_mut(),
        bInheritHandle: true.into(),
    };
    let (mut r, mut w) = (HANDLE::default(), HANDLE::default());
    // SAFETY: both handles are owned right after.
    unsafe { CreatePipe(&mut r, &mut w, Some(&sa), 0) }.map_err(|e| e.to_string())?;
    let p = unsafe {
        Pipe {
            read: own(r),
            write: own(w),
        }
    };
    let ours = if child_reads { &p.write } else { &p.read };
    unsafe { SetHandleInformation(raw(ours), HANDLE_FLAG_INHERIT.0, Default::default()) }
        .map_err(|e| e.to_string())?;
    Ok(p)
}

fn spawn(token: &OwnedHandle, base: &BTreeMap<String, String>, spec: RunSpec) -> Res<RunOut> {
    // SAFETY: every handle is owned; the attribute list and the buffers outlive the call.
    unsafe {
        let mut primary = HANDLE::default();
        DuplicateTokenEx(
            raw(token),
            TOKEN_ALL_ACCESS,
            None,
            SecurityImpersonation,
            TokenPrimary,
            &mut primary,
        )
        .map_err(|e| format!("the owner's token was not prepared: {e}"))?;
        let primary = own(primary);

        let (stdin, stdout, stderr) = (pipe(true)?, pipe(false)?, pipe(false)?);
        let inherit = [raw(&stdin.read), raw(&stdout.write), raw(&stderr.write)];

        // Only these three handles reach the child, whatever else is inheritable in the service.
        let mut size = 0usize;
        let _ = InitializeProcThreadAttributeList(None, 1, None, &mut size);
        let mut list_buf = vec![0u8; size];
        let list = LPPROC_THREAD_ATTRIBUTE_LIST(list_buf.as_mut_ptr().cast());
        InitializeProcThreadAttributeList(Some(list), 1, None, &mut size)
            .map_err(|e| e.to_string())?;
        let updated = UpdateProcThreadAttribute(
            list,
            0,
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
            Some(inherit.as_ptr().cast()),
            std::mem::size_of_val(&inherit),
            None,
            None,
        );
        if let Err(e) = updated {
            DeleteProcThreadAttributeList(list);
            return Err(e.to_string());
        }

        // The owner's own desktop in his session, as for a program he starts himself; the
        // service's window station is not open to his account.
        let mut desktop = wide(r"winsta0\default");
        let mut si = STARTUPINFOEXW::default();
        si.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
        si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        si.StartupInfo.hStdInput = inherit[0];
        si.StartupInfo.hStdOutput = inherit[1];
        si.StartupInfo.hStdError = inherit[2];
        si.StartupInfo.lpDesktop = PWSTR(desktop.as_mut_ptr());
        si.lpAttributeList = list;

        let app = wide(&spec.program);
        let mut line = wide(command_line(&spec.program, &spec.args));
        let env = environment(base, &spec.env);
        let cwd = spec.cwd.as_ref().map(wide);
        let mut pi = PROCESS_INFORMATION::default();
        let created = CreateProcessAsUserW(
            Some(raw(&primary)),
            PCWSTR(app.as_ptr()),
            Some(PWSTR(line.as_mut_ptr())),
            None,
            None,
            true,
            CREATE_UNICODE_ENVIRONMENT
                | CREATE_NO_WINDOW
                | EXTENDED_STARTUPINFO_PRESENT
                | CREATE_SUSPENDED,
            Some(env.as_ptr().cast()),
            cwd.as_ref().map_or(PCWSTR::null(), |c| PCWSTR(c.as_ptr())),
            &si.StartupInfo,
            &mut pi,
        );
        DeleteProcThreadAttributeList(list);
        created.map_err(|e| format!("the command did not start: {e}"))?;
        let process = own(pi.hProcess);
        let thread = own(pi.hThread);

        // Everything the command starts stays in the job and is stopped with it.
        let job = own(CreateJobObjectW(None, PCWSTR::null()).map_err(|e| e.to_string())?);
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        SetInformationJobObject(
            raw(&job),
            JobObjectExtendedLimitInformation,
            (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
        .map_err(|e| e.to_string())?;
        if let Err(e) = AssignProcessToJobObject(raw(&job), raw(&process)) {
            let _ = TerminateJobObject(raw(&job), 1);
            windows::Win32::System::Threading::TerminateProcess(raw(&process), 1).ok();
            return Err(format!("the command was not put under control: {e}"));
        }
        ResumeThread(raw(&thread));
        drop(thread);

        // The child's ends close here, so reading ends when the command's tree does.
        let Pipe {
            read: child_in,
            write: our_in,
        } = stdin;
        drop(child_in);
        let Pipe {
            read: our_out,
            write: child_out,
        } = stdout;
        drop(child_out);
        let Pipe {
            read: our_err,
            write: child_err,
        } = stderr;
        drop(child_err);

        let mut input = File::from(our_in);
        let text = spec.stdin.clone();
        std::thread::spawn(move || {
            if let Some(t) = text {
                let _ = input.write_all(t.as_bytes());
            }
        });
        let out = crate::run::drain(File::from(our_out));
        let err = crate::run::drain(File::from(our_err));

        let started = Instant::now();
        let mut timed_out = false;
        loop {
            if WaitForSingleObject(raw(&process), 40) == WAIT_OBJECT_0 {
                break;
            }
            if started.elapsed() >= spec.timeout {
                timed_out = true;
                let _ = TerminateJobObject(raw(&job), 1);
                let _ = WaitForSingleObject(raw(&process), 5000);
                break;
            }
        }
        // Children the command left running are stopped with the job, so the output closes.
        let _ = TerminateJobObject(raw(&job), 0);
        let mut code = 0u32;
        let exit_code = GetExitCodeProcess(raw(&process), &mut code)
            .ok()
            .map(|_| code as i32);
        Ok(RunOut {
            exit_code: if timed_out { None } else { exit_code },
            stdout: crate::run::shorten(out.join().unwrap_or_default()),
            stderr: crate::run::shorten(err.join().unwrap_or_default()),
            timed_out,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::UI::Shell::CommandLineToArgvW;

    fn parse(line: &str) -> Vec<String> {
        let w = wide(line);
        let mut n = 0i32;
        // SAFETY: the array is freed below.
        unsafe {
            let argv = CommandLineToArgvW(PCWSTR(w.as_ptr()), &mut n);
            let out = (0..n as usize)
                .map(|i| (*argv.add(i)).to_string().unwrap())
                .collect();
            windows::Win32::Foundation::LocalFree(Some(windows::Win32::Foundation::HLOCAL(
                argv.cast(),
            )));
            out
        }
    }

    /// A grant matches the arguments; the program must get exactly those.
    #[test]
    fn arguments_reach_the_program_unchanged() {
        let args: Vec<String> = [
            "plain",
            "",
            "two words",
            "say \"hi\"",
            r"C:\path with space\",
            r"ends\\",
            r#"a\"b"#,
            "tab\there",
            "%T%",
            "^&|<>",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let program = r"C:\Program Files\Tool\tool.exe";
        let got = parse(&command_line(program, &args));
        assert_eq!(got[0], program);
        assert_eq!(&got[1..], &args[..]);
    }

    #[test]
    fn a_granted_value_wins_over_the_clients_variable_of_any_case() {
        let base: BTreeMap<String, String> = [
            ("token".to_string(), "from-client".to_string()),
            ("Path".to_string(), r"C:\x".to_string()),
        ]
        .into();
        let values: BTreeMap<String, String> =
            [("TOKEN".to_string(), "granted".to_string())].into();
        let block = String::from_utf16(&environment(&base, &values)).unwrap();
        let vars: Vec<&str> = block.split('\0').filter(|s| !s.is_empty()).collect();
        assert_eq!(vars, vec![r"Path=C:\x", "TOKEN=granted"]);
    }

    #[test]
    fn batch_files_are_not_started() {
        assert!(super::super::batch_file(r"C:\x\deploy.CMD"));
        assert!(super::super::batch_file(r"C:\x\a.bat"));
        assert!(!super::super::batch_file(r"C:\x\gh.exe"));
    }
}
