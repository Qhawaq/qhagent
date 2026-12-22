//! Starts a plugin that declares `privilege = "user"` with a **write-restricted token**.
//!
//! The token is a copy of the agent's own (SYSTEM for the service) with every privilege removed and
//! with restricting SIDs that Windows checks on write access only. The plugin still reads what an
//! inventory needs (registry of every user, WMI, firmware), but a write succeeds only where the
//! object also grants it to `WRITE RESTRICTED`, to `Everyone` or to the logon session: not in the
//! file system, the registry or the services of a normal Windows. It is the mechanism of
//! write-restricted services. It protects integrity, not confidentiality: the plugin can read.
//!
//! The process gets a private temporary directory, the only place prepared for its writes, and
//! belongs to a job object: when the plugin is stopped, the processes it started stop with it.

use crate::util::random_hex;
use std::ffi::OsString;
use std::fs::File;
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::{HANDLE, HANDLE_FLAG_INHERIT, LocalFree, SetHandleInformation, WAIT_OBJECT_0};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, ConvertStringSidToSidW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    CreateRestrictedToken, DISABLE_MAX_PRIVILEGE, GetSecurityDescriptorDacl, GetTokenInformation, PSECURITY_DESCRIPTOR, PSID,
    SECURITY_ATTRIBUTES, SID_AND_ATTRIBUTES, SetTokenInformation, TOKEN_ADJUST_DEFAULT, TOKEN_ASSIGN_PRIMARY, TOKEN_DEFAULT_DACL,
    TOKEN_DUPLICATE, TOKEN_GROUPS, TOKEN_QUERY, TokenDefaultDacl, TokenGroups, WRITE_RESTRICTED,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JobObjectExtendedLimitInformation, SetInformationJobObject, TerminateJobObject,
};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW, DeleteProcThreadAttributeList,
    EXTENDED_STARTUPINFO_PRESENT, GetCurrentProcess, GetExitCodeProcess, INFINITE, InitializeProcThreadAttributeList, OpenProcessToken,
    PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROCESS_INFORMATION, ResumeThread, STARTF_USESTDHANDLES, STARTUPINFOEXW, TerminateProcess,
    UpdateProcThreadAttribute, WaitForSingleObject,
};

/// SDDL alias of `NT AUTHORITY\WRITE RESTRICTED`, S-1-5-33.
const WRITE_RESTRICTED_SID: &str = "S-1-5-33";
const EVERYONE: &str = "S-1-1-0";
/// Read, write, execute, delete; inherited by files and directories.
const MODIFY_WR: &str = "(A;OICI;0x1301bf;;;S-1-5-33)";
const SE_GROUP_LOGON_ID: u32 = 0xC000_0000;

fn check(ok: i32) -> io::Result<()> {
    if ok == 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

struct Local(*mut core::ffi::c_void);
impl Drop for Local {
    fn drop(&mut self) {
        // SAFETY: allocated by the security API with LocalAlloc.
        unsafe { LocalFree(self.0) };
    }
}

fn sid(s: &str) -> io::Result<Local> {
    let mut p: PSID = null_mut();
    // SAFETY: NUL-terminated input, `p` is owned by the returned guard.
    check(unsafe { ConvertStringSidToSidW(qh_winsec::wide(s).as_ptr(), &mut p) })?;
    Ok(Local(p))
}

fn restricted_token() -> io::Result<OwnedHandle> {
    let me = qh_winsec::current_user_sid()?;
    // SAFETY: every pointer refers to a local that outlives the call; handles are owned at once.
    unsafe {
        let mut h: HANDLE = null_mut();
        check(OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY | TOKEN_ADJUST_DEFAULT, &mut h))?;
        let own = OwnedHandle::from_raw_handle(h);

        // the logon session SID, if the token has one (window station, session objects)
        let mut len = 0u32;
        GetTokenInformation(h, TokenGroups, null_mut(), 0, &mut len);
        let mut groups = vec![0u64; (len as usize).div_ceil(8).max(1)];
        check(GetTokenInformation(h, TokenGroups, groups.as_mut_ptr().cast(), len, &mut len))?;
        let tg = groups.as_ptr().cast::<TOKEN_GROUPS>();
        let list = std::slice::from_raw_parts((&raw const (*tg).Groups).cast::<SID_AND_ATTRIBUTES>(), (*tg).GroupCount as usize);
        let logon = list.iter().find(|g| g.Attributes & SE_GROUP_LOGON_ID == SE_GROUP_LOGON_ID).map(|g| g.Sid);

        let (wr, everyone) = (sid(WRITE_RESTRICTED_SID)?, sid(EVERYONE)?);
        let restrict: Vec<SID_AND_ATTRIBUTES> =
            [Some(wr.0), Some(everyone.0), logon].into_iter().flatten().map(|s| SID_AND_ATTRIBUTES { Sid: s, Attributes: 0 }).collect();
        let mut t: HANDLE = null_mut();
        check(CreateRestrictedToken(
            own.as_raw_handle(),
            DISABLE_MAX_PRIVILEGE | WRITE_RESTRICTED,
            0,
            null(),
            0,
            null(),
            restrict.len() as u32,
            restrict.as_ptr(),
            &mut t,
        ))?;
        let token = OwnedHandle::from_raw_handle(t);

        // Objects the plugin creates (its processes, events, pipes) must stay writable for itself.
        let sddl = qh_winsec::wide(format!("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{me})(A;;GA;;;{WRITE_RESTRICTED_SID})"));
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        check(ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), SDDL_REVISION_1, &mut sd, null_mut()))?;
        let _free = Local(sd);
        let (mut present, mut defaulted, mut dacl) = (0, 0, null_mut());
        check(GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted))?;
        let d = TOKEN_DEFAULT_DACL { DefaultDacl: dacl };
        check(SetTokenInformation(token.as_raw_handle(), TokenDefaultDacl, (&raw const d).cast(), size_of_val(&d) as u32))?;
        Ok(token)
    }
}

/// Anonymous pipe; only `child_reads ? read : write` end is inheritable.
fn pipe(child_reads: bool) -> io::Result<(OwnedHandle, OwnedHandle)> {
    let sa = SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: null_mut(), bInheritHandle: 1 };
    let (mut r, mut w): (HANDLE, HANDLE) = (null_mut(), null_mut());
    // SAFETY: valid out-pointers; both handles are owned at once.
    unsafe {
        check(CreatePipe(&mut r, &mut w, &sa, 0))?;
        let (r, w) = (OwnedHandle::from_raw_handle(r), OwnedHandle::from_raw_handle(w));
        let ours = if child_reads { &w } else { &r };
        check(SetHandleInformation(ours.as_raw_handle(), HANDLE_FLAG_INHERIT, 0))?;
        Ok((r, w))
    }
}

fn env_block(env: &[(String, OsString)]) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    let mut v: Vec<_> = env.iter().collect();
    v.sort_by_key(|(k, _)| k.to_uppercase()); // the system expects it sorted
    let mut b = Vec::new();
    for (k, val) in v {
        b.extend(k.encode_utf16());
        b.push(b'=' as u16);
        b.extend(val.encode_wide());
        b.push(0);
    }
    if b.is_empty() {
        b.push(0);
    }
    b.push(0);
    b
}

/// Private temporary directory of one run, removed when dropped.
struct TempDir(PathBuf);
impl TempDir {
    fn create(root: &Path) -> io::Result<Self> {
        let d = root.join(random_hex(8));
        std::fs::create_dir_all(&d)?;
        let t = TempDir(d);
        qh_winsec::protect_dir(&t.0, MODIFY_WR)?;
        Ok(t)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub struct Child {
    process: OwnedHandle,
    // Order matters: closing the job kills what is left, then the directory can be removed.
    job: OwnedHandle,
    pub stdout: Option<tokio::fs::File>,
    pub stderr: Option<tokio::fs::File>,
    _temp: TempDir,
}

/// Start `exe` with the restricted token. `env` is the whole environment except the variables
/// of the temporary directory, set here to a private one below `temp_root`.
pub fn spawn(exe: &Path, args: &str, mut env: Vec<(String, OsString)>, temp_root: &Path) -> io::Result<Child> {
    let token = restricted_token()?;
    let temp = TempDir::create(temp_root)?;
    // SystemTemp: a process running as SYSTEM ignores TEMP and TMP (GetTempPath2) and would use
    // C:\Windows\SystemTemp, closed to this token. PowerShell must create two files there to find out
    // the script policy of the host: if it cannot, it assumes the strictest one (ConstrainedLanguage).
    const TEMP_VARS: [&str; 3] = ["TEMP", "TMP", "SystemTemp"];
    env.retain(|(k, _)| !TEMP_VARS.iter().any(|t| t.eq_ignore_ascii_case(k)));
    for k in TEMP_VARS {
        env.push((k.into(), temp.0.clone().into()));
    }
    // PowerShell would otherwise try to write its module cache in the profile of the account
    env.push(("PSModuleAnalysisCachePath".into(), temp.0.join("ps-module-cache").into()));
    let block = env_block(&env);

    let (in_r, in_w) = pipe(true)?;
    drop(in_w); // the plugin reads end-of-file
    let (out_r, out_w) = pipe(false)?;
    let (err_r, err_w) = pipe(false)?;
    let inherit: [HANDLE; 3] = [in_r.as_raw_handle(), out_w.as_raw_handle(), err_w.as_raw_handle()];

    let app = qh_winsec::wide(exe);
    let mut cmdline = qh_winsec::wide(format!("\"{}\" {args}", exe.display()).trim_end());

    // SAFETY: the attribute list lives in `attrs` until DeleteProcThreadAttributeList; every other
    // pointer refers to a local that outlives CreateProcessAsUserW; returned handles are owned at once.
    unsafe {
        let j = CreateJobObjectW(null(), null());
        if j.is_null() {
            return Err(io::Error::last_os_error());
        }
        let job = OwnedHandle::from_raw_handle(j);
        let mut lim: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
        lim.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        check(SetInformationJobObject(j, JobObjectExtendedLimitInformation, (&raw const lim).cast(), size_of_val(&lim) as u32))?;

        let mut size = 0usize;
        InitializeProcThreadAttributeList(null_mut(), 1, 0, &mut size);
        let mut attrs = vec![0u64; size.div_ceil(8).max(1)];
        let list = attrs.as_mut_ptr().cast();
        check(InitializeProcThreadAttributeList(list, 1, 0, &mut size))?;
        let mut si: STARTUPINFOEXW = std::mem::zeroed();
        si.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        si.StartupInfo.hStdInput = inherit[0];
        si.StartupInfo.hStdOutput = inherit[1];
        si.StartupInfo.hStdError = inherit[2];
        si.lpAttributeList = list;
        let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
        // only these three handles are inherited, whatever else the agent has open
        let r = check(UpdateProcThreadAttribute(
            list,
            0,
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
            inherit.as_ptr().cast(),
            size_of_val(&inherit),
            null_mut(),
            null(),
        ))
        .and_then(|()| {
            check(CreateProcessAsUserW(
                token.as_raw_handle(),
                app.as_ptr(),
                cmdline.as_mut_ptr(),
                null(),
                null(),
                1,
                EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW | CREATE_SUSPENDED,
                block.as_ptr().cast(),
                null(),
                &si.StartupInfo,
                &mut pi,
            ))
        });
        DeleteProcThreadAttributeList(list);
        r?;
        let process = OwnedHandle::from_raw_handle(pi.hProcess);
        let thread = OwnedHandle::from_raw_handle(pi.hThread);
        // suspended until it is in the job: it cannot start anything outside of it
        if let Err(e) = check(AssignProcessToJobObject(j, pi.hProcess)) {
            TerminateProcess(pi.hProcess, 1);
            return Err(e);
        }
        if ResumeThread(thread.as_raw_handle()) == u32::MAX {
            return Err(io::Error::last_os_error());
        }
        Ok(Child {
            process,
            job,
            stdout: Some(tokio::fs::File::from_std(File::from(out_r))),
            stderr: Some(tokio::fs::File::from_std(File::from(err_r))),
            _temp: temp,
        })
    }
}

impl Child {
    /// Exit code. Can be called again after the end.
    pub async fn wait(&mut self) -> io::Result<u32> {
        let p = self.process.try_clone()?;
        tokio::task::spawn_blocking(move || {
            let mut code = 0u32;
            // SAFETY: `p` is a valid process handle owned by this closure.
            unsafe {
                if WaitForSingleObject(p.as_raw_handle(), INFINITE) != WAIT_OBJECT_0 {
                    return Err(io::Error::last_os_error());
                }
                check(GetExitCodeProcess(p.as_raw_handle(), &mut code))?;
            }
            Ok(code)
        })
        .await
        .map_err(io::Error::other)?
    }

    /// Stop the plugin and every process it started.
    pub async fn kill(&mut self) -> io::Result<()> {
        // SAFETY: valid job handle.
        check(unsafe { TerminateJobObject(self.job.as_raw_handle(), 1) })?;
        self.wait().await.map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};
    use tokio::io::AsyncReadExt;

    fn wine() -> bool {
        // Wine accepts the restricted token but does not enforce it
        std::env::var_os("WINEPREFIX").is_some()
    }
    fn system_env() -> Vec<(String, OsString)> {
        ["SystemRoot", "SystemDrive", "PATH", "ComSpec", "PATHEXT"].iter().filter_map(|k| Some((k.to_string(), std::env::var_os(k)?))).collect()
    }
    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("qh-proc-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }
    async fn run(exe: &str, args: &str, root: &Path) -> (u32, String) {
        let mut c = spawn(Path::new(exe), args, system_env(), root).unwrap();
        let (mut o, mut e) = (String::new(), String::new());
        c.stdout.take().unwrap().read_to_string(&mut o).await.unwrap();
        c.stderr.take().unwrap().read_to_string(&mut e).await.unwrap();
        (c.wait().await.unwrap(), format!("{o}{e}"))
    }
    fn cmd() -> String {
        format!(r"{}\System32\cmd.exe", std::env::var("SystemRoot").unwrap())
    }

    #[tokio::test]
    async fn output_exit_code_and_private_temp() {
        let d = dir("basic");
        let (code, out) = run(&cmd(), "/c echo hello& echo x>%TEMP%\\t.txt& type %TEMP%\\t.txt& exit 7", &d).await;
        assert_eq!(code, 7, "{out}");
        assert!(out.contains("hello") && out.contains('x'), "{out}");
        assert_eq!(std::fs::read_dir(&d).unwrap().count(), 0, "temporary directory removed");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[tokio::test]
    async fn cannot_write_elsewhere() {
        let d = dir("write");
        let target = d.join("target");
        std::fs::create_dir_all(&target).unwrap();
        // the same account has full control here, and the test itself can write
        qh_winsec::protect_dir(&target, "").unwrap();
        std::fs::write(target.join("readable.txt"), "secret-42").unwrap();
        let (_, out) = run(&cmd(), &format!("/c echo x>{0}\\w.txt& type {0}\\readable.txt", target.display()), &d).await;
        assert!(out.contains("secret-42"), "reading still works: {out}");
        assert!(wine() || !target.join("w.txt").exists(), "write went through: {out}");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[tokio::test]
    async fn powershell_reads_wmi_but_writes_nothing() {
        if wine() {
            return; // no PowerShell
        }
        let d = dir("ps");
        let ps = format!(r"{}\System32\WindowsPowerShell\v1.0\powershell.exe", std::env::var("SystemRoot").unwrap());
        let script = "$ExecutionContext.SessionState.LanguageMode; (Get-CimInstance Win32_ComputerSystem).Name; \
            try { New-Item -Path HKLM:\\SOFTWARE\\qh-test -ErrorAction Stop | Out-Null; 'REG-WRITTEN' } catch { 'reg-denied' }; \
            try { New-Service qh-test -BinaryPathName C:\\x.exe -ErrorAction Stop | Out-Null; 'SVC-CREATED' } catch { 'svc-denied' }";
        let (code, out) = run(&ps, &format!("-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"{script}\""), &d).await;
        assert_eq!(code, 0, "{out}");
        assert!(out.contains("FullLanguage"), "{out}");
        assert!(out.to_lowercase().contains(&gethostname::gethostname().to_string_lossy().to_lowercase()), "{out}");
        assert!(out.contains("reg-denied") && out.contains("svc-denied"), "{out}");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[tokio::test]
    async fn kill_takes_the_children_too() {
        let d = dir("kill");
        // cmd starts a second cmd that would run for a minute and holds the output pipe open
        let mut c = spawn(Path::new(&cmd()), "/c cmd /c \"ping -n 60 127.0.0.1\"", system_env(), &d).unwrap();
        tokio::time::sleep(Duration::from_millis(700)).await;
        let t = Instant::now();
        c.kill().await.unwrap();
        let mut s = Vec::new();
        c.stdout.take().unwrap().read_to_end(&mut s).await.unwrap(); // ends only when all are gone
        assert!(t.elapsed() < Duration::from_secs(10));
        drop(c);
        std::fs::remove_dir_all(&d).unwrap();
    }
}
