//! The Windows calls of the `pkg` backend: Uninstall registry entries, file versions, HTTPS
//! download, "another installation is running". No PowerShell: antivirus programs stop scripts
//! started by a service, and a stopped script can look like an empty, successful answer.
//!
//! Every function tells "not there" from "could not look": the caller must never take an error
//! for "not installed".

use crate::win::{Entry, PRESENT};
use qh_winsec::wide;
use std::io::Write;
use std::path::Path;
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_BAD_EXE_FORMAT, ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS,
    ERROR_PATH_NOT_FOUND, ERROR_RESOURCE_DATA_NOT_FOUND, ERROR_RESOURCE_NAME_NOT_FOUND,
    ERROR_RESOURCE_TYPE_NOT_FOUND, ERROR_SUCCESS, ERROR_VIRUS_DELETED, ERROR_VIRUS_INFECTED,
    GetLastError,
};
use windows_sys::Win32::Networking::WinHttp::*;
use windows_sys::Win32::Storage::FileSystem::{
    GetFileVersionInfoSizeW, GetFileVersionInfoW, VS_FIXEDFILEINFO, VerQueryValueW,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY, RRF_RT_REG_DWORD,
    RRF_RT_REG_SZ, RegCloseKey, RegEnumKeyExW, RegGetValueW, RegOpenKeyExW,
};
use windows_sys::Win32::System::Threading::{OpenMutexW, SYNCHRONIZATION_SYNCHRONIZE};

const UNINSTALL: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
/// An installer larger than this is a mistake; it would only fill the disk.
const MAX_DOWNLOAD: u64 = 8 << 30;

fn os_error(code: u32) -> String {
    std::io::Error::from_raw_os_error(code as i32).to_string()
}

// ---------------------------------------------------------------- registry

struct Key(HKEY);
impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: the key was opened by `open` and is closed once.
        unsafe { RegCloseKey(self.0) };
    }
}

fn open(parent: HKEY, path: &[u16], view: u32) -> Result<Key, u32> {
    let mut k: HKEY = null_mut();
    // SAFETY: `path` is zero-terminated and `k` outlives the call.
    match unsafe { RegOpenKeyExW(parent, path.as_ptr(), 0, KEY_READ | view, &mut k) } {
        ERROR_SUCCESS => Ok(Key(k)),
        e => Err(e),
    }
}

fn string(k: &Key, name: &str) -> Option<String> {
    let n = wide(name);
    let mut buf = vec![0u16; 512];
    loop {
        let mut len = (buf.len() * 2) as u32;
        // SAFETY: `len` is the size of `buf` in bytes. REG_EXPAND_SZ is expanded by the call.
        let e = unsafe {
            RegGetValueW(k.0, null(), n.as_ptr(), RRF_RT_REG_SZ, null_mut(), buf.as_mut_ptr().cast(), &mut len)
        };
        match e {
            ERROR_SUCCESS => {
                let end = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());
                let s = String::from_utf16_lossy(&buf[..end]).trim().to_string();
                return (!s.is_empty()).then_some(s);
            }
            // the size reported for an expandable string can be short: always grow
            ERROR_MORE_DATA if buf.len() < 1 << 20 => buf.resize((len as usize / 2 + 1).max(buf.len() * 2), 0),
            _ => return None,
        }
    }
}

fn dword(k: &Key, name: &str) -> Option<u32> {
    let (n, mut v, mut len) = (wide(name), 0u32, 4u32);
    // SAFETY: `v` is the 4 bytes announced in `len`.
    let e = unsafe {
        RegGetValueW(k.0, null(), n.as_ptr(), RRF_RT_REG_DWORD, null_mut(), (&raw mut v).cast(), &mut len)
    };
    (e == ERROR_SUCCESS).then_some(v)
}

fn subkeys(k: &Key) -> Result<Vec<String>, u32> {
    let mut out = Vec::new();
    for i in 0.. {
        let mut name = [0u16; 256]; // a key name is at most 255 characters
        let mut len = name.len() as u32;
        // SAFETY: `len` is the length of `name`; the optional outputs are null.
        let e = unsafe {
            RegEnumKeyExW(k.0, i, name.as_mut_ptr(), &mut len, null(), null_mut(), null_mut(), null_mut())
        };
        match e {
            ERROR_SUCCESS => out.push(String::from_utf16_lossy(&name[..len as usize])),
            ERROR_NO_MORE_ITEMS => break,
            e => return Err(e),
        }
    }
    Ok(out)
}

/// Who declared to use an MSI package (Visual Studio, a bundle): the reference counting of WiX,
/// `Installer\Dependencies\<provider>`, whose default value is the product code.
pub fn dependents(code: &str) -> Result<Vec<String>, String> {
    const DEPS: &str = r"SOFTWARE\Classes\Installer\Dependencies";
    let err = |e| format!("registry, {DEPS}: {}", os_error(e));
    let root = match open(HKEY_LOCAL_MACHINE, &wide(DEPS), KEY_WOW64_64KEY) {
        Ok(k) => k,
        Err(ERROR_FILE_NOT_FOUND) => return Ok(vec![]),
        Err(e) => return Err(err(e)),
    };
    let mut out = Vec::new();
    for p in subkeys(&root).map_err(err)? {
        let Ok(k) = open(root.0, &wide(&p), KEY_WOW64_64KEY) else { continue };
        if !string(&k, "").is_some_and(|c| c.eq_ignore_ascii_case(code)) {
            continue;
        }
        match open(k.0, &wide("Dependents"), KEY_WOW64_64KEY) {
            Ok(d) => out.extend(subkeys(&d).map_err(err)?),
            Err(ERROR_FILE_NOT_FOUND) => {}
            Err(e) => return Err(err(e)),
        }
    }
    // the fixed name every Visual Studio installation uses
    for u in &mut out {
        if u.eq_ignore_ascii_case("VS.{AEF703B8-D2CC-4343-915C-F54A30B90937}") {
            *u = format!("Visual Studio ({u})");
        }
    }
    out.sort();
    out.dedup();
    Ok(out)
}

/// Uninstall entries of the machine, 64-bit view first, then 32-bit. On a 32-bit system the two
/// views are the same: harmless duplicates.
pub fn uninstall_entries() -> Result<Vec<Entry>, String> {
    let mut out = Vec::new();
    for view in [KEY_WOW64_64KEY, KEY_WOW64_32KEY] {
        let root = match open(HKEY_LOCAL_MACHINE, &wide(UNINSTALL), view) {
            Ok(k) => k,
            Err(ERROR_FILE_NOT_FOUND) => continue,
            Err(e) => return Err(format!("registry, {UNINSTALL}: {}", os_error(e))),
        };
        for key in subkeys(&root).map_err(|e| format!("registry, listing {UNINSTALL}: {}", os_error(e)))? {
            match open(root.0, &wide(&key), view) {
                Ok(k) => out.push(Entry {
                    name: string(&k, "DisplayName"),
                    version: string(&k, "DisplayVersion"),
                    uninstall: string(&k, "UninstallString"),
                    quiet_uninstall: string(&k, "QuietUninstallString"),
                    msi: dword(&k, "WindowsInstaller") == Some(1),
                    hidden: dword(&k, "SystemComponent") == Some(1),
                    unreadable: None,
                    key,
                }),
                Err(ERROR_FILE_NOT_FOUND) => {} // removed meanwhile
                Err(e) => out.push(Entry { key, unreadable: Some(os_error(e)), ..Default::default() }),
            }
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------- file version

/// `None`: there is no such file. A file without version information gives [`PRESENT`].
pub fn file_version(path: &str) -> Result<Option<String>, String> {
    match std::fs::metadata(path) {
        Ok(m) if m.is_file() => {}
        Ok(_) => return Ok(None),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{path}: {e}")),
    }
    let p = wide(path);
    // SAFETY: `p` is zero-terminated; the buffer has the size the system asked for; the pointer
    // returned by VerQueryValueW points into it and is read before the buffer is dropped.
    unsafe {
        let size = GetFileVersionInfoSizeW(p.as_ptr(), null_mut());
        if size == 0 {
            return match GetLastError() {
                ERROR_RESOURCE_DATA_NOT_FOUND
                | ERROR_RESOURCE_TYPE_NOT_FOUND
                | ERROR_RESOURCE_NAME_NOT_FOUND
                | ERROR_BAD_EXE_FORMAT
                | ERROR_SUCCESS => Ok(Some(PRESENT.into())),
                e => Err(format!("{path}: reading the version: {}", os_error(e))),
            };
        }
        let mut buf = vec![0u32; (size as usize).div_ceil(4)];
        if GetFileVersionInfoW(p.as_ptr(), 0, size, buf.as_mut_ptr().cast()) == 0 {
            return Err(format!("{path}: reading the version: {}", os_error(GetLastError())));
        }
        let (mut v, mut len) = (null_mut(), 0u32);
        if VerQueryValueW(buf.as_ptr().cast(), wide(r"\").as_ptr(), &mut v, &mut len) == 0
            || v.is_null()
            || (len as usize) < size_of::<VS_FIXEDFILEINFO>()
        {
            return Ok(Some(PRESENT.into()));
        }
        let f = v.cast::<VS_FIXEDFILEINFO>().read_unaligned();
        let (ms, ls) = (f.dwFileVersionMS, f.dwFileVersionLS);
        Ok(Some(format!("{}.{}.{}.{}", ms >> 16, ms & 0xffff, ls >> 16, ls & 0xffff)))
    }
}

// ---------------------------------------------------------------- download

struct Http(*mut core::ffi::c_void);
impl Drop for Http {
    fn drop(&mut self) {
        // SAFETY: a handle returned by WinHTTP, closed once.
        unsafe { WinHttpCloseHandle(self.0) };
    }
}

fn http_error(what: &str) -> String {
    // SAFETY: no arguments; called right after the failed call.
    let e = unsafe { GetLastError() };
    let m = match e {
        ERROR_WINHTTP_TIMEOUT => "timeout".into(),
        ERROR_WINHTTP_NAME_NOT_RESOLVED => "server name not found (DNS)".into(),
        ERROR_WINHTTP_CANNOT_CONNECT => "cannot connect (firewall or proxy?)".into(),
        ERROR_WINHTTP_CONNECTION_ERROR => "connection interrupted".into(),
        ERROR_WINHTTP_SECURE_FAILURE => "the certificate of the server is not trusted or TLS failed".into(),
        ERROR_WINHTTP_REDIRECT_FAILED => "redirect refused (to http, or too many)".into(),
        e if e < 12000 => os_error(e),
        _ => "WinHTTP error".into(),
    };
    format!("{what}: {m} ({e})")
}

fn handle(h: *mut core::ffi::c_void, what: &str) -> Result<Http, String> {
    if h.is_null() { Err(http_error(what)) } else { Ok(Http(h)) }
}

fn option(h: &Http, opt: u32, v: u32) -> bool {
    // SAFETY: every option used here takes a DWORD.
    unsafe { WinHttpSetOption(h.0, opt, (&raw const v).cast(), 4) != 0 }
}

/// Download `url` (https only, also after redirects) to `dst`, with the certificates and the proxy
/// of the system. The caller checks the SHA-256.
pub fn download(url: &str, dst: &Path) -> Result<u64, String> {
    let u = wide(url);
    // SAFETY: plain data, all zero is a valid value; then the fields the call needs are set.
    let mut c: URL_COMPONENTS = unsafe { std::mem::zeroed() };
    c.dwStructSize = size_of::<URL_COMPONENTS>() as u32;
    (c.dwHostNameLength, c.dwUrlPathLength, c.dwExtraInfoLength) = (u32::MAX, u32::MAX, u32::MAX);
    // SAFETY: `u` is zero-terminated and outlives `c`, whose pointers point into it.
    if unsafe { WinHttpCrackUrl(u.as_ptr(), 0, 0, &mut c) } == 0 {
        return Err(http_error("address"));
    }
    if c.nScheme != WINHTTP_INTERNET_SCHEME_HTTPS {
        return Err("only https addresses are accepted".into());
    }
    let part = |p: *const u16, n: u32| -> Vec<u16> {
        // SAFETY: pointer and length set by WinHttpCrackUrl, inside `u`.
        if p.is_null() { vec![] } else { unsafe { std::slice::from_raw_parts(p, n as usize) }.to_vec() }
    };
    let mut host = part(c.lpszHostName, c.dwHostNameLength);
    host.push(0);
    let mut path = part(c.lpszUrlPath, c.dwUrlPathLength);
    path.extend(part(c.lpszExtraInfo, c.dwExtraInfoLength).into_iter().take_while(|c| *c != u16::from(b'#')));
    path.push(0);

    // SAFETY (this block): strings are zero-terminated and outlive the calls, handles are closed by
    // `Http` in reverse order, buffers are passed with their size.
    unsafe {
        let agent = wide(concat!("qhagent/", env!("CARGO_PKG_VERSION")));
        let s = handle(WinHttpOpen(agent.as_ptr(), WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, null(), null(), 0), "WinHTTP")?;
        WinHttpSetTimeouts(s.0, 30_000, 30_000, 60_000, 120_000);
        // older systems do not know TLS 1.3
        let ok = option(
            &s,
            WINHTTP_OPTION_SECURE_PROTOCOLS,
            WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3,
        ) || option(&s, WINHTTP_OPTION_SECURE_PROTOCOLS, WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2);
        if !ok {
            return Err(http_error("TLS 1.2"));
        }
        let conn = handle(WinHttpConnect(s.0, host.as_ptr(), c.nPort, 0), "connection")?;
        let get = wide("GET");
        let r = handle(
            WinHttpOpenRequest(conn.0, get.as_ptr(), path.as_ptr(), null(), null(), null(), WINHTTP_FLAG_SECURE),
            "request",
        )?;
        if !option(&r, WINHTTP_OPTION_REDIRECT_POLICY, WINHTTP_OPTION_REDIRECT_POLICY_DISALLOW_HTTPS_TO_HTTP)
            || !option(&r, WINHTTP_OPTION_MAX_HTTP_AUTOMATIC_REDIRECTS, 5)
        {
            return Err(http_error("redirects"));
        }
        if WinHttpSendRequest(r.0, null(), 0, null(), 0, 0, 0) == 0 {
            return Err(http_error("connection"));
        }
        if WinHttpReceiveResponse(r.0, null_mut()) == 0 {
            return Err(http_error("answer"));
        }
        let (mut status, mut len) = (0u32, 4u32);
        if WinHttpQueryHeaders(
            r.0,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            null(),
            (&raw mut status).cast(),
            &mut len,
            null_mut(),
        ) == 0
        {
            return Err(http_error("answer"));
        }
        if status != 200 {
            return Err(format!("the server answered HTTP {status}"));
        }
        let mut f = std::fs::File::create(dst).map_err(|e| file_error(dst, &e))?;
        let mut buf = vec![0u8; 64 * 1024];
        let mut total = 0u64;
        loop {
            let mut n = 0u32;
            if WinHttpReadData(r.0, buf.as_mut_ptr().cast(), buf.len() as u32, &mut n) == 0 {
                return Err(http_error("download"));
            }
            if n == 0 {
                break;
            }
            total += u64::from(n);
            if total > MAX_DOWNLOAD {
                return Err("the file is larger than 8 GiB".into());
            }
            f.write_all(&buf[..n as usize]).map_err(|e| file_error(dst, &e))?;
        }
        f.sync_all().map_err(|e| file_error(dst, &e))?;
        Ok(total)
    }
}

/// An error on the installer, saying so when the antivirus is the likely reason.
pub fn file_error(p: &Path, e: &std::io::Error) -> String {
    let av = match e.raw_os_error().map(|c| c as u32) {
        Some(ERROR_VIRUS_INFECTED | ERROR_VIRUS_DELETED) => " (blocked by the antivirus)",
        Some(ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND) => " (removed by the antivirus?)",
        _ => "",
    };
    format!("{}: {e}{av}", p.display())
}

/// Windows Installer is running another installation.
pub fn msi_busy() -> bool {
    let n = wide(r"Global\_MSIExecute");
    // SAFETY: `n` is zero-terminated; the handle is closed at once.
    unsafe {
        let h = OpenMutexW(SYNCHRONIZATION_SYNCHRONIZE, 0, n.as_ptr());
        if h.is_null() {
            return false;
        }
        CloseHandle(h);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_and_registry() {
        let root = std::env::var("SystemRoot").unwrap();
        let v = file_version(&format!(r"{root}\System32\kernel32.dll")).unwrap().unwrap();
        assert!(v.split('.').count() == 4 && v != "0.0.0.0", "{v}");
        assert_eq!(file_version(r"C:\no-such-dir\x.exe"), Ok(None));
        assert_eq!(file_version(&root), Ok(None), "a directory is not the program");
        let p = std::env::temp_dir().join(format!("qh-pkg-{}.txt", std::process::id()));
        std::fs::write(&p, "x").unwrap();
        let r = file_version(&p.to_string_lossy());
        std::fs::remove_file(&p).unwrap();
        assert_eq!(r, Ok(Some(PRESENT.into())));
        uninstall_entries().unwrap();
        assert_eq!(dependents("{00000000-0000-0000-0000-000000000000}"), Ok(vec![]));
    }

    #[test]
    fn only_https() {
        let e = download("http://example.org/x.exe", Path::new("x.exe")).unwrap_err();
        assert!(e.contains("https"), "{e}");
    }
}
