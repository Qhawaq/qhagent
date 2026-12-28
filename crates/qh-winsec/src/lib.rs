//! Windows access control helpers (empty on other systems).
//!
//! Two needs: refuse files that an unprivileged user could change (plugin binaries, manifests,
//! policies: the counterpart of "owned by root, not group/world writable" on Unix), and create
//! directories only SYSTEM and Administrators can open (private key, state).
//!
//! Co-authored by Mariano Mancini (Qhawaq) and Claude (Anthropic).
#![cfg(windows)]

use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_SUCCESS, GENERIC_ALL, GENERIC_WRITE, HANDLE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW, SDDL_REVISION_1,
    SE_FILE_OBJECT, SetNamedSecurityInfoW,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, CheckTokenMembership, CreateWellKnownSid, DACL_SECURITY_INFORMATION, GetAce, GetSecurityDescriptorDacl,
    GetSecurityDescriptorOwner, GetTokenInformation,
    INHERIT_ONLY_ACE, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    TOKEN_ELEVATION, TOKEN_QUERY, TOKEN_USER, TokenElevation, TokenUser, WinBuiltinAdministratorsSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_APPEND_DATA, FILE_DELETE_CHILD, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, FILE_WRITE_EA, WRITE_DAC, WRITE_OWNER,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

pub const SYSTEM: &str = "S-1-5-18";
pub const ADMINISTRATORS: &str = "S-1-5-32-544";
const TRUSTED_INSTALLER: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

/// Any of these bits lets the holder change, replace or re-permission a file.
const WRITE_MASK: u32 = FILE_WRITE_DATA
    | FILE_APPEND_DATA
    | FILE_WRITE_EA
    | FILE_WRITE_ATTRIBUTES
    | FILE_DELETE_CHILD
    | DELETE
    | WRITE_DAC
    | WRITE_OWNER
    | GENERIC_WRITE
    | GENERIC_ALL;

pub fn wide(s: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain(Some(0)).collect()
}

/// Memory returned by the security API, released with `LocalFree`.
struct Local(*mut core::ffi::c_void);
impl Drop for Local {
    fn drop(&mut self) {
        // SAFETY: the pointer was allocated by the system for us with LocalAlloc.
        unsafe { LocalFree(self.0) };
    }
}

/// `S-1-…` form of a SID.
///
/// # Safety
/// `sid` must point to a valid SID.
pub unsafe fn sid_string(sid: PSID) -> io::Result<String> {
    let mut p: *mut u16 = null_mut();
    // SAFETY: valid SID (caller), `p` receives a NUL-terminated string owned by us.
    unsafe {
        if ConvertSidToStringSidW(sid, &mut p) == 0 {
            return Err(io::Error::last_os_error());
        }
        let _free = Local(p.cast());
        let len = (0..).take_while(|&i| *p.add(i) != 0).count();
        Ok(String::from_utf16_lossy(std::slice::from_raw_parts(p, len)))
    }
}

fn with_process_token<T>(f: impl FnOnce(HANDLE) -> io::Result<T>) -> io::Result<T> {
    let mut t: HANDLE = null_mut();
    // SAFETY: plain calls on our own process; the handle is closed below.
    unsafe {
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut t) == 0 {
            return Err(io::Error::last_os_error());
        }
        let r = f(t);
        CloseHandle(t);
        r
    }
}

/// Account this process runs as.
pub fn current_user_sid() -> io::Result<String> {
    with_process_token(|t| {
        let mut len = 0u32;
        // u64 storage: TOKEN_USER starts with a pointer and needs its alignment
        let mut buf = [0u64; 32];
        // SAFETY: the buffer is larger than TOKEN_USER plus the longest SID (68 bytes).
        unsafe {
            if GetTokenInformation(t, TokenUser, buf.as_mut_ptr().cast(), size_of_val(&buf) as u32, &mut len) == 0 {
                return Err(io::Error::last_os_error());
            }
            sid_string((*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid)
        }
    })
}

/// The Administrators group is active in this process: SYSTEM, or an administrator past the UAC
/// prompt. Files left to that group alone stay usable here.
fn is_admin() -> bool {
    let mut sid = [0u64; 9]; // 72 bytes, a SID is at most 68
    let (mut len, mut member) = (size_of_val(&sid) as u32, 0);
    // SAFETY: the buffer is larger than any SID; a null token is the one of this process.
    unsafe {
        CreateWellKnownSid(WinBuiltinAdministratorsSid, null_mut(), sid.as_mut_ptr().cast(), &mut len) != 0
            && CheckTokenMembership(null_mut(), sid.as_mut_ptr().cast(), &mut member) != 0
            && member != 0
    }
}

/// True for SYSTEM and for an administrator past the UAC prompt.
pub fn is_elevated() -> bool {
    with_process_token(|t| {
        let mut e = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut len = 0u32;
        // SAFETY: fixed-size output structure.
        let ok = unsafe { GetTokenInformation(t, TokenElevation, (&raw mut e).cast(), size_of_val(&e) as u32, &mut len) };
        Ok(ok != 0 && e.TokenIsElevated != 0)
    })
    .unwrap_or(false)
}

/// One entry of an access control list that grants something.
#[derive(Debug, Clone, PartialEq)]
pub struct Grant {
    pub sid: String,
    pub mask: u32,
    /// Applies only to objects created inside the directory, not to the directory itself.
    pub inherit_only: bool,
}

/// Owner and grants of a file or directory. `None` = no access control list: everyone can do
/// everything.
pub fn read_acl(path: &Path) -> io::Result<(String, Option<Vec<Grant>>)> {
    let w = wide(path);
    let (mut owner, mut dacl, mut sd): (PSID, *mut ACL, PSECURITY_DESCRIPTOR) = (null_mut(), null_mut(), null_mut());
    // SAFETY: all out-pointers are valid; `owner` and `dacl` point inside `sd`, freed at the end.
    unsafe {
        let rc = GetNamedSecurityInfoW(
            w.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut sd,
        );
        if rc != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(rc as i32));
        }
        let _free = Local(sd);
        let owner = sid_string(owner)?;
        if dacl.is_null() {
            return Ok((owner, None));
        }
        let mut out = Vec::new();
        for i in 0..(*dacl).AceCount as u32 {
            let mut ace: *mut core::ffi::c_void = null_mut();
            if GetAce(dacl, i, &mut ace) == 0 {
                return Err(io::Error::last_os_error());
            }
            let h = *ace.cast::<ACE_HEADER>();
            // 0 = ACCESS_ALLOWED_ACE_TYPE, 9 = ACCESS_ALLOWED_CALLBACK_ACE_TYPE (same layout up to
            // the SID). Deny entries only take rights away; object entries do not exist on files.
            if h.AceType != 0 && h.AceType != 9 {
                continue;
            }
            let a = ace.cast::<ACCESS_ALLOWED_ACE>();
            out.push(Grant {
                sid: sid_string((&raw mut (*a).SidStart).cast())?,
                mask: (*a).Mask,
                inherit_only: u32::from(h.AceFlags) & INHERIT_ONLY_ACE != 0,
            });
        }
        Ok((owner, Some(out)))
    }
}

/// The rule itself, separate from the system calls.
fn judge(owner: &str, grants: Option<&[Grant]>, trusted: &[&str]) -> Result<(), String> {
    if !trusted.contains(&owner) {
        return Err(format!("owned by {owner}, expected SYSTEM or Administrators"));
    }
    let Some(grants) = grants else {
        return Err("no access control list: everyone can change it".into());
    };
    match grants.iter().find(|g| !g.inherit_only && g.mask & WRITE_MASK != 0 && !trusted.contains(&g.sid.as_str())) {
        Some(g) => Err(format!("writable by {} (access {:#x})", g.sid, g.mask)),
        None => Ok(()),
    }
}

/// Refuse a file or directory that someone other than SYSTEM, Administrators or TrustedInstaller
/// can change. `accept_me` also trusts the account running this process (interactive use, like the
/// agent's own user on Unix); the service runs as SYSTEM, so for it this changes nothing.
pub fn check_secure(path: &Path, accept_me: bool) -> Result<(), String> {
    let (owner, grants) = read_acl(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let me = if accept_me { current_user_sid().map_err(|e| format!("current user: {e}"))? } else { SYSTEM.to_string() };
    judge(&owner, grants.as_deref(), &[SYSTEM, ADMINISTRATORS, TRUSTED_INSTALLER, &me]).map_err(|e| format!("{}: {e}", path.display()))
}

/// Replace the access control list of a directory: SYSTEM and Administrators have full control,
/// nobody else has any access; nothing is inherited from the parent and the existing content
/// follows. The current account is added only if it is not an administrator (tests, interactive use):
/// an administrator must not leave his own account there, because programs he starts without the UAC
/// prompt could then change files the service trusts. `extra` adds SDDL entries, e.g. `(A;OICI;0x1301bf;;;WR)`.
pub fn protect_dir(path: &Path, extra: &str) -> io::Result<()> {
    protect(path, "OICI", extra)
}

/// The same for one file, e.g. the private key: its protection does not depend on the directory.
pub fn protect_file(path: &Path) -> io::Result<()> {
    protect(path, "", "")
}

fn protect(path: &Path, inherit: &str, extra: &str) -> io::Result<()> {
    let admin = is_admin();
    let mine = if admin { String::new() } else { format!("(A;{inherit};FA;;;{})", current_user_sid()?) };
    // the owner can always rewrite the list: take the file over from a plain account
    let owner = admin && read_acl(path).is_ok_and(|(o, _)| ![SYSTEM, ADMINISTRATORS, TRUSTED_INSTALLER].contains(&o.as_str()));
    let own = if owner { "O:BA" } else { "" };
    let sddl = wide(format!("{own}D:P(A;{inherit};FA;;;SY)(A;{inherit};FA;;;BA){mine}{extra}"));
    let w = wide(path);
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: valid NUL-terminated strings; `dacl` points inside `sd`, freed after its use.
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), SDDL_REVISION_1, &mut sd, null_mut()) == 0 {
            return Err(io::Error::last_os_error());
        }
        let _free = Local(sd);
        let (mut present, mut defaulted, mut dacl) = (0, 0, null_mut());
        if GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) == 0 || present == 0 {
            return Err(io::Error::last_os_error());
        }
        let (mut sid, mut what) = (null_mut(), DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION);
        if owner {
            if GetSecurityDescriptorOwner(sd, &mut sid, &mut defaulted) == 0 {
                return Err(io::Error::last_os_error());
            }
            what |= OWNER_SECURITY_INFORMATION;
        }
        let rc = SetNamedSecurityInfoW(
            w.as_ptr(),
            SE_FILE_OBJECT,
            what,
            sid,
            null_mut(),
            dacl,
            null(),
        );
        if rc != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(rc as i32));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const USERS: &str = "S-1-5-32-545";
    fn g(sid: &str, mask: u32, inherit_only: bool) -> Grant {
        Grant { sid: sid.into(), mask, inherit_only }
    }

    #[test]
    fn rule() {
        let t = [SYSTEM, ADMINISTRATORS, TRUSTED_INSTALLER];
        const READ: u32 = 0x0012_00a9;
        // what Program Files looks like: users read, CREATOR OWNER only on new objects
        let pf = [g(SYSTEM, 0x1f01ff, false), g(ADMINISTRATORS, 0x1f01ff, false), g(USERS, READ, false), g("S-1-3-0", GENERIC_ALL, true)];
        assert!(judge(ADMINISTRATORS, Some(&pf), &t).is_ok());
        assert!(judge(TRUSTED_INSTALLER, Some(&pf), &t).is_ok());
        assert!(judge("S-1-5-21-1-2-3-1001", Some(&pf), &t).unwrap_err().contains("owned by"));
        for bad in [FILE_WRITE_DATA, FILE_APPEND_DATA, DELETE, WRITE_DAC, WRITE_OWNER, FILE_DELETE_CHILD, GENERIC_ALL, GENERIC_WRITE] {
            assert!(judge(SYSTEM, Some(&[g(USERS, READ | bad, false)]), &t).is_err(), "{bad:#x}");
        }
        assert!(judge(SYSTEM, None, &t).unwrap_err().contains("everyone"));
    }

    #[test]
    fn protect_and_check() {
        let d = std::env::temp_dir().join(format!("qh-winsec-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        protect_dir(&d, "").unwrap();
        let f = d.join("x");
        std::fs::write(&f, b"x").unwrap();
        check_secure(&d, true).unwrap();
        check_secure(&f, true).unwrap();
        if std::env::var_os("WINEPREFIX").is_some() {
            std::fs::remove_dir_all(&d).unwrap();
            return; // Wine does not store these lists faithfully
        }
        if is_admin() {
            check_secure(&d, false).unwrap(); // the service must accept what an administrator prepared
            check_secure(&f, false).unwrap();
        }
        // open it to every user: refused, for the directory and for a file created in it
        protect_dir(&d, "(A;OICI;0x1301bf;;;BU)").unwrap();
        assert!(check_secure(&d, true).unwrap_err().contains(USERS));
        std::fs::write(d.join("y"), b"y").unwrap();
        assert!(check_secure(&d.join("y"), true).is_err());
        // a file with its own list, in that same open directory
        protect_file(&d.join("y")).unwrap();
        check_secure(&d.join("y"), true).unwrap();
        assert!(read_acl(&d.join("y")).unwrap().1.unwrap().iter().all(|g| g.sid != USERS), "not even readable");
        std::fs::remove_dir_all(&d).unwrap();
        assert!(check_secure(&d, true).is_err(), "missing path");
    }
}
