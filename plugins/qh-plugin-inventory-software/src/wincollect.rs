//! Windows readers (registry + one PowerShell call). Deliberately thin: everything that can
//! be wrong in interesting ways lives in `winmodel.rs` and is unit-tested.

use crate::osinfo::WinOs;
use crate::winmodel::UninstallEntry;
use winreg::RegKey;
use winreg::enums::{HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY};

const UNINSTALL: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";

fn s(k: &RegKey, name: &str) -> String {
    k.get_value::<String, _>(name).unwrap_or_default()
}
fn flag(k: &RegKey, name: &str) -> bool {
    k.get_value::<u32, _>(name).map(|v| v == 1).unwrap_or(false)
}

fn read_uninstall(
    root: &RegKey,
    path: &str,
    flags: u32,
    scope: &str,
    out: &mut Vec<UninstallEntry>,
    warnings: &mut Vec<String>,
) {
    let key = match root.open_subkey_with_flags(path, KEY_READ | flags) {
        Ok(k) => k,
        Err(e) => {
            // a user hive without an Uninstall key is normal
            if e.kind() != std::io::ErrorKind::NotFound {
                warnings.push(format!("{scope}: {e}"));
            }
            return;
        }
    };
    for name in key.enum_keys().flatten() {
        let Ok(sub) = key.open_subkey_with_flags(&name, KEY_READ | flags) else {
            continue;
        };
        out.push(UninstallEntry {
            scope: scope.to_string(),
            key: name,
            display_name: s(&sub, "DisplayName"),
            display_version: s(&sub, "DisplayVersion"),
            publisher: s(&sub, "Publisher"),
            install_date: s(&sub, "InstallDate"),
            install_location: s(&sub, "InstallLocation"),
            system_component: flag(&sub, "SystemComponent"),
            windows_installer: flag(&sub, "WindowsInstaller"),
            parent_key_name: s(&sub, "ParentKeyName"),
            release_type: s(&sub, "ReleaseType"),
        });
    }
}

/// Machine-wide (64- and 32-bit views) + per-user entries of every *loaded* user hive.
/// Hives of users not logged on are not loaded and therefore not covered (reported).
pub fn uninstall_entries(include_users: bool) -> (Vec<UninstallEntry>, Vec<String>) {
    let mut out = Vec::new();
    let mut warnings = Vec::new();
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    read_uninstall(
        &hklm,
        UNINSTALL,
        KEY_WOW64_64KEY,
        "hklm64",
        &mut out,
        &mut warnings,
    );
    read_uninstall(
        &hklm,
        UNINSTALL,
        KEY_WOW64_32KEY,
        "hklm32",
        &mut out,
        &mut warnings,
    );
    if include_users {
        let hku = RegKey::predef(HKEY_USERS);
        let sids: Vec<String> = hku
            .enum_keys()
            .flatten()
            .filter(|k| k.starts_with("S-1-5-21-") && !k.ends_with("_Classes"))
            .collect();
        for sid in sids {
            let path = format!(r"{sid}\{UNINSTALL}");
            read_uninstall(
                &hku,
                &path,
                0,
                &format!("user:{sid}"),
                &mut out,
                &mut warnings,
            );
        }
    }
    (out, warnings)
}

pub fn os_info() -> WinOs {
    let k = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
        KEY_READ | KEY_WOW64_64KEY,
    );
    let mut os = WinOs {
        arch: std::env::consts::ARCH.to_string(),
        ..Default::default()
    };
    if let Ok(k) = k {
        os.product_name = s(&k, "ProductName");
        os.display_version = s(&k, "DisplayVersion");
        os.current_build = s(&k, "CurrentBuild");
        os.ubr = k.get_value::<u32, _>("UBR").ok();
        os.edition_id = s(&k, "EditionID");
        os.installation_type = s(&k, "InstallationType");
    }
    os
}

/// Run the PowerShell extras script with the absolute path of Windows PowerShell 5.1
/// (present on every supported Windows; no PATH lookup → no PATH hijacking).
pub fn powershell_extras() -> Result<String, String> {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let ps = format!(r"{root}\System32\WindowsPowerShell\v1.0\powershell.exe");
    let out = std::process::Command::new(ps)
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            crate::winmodel::PS_SCRIPT,
        ])
        .output()
        .map_err(|e| format!("powershell: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "powershell exited with {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}
