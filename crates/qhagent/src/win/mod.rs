//! Windows only: service, log file, plugins started with a write-restricted token.

pub mod log;
pub mod proc;
pub mod service;

/// Message for the person at the screen.
pub fn message_box(title: &str, text: &str) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{MB_ICONINFORMATION, MB_OK, MB_SETFOREGROUND, MessageBoxW};
    let (t, x) = (qh_winsec::wide(title), qh_winsec::wide(text));
    // SAFETY: two NUL-terminated strings that outlive the call; no owner window.
    unsafe { MessageBoxW(std::ptr::null_mut(), x.as_ptr(), t.as_ptr(), MB_OK | MB_ICONINFORMATION | MB_SETFOREGROUND) };
}
